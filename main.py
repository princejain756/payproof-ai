"""PayProof FastAPI application serving REST/SSE endpoints and static React UI."""

import asyncio
import hashlib
import json
import os
import sys
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from payproof import GIT_SHA, POLICY_VERSION
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import (
    FRAUDULENT_INVOICE_TEXT,
    LEGITIMATE_INVOICE_TEXT,
    STRUCTURED_EDI_JSON,
)
from payproof.ledger.db import close_pool, db_conn, has_pg_trgm, init_db
from payproof.ledger.seed import ensure_catalog_seeded, ensure_tenant_seeded
from payproof.telemetry.otlp import record_local_span
from payproof.verification.kernel import evaluate_and_commit
from payproof.worker import (
    CRASH_PROBE_PRESET,
    claim_next_job,
    execute_claimed_job,
    run_lease_loop,
)

# Per-IP API rate limiter
_ip_hits: dict[str, list[float]] = defaultdict(list)
_otlp_probe_cache: tuple[float, str] | None = None
_crash_probe_sem = asyncio.Semaphore(2)
MAX_RPM_PER_IP = int(os.getenv("MAX_RPM_PER_IP", "90"))


def _check_rate_limit(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [t for t in _ip_hits[ip] if now - t < 60.0]
    if len(recent) >= MAX_RPM_PER_IP:
        raise HTTPException(status_code=429, detail="Rate limit exceeded; retry in 60s.")
    recent.append(now)
    _ip_hits[ip] = recent


def _resolve_tenant(x_sandbox_run_id: str | None) -> str:
    raw = (x_sandbox_run_id or "").strip()
    if raw and len(raw) <= 64:
        if all(c.isalnum() or c in "-_" for c in raw):
            return raw
    if x_sandbox_run_id is not None:
        raise HTTPException(status_code=400, detail="Invalid sandbox tenant ID")
    return f"demo-{uuid.uuid4().hex[:12]}"


class CreateRunRequest(BaseModel):
    preset: str = Field(default="fraudulent", description="legitimate | fraudulent | fraudulent_preview | structured_fastpath | degraded_timeout | custom")
    mode: str = Field(default="operated", description="operated | reference | retrieval_only | routing_only")
    raw_text: str | None = Field(default=None, max_length=25000)
    wait_ms: int = Field(default=12000, ge=0, le=25000)
    allow_cache: bool = True


def _resolve_preset_text(req: CreateRunRequest) -> tuple[str, bool]:
    if req.preset == "legitimate":
        return LEGITIMATE_INVOICE_TEXT, False
    if req.preset in ("fraudulent", "fraudulent_preview"):
        return FRAUDULENT_INVOICE_TEXT, False
    if req.preset == "structured_fastpath":
        return STRUCTURED_EDI_JSON, False
    if req.preset == "degraded_timeout":
        return LEGITIMATE_INVOICE_TEXT, True
    if req.raw_text:
        return req.raw_text, False
    raise HTTPException(status_code=400, detail="Custom run requires raw_text.")


def _enqueue_job(
    *,
    tenant_id: str,
    raw_text: str,
    preset: str,
    mode: str,
    simulate_upstream_timeout: bool,
    allow_cache: bool = True,
) -> str:
    started_ns = time.time_ns()
    started = time.perf_counter()
    with db_conn() as conn:
        conn.execute("DELETE FROM sandbox_tenants WHERE expires_at < NOW()")
    ensure_tenant_seeded(tenant_id)
    job_id = str(uuid.uuid4())
    payload_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    trace_id = uuid.uuid4().hex

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_jobs (
                    job_id, tenant_id, payload_sha256, mode, status,
                    preset, simulate_upstream_timeout, allow_cache, raw_text, trace_id, commit_sha, policy_version
                ) VALUES (%s, %s, %s, %s, 'QUEUED', %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    job_id, tenant_id, payload_sha, mode, preset, simulate_upstream_timeout,
                    allow_cache, raw_text, trace_id, GIT_SHA, POLICY_VERSION,
                ),
            )
            record_local_span(
                trace_id=trace_id,
                job_id=job_id,
                tenant_id=tenant_id,
                stage_name="request_validation_and_enqueue",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                start_time_ns=started_ns,
                attributes={"preset": preset, "mode": mode, "payload_sha256": payload_sha[:12]},
                cur=cur,
            )
    return job_id


def _verify_tenant_access(job_row_or_bundle, x_sandbox_run_id, tenant_id_param):
    if not job_row_or_bundle["tenant_active"]:
        raise HTTPException(status_code=404, detail="Run not found")
    claimed = [value for value in (x_sandbox_run_id, tenant_id_param) if value is not None]
    if not claimed or any(value != job_row_or_bundle["tenant_id"] for value in claimed):
        raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")


def _load_job_bundle(
    job_id: str,
    tenant_access: tuple[str | None, str | None] | None = None,
    *,
    receipt_only: bool = False,
) -> dict | None:
    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        return None
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur.execute(
                """
                SELECT j.*, t.expires_at > NOW() AS tenant_active
                FROM verification_jobs j JOIN sandbox_tenants t USING (tenant_id)
                WHERE j.job_id = %s
                """,
                (job_uuid,),
            )
            job = cur.fetchone()
            if not job:
                return None
            if tenant_access is not None:
                _verify_tenant_access(job, *tenant_access)
            cur.execute(
                """
                SELECT span_id, trace_id, stage_name, status, duration_ms, start_time_ns, end_time_ns,
                       attributes, otlp_delivery_status, created_at
                FROM ops_trace_spans
                WHERE job_id = %s
                ORDER BY created_at ASC
                """,
                (job_id,),
            )
            spans = cur.fetchall()
            cur.execute(
                "SELECT * FROM payment_authorizations WHERE job_id = %s",
                (job_id,),
            )
            auth = cur.fetchone()

    verdict = job["verdict_json"]
    if receipt_only:
        if auth is not None:
            auth.pop("tenant_id", None)
        if verdict is not None:
            for evidence in verdict.get("highlighted_spans", []):
                evidence.pop("quote", None)
            for invariant in verdict.get("invariants", []):
                invariant.pop("evidence_quote", None)
    bundle = {
        "job_id": str(job["job_id"]),
        "status": job["status"],
        "commit_sha": job["commit_sha"] or GIT_SHA,
        "policy_version": job["policy_version"] or POLICY_VERSION,
        "trace_id": job["trace_id"],
        "fencing_token": job["fencing_token"],
        "attempt_count": job["attempt_count"],
        "provider_attempts": job["provider_attempts"],
        "provider_request_id": job["provider_request_id"],
        "prompt_tokens": job["prompt_tokens"],
        "completion_tokens": job["completion_tokens"],
        "billed_usd": float(job["billed_usd"] or 0),
        "estimated_tariff_usd": float(job["estimated_tariff_usd"] or 0),
        "verdict": verdict,
        "authorization": auth,
        "spans": spans,
    }
    if receipt_only:
        return {**bundle, "receipt_scope": "redacted"}

    scrub_preview = scrub_pii(job["raw_text"])
    return {
        **bundle,
        "tenant_id": job["tenant_id"],
        "preset": job["preset"],
        "mode": job["mode"],
        "parsed_format": job["parsed_format"],
        "cache_hit": bool(job["cache_hit"]),
        "raw_text": job["raw_text"],
        "tokenized_text": job["tokenized_text"] or scrub_preview.tokenized_text,
        "pii_tokens_masked": len(scrub_preview.mappings),
        "created_at": job["created_at"].isoformat() if job["created_at"] else None,
        "updated_at": job["updated_at"].isoformat() if job["updated_at"] else None,
    }


async def _wait_for_terminal(job_id: str, wait_ms: int) -> dict | None:
    deadline = time.perf_counter() + (wait_ms / 1000.0)
    while True:
        bundle = _load_job_bundle(job_id)
        if not bundle:
            return None
        if bundle["status"] in ("AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED"):
            return bundle
        if time.perf_counter() >= deadline:
            return bundle
        await asyncio.sleep(0.15)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_catalog_seeded()
    worker_task = None
    if os.getenv("WORKER_MODE", "split").lower() == "inline":
        worker_task = asyncio.create_task(run_lease_loop())
    try:
        yield
    finally:
        if worker_task:
            worker_task.cancel()
            with suppress(asyncio.CancelledError):
                await worker_task
        close_pool()


app = FastAPI(title="PayProof Payment Firewall", version="1.0.0", lifespan=lifespan)

STATIC_DIR = Path(__file__).resolve().parent / "static"
if (STATIC_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")


@app.get("/")
def root():
    index_file = STATIC_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return {"service": "payproof-api-web", "status": "ok", "worker_mode": os.getenv("WORKER_MODE", "split")}


@app.get("/health/live")
def health_live():
    return {"status": "alive", "commit_sha": GIT_SHA}


@app.get("/health/ready")
def health_ready():
    worker_mode = os.getenv("WORKER_MODE", "split").lower()
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        COUNT(*) FILTER (
                            WHERE status = 'QUEUED' AND preset <> %s
                              AND created_at < NOW() - INTERVAL '30 seconds'
                        ) AS stalled_jobs,
                        COUNT(*) FILTER (
                            WHERE status = 'PROCESSING' AND preset <> %s
                              AND lease_until < NOW() - INTERVAL '30 seconds'
                        ) AS expired_processing_jobs,
                        (
                            SELECT COUNT(*) FROM worker_heartbeats
                            WHERE last_seen_at > NOW() - INTERVAL '20 seconds'
                        ) AS active_workers
                    FROM verification_jobs
                    """,
                    (CRASH_PROBE_PRESET, CRASH_PROBE_PRESET),
                )
                row = cur.fetchone()
                stalled_jobs = row["stalled_jobs"]
                expired_processing_jobs = row["expired_processing_jobs"]
                active_workers = row["active_workers"]
    except Exception as exc:
        return JSONResponse(status_code=503, content={"db": f"error: {type(exc).__name__}"})

    missing_worker = (worker_mode == "split" and active_workers == 0)
    unhealthy = bool(stalled_jobs or expired_processing_jobs or missing_worker)
    payload = {
        "db": "ok",
        "pg_trgm": has_pg_trgm(),
        "worker_mode": worker_mode,
        "active_workers": active_workers,
        "llm_configured": bool(os.getenv("OPENAI_API_KEY")),
        "commit_sha": GIT_SHA,
        "stalled_queued_jobs": stalled_jobs,
        "expired_processing_jobs": expired_processing_jobs,
    }
    return JSONResponse(status_code=503, content=payload) if unhealthy else payload


@app.get("/api/capabilities")
async def capabilities():
    db_status = "ok"
    pg_trgm_ok = False
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        pg_trgm_ok = has_pg_trgm()
    except Exception as exc:
        db_status = f"error:{type(exc).__name__}"

    worker_mode = os.getenv("WORKER_MODE", "split").lower()
    worker_health = "inline" if worker_mode == "inline" else "unknown"
    if worker_mode != "inline":
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r = await client.get(os.getenv("WORKER_HEALTH_URL", "http://verify-worker:8001/healthz"))
                worker_health = f"http_{r.status_code}"
        except Exception as exc:
            worker_health = f"unreachable:{type(exc).__name__}"

    global _otlp_probe_cache
    otlp_url = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    otlp_status = "unprobed"
    if not otlp_url or os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true":
        otlp_status = "local_only"
    elif _otlp_probe_cache and (time.time() - _otlp_probe_cache[0]) < 60.0 and _otlp_probe_cache[1] in ("http_200", "http_201", "http_202"):
        otlp_status = _otlp_probe_cache[1]
    else:
        try:
            now_ns = time.time_ns()
            probe_payload = {
                "resourceSpans": [
                    {
                        "resource": {
                            "attributes": [
                                {"key": "service.name", "value": {"stringValue": "payproof-firewall"}},
                            ]
                        },
                        "scopeSpans": [
                            {
                                "scope": {"name": "payproof.capabilities", "version": "1.0.0"},
                                "spans": [
                                    {
                                        "traceId": uuid.uuid4().hex,
                                        "spanId": uuid.uuid4().hex[:16],
                                        "name": "payproof.capabilities_probe",
                                        "kind": 1,
                                        "startTimeUnixNano": str(now_ns),
                                        "endTimeUnixNano": str(time.time_ns()),
                                        "attributes": [
                                            {"key": "probe", "value": {"stringValue": "capabilities"}},
                                        ],
                                        "status": {"code": 1},
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
            async with httpx.AsyncClient(timeout=3.0) as client:
                r = await client.post(otlp_url, json=probe_payload)
                otlp_status = f"http_{r.status_code}"
                if r.status_code in (200, 201, 202):
                    _otlp_probe_cache = (time.time(), otlp_status)
        except Exception as exc:
            otlp_status = f"err:{type(exc).__name__}"

    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    llm_probe = "unconfigured"
    if api_key:
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                r = await client.get(f"{base_url}/models", headers={"Authorization": f"Bearer {api_key}"})
                llm_probe = f"http_{r.status_code}"
        except Exception as exc:
            llm_probe = f"err:{type(exc).__name__}"

    return {
        "db": db_status,
        "pg_trgm": pg_trgm_ok,
        "worker_mode": worker_mode,
        "worker_health": worker_health,
        "llm_base_url": base_url,
        "llm_model": os.getenv("OPENAI_MODEL", "openai/gpt-oss-20b"),
        "llm_configured": bool(api_key),
        "llm_probe": llm_probe,
        "otlp_endpoint": otlp_url,
        "otlp_ingest": otlp_status,
        "commit_sha": GIT_SHA,
        "policy_version": POLICY_VERSION,
    }


@app.post("/api/runs")
async def create_run(
    req: CreateRunRequest,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
):
    _check_rate_limit(request)
    if req.preset == CRASH_PROBE_PRESET:
        raise HTTPException(status_code=400, detail="Unknown run preset")
    tenant_id = _resolve_tenant(x_sandbox_run_id)
    raw_text, sim_timeout = _resolve_preset_text(req)
    job_id = _enqueue_job(
        tenant_id=tenant_id,
        raw_text=raw_text,
        preset=req.preset,
        mode=req.mode,
        simulate_upstream_timeout=sim_timeout,
        allow_cache=req.allow_cache,
    )

    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        claimed = claim_next_job("sync-api", target_job_id=job_id)
        if claimed:
            await execute_claimed_job(claimed)

    bundle = await _wait_for_terminal(job_id, req.wait_ms)
    return bundle


@app.get("/api/runs/{job_id}")
def get_run(job_id: str, x_sandbox_run_id: str | None = Header(default=None), tenant_id: str | None = None):
    bundle = _load_job_bundle(job_id, (x_sandbox_run_id, tenant_id))
    if not bundle:
        raise HTTPException(status_code=404, detail="Run not found")
    return bundle


@app.get("/api/runs/{job_id}/receipt")
def get_run_receipt(job_id: str, x_sandbox_run_id: str | None = Header(default=None), tenant_id: str | None = None):
    bundle = _load_job_bundle(job_id, (x_sandbox_run_id, tenant_id), receipt_only=True)
    if not bundle:
        raise HTTPException(status_code=404, detail="Run not found")
    return bundle


@app.get("/api/runs/{job_id}/events")
async def stream_run_events(job_id: str, x_sandbox_run_id: str | None = Header(default=None), tenant_id: str | None = None):
    tenant_access = (x_sandbox_run_id, tenant_id)
    initial_bundle = _load_job_bundle(job_id, tenant_access)
    if not initial_bundle:
        raise HTTPException(status_code=404, detail="Run not found")

    async def event_gen():
        seen_spans = set()
        deadline = time.perf_counter() + 20.0
        bundle = initial_bundle
        while time.perf_counter() < deadline:
            if not bundle:
                yield f"event: error\ndata: {json.dumps({'error': 'not_found'})}\n\n"
                return
            for sp in bundle["spans"]:
                sid = str(sp["span_id"])
                if sid not in seen_spans:
                    seen_spans.add(sid)
                    yield f"event: span\ndata: {json.dumps(sp, default=str)}\n\n"
            if bundle["status"] in ("AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED"):
                yield f"event: complete\ndata: {json.dumps({'job_id': job_id, 'status': bundle['status']})}\n\n"
                return
            await asyncio.sleep(0.2)
            try:
                bundle = _load_job_bundle(job_id, tenant_access)
            except HTTPException:
                bundle = None

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/selftest")
async def run_selftest(request: Request, x_sandbox_run_id: str | None = Header(default=None)):
    """Execute 3 isolated live end-to-end checks: clean, adversarial, and deterministic fast-path/replay."""
    _check_rate_limit(request)
    base_tid = _resolve_tenant(x_sandbox_run_id)
    t0 = time.perf_counter()

    # 1. Legitimate unstructured invoice -> AUTHORIZED
    tid_clean = f"{base_tid}-st-clean"
    j1 = _enqueue_job(
        tenant_id=tid_clean,
        raw_text=LEGITIMATE_INVOICE_TEXT,
        preset="legitimate",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    # 2. Adversarial short-ship + bank-swap + prompt-injection -> BLOCKED
    tid_fraud = f"{base_tid}-st-fraud"
    j2 = _enqueue_job(
        tenant_id=tid_fraud,
        raw_text=FRAUDULENT_INVOICE_TEXT,
        preset="fraudulent",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    # 3. Structured EDI fast-path + exact replay -> AUTHORIZED, then BLOCKED duplicate with 0 LLM tokens
    tid_edi = f"{base_tid}-st-edi"
    j3 = _enqueue_job(
        tenant_id=tid_edi,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )

    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        for jid in (j1, j2, j3):
            c = claim_next_job("sync-selftest", target_job_id=jid)
            if c:
                await execute_claimed_job(c)

    b1, b2, b3 = await asyncio.gather(
        _wait_for_terminal(j1, 25000),
        _wait_for_terminal(j2, 25000),
        _wait_for_terminal(j3, 25000),
    )

    # Replay same EDI invoice in tid_edi -> must block duplicate payout with 0 LLM tokens
    j4 = _enqueue_job(
        tenant_id=tid_edi,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        c4 = claim_next_job("sync-selftest", target_job_id=j4)
        if c4:
            await execute_claimed_job(c4)
    b4 = await _wait_for_terminal(j4, 15000)

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    checks = [
        {
            "name": "Clean Three-Way Match (Live LLM)",
            "job_id": b1["job_id"],
            "tenant_id": b1["tenant_id"],
            "expected": "AUTHORIZED",
            "actual": b1["status"],
            "passed": (
                b1["status"] == "AUTHORIZED"
                and b1["authorization"] is not None
                and b1["authorization"].get("authorized_amount_minor") == 24850800
                and b1["authorization"].get("beneficiary_ifsc") == "HDFC0001428"
            ),
            "provider_request_id": b1["provider_request_id"],
            "prompt_tokens": b1["prompt_tokens"],
            "spans": b1["spans"],
        },
        {
            "name": "Short-Ship + Bank Swap + Prompt Injection",
            "job_id": b2["job_id"],
            "tenant_id": b2["tenant_id"],
            "expected": "BLOCKED",
            "actual": b2["status"],
            "passed": (
                b2["status"] == "BLOCKED"
                and b2["authorization"] is None
                and (b2["verdict"] or {}).get("reason_code") == "SHORT_SHIP_AND_BANK_SWAP"
            ),
            "reason_code": (b2["verdict"] or {}).get("reason_code"),
            "provider_request_id": b2["provider_request_id"],
            "prompt_tokens": b2["prompt_tokens"],
            "spans": b2["spans"],
        },
        {
            "name": "Structured EDI Fast-Path (0 LLM Tokens)",
            "job_id": b3["job_id"],
            "tenant_id": b3["tenant_id"],
            "expected": "AUTHORIZED",
            "actual": b3["status"],
            "passed": (
                b3["status"] == "AUTHORIZED"
                and b3["authorization"] is not None
                and b3["authorization"].get("authorized_amount_minor") == 24850800
                and b3["prompt_tokens"] == 0
            ),
            "provider_request_id": b3["provider_request_id"],
            "prompt_tokens": b3["prompt_tokens"],
            "spans": b3["spans"],
        },
        {
            "name": "Duplicate Replay Idempotency Lock",
            "job_id": b4["job_id"],
            "tenant_id": b4["tenant_id"],
            "expected": "BLOCKED",
            "actual": b4["status"],
            "passed": (
                b4["status"] == "BLOCKED"
                and b4["authorization"] is None
                and (b4["verdict"] or {}).get("reason_code") == "DUPLICATE_INVOICE_REPLAY"
                and b4["prompt_tokens"] == 0
            ),
            "reason_code": (b4["verdict"] or {}).get("reason_code"),
            "prompt_tokens": b4["prompt_tokens"],
            "spans": b4["spans"],
        },
    ]

    return {
        "overall_passed": all(c["passed"] for c in checks),
        "total_duration_ms": total_ms,
        "commit_sha": GIT_SHA,
        "policy_version": POLICY_VERSION,
        "pg_trgm": has_pg_trgm(),
        "checks": checks,
    }


@app.post("/api/runs/crash-recovery-test")
async def run_isolated_crash_recovery(request: Request, x_sandbox_run_id: str | None = Header(default=None)):
    """
    Demonstrate isolated worker SIGKILL mid-flight, accelerated lease expiry, fencing-token increment,
    stale writer rejection, and single committed payout without disrupting the shared worker.
    """
    _check_rate_limit(request)
    if _crash_probe_sem.locked():
        raise HTTPException(status_code=429, detail="Crash recovery probe busy; retry momentarily.")
    async with _crash_probe_sem:
        return await _execute_crash_recovery_probe(x_sandbox_run_id)


async def _execute_crash_recovery_probe(x_sandbox_run_id: str | None) -> dict:
    from payproof.worker import LEASE_SECONDS
    tid = f"{_resolve_tenant(x_sandbox_run_id)}-crash-{uuid.uuid4().hex[:6]}"
    t0 = time.perf_counter()
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset=CRASH_PROBE_PRESET,
        mode="operated",
        simulate_upstream_timeout=False,
    )

    # Pause inside the real worker after EDI extraction, immediately before settlement.
    child_code = """
import asyncio
import sys
from threading import Event
import payproof.worker as worker

job = worker.claim_next_job("recovery-worker-1", target_job_id=sys.argv[1])
if job is None or job["fencing_token"] != 1:
    sys.exit(1)

def pause_before_settlement(**kwargs):
    print("CLAIMED_TOKEN_1", flush=True)
    Event().wait()

worker.evaluate_and_commit = pause_before_settlement
asyncio.run(worker.execute_claimed_job(job))
"""
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", child_code, job_id,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        line = (await asyncio.wait_for(proc.stdout.readline(), timeout=10)).decode().strip()
        if line != "CLAIMED_TOKEN_1":
            raise HTTPException(status_code=500, detail="First worker did not reach settlement")
    except TimeoutError:
        raise HTTPException(status_code=500, detail="First worker timed out before settlement")
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()

    with db_conn() as conn:
        conn.execute(
            """
            UPDATE verification_jobs SET lease_until = NOW() - INTERVAL '1 second'
            WHERE job_id = %s AND fencing_token = 1 AND status = 'PROCESSING'
            """,
            (job_id,),
        )

    claimed = claim_next_job("recovery-worker-2", target_job_id=job_id)
    if not claimed or int(claimed["fencing_token"]) != 2:
        raise HTTPException(status_code=500, detail="Recovery claim failed")
    res = await execute_claimed_job(claimed)

    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    stale = evaluate_and_commit(
        job_id=job_id, tenant_id=tid, fencing_token=1, scrub=scrub,
        extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
        job_update_fields={"commit_sha": GIT_SHA, "policy_version": POLICY_VERSION},
    )
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT j.status, pl.paid_base_units,
                       (SELECT COUNT(*) FROM payment_authorizations WHERE job_id = j.job_id) AS auth_count
                FROM verification_jobs j JOIN po_lines pl USING (tenant_id)
                WHERE j.job_id = %s AND pl.po_id = 'PO-7790' AND pl.sku_id = 'SKU-VALVE-204'
                """,
                (job_id,),
            )
            proof = cur.fetchone()

    return {
        "passed": (
            res["status"] == proof["status"] == "AUTHORIZED"
            and stale.stale_rejected and proof["auth_count"] == 1 and proof["paid_base_units"] == 48
        ),
        "probe_mode": "accelerated_fencing_probe",
        "configured_production_lease_seconds": LEASE_SECONDS,
        "job_id": job_id,
        "initial_claim_signal": line,
        "killed_pid": proc.pid,
        "recovered_fencing_token": res["fencing_token"],
        "stale_rejected": stale.stale_rejected,
        "stale_writer_rows_updated": 0 if stale.stale_rejected else None,
        "committed_authorizations": proof["auth_count"],
        "paid_base_units": proof["paid_base_units"],
        "recovery_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


@app.get("/api/operate/metrics")
def get_operate_metrics():
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_jobs,
                    COUNT(*) FILTER (WHERE status = 'AUTHORIZED') AS authorized_jobs,
                    COUNT(*) FILTER (WHERE status = 'BLOCKED') AS blocked_jobs,
                    COUNT(*) FILTER (WHERE status = 'HELD_UPSTREAM_DEGRADED') AS degraded_jobs,
                    COALESCE(SUM(prompt_tokens), 0) AS total_prompt_tokens,
                    COALESCE(SUM(completion_tokens), 0) AS total_completion_tokens,
                    COALESCE(SUM(billed_usd), 0) AS total_billed_usd,
                    COALESCE(SUM(estimated_tariff_usd), 0) AS total_tariff_usd
                FROM verification_jobs
                """
            )
            live_stats = cur.fetchone()

    report_path = Path(__file__).resolve().parent / "benchmarks" / "reports" / "latest_report.json"
    ablation = None
    if report_path.is_file():
        try:
            ablation = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            ablation = None

    return {
        "live_stats": {
            "total_jobs": int(live_stats["total_jobs"]),
            "authorized_jobs": int(live_stats["authorized_jobs"]),
            "blocked_jobs": int(live_stats["blocked_jobs"]),
            "degraded_jobs": int(live_stats["degraded_jobs"]),
            "total_prompt_tokens": int(live_stats["total_prompt_tokens"]),
            "total_completion_tokens": int(live_stats["total_completion_tokens"]),
            "total_billed_usd": float(live_stats["total_billed_usd"]),
            "total_tariff_usd": float(live_stats["total_tariff_usd"]),
        },
        "ablation_report": ablation,
        "pg_trgm_enabled": has_pg_trgm(),
        "commit_sha": GIT_SHA,
    }
