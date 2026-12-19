"""PayProof FastAPI application serving REST/SSE endpoints and static React UI."""

import asyncio
import hashlib
import hmac
import json
import os
import re
import sys
import time
import uuid
from collections import OrderedDict
from contextlib import asynccontextmanager, suppress
from pathlib import Path

import httpx
import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from payproof import GIT_SHA, POLICY_VERSION
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import (
    FRAUDULENT_INVOICE_TEXT,
    LEGITIMATE_INVOICE_TEXT,
    STRUCTURED_EDI_JSON,
)
from payproof.ledger.db import close_pool, db_conn, has_pg_trgm, init_db
from payproof.ledger.seed import ensure_catalog_seeded
from payproof.telemetry.otlp import infriqa_otel_identity, infriqa_otlp_headers
from payproof.worker import (
    CRASH_PROBE_PRESET,
    HOLDOUT_EVAL_PRESET,
    MAX_DEMO_LLM_CALLS,
    MAX_GLOBAL_LLM_CALLS,
    MAX_TENANT_LLM_CALLS,
    claim_next_job,
    execute_claimed_job,
    run_lease_loop,
)

# Bounded per-IP rate limiters, SSE concurrency guards, and coalesced capability probes
_ip_hits: OrderedDict[str, list[float]] = OrderedDict()
_read_ip_hits: OrderedDict[str, list[float]] = OrderedDict()
_sse_ip_counts: dict[str, int] = {}
_sse_active = 0
_probe_lock = asyncio.Lock()
_ready_lock = asyncio.Lock()
_health_ready_cache: tuple[float, str, int, dict] | None = None
_worker_probe_cache: tuple[float, str, dict] | None = None
_otlp_probe_cache: tuple[float, str, str] | None = None
_llm_probe_cache: tuple[float, str, str] | None = None
_crash_probe_sem = asyncio.Semaphore(2)
MAX_RPM_PER_IP = int(os.getenv("MAX_RPM_PER_IP", "90"))
MAX_READ_RPM_PER_IP = int(os.getenv("MAX_READ_RPM_PER_IP", "240"))
MAX_TRACKED_IPS = int(os.getenv("MAX_TRACKED_IPS", "4096"))
MAX_REQUEST_BODY_BYTES = int(os.getenv("MAX_REQUEST_BODY_BYTES", "65536"))
MAX_CONCURRENT_SSE = int(os.getenv("MAX_CONCURRENT_SSE", "32"))
MAX_SSE_PER_IP = int(os.getenv("MAX_SSE_PER_IP", "4"))


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _check_rate_limit(request: Request, *, bucket: str = "write") -> None:
    ip = _client_ip(request)
    now = time.time()
    store = _ip_hits if bucket == "write" else _read_ip_hits
    limit = MAX_RPM_PER_IP if bucket == "write" else MAX_READ_RPM_PER_IP
    recent = [t for t in store.get(ip, ()) if now - t < 60.0]
    if len(recent) >= limit:
        store[ip] = recent
        store.move_to_end(ip)
        raise HTTPException(status_code=429, detail="Rate limit exceeded; retry in 60s.")
    if ip not in store and len(store) >= MAX_TRACKED_IPS:
        stale_ips = [k for k, ts in store.items() if not any(now - t < 60.0 for t in ts)]
        for k in stale_ips:
            store.pop(k, None)
        while len(store) >= MAX_TRACKED_IPS:
            store.popitem(last=False)
    recent.append(now)
    store[ip] = recent
    store.move_to_end(ip)


class _BodyLimitExceeded(Exception):
    pass


class BodySizeLimitMiddleware:
    """Reject oversized HTTP request bodies before JSON parsing."""

    def __init__(self, app, max_bytes: int = MAX_REQUEST_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        max_bytes = MAX_REQUEST_BODY_BYTES if self.max_bytes == MAX_REQUEST_BODY_BYTES else self.max_bytes
        for name, val in scope.get("headers") or ():
            if name == b"content-length":
                try:
                    if int(val.decode("ascii")) > max_bytes:
                        resp = JSONResponse(status_code=413, content={"detail": "Request payload too large"})
                        await resp(scope, receive, send)
                        return
                except ValueError:
                    pass
        seen_bytes = 0

        async def limited_receive():
            nonlocal seen_bytes
            msg = await receive()
            if msg.get("type") == "http.request":
                seen_bytes += len(msg.get("body") or b"")
                if seen_bytes > max_bytes:
                    raise _BodyLimitExceeded()
            return msg

        try:
            await self.app(scope, limited_receive, send)
        except _BodyLimitExceeded:
            resp = JSONResponse(status_code=413, content={"detail": "Request payload too large"})
            await resp(scope, receive, send)


def _load_tenant_api_keys() -> dict[str, str]:
    raw = os.getenv("PAYPROOF_TENANT_KEYS_JSON", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return {}
        return {
            str(k).strip(): str(v).strip()
            for k, v in parsed.items()
            if str(k).strip() and str(v).strip()
        }
    except ValueError:
        return {}


def _authenticate_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization scheme")
    token = parts[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Missing bearer token")
    for key, tenant_id in _load_tenant_api_keys().items():
        if hmac.compare_digest(token, key):
            if len(tenant_id) > 64 or not all(c.isalnum() or c in "-_" for c in tenant_id):
                raise HTTPException(status_code=500, detail="Invalid tenant configuration")
            return tenant_id
    raise HTTPException(status_code=401, detail="Invalid bearer token")


def _resolve_tenant(x_sandbox_run_id: str | None, authorization: str | None = None) -> str:
    authed_tenant = _authenticate_bearer(authorization)
    if authed_tenant is not None:
        return authed_tenant
    if os.getenv("PAYPROOF_AUTH_MODE", "demo_sandbox").strip().lower() == "strict_bearer":
        raise HTTPException(status_code=401, detail="Bearer authentication required")
    raw = (x_sandbox_run_id or "").strip()
    if raw and len(raw) <= 64:
        if all(c.isalnum() or c in "-_" for c in raw):
            low = raw.lower()
            if low.startswith("org-"):
                raise HTTPException(status_code=403, detail="Production organization tenant requires bearer authentication")
            if low.startswith("diag-"):
                raise HTTPException(status_code=403, detail="Reserved diagnostic namespace")
            return raw
    if x_sandbox_run_id is not None:
        raise HTTPException(status_code=400, detail="Invalid sandbox tenant ID")
    return f"demo-{uuid.uuid4().hex[:12]}"


def _resolve_read_tenant(
    x_sandbox_run_id: str | None,
    authorization: str | None,
    tenant_id: str | None,
) -> tuple[str | None, str | None]:
    authed = _authenticate_bearer(authorization)
    if authed is not None:
        return (authed, None)
    if os.getenv("PAYPROOF_AUTH_MODE", "demo_sandbox").strip().lower() == "strict_bearer":
        raise HTTPException(status_code=401, detail="Bearer authentication required")
    for candidate in (x_sandbox_run_id, tenant_id):
        if candidate is not None:
            low = candidate.strip().lower()
            if low.startswith("org-"):
                raise HTTPException(status_code=403, detail="Production organization tenant requires bearer authentication")
            if low.startswith("diag-"):
                raise HTTPException(status_code=403, detail="Reserved diagnostic namespace")
    return (x_sandbox_run_id, tenant_id)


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
    job_id = str(uuid.uuid4())
    span_id = str(uuid.uuid4())
    payload_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    trace_id = uuid.uuid4().hex

    with db_conn() as conn:
        with conn.cursor() as cur:
            try:
                cur.execute(
                    """
                    SELECT enqueue_sandbox_verification(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id,
                        job_id,
                        payload_sha,
                        mode,
                        preset,
                        simulate_upstream_timeout,
                        allow_cache,
                        raw_text,
                        trace_id,
                        GIT_SHA,
                        POLICY_VERSION,
                        span_id,
                        0.0,
                        started_ns,
                        started_ns,
                    ),
                )
                conn.commit()
            except psycopg.errors.TooManyConnections as exc:
                conn.rollback()
                raise HTTPException(status_code=429, detail="Tenant in-flight queue limit exceeded.") from exc
            except psycopg.errors.InsufficientPrivilege as exc:
                conn.rollback()
                raise HTTPException(status_code=403, detail="Production organization tenant is not provisioned.") from exc
    return job_id


def _verify_tenant_access(job_row_or_bundle, x_sandbox_run_id, tenant_id_param):
    if not job_row_or_bundle["tenant_active"]:
        raise HTTPException(status_code=404, detail="Run not found")
    claimed = [value for value in (x_sandbox_run_id, tenant_id_param) if value is not None]
    if not claimed or any(value != job_row_or_bundle["tenant_id"] for value in claimed):
        raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")


_RECEIPT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _iso_ts(val) -> str | None:
    if val is None:
        return None
    return val.isoformat() if hasattr(val, "isoformat") else str(val)


def _sanitize_receipt_id(val: object) -> str | None:
    if val is None:
        return None
    text = str(val).strip()
    if not text or not _RECEIPT_ID_RE.fullmatch(text):
        return None
    return text


def _serialize_redacted_receipt(
    job: dict,
    verdict: dict | None,
    auth: dict | None,
    spans: list[dict],
) -> dict:
    """Serialize a strict field-allowlisted pseudonymized receipt omitting PII, IFSCs, raw quotes, and span attributes."""
    redacted_verdict = None
    if isinstance(verdict, dict):
        redacted_verdict = {
            "status": verdict.get("status"),
            "reason_code": verdict.get("reason_code"),
            "authorized_amount_minor": int(verdict.get("authorized_amount_minor") or 0),
            "overbilled_amount_minor": int(verdict.get("overbilled_amount_minor") or 0),
            "currency": verdict.get("currency"),
            "beneficiary_source": verdict.get("beneficiary_source"),
            "auth_id": _sanitize_receipt_id(verdict.get("auth_id")),
            "invariants": [
                {
                    "code": inv.get("code"),
                    "label": inv.get("label"),
                    "passed": bool(inv.get("passed")),
                }
                for inv in (verdict.get("invariants") or [])
                if isinstance(inv, dict)
            ],
        }

    redacted_auth = None
    if isinstance(auth, dict):
        redacted_auth = {
            "auth_id": _sanitize_receipt_id(auth.get("auth_id")),
            "job_id": _sanitize_receipt_id(auth.get("job_id")),
            "authorized_amount_minor": int(auth.get("authorized_amount_minor") or 0),
            "currency": auth.get("currency"),
            "beneficiary_bank_masked": auth.get("beneficiary_bank_masked"),
            "beneficiary_registry_hash": auth.get("beneficiary_registry_hash"),
            "policy_version": auth.get("policy_version"),
            "created_at": _iso_ts(auth.get("created_at")),
        }

    redacted_spans = [
        {
            "span_id": _sanitize_receipt_id(sp.get("span_id")),
            "trace_id": _sanitize_receipt_id(sp.get("trace_id")),
            "stage_name": sp.get("stage_name"),
            "status": sp.get("status"),
            "duration_ms": float(sp.get("duration_ms") or 0),
            "otlp_delivery_status": sp.get("otlp_delivery_status"),
            "created_at": _iso_ts(sp.get("created_at")),
        }
        for sp in spans
        if isinstance(sp, dict)
    ]

    return {
        "job_id": str(job["job_id"]),
        "status": job["status"],
        "receipt_scope": "redacted",
        "receipt_policy": "shareable_redacted_pseudonymized_v1",
        "receipt_anonymity": "pseudonymized_audit_correlation",
        "commit_sha": job["commit_sha"] or GIT_SHA,
        "policy_version": job["policy_version"] or POLICY_VERSION,
        "trace_id": _sanitize_receipt_id(job.get("trace_id")),
        "fencing_token": job["fencing_token"],
        "attempt_count": job["attempt_count"],
        "provider_attempts": job["provider_attempts"],
        "provider_request_id": _sanitize_receipt_id(job.get("provider_request_id")),
        "prompt_tokens": job["prompt_tokens"],
        "completion_tokens": job["completion_tokens"],
        "billed_usd": float(job["billed_usd"] or 0),
        "estimated_tariff_usd": float(job["estimated_tariff_usd"] or 0),
        "verdict": redacted_verdict,
        "authorization": redacted_auth,
        "spans": redacted_spans,
    }


def _load_job_bundle(
    job_id: str,
    tenant_access: tuple[str | None, str | None] | None = None,
    *,
    receipt_only: bool = False,
    include_scrub_preview: bool = True,
) -> dict | None:
    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        return None
    if tenant_access is not None:
        x_hdr, tid_param = tenant_access
        if x_hdr is not None and tid_param is not None and x_hdr != tid_param:
            raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")
        claimant = x_hdr if x_hdr is not None else tid_param
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute("SELECT get_sandbox_job_bundle(%s, %s) AS res", (claimant, job_uuid))
                payload = cur.fetchone()["res"]
        access = payload.get("access") if isinstance(payload, dict) else "not_found"
        if access == "not_found":
            return None
        if access == "forbidden":
            raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")
        job = payload["job"]
        spans = payload.get("spans") or []
        auth = payload.get("authorization")
    else:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute(
                    """
                    SELECT j.*, (NOT t.is_demo OR t.expires_at IS NULL OR t.expires_at > NOW()) AS tenant_active
                    FROM verification_jobs j JOIN sandbox_tenants t USING (tenant_id)
                    WHERE j.job_id = %s
                    """,
                    (job_uuid,),
                )
                job = cur.fetchone()
                if not job or not job["tenant_active"]:
                    return None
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
        return _serialize_redacted_receipt(job, verdict, auth, spans)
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

    scrub_preview = scrub_pii(job["raw_text"]) if include_scrub_preview else None
    return {
        **bundle,
        "tenant_id": job["tenant_id"],
        "preset": job["preset"],
        "mode": job["mode"],
        "parsed_format": job["parsed_format"],
        "cache_hit": bool(job["cache_hit"]),
        "raw_text": job["raw_text"],
        "tokenized_text": job["tokenized_text"] or (scrub_preview.tokenized_text if scrub_preview else ""),
        "pii_tokens_masked": len(scrub_preview.mappings) if scrub_preview else 0,
        "created_at": _iso_ts(job.get("created_at")),
        "updated_at": _iso_ts(job.get("updated_at")),
    }


def _load_job_status(
    job_id: str,
    tenant_access: tuple[str | None, str | None] | None = None,
) -> dict | None:
    """Fetch only lightweight status fields via dedicated STABLE SQL projection without loading payload blobs."""
    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        return None
    if tenant_access is not None:
        x_hdr, tid_param = tenant_access
        if x_hdr is not None and tid_param is not None and x_hdr != tid_param:
            raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")
        claimant = x_hdr if x_hdr is not None else tid_param
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute("SELECT get_sandbox_job_status(%s, %s) AS res", (claimant, job_uuid))
                payload = cur.fetchone()["res"]
        access = payload.get("access") if isinstance(payload, dict) else "not_found"
        if access == "not_found":
            return None
        if access == "forbidden":
            raise HTTPException(status_code=403, detail="Sandbox tenant does not match the run")
        return {
            "job_id": str(payload["job_id"]),
            "status": payload["status"],
            "fencing_token": payload["fencing_token"],
            "attempt_count": payload["attempt_count"],
            "provider_attempts": payload["provider_attempts"],
            "spans_count": int(payload.get("spans_count") or 0),
            "updated_at": _iso_ts(payload.get("updated_at")),
        }

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur.execute(
                """
                SELECT j.job_id, j.status, j.fencing_token, j.attempt_count, j.provider_attempts, j.updated_at,
                       (SELECT COUNT(*)::bigint FROM ops_trace_spans s WHERE s.job_id = j.job_id) AS spans_count
                FROM verification_jobs j
                JOIN sandbox_tenants t USING (tenant_id)
                WHERE j.job_id = %s
                  AND (NOT t.is_demo OR t.expires_at IS NULL OR t.expires_at > NOW())
                """,
                (job_uuid,),
            )
            row = cur.fetchone()
    if not row:
        return None
    return {
        "job_id": str(row["job_id"]),
        "status": row["status"],
        "fencing_token": row["fencing_token"],
        "attempt_count": row["attempt_count"],
        "provider_attempts": row["provider_attempts"],
        "spans_count": int(row.get("spans_count") or 0),
        "updated_at": _iso_ts(row.get("updated_at")),
    }


async def _wait_for_terminal(job_id: str, wait_ms: int, *, tenant_id: str | None = None) -> dict | None:
    deadline = time.perf_counter() + (wait_ms / 1000.0)
    tenant_access = (tenant_id, None) if tenant_id is not None else None
    while True:
        status_row = await asyncio.to_thread(_load_job_status, job_id, tenant_access)
        if not status_row:
            return None
        if status_row["status"] in ("AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED") or time.perf_counter() >= deadline:
            return await asyncio.to_thread(_load_job_bundle, job_id, tenant_access, include_scrub_preview=True)
        await asyncio.sleep(0.15)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.getenv("SKIP_DB_INIT", "").lower() != "true":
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
app.add_middleware(BodySizeLimitMiddleware)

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


def _health_ready_cache_ttl() -> float:
    return max(0.0, float(os.getenv("HEALTH_READY_CACHE_TTL_SECONDS", "2.0")))


def _compute_health_ready_status(worker_mode: str) -> tuple[int, dict]:
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT get_api_health_and_metrics() AS metrics")
                row = cur.fetchone()["metrics"]
                stalled_jobs = int(row["stalled_jobs"])
                expired_processing_jobs = int(row["expired_processing_jobs"])
                prod_unhealthy = bool(row.get("production_queue_unhealthy"))
                active_workers = int(row["active_workers"])
    except Exception as exc:
        return 503, {"db": f"error: {type(exc).__name__}"}

    missing_worker = (worker_mode == "split" and active_workers == 0)
    queue_unhealthy = bool(stalled_jobs or expired_processing_jobs or prod_unhealthy)
    unhealthy = bool(queue_unhealthy or missing_worker)
    payload = {
        "metrics_scope": "demo_only",
        "db": "ok",
        "pg_trgm": has_pg_trgm(),
        "worker_mode": worker_mode,
        "active_workers": active_workers,
        "llm_configured": bool(os.getenv("OPENAI_API_KEY")),
        "commit_sha": GIT_SHA,
        "queue_healthy": not queue_unhealthy,
        "stalled_queued_jobs": stalled_jobs,
        "expired_processing_jobs": expired_processing_jobs,
    }
    return (503 if unhealthy else 200), payload


@app.get("/health/ready")
async def health_ready(request: Request):
    _check_rate_limit(request, bucket="read")
    worker_mode = os.getenv("WORKER_MODE", "split").lower()
    ttl = _health_ready_cache_ttl()
    global _health_ready_cache
    async with _ready_lock:
        now = time.time()
        if ttl > 0 and _health_ready_cache and _health_ready_cache[1] == worker_mode and (now - _health_ready_cache[0]) < ttl:
            status_code, payload = _health_ready_cache[2], _health_ready_cache[3]
            return JSONResponse(status_code=status_code, content=payload) if status_code != 200 else payload
        status_code, payload = await asyncio.to_thread(_compute_health_ready_status, worker_mode)
        if ttl > 0 and payload.get("db") == "ok":
            _health_ready_cache = (time.time(), worker_mode, status_code, payload)
        return JSONResponse(status_code=status_code, content=payload) if status_code != 200 else payload


def _probe_db_capabilities() -> tuple[str, str, bool]:
    db_status = "ok"
    db_role = "unknown"
    pg_trgm_ok = False
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT current_user AS db_role")
                db_role = cur.fetchone()["db_role"]
        pg_trgm_ok = has_pg_trgm()
    except Exception as exc:
        db_status = f"error:{type(exc).__name__}"
    return db_status, db_role, pg_trgm_ok


@app.get("/api/capabilities")
async def capabilities(request: Request):
    _check_rate_limit(request, bucket="read")
    db_status, db_role, pg_trgm_ok = await asyncio.to_thread(_probe_db_capabilities)

    worker_mode = os.getenv("WORKER_MODE", "split").lower()
    worker_url = os.getenv("WORKER_HEALTH_URL", "http://verify-worker:8001/healthz").strip()
    otlp_url = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    disable_otlp = os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true"
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    llm_cache_key = hashlib.sha256(f"{base_url}:{api_key}".encode("utf-8")).hexdigest()[:16]

    global _worker_probe_cache, _otlp_probe_cache, _llm_probe_cache
    async with _probe_lock:
        now = time.time()
        if worker_mode == "inline":
            worker_info = {"health": "inline", "db_role": db_role, "is_superuser": None}
        elif (
            _worker_probe_cache
            and _worker_probe_cache[1] == worker_url
            and (now - _worker_probe_cache[0]) < (30.0 if _worker_probe_cache[2].get("health") == "http_200" else 5.0)
        ):
            worker_info = _worker_probe_cache[2]
        else:
            worker_info = {"health": "unknown", "db_role": None, "is_superuser": None}
            try:
                async with httpx.AsyncClient(timeout=2.0) as client:
                    r = await client.get(worker_url)
                    w_body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                    worker_info = {
                        "health": f"http_{r.status_code}",
                        "db_role": w_body.get("db_role"),
                        "is_superuser": w_body.get("is_superuser"),
                    }
            except Exception as exc:
                worker_info = {"health": f"unreachable:{type(exc).__name__}", "db_role": None, "is_superuser": None}
            _worker_probe_cache = (time.time(), worker_url, worker_info)

        if not otlp_url or disable_otlp:
            otlp_status = "local_only"
        elif (
            _otlp_probe_cache
            and _otlp_probe_cache[1] == otlp_url
            and (now - _otlp_probe_cache[0]) < (60.0 if _otlp_probe_cache[2] in ("http_200", "http_201", "http_202") else 10.0)
        ):
            otlp_status = _otlp_probe_cache[2]
        else:
            try:
                now_ns = time.time_ns()
                identity = infriqa_otel_identity()
                res_attrs = [{"key": k, "value": {"stringValue": v}} for k, v in identity.items()]
                span_attrs = [
                    *res_attrs,
                    {"key": "gateway.route", "value": {"stringValue": "/api/capabilities"}},
                    {"key": "probe", "value": {"stringValue": "capabilities"}},
                ]
                probe_payload = {
                    "resourceSpans": [
                        {
                            "resource": {"attributes": res_attrs},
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
                                            "attributes": span_attrs,
                                            "status": {"code": 1},
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
                headers = infriqa_otlp_headers()
                async with httpx.AsyncClient(timeout=3.0) as client:
                    r = (
                        await client.post(otlp_url, json=probe_payload, headers=headers)
                        if headers
                        else await client.post(otlp_url, json=probe_payload)
                    )
                    otlp_status = f"http_{r.status_code}"
            except Exception as exc:
                otlp_status = f"err:{type(exc).__name__}"
            _otlp_probe_cache = (time.time(), otlp_url, otlp_status)

        if not api_key:
            llm_probe = "unconfigured"
        elif (
            _llm_probe_cache
            and _llm_probe_cache[1] == llm_cache_key
            and (now - _llm_probe_cache[0]) < (60.0 if _llm_probe_cache[2] == "http_200" else 10.0)
        ):
            llm_probe = _llm_probe_cache[2]
        else:
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    r = await client.get(f"{base_url}/models", headers={"Authorization": f"Bearer {api_key}"})
                    llm_probe = f"http_{r.status_code}"
            except Exception as exc:
                llm_probe = f"err:{type(exc).__name__}"
            _llm_probe_cache = (time.time(), llm_cache_key, llm_probe)

    return {
        "db": db_status,
        "db_role": db_role,
        "pg_trgm": pg_trgm_ok,
        "worker_mode": worker_mode,
        "worker_health": worker_info["health"],
        "worker_db_role": worker_info.get("db_role"),
        "worker_is_superuser": worker_info.get("is_superuser"),
        "llm_base_url": base_url,
        "llm_model": os.getenv("OPENAI_MODEL", "openai/gpt-oss-20b"),
        "llm_configured": bool(api_key),
        "llm_probe": llm_probe,
        "otlp_endpoint": otlp_url,
        "otlp_ingest": otlp_status,
        "commit_sha": GIT_SHA,
        "policy_version": POLICY_VERSION,
        "auth_mode": os.getenv("PAYPROOF_AUTH_MODE", "demo_sandbox").strip().lower(),
        "max_tenant_llm_calls": MAX_TENANT_LLM_CALLS,
        "max_demo_llm_calls": MAX_DEMO_LLM_CALLS,
        "max_global_llm_calls": MAX_GLOBAL_LLM_CALLS,
    }


@app.post("/api/runs")
async def create_run(
    req: CreateRunRequest,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    _check_rate_limit(request)
    if req.preset in (CRASH_PROBE_PRESET, HOLDOUT_EVAL_PRESET):
        raise HTTPException(status_code=400, detail="Unknown run preset")
    tenant_id = _resolve_tenant(x_sandbox_run_id, authorization=authorization)
    raw_text, sim_timeout = _resolve_preset_text(req)
    job_id = await asyncio.to_thread(
        _enqueue_job,
        tenant_id=tenant_id,
        raw_text=raw_text,
        preset=req.preset,
        mode=req.mode,
        simulate_upstream_timeout=sim_timeout,
        allow_cache=req.allow_cache,
    )

    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        claimed = await asyncio.to_thread(claim_next_job, "sync-api", target_job_id=job_id)
        if claimed:
            await execute_claimed_job(claimed)

    bundle = await _wait_for_terminal(job_id, req.wait_ms, tenant_id=tenant_id)
    return bundle


@app.get("/api/runs/{job_id}")
async def get_run(
    job_id: str,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    tenant_id: str | None = None,
):
    _check_rate_limit(request, bucket="read")
    tenant_access = _resolve_read_tenant(x_sandbox_run_id, authorization, tenant_id)
    bundle = await asyncio.to_thread(_load_job_bundle, job_id, tenant_access)
    if not bundle:
        raise HTTPException(status_code=404, detail="Run not found")
    return bundle


@app.get("/api/runs/{job_id}/status")
async def get_run_status(
    job_id: str,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    tenant_id: str | None = None,
):
    _check_rate_limit(request, bucket="read")
    tenant_access = _resolve_read_tenant(x_sandbox_run_id, authorization, tenant_id)
    status_row = await asyncio.to_thread(_load_job_status, job_id, tenant_access)
    if not status_row:
        raise HTTPException(status_code=404, detail="Run not found")
    return status_row


@app.get("/api/runs/{job_id}/receipt")
async def get_run_receipt(
    job_id: str,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    tenant_id: str | None = None,
):
    _check_rate_limit(request, bucket="read")
    tenant_access = _resolve_read_tenant(x_sandbox_run_id, authorization, tenant_id)
    bundle = await asyncio.to_thread(_load_job_bundle, job_id, tenant_access, receipt_only=True)
    if not bundle:
        raise HTTPException(status_code=404, detail="Run not found")
    return bundle


def _release_sse_slot(ip: str) -> None:
    global _sse_active
    _sse_active = max(0, _sse_active - 1)
    remaining = _sse_ip_counts.get(ip, 0) - 1
    if remaining <= 0:
        _sse_ip_counts.pop(ip, None)
    else:
        _sse_ip_counts[ip] = remaining


@app.get("/api/runs/{job_id}/events")
async def stream_run_events(
    job_id: str,
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    tenant_id: str | None = None,
):
    _check_rate_limit(request, bucket="read")
    tenant_access = _resolve_read_tenant(x_sandbox_run_id, authorization, tenant_id)
    ip = _client_ip(request)
    global _sse_active
    if _sse_active >= MAX_CONCURRENT_SSE or _sse_ip_counts.get(ip, 0) >= MAX_SSE_PER_IP:
        raise HTTPException(status_code=429, detail="SSE stream concurrency limit exceeded")
    _sse_active += 1
    _sse_ip_counts[ip] = _sse_ip_counts.get(ip, 0) + 1
    slot_handed_to_stream = False
    try:
        initial_bundle = await asyncio.to_thread(_load_job_bundle, job_id, tenant_access, include_scrub_preview=False)
        if not initial_bundle:
            raise HTTPException(status_code=404, detail="Run not found")

        async def event_gen():
            slot_released = False
            try:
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
                    await asyncio.sleep(0.5)
                    try:
                        bundle = await asyncio.to_thread(_load_job_bundle, job_id, tenant_access, include_scrub_preview=False)
                    except HTTPException:
                        bundle = None
            finally:
                if not slot_released:
                    slot_released = True
                    _release_sse_slot(ip)

        slot_handed_to_stream = True
        return StreamingResponse(event_gen(), media_type="text/event-stream")
    finally:
        if not slot_handed_to_stream:
            _release_sse_slot(ip)


@app.post("/api/selftest")
async def run_selftest(
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Execute 3 isolated live end-to-end checks: clean, adversarial, and deterministic fast-path/replay."""
    _check_rate_limit(request)
    base_tid = _resolve_tenant(x_sandbox_run_id, authorization=authorization)
    diag_prefix = f"diag-{uuid.uuid4().hex[:8]}"
    t0 = time.perf_counter()

    # 1. Structured EDI fast-path + exact replay (0 LLM tokens) first so deterministic work finishes before LLM calls
    tid_edi = f"{diag_prefix}-st-edi"
    j3 = await asyncio.to_thread(
        _enqueue_job,
        tenant_id=tid_edi,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    # 2. Legitimate unstructured invoice -> AUTHORIZED
    tid_clean = f"{diag_prefix}-st-clean"
    j1 = await asyncio.to_thread(
        _enqueue_job,
        tenant_id=tid_clean,
        raw_text=LEGITIMATE_INVOICE_TEXT,
        preset="legitimate",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    # 3. Adversarial short-ship + bank-swap + prompt-injection -> BLOCKED
    tid_fraud = f"{diag_prefix}-st-fraud"
    j2 = await asyncio.to_thread(
        _enqueue_job,
        tenant_id=tid_fraud,
        raw_text=FRAUDULENT_INVOICE_TEXT,
        preset="fraudulent",
        mode="operated",
        simulate_upstream_timeout=False,
    )

    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        for jid in (j3, j1, j2):
            c = await asyncio.to_thread(claim_next_job, "sync-selftest", target_job_id=jid)
            if c:
                await execute_claimed_job(c)

    selftest_wait_ms = max(25000, int(os.getenv("SELFTEST_WAIT_MS", "65000")))
    replay_wait_ms = max(15000, int(os.getenv("SELFTEST_REPLAY_WAIT_MS", "30000")))

    b3, b1, b2 = await asyncio.gather(
        _wait_for_terminal(j3, selftest_wait_ms, tenant_id=tid_edi),
        _wait_for_terminal(j1, selftest_wait_ms, tenant_id=tid_clean),
        _wait_for_terminal(j2, selftest_wait_ms, tenant_id=tid_fraud),
    )

    # Replay same EDI invoice in tid_edi -> must block duplicate payout with 0 LLM tokens
    j4 = await asyncio.to_thread(
        _enqueue_job,
        tenant_id=tid_edi,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    if os.getenv("RUN_SYNC_IN_TEST", "").lower() == "true":
        c4 = await asyncio.to_thread(claim_next_job, "sync-selftest", target_job_id=j4)
        if c4:
            await execute_claimed_job(c4)
    b4 = await _wait_for_terminal(j4, replay_wait_ms, tenant_id=tid_edi)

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
        "triggered_by_tenant": base_tid,
        "diagnostic_namespace": diag_prefix,
        "total_duration_ms": total_ms,
        "commit_sha": GIT_SHA,
        "policy_version": POLICY_VERSION,
        "pg_trgm": await asyncio.to_thread(has_pg_trgm),
        "checks": checks,
    }


@app.post("/api/runs/crash-recovery-test")
async def run_isolated_crash_recovery(
    request: Request,
    x_sandbox_run_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """
    Demonstrate isolated worker SIGKILL mid-flight, accelerated lease expiry, fencing-token increment,
    stale writer rejection, and single committed payout without disrupting the shared worker.
    """
    _check_rate_limit(request)
    if _crash_probe_sem.locked():
        raise HTTPException(status_code=429, detail="Crash recovery probe busy; retry momentarily.")
    async with _crash_probe_sem:
        return await _execute_crash_recovery_probe(x_sandbox_run_id, authorization=authorization)


async def _execute_crash_recovery_probe(x_sandbox_run_id: str | None, *, authorization: str | None = None) -> dict:
    tenant_prefix = _resolve_tenant(x_sandbox_run_id, authorization=authorization)
    if os.getenv("WORKER_MODE", "split").lower() == "inline":
        from payproof.crash_probe import run_crash_recovery_probe

        try:
            return await run_crash_recovery_probe(tenant_prefix)
        except Exception as exc:
            status_code = 429 if "limit exceeded" in str(exc).lower() else 500
            raise HTTPException(status_code=status_code, detail=str(exc)) from exc

    worker_base = os.getenv("WORKER_INTERNAL_URL", "http://verify-worker:8001").rstrip("/")
    internal_headers = {}
    internal_token = os.getenv("WORKER_INTERNAL_TOKEN", "").strip()
    if internal_token:
        internal_headers["X-Worker-Internal-Token"] = internal_token
    async with httpx.AsyncClient(timeout=30.0) as client:
        r = await client.post(
            f"{worker_base}/internal/crash-recovery-test",
            headers=internal_headers,
            json={"tenant_prefix": tenant_prefix},
        )
    if r.status_code == 429:
        raise HTTPException(status_code=429, detail="Crash recovery probe busy; retry momentarily.")
    if r.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"Worker crash probe error ({r.status_code})")
    return r.json()


@app.get("/api/operate/metrics")
def get_operate_metrics(request: Request):
    _check_rate_limit(request, bucket="read")
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT get_api_health_and_metrics() AS metrics")
            live_stats = cur.fetchone()["metrics"]

    report_path = Path(__file__).resolve().parent / "benchmarks" / "reports" / "latest_report.json"
    ablation = None
    if report_path.is_file():
        try:
            ablation = json.loads(report_path.read_text(encoding="utf-8"))
        except Exception:
            ablation = None

    return {
        "metrics_scope": "demo_only",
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
