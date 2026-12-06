"""Durable PostgreSQL lease worker (FOR UPDATE SKIP LOCKED + fencing tokens)."""

import asyncio
import json
import os
import socket
import threading
import time
import uuid
from contextlib import suppress
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from payproof import GIT_SHA, POLICY_VERSION

from payproof.extraction.extractor import compute_tariff_usd, extract_invoice
from payproof.extraction.scrubber import scrub_pii
from payproof.ledger.db import db_conn, init_db
from payproof.ledger.seed import ensure_catalog_seeded
from payproof.telemetry.otlp import (
    drain_pending_otlp_traces,
    export_otlp_trace,
    mark_job_spans_retry_pending,
    record_local_span,
)
from payproof.verification.kernel import _persist_job_in_tx, evaluate_and_commit

LEASE_SECONDS = 60
HEARTBEAT_SECONDS = 15
MAX_JOB_ATTEMPTS = 3
CRASH_PROBE_PRESET = "crash_recovery_test"
HOLDOUT_EVAL_PRESET = "holdout_security_eval"
MAX_GLOBAL_LLM_CALLS = int(os.getenv("MAX_GLOBAL_LLM_CALLS", "2500"))
MAX_DEMO_LLM_CALLS = int(os.getenv("MAX_DEMO_LLM_CALLS", "1750"))
MAX_TENANT_LLM_CALLS = int(os.getenv("MAX_TENANT_LLM_CALLS", "120"))
_WORKER_ERROR_VERDICT = {
    "status": "BLOCKED",
    "reason_code": "MALFORMED_OR_WORKER_ERROR",
    "summary": "Verification could not complete within the worker retry limit.",
}
_crash_probe_sem = threading.BoundedSemaphore(2)


class HealthHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        payload_bytes = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload_bytes)))
        self.end_headers()
        self.wfile.write(payload_bytes)

    def do_GET(self):
        if self.path in ("/healthz", "/health/live", "/"):
            db_role = "unknown"
            is_superuser = None
            try:
                with db_conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT current_user AS db_role, rolsuper AS is_superuser "
                            "FROM pg_roles WHERE rolname = current_user"
                        )
                        row = cur.fetchone()
                        if row:
                            db_role = row["db_role"]
                            is_superuser = bool(row["is_superuser"])
            except Exception:
                pass
            self._send_json(200, {
                "status": "ok",
                "service": "payproof-verify-worker",
                "commit_sha": GIT_SHA,
                "db_role": db_role,
                "is_superuser": is_superuser,
            })
        else:
            self._send_json(404, {"detail": "Not found"})

    def do_POST(self):
        if self.path != "/internal/crash-recovery-test":
            self._send_json(404, {"detail": "Not found"})
            return
        expected_token = os.getenv("WORKER_INTERNAL_TOKEN", "").strip()
        if expected_token:
            import hmac

            provided = self.headers.get("X-Worker-Internal-Token") or ""
            if not hmac.compare_digest(provided, expected_token):
                self._send_json(403, {"detail": "Forbidden internal worker request"})
                return
        if not _crash_probe_sem.acquire(blocking=False):
            self._send_json(429, {"detail": "Crash recovery probe busy; retry momentarily."})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(body.decode("utf-8")) if body else {}
            prefix = str(payload.get("tenant_prefix") or f"probe-{uuid.uuid4().hex[:8]}")
            from payproof.crash_probe import run_crash_recovery_probe

            result = asyncio.run(run_crash_recovery_probe(prefix))
            self._send_json(200, result)
        except Exception as exc:
            if "limit exceeded" in str(exc).lower():
                self._send_json(429, {"detail": str(exc)})
            else:
                self._send_json(500, {"detail": f"Crash recovery probe failed: {type(exc).__name__}"})
        finally:
            _crash_probe_sem.release()

    def log_message(self, format, *args):
        return


def start_health_server():
    port = int(os.getenv("WORKER_HEALTH_PORT", "8001"))
    server = ThreadingHTTPServer(("0.0.0.0", port), HealthHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def claim_next_job(worker_id: str, lease_seconds: int = LEASE_SECONDS, target_job_id: str | None = None) -> dict | None:
    """Claim work and retire abandoned last attempts with the same row-lock order."""
    started_ns = time.time_ns()
    started = time.perf_counter()
    scope = "job_id = %s" if target_job_id else "preset NOT IN (%s, %s)"
    scope_params: tuple = (target_job_id,) if target_job_id else (CRASH_PROBE_PRESET, HOLDOUT_EVAL_PRESET)
    available = "(status = 'QUEUED' OR (status = 'PROCESSING' AND (lease_until IS NULL OR lease_until < clock_timestamp())))"
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT job_id, fencing_token, prompt_tokens, completion_tokens FROM verification_jobs
                WHERE {available} AND {scope} AND attempt_count >= %s
                ORDER BY created_at FOR UPDATE SKIP LOCKED
                """,
                (*scope_params, MAX_JOB_ATTEMPTS),
            )
            for expired in cur.fetchall():
                _persist_worker_failure(
                    cur,
                    expired["job_id"],
                    expired["fencing_token"],
                    expired,
                    require_active_lease=False,
                )

            cur.execute(
                f"""
                SELECT vj.job_id, vj.trace_id, st.is_demo FROM verification_jobs vj
                JOIN sandbox_tenants st ON st.tenant_id = vj.tenant_id
                WHERE {available} AND {scope} AND vj.attempt_count < %s
                ORDER BY
                    st.is_demo ASC,
                    (SELECT COUNT(*) FROM verification_jobs act
                     WHERE act.tenant_id = vj.tenant_id AND act.status = 'PROCESSING' AND act.lease_until IS NOT NULL AND act.lease_until > clock_timestamp()) ASC,
                    (SELECT COUNT(*) FROM provider_usage_ledger pul
                     WHERE pul.tenant_id = vj.tenant_id AND pul.recorded_at > clock_timestamp() - INTERVAL '10 minutes') ASC,
                    vj.created_at ASC
                FOR UPDATE OF vj SKIP LOCKED LIMIT 1
                """,
                (*scope_params, MAX_JOB_ATTEMPTS),
            )
            row = cur.fetchone()
            if not row:
                return None

            trace_id = row["trace_id"]
            if not trace_id:
                cur.execute(
                    """
                    SELECT trace_id FROM ops_trace_spans WHERE job_id = %s AND trace_id <> ''
                    ORDER BY created_at LIMIT 1
                    """,
                    (row["job_id"],),
                )
                prior_span = cur.fetchone()
                trace_id = prior_span["trace_id"] if prior_span else uuid.uuid4().hex
                if prior_span:
                    cur.execute(
                        "UPDATE ops_trace_spans SET trace_id = %s WHERE job_id = %s AND trace_id <> %s",
                        (trace_id, row["job_id"], trace_id),
                    )

            cur.execute(
                """
                UPDATE verification_jobs
                SET status = 'PROCESSING', lease_owner = %s,
                    lease_until = clock_timestamp() + %s * INTERVAL '1 second',
                    fencing_token = fencing_token + 1,
                    attempt_count = attempt_count + 1,
                    trace_id = %s,
                    updated_at = clock_timestamp()
                WHERE job_id = %s
                RETURNING *
                """,
                (worker_id, lease_seconds, trace_id, row["job_id"]),
            )
            claimed = cur.fetchone()
            claimed["lease_seconds"] = lease_seconds
            claimed["is_demo"] = bool(row["is_demo"])
            record_local_span(
                trace_id=claimed["trace_id"],
                job_id=str(claimed["job_id"]),
                tenant_id=claimed["tenant_id"],
                stage_name="job_lease_fencing",
                status="ok",
                duration_ms=(time.perf_counter() - started) * 1000,
                start_time_ns=started_ns,
                attributes={
                    "lease_owner": worker_id,
                    "fencing_token": claimed["fencing_token"],
                    "attempt_count": claimed["attempt_count"],
                },
                cur=cur,
            )
            return claimed


def _renew_lease(job: dict) -> bool:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE verification_jobs SET lease_until = clock_timestamp() + %s * INTERVAL '1 second'
                WHERE job_id = %s AND fencing_token = %s AND attempt_count = %s
                  AND status = 'PROCESSING' AND lease_until IS NOT NULL AND lease_until > clock_timestamp()
                """,
                (job.get("lease_seconds", LEASE_SECONDS), job["job_id"], job["fencing_token"], job["attempt_count"]),
            )
            return cur.rowcount == 1


async def _heartbeat(job: dict) -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_SECONDS)
        try:
            if not await asyncio.to_thread(_renew_lease, job):
                return
        except Exception as exc:
            print(f"[payproof-worker] lease renewal failed: {type(exc).__name__}")


def recent_provider_attempts(cur) -> int:
    cur.execute("""
        SELECT COUNT(*) AS attempts
        FROM provider_usage_ledger WHERE recorded_at > clock_timestamp() - INTERVAL '24 hours'
    """)
    return int(cur.fetchone()["attempts"])


def recent_demo_provider_attempts(cur) -> int:
    cur.execute("""
        SELECT COUNT(*) AS attempts
        FROM provider_usage_ledger
        WHERE is_demo IS TRUE
          AND recorded_at > clock_timestamp() - INTERVAL '24 hours'
    """)
    return int(cur.fetchone()["attempts"])


def recent_tenant_provider_attempts(cur, tenant_id: str) -> int:
    cur.execute(
        """
        SELECT COUNT(*) AS attempts
        FROM provider_usage_ledger
        WHERE tenant_id = %s AND recorded_at > clock_timestamp() - INTERVAL '24 hours'
        """,
        (tenant_id,),
    )
    return int(cur.fetchone()["attempts"])


def _reserve_provider_attempt(job_id: str, fencing_token: int) -> bool:
    # Serialize global, reserved-production-headroom, and per-tenant quotas before sending.
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(794102)")
            cur.execute(
                """
                SELECT vj.tenant_id, st.is_demo
                FROM verification_jobs vj
                JOIN sandbox_tenants st ON st.tenant_id = vj.tenant_id
                WHERE vj.job_id = %s AND vj.fencing_token = %s AND vj.status = 'PROCESSING'
                  AND vj.lease_until IS NOT NULL AND vj.lease_until > clock_timestamp()
                """,
                (job_id, fencing_token),
            )
            row = cur.fetchone()
            if not row:
                return False
            if (
                recent_provider_attempts(cur) >= MAX_GLOBAL_LLM_CALLS
                or recent_tenant_provider_attempts(cur, row["tenant_id"]) >= MAX_TENANT_LLM_CALLS
                or (row["is_demo"] is True and recent_demo_provider_attempts(cur) >= MAX_DEMO_LLM_CALLS)
            ):
                return False
            cur.execute(
                """
                UPDATE verification_jobs SET provider_attempts = provider_attempts + 1
                WHERE job_id = %s AND fencing_token = %s AND status = 'PROCESSING'
                  AND lease_until IS NOT NULL AND lease_until > clock_timestamp()
                RETURNING tenant_id
                """,
                (job_id, fencing_token),
            )
            updated = cur.fetchone()
            if not updated:
                return False
            cur.execute(
                "INSERT INTO provider_usage_ledger (job_id, tenant_id, is_demo) VALUES (%s, %s, %s)",
                (job_id, updated["tenant_id"], bool(row["is_demo"])),
            )
            return True


def _record_provider_usage(
    job_id: str,
    fencing_token: int,
    prompt: int,
    completion: int,
    *,
    tenant_id: str | None = None,
    is_demo: bool | None = None,
) -> None:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT vj.tenant_id, COALESCE(st.is_demo, TRUE) AS is_demo
                FROM verification_jobs vj
                LEFT JOIN sandbox_tenants st ON st.tenant_id = vj.tenant_id
                WHERE vj.job_id = %s
                """,
                (job_id,),
            )
            job_meta = cur.fetchone()
            event_tenant = job_meta["tenant_id"] if job_meta else tenant_id
            event_is_demo = (
                bool(job_meta["is_demo"])
                if job_meta is not None
                else (True if is_demo is None else bool(is_demo))
            )
            if event_tenant:
                cur.execute(
                    """
                    INSERT INTO provider_token_usage_events (
                        job_id, tenant_id, is_demo, fencing_token, prompt_tokens, completion_tokens
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        job_id,
                        event_tenant,
                        event_is_demo,
                        int(fencing_token),
                        int(prompt),
                        int(completion),
                    ),
                )
            if job_meta:
                cur.execute(
                    """
                    UPDATE verification_jobs
                    SET prompt_tokens = prompt_tokens + %s, completion_tokens = completion_tokens + %s
                    WHERE job_id = %s AND fencing_token = %s AND status = 'PROCESSING'
                      AND lease_until IS NOT NULL AND lease_until > clock_timestamp()
                    """,
                    (prompt, completion, job_id, fencing_token),
                )
            conn.commit()


def _worker_failure(job: dict) -> bool | None:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT attempt_count, prompt_tokens, completion_tokens,
                       lease_until, clock_timestamp() AS db_now
                FROM verification_jobs
                WHERE job_id = %s AND fencing_token = %s AND status = 'PROCESSING' FOR UPDATE
                """,
                (job["job_id"], job["fencing_token"]),
            )
            current = cur.fetchone()
            if (
                current is None
                or current["lease_until"] is None
                or current["lease_until"] <= current["db_now"]
            ):
                return None
            if current["attempt_count"] >= MAX_JOB_ATTEMPTS:
                if not _persist_worker_failure(
                    cur, job["job_id"], job["fencing_token"], current, require_active_lease=True
                ):
                    conn.rollback()
                    return None
                return True
            cur.execute(
                """
                UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second'
                WHERE job_id = %s AND fencing_token = %s
                """,
                (job["job_id"], job["fencing_token"]),
            )
            return False


def _persist_worker_failure(cur, job_id, fencing_token, usage, *, require_active_lease: bool = True) -> bool:
    return _persist_job_in_tx(
        cur, job_id, fencing_token, "BLOCKED", _WORKER_ERROR_VERDICT,
        {
            "commit_sha": GIT_SHA,
            "policy_version": POLICY_VERSION,
            "estimated_tariff_usd": compute_tariff_usd(usage["prompt_tokens"], usage["completion_tokens"]),
        },
        require_active_lease=require_active_lease,
    )


async def execute_claimed_job(
    job: dict,
    commit_entitlement: bool = True,
    *,
    defer_otlp: bool = False,
    otlp_wake: asyncio.Event | None = None,
) -> dict:
    """Run the pipeline under a renewable lease and export or enqueue the job's complete trace."""
    trace_id = str(job.get("trace_id") or "") or uuid.uuid4().hex
    job_id = str(job["job_id"])
    fencing_token = int(job["fencing_token"])
    heartbeat = asyncio.create_task(_heartbeat(job))
    try:
        verdict_dict, stale_rejected = await _process_job(
            job, trace_id, bool(job.get("allow_cache", True)), commit_entitlement
        )
    except Exception as exc:
        terminal = _worker_failure(job)
        if not terminal:
            raise
        print(f"[payproof-worker] retry limit reached: {type(exc).__name__}")
        verdict_dict, stale_rejected = _WORKER_ERROR_VERDICT, False
    finally:
        heartbeat.cancel()
        with suppress(asyncio.CancelledError):
            await heartbeat

    otlp_status = "stale_lease"
    if not stale_rejected:
        if defer_otlp:
            otlp_status = mark_job_spans_retry_pending(job_id)
            if otlp_wake is not None:
                otlp_wake.set()
        else:
            with db_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM ops_trace_spans WHERE job_id = %s ORDER BY created_at ASC", (job_id,))
                    spans = cur.fetchall()
            otlp_status = await export_otlp_trace(trace_id, job_id, spans)
    return {
        "job_id": job_id,
        "status": verdict_dict["status"],
        "fencing_token": fencing_token,
        "stale_rejected": stale_rejected,
        "otlp_delivery_status": otlp_status,
        "verdict": verdict_dict,
    }


async def _process_job(job, trace_id, allow_cache, commit_entitlement):
    job_id = str(job["job_id"])
    tenant_id = job["tenant_id"]
    fencing_token = int(job["fencing_token"])

    scrub_started_ns = time.time_ns()
    t0 = time.perf_counter()
    scrub = scrub_pii(job["raw_text"])
    scrub_ms = (time.perf_counter() - t0) * 1000.0
    record_local_span(
        trace_id=trace_id,
        job_id=job_id,
        tenant_id=tenant_id,
        stage_name="pii_tokenization",
        status="ok",
        duration_ms=scrub_ms,
        start_time_ns=scrub_started_ns,
        fencing_token=fencing_token,
        attributes={
            "tokens_masked": len(scrub.mappings),
            "quarantined_directives_count": len(scrub.quarantined_directives),
            "detected_bank_refs_count": len(scrub.detected_accounts) + len(scrub.detected_ifscs),
        },
    )

    extract_started_ns = time.time_ns()
    t1 = time.perf_counter()
    ext = await extract_invoice(
        tenant_id=tenant_id,
        payload_sha256=job["payload_sha256"],
        scrub=scrub,
        mode=job.get("mode", "operated"),
        simulate_upstream_timeout=bool(job.get("simulate_upstream_timeout")),
        allow_cache=allow_cache,
        reserve_provider_attempt=partial(_reserve_provider_attempt, job_id, fencing_token),
        record_provider_usage=partial(
            _record_provider_usage,
            job_id,
            fencing_token,
            tenant_id=tenant_id,
            is_demo=bool(job.get("is_demo", True)),
        ),
        preset=job["preset"],
    )
    ext_ms = (time.perf_counter() - t1) * 1000.0
    await asyncio.to_thread(
        record_local_span,
        trace_id=trace_id,
        job_id=job_id,
        tenant_id=tenant_id,
        stage_name="sku_retrieval_and_extract",
        status="error" if ext.upstream_error else "ok",
        duration_ms=ext_ms,
        start_time_ns=extract_started_ns,
        fencing_token=fencing_token,
        attributes={
            "retrieval_engine": ext.retrieval_engine,
            "candidate_sku_count": ext.candidate_sku_count,
            "parsed_format": ext.parsed_format,
            "cache_hit": ext.cache_hit,
            "prompt_tokens": ext.prompt_tokens,
            "completion_tokens": ext.completion_tokens,
            "provider_attempts": ext.provider_attempts,
            "models_tried": ext.models_tried,
            "provider_request_id": ext.provider_request_id or "none",
            "upstream_error": ext.upstream_error or "",
        },
    )

    prompt_tokens = job.get("prompt_tokens", 0) + ext.prompt_tokens
    completion_tokens = job.get("completion_tokens", 0) + ext.completion_tokens
    job_update_fields = {
        "tokenized_text": scrub.tokenized_text,
        "parsed_format": ext.parsed_format,
        "provider_request_id": ext.provider_request_id,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "billed_usd": ext.billed_usd,
        "estimated_tariff_usd": compute_tariff_usd(prompt_tokens, completion_tokens),
        "cache_hit": ext.cache_hit,
        "extraction_json": ext.data,
        "trace_id": trace_id,
        "commit_sha": GIT_SHA,
        "policy_version": POLICY_VERSION,
        "provider_attempts": job.get("provider_attempts", 0) + ext.provider_attempts,
    }
    if ext.upstream_error:
        verdict_dict = {
            "status": "HELD_UPSTREAM_DEGRADED",
            "reason_code": ext.upstream_error,
            "summary": "Upstream extraction failed; payment held.",
            "invariants": [],
            "highlighted_spans": [],
            "reconciliation_columns": {},
        }
        persisted = await asyncio.to_thread(_persist_worker_result, job_id, fencing_token, verdict_dict, job_update_fields)
        return verdict_dict, not persisted

    verdict = await asyncio.to_thread(
        evaluate_and_commit,
        job_id=job_id,
        tenant_id=tenant_id,
        fencing_token=fencing_token,
        scrub=scrub,
        extraction=ext.data,
        commit_entitlement=commit_entitlement,
        job_update_fields=job_update_fields,
    )
    stale_rejected = verdict.stale_rejected
    if not commit_entitlement:
        stale_rejected = not await asyncio.to_thread(
            _persist_worker_result, job_id, fencing_token, verdict.__dict__, job_update_fields
        )
    return verdict.__dict__, stale_rejected


def _persist_worker_result(job_id, fencing_token, verdict, fields):
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT 1 FROM verification_jobs
                WHERE job_id = %s AND fencing_token = %s AND status = 'PROCESSING'
                  AND lease_until IS NOT NULL AND lease_until > clock_timestamp()
                FOR UPDATE
                """,
                (job_id, fencing_token),
            )
            if cur.fetchone() is None:
                return False
            if not _persist_job_in_tx(
                cur, job_id, fencing_token, verdict["status"], verdict, fields, require_active_lease=True
            ):
                conn.rollback()
                return False
            return True


def record_worker_heartbeat(worker_id: str) -> None:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO worker_heartbeats (worker_id, last_seen_at, commit_sha)
                VALUES (%s, NOW(), %s)
                ON CONFLICT (worker_id) DO UPDATE
                SET last_seen_at = EXCLUDED.last_seen_at,
                    commit_sha = EXCLUDED.commit_sha
                """,
                (worker_id, GIT_SHA),
            )
            conn.commit()


def _cleanup_expired_sandboxes() -> int:
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM sandbox_tenants WHERE is_demo = TRUE AND expires_at IS NOT NULL AND expires_at < NOW()")
            deleted = cur.rowcount
            conn.commit()
            return int(deleted)


async def _service_heartbeat_loop(worker_id: str, interval: float = 5.0) -> None:
    while True:
        try:
            await asyncio.to_thread(record_worker_heartbeat, worker_id)
        except Exception as exc:
            print(f"[payproof-worker] heartbeat failed: {type(exc).__name__}")
        await asyncio.sleep(interval)


async def _otlp_drain_loop(interval: float = 2.0, wake_event: asyncio.Event | None = None) -> None:
    while True:
        try:
            await drain_pending_otlp_traces(limit=10)
        except Exception as exc:
            print(f"[payproof-worker] otlp drain failed: {type(exc).__name__}")
        if wake_event is not None:
            wake_event.clear()
            with suppress(TimeoutError):
                await asyncio.wait_for(wake_event.wait(), timeout=interval)
        else:
            await asyncio.sleep(interval)


async def _sandbox_cleanup_loop(interval: float = 60.0) -> None:
    while True:
        try:
            await asyncio.to_thread(_cleanup_expired_sandboxes)
        except Exception as exc:
            print(f"[payproof-worker] sandbox cleanup failed: {type(exc).__name__}")
        await asyncio.sleep(interval)


async def run_lease_loop(poll_interval: float = 0.25):
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    try:
        await asyncio.to_thread(record_worker_heartbeat, worker_id)
    except Exception as exc:
        print(f"[payproof-worker] initial heartbeat failed: {type(exc).__name__}")

    otlp_wake = asyncio.Event()
    bg_tasks = [
        asyncio.create_task(_service_heartbeat_loop(worker_id)),
        asyncio.create_task(_otlp_drain_loop(interval=2.0, wake_event=otlp_wake)),
        asyncio.create_task(_sandbox_cleanup_loop()),
    ]
    try:
        while True:
            try:
                job = await asyncio.to_thread(claim_next_job, worker_id=worker_id)
                if job:
                    await execute_claimed_job(job, defer_otlp=True, otlp_wake=otlp_wake)
                    continue
            except Exception as exc:
                print(f"[payproof-worker] loop error: {type(exc).__name__}")
            await asyncio.sleep(poll_interval)
    finally:
        for task in bg_tasks:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task


if __name__ == "__main__":
    if os.getenv("SKIP_DB_INIT", "").lower() != "true":
        init_db()
        ensure_catalog_seeded()
    start_health_server()
    asyncio.run(run_lease_loop())
