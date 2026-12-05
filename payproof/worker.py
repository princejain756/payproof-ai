"""Durable PostgreSQL lease worker (FOR UPDATE SKIP LOCKED + fencing tokens)."""

import asyncio
import os
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from psycopg.types.json import Jsonb

from payproof.extraction.extractor import extract_invoice
from payproof.extraction.scrubber import scrub_pii
from payproof.ledger.db import db_conn, init_db
from payproof.ledger.seed import ensure_catalog_seeded
from payproof.telemetry.otlp import export_otlp_trace, record_local_span
from payproof.verification.kernel import evaluate_and_commit


class HealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/healthz", "/health/live", "/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok","service":"payproof-verify-worker"}')
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


def start_health_server():
    port = int(os.getenv("WORKER_HEALTH_PORT", "8001"))
    server = HTTPServer(("0.0.0.0", port), HealthHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def claim_next_job(worker_id: str, lease_seconds: int = 15, target_job_id: str | None = None) -> dict | None:
    """Atomically claim one QUEUED or lease-expired job and bump its fencing_token."""
    with db_conn() as conn:
        with conn.cursor() as cur:
            extra_filter = "AND job_id = %s" if target_job_id else ""
            params: tuple = (target_job_id,) if target_job_id else ()
            cur.execute(
                f"""
                SELECT job_id
                FROM verification_jobs
                WHERE (status = 'QUEUED' OR (status = 'PROCESSING' AND lease_until < NOW()))
                {extra_filter}
                ORDER BY created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
                """,
                params,
            )
            row = cur.fetchone()
            if not row:
                conn.rollback()
                return None

            cur.execute(
                """
                UPDATE verification_jobs
                SET status = 'PROCESSING',
                    lease_owner = %s,
                    lease_until = NOW() + (%s || ' seconds')::interval,
                    fencing_token = fencing_token + 1,
                    updated_at = NOW()
                WHERE job_id = %s
                RETURNING *
                """,
                (worker_id, str(int(lease_seconds)), row["job_id"]),
            )
            claimed = cur.fetchone()
            conn.commit()
            return claimed


async def execute_claimed_job(job: dict, allow_cache: bool = True, commit_entitlement: bool = True) -> dict:
    """Run PII scrubbing, privilege-separated extraction, SettlementKernel, and OTLP dual-write."""
    job_id = str(job["job_id"])
    tenant_id = job["tenant_id"]
    fencing_token = int(job["fencing_token"])
    trace_id = uuid.uuid4().hex
    spans: list[dict] = []

    spans.append(record_local_span(
        trace_id=trace_id,
        job_id=job_id,
        tenant_id=tenant_id,
        stage_name="job_lease_fencing",
        status="ok",
        duration_ms=1.2,
        attributes={"lease_owner": job.get("lease_owner"), "fencing_token": fencing_token},
    ))

    t0 = time.perf_counter()
    scrub = scrub_pii(job["raw_text"])
    scrub_ms = (time.perf_counter() - t0) * 1000.0
    spans.append(record_local_span(
        trace_id=trace_id,
        job_id=job_id,
        tenant_id=tenant_id,
        stage_name="pii_tokenization",
        status="ok",
        duration_ms=scrub_ms,
        attributes={
            "tokens_masked": len(scrub.mappings),
            "quarantined_directives_count": len(scrub.quarantined_directives),
            "detected_bank_refs_count": len(scrub.detected_accounts) + len(scrub.detected_ifscs),
        },
    ))

    t1 = time.perf_counter()
    ext = await extract_invoice(
        tenant_id=tenant_id,
        payload_sha256=job["payload_sha256"],
        scrub=scrub,
        mode=job.get("mode", "operated"),
        simulate_upstream_timeout=bool(job.get("simulate_upstream_timeout")),
        allow_cache=allow_cache,
    )
    ext_ms = (time.perf_counter() - t1) * 1000.0
    spans.append(record_local_span(
        trace_id=trace_id,
        job_id=job_id,
        tenant_id=tenant_id,
        stage_name="sku_retrieval_and_extract",
        status="error" if ext.upstream_error else "ok",
        duration_ms=ext_ms,
        attributes={
            "retrieval_engine": ext.retrieval_engine,
            "candidate_sku_count": ext.candidate_sku_count,
            "parsed_format": ext.parsed_format,
            "cache_hit": ext.cache_hit,
            "prompt_tokens": ext.prompt_tokens,
            "completion_tokens": ext.completion_tokens,
            "provider_request_id": ext.provider_request_id or "none",
            "upstream_error": ext.upstream_error or "",
        },
    ))

    if ext.upstream_error:
        verdict_dict = {
            "status": "HELD_UPSTREAM_DEGRADED",
            "reason_code": ext.upstream_error,
            "summary": "Upstream model provider timed out or failed; job held safely with zero payout committed.",
            "invariants": [],
            "highlighted_spans": [],
            "reconciliation_columns": {},
        }
        final_status = "HELD_UPSTREAM_DEGRADED"
    else:
        t2 = time.perf_counter()
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tenant_id,
            fencing_token=fencing_token,
            scrub=scrub,
            extraction=ext.data,
            commit_entitlement=commit_entitlement,
        )
        kern_ms = (time.perf_counter() - t2) * 1000.0
        verdict_dict = verdict.__dict__
        final_status = verdict.status
        spans.append(record_local_span(
            trace_id=trace_id,
            job_id=job_id,
            tenant_id=tenant_id,
            stage_name="settlement_kernel_and_commit",
            status="ok" if final_status == "AUTHORIZED" else "blocked",
            duration_ms=kern_ms,
            attributes={
                "verdict": final_status,
                "reason_code": verdict.reason_code,
                "beneficiary_source": verdict.beneficiary_source,
                "fencing_token": fencing_token,
            },
        ))

    # Persist final job state ONLY if fencing_token still matches!
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE verification_jobs
                SET status = %s,
                    tokenized_text = %s,
                    parsed_format = %s,
                    provider_request_id = %s,
                    prompt_tokens = %s,
                    completion_tokens = %s,
                    billed_usd = %s,
                    estimated_tariff_usd = %s,
                    cache_hit = %s,
                    extraction_json = %s,
                    verdict_json = %s,
                    updated_at = NOW()
                WHERE job_id = %s AND fencing_token = %s
                RETURNING job_id
                """,
                (
                    final_status,
                    scrub.tokenized_text,
                    ext.parsed_format,
                    ext.provider_request_id,
                    ext.prompt_tokens,
                    ext.completion_tokens,
                    ext.billed_usd,
                    ext.estimated_tariff_usd,
                    ext.cache_hit,
                    Jsonb(ext.data) if ext.data is not None else None,
                    Jsonb(verdict_dict),
                    job_id,
                    fencing_token,
                ),
            )
            updated = cur.fetchone()
            conn.commit()

    otlp_status = await export_otlp_trace(trace_id, job_id, spans)
    return {
        "job_id": job_id,
        "status": final_status,
        "fencing_token": fencing_token,
        "stale_rejected": updated is None,
        "otlp_delivery_status": otlp_status,
        "verdict": verdict_dict,
    }


async def run_lease_loop(poll_interval: float = 0.25):
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    while True:
        try:
            job = claim_next_job(worker_id=worker_id, lease_seconds=20)
            if job:
                await execute_claimed_job(job)
                continue
        except Exception as exc:
            print(f"[payproof-worker] loop error: {type(exc).__name__}: {exc}")
        await asyncio.sleep(poll_interval)


if __name__ == "__main__":
    init_db()
    ensure_catalog_seeded()
    start_health_server()
    asyncio.run(run_lease_loop())
