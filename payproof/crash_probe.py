"""Isolated crash-recovery probe executed exclusively in worker privilege domain."""

import asyncio
import hashlib
import sys
import time
import uuid

from payproof import GIT_SHA, POLICY_VERSION
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.telemetry.otlp import record_local_span
from payproof.verification.kernel import evaluate_and_commit
from payproof.worker import CRASH_PROBE_PRESET, LEASE_SECONDS, claim_next_job, execute_claimed_job


async def run_crash_recovery_probe(tenant_prefix: str) -> dict:
    """Spawn a disposable worker, kill mid-flight, reclaim lease, settle atomically, and check stale token rejection."""
    tid = f"diag-crash-{uuid.uuid4().hex[:8]}"
    t0 = time.perf_counter()
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(794104, 0)")
            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE vj.tenant_id LIKE 'diag-crash-%%') AS diag_inflight,
                    COUNT(*) AS global_demo_inflight
                FROM verification_jobs vj
                JOIN sandbox_tenants st ON st.tenant_id = vj.tenant_id
                WHERE st.is_demo IS TRUE
                  AND vj.status IN ('QUEUED', 'PROCESSING')
                """
            )
            q_counts = cur.fetchone()
            if int(q_counts["diag_inflight"]) >= 10:
                raise RuntimeError("Diagnostic crash probe queue limit exceeded")
            if int(q_counts["global_demo_inflight"]) >= 200:
                raise RuntimeError("Global demo queue limit exceeded")
            cur.execute(
                """
                SELECT COUNT(*) AS demo_tenants
                FROM sandbox_tenants
                WHERE is_demo IS TRUE
                  AND (expires_at IS NULL OR expires_at > clock_timestamp())
                """
            )
            if int(cur.fetchone()["demo_tenants"]) >= 2000:
                raise RuntimeError("Global demo tenant limit exceeded")
            cur.execute(
                """
                INSERT INTO sandbox_tenants (tenant_id, is_demo, expires_at)
                VALUES (%s, TRUE, clock_timestamp() + INTERVAL '1 hour')
                ON CONFLICT (tenant_id) DO NOTHING
                """,
                (tid,),
            )
            conn.commit()
    ensure_tenant_seeded(tid)
    job_id = str(uuid.uuid4())
    trace_id = uuid.uuid4().hex
    payload_sha = hashlib.sha256(STRUCTURED_EDI_JSON.encode("utf-8")).hexdigest()
    started_ns = time.time_ns()
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(794104, 0)")
            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE vj.tenant_id LIKE 'diag-crash-%%') AS diag_inflight,
                    COUNT(*) AS global_demo_inflight
                FROM verification_jobs vj
                JOIN sandbox_tenants st ON st.tenant_id = vj.tenant_id
                WHERE st.is_demo IS TRUE
                  AND vj.status IN ('QUEUED', 'PROCESSING')
                """
            )
            q_counts = cur.fetchone()
            if int(q_counts["diag_inflight"]) >= 10:
                raise RuntimeError("Diagnostic crash probe queue limit exceeded")
            if int(q_counts["global_demo_inflight"]) >= 200:
                raise RuntimeError("Global demo queue limit exceeded")
            cur.execute(
                """
                INSERT INTO verification_jobs (
                    job_id, tenant_id, payload_sha256, mode, status,
                    preset, simulate_upstream_timeout, allow_cache, raw_text, trace_id, commit_sha, policy_version
                ) VALUES (%s, %s, %s, 'operated', 'QUEUED', %s, FALSE, TRUE, %s, %s, %s, %s)
                """,
                (job_id, tid, payload_sha, CRASH_PROBE_PRESET, STRUCTURED_EDI_JSON, trace_id, GIT_SHA, POLICY_VERSION),
            )
            record_local_span(
                trace_id=trace_id,
                job_id=job_id,
                tenant_id=tid,
                stage_name="request_validation_and_enqueue",
                status="ok",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                start_time_ns=started_ns,
                attributes={"preset": CRASH_PROBE_PRESET, "mode": "operated", "payload_sha256": payload_sha[:12]},
                cur=cur,
            )
            conn.commit()

    # Pause inside the real worker subprocess after EDI extraction, immediately before settlement.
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
            raise RuntimeError("First worker did not reach settlement")
    except TimeoutError as exc:
        raise RuntimeError("First worker timed out before settlement") from exc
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
            UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second'
            WHERE job_id = %s AND fencing_token = 1 AND status = 'PROCESSING'
            """,
            (job_id,),
        )
        conn.commit()

    claimed = claim_next_job("recovery-worker-2", target_job_id=job_id)
    if not claimed or int(claimed["fencing_token"]) != 2:
        raise RuntimeError("Recovery claim failed")
    res = await execute_claimed_job(claimed)

    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    stale = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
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
        "passed": bool(
            proof is not None
            and res["status"] == proof["status"] == "AUTHORIZED"
            and stale.stale_rejected
            and int(proof["auth_count"]) == 1
            and float(proof["paid_base_units"]) == 48.0
        ),
        "probe_mode": "accelerated_fencing_probe",
        "diagnostic_namespace": tid,
        "triggered_by_tenant": tenant_prefix,
        "configured_production_lease_seconds": LEASE_SECONDS,
        "job_id": job_id,
        "initial_claim_signal": line,
        "killed_pid": proc.pid,
        "recovered_fencing_token": int(res["fencing_token"]),
        "stale_rejected": stale.stale_rejected,
        "stale_writer_rows_updated": 0 if stale.stale_rejected else None,
        "committed_authorizations": int(proof["auth_count"]) if proof else 0,
        "paid_base_units": float(proof["paid_base_units"]) if proof else 0.0,
        "recovery_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
