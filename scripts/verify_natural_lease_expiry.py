"""Standalone natural wall-clock PostgreSQL lease-expiry proof (zero SQL backdating)."""

import asyncio
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from main import _enqueue_job
from payproof import GIT_SHA, POLICY_VERSION
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn, init_db
from payproof.ledger.seed import ensure_catalog_seeded
import payproof.worker as worker


def main() -> None:
    init_db()
    ensure_catalog_seeded()

    tid = f"natural-lease-{uuid.uuid4().hex[:8]}"
    t0 = time.perf_counter()
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset=worker.CRASH_PROBE_PRESET,
        mode="operated",
        simulate_upstream_timeout=False,
    )

    child_code = """
import asyncio, sys
from threading import Event
import payproof.worker as worker
job = worker.claim_next_job("natural-worker-1", lease_seconds=3, target_job_id=sys.argv[1])
if job is None or job["fencing_token"] != 1:
    sys.exit(1)
def pause_before_settlement(**kwargs):
    print("CLAIMED_TOKEN_1", flush=True)
    Event().wait()
worker.evaluate_and_commit = pause_before_settlement
asyncio.run(worker.execute_claimed_job(job))
"""

    proc = subprocess.Popen(
        [sys.executable, "-c", child_code, job_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line == "CLAIMED_TOKEN_1", f"Unexpected child output: {line!r} err={proc.stderr.read()!r}"
    finally:
        killed_pid = proc.pid
        proc.kill()
        proc.wait()

    wait_start = time.perf_counter()
    time.sleep(4.2)
    natural_wait_seconds = round(time.perf_counter() - wait_start, 3)

    claimed = worker.claim_next_job("natural-worker-2", lease_seconds=60, target_job_id=job_id)
    assert claimed is not None, "Expected reclaimed job after natural lease expiry"
    assert int(claimed["fencing_token"]) == 2
    assert int(claimed["attempt_count"]) == 2

    res = asyncio.run(worker.execute_claimed_job(claimed))
    assert res["status"] == "AUTHORIZED"

    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    stale = worker.evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
        job_update_fields={"commit_sha": GIT_SHA, "policy_version": POLICY_VERSION},
    )
    assert stale.stale_rejected is True

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT j.job_id, j.tenant_id, j.status, j.fencing_token, j.attempt_count, j.trace_id,
                       pl.paid_base_units,
                       (SELECT COUNT(*) FROM payment_authorizations WHERE job_id = j.job_id) AS auth_count
                FROM verification_jobs j JOIN po_lines pl USING (tenant_id)
                WHERE j.job_id = %s AND pl.po_id = 'PO-7790' AND pl.sku_id = 'SKU-VALVE-204'
                """,
                (job_id,),
            )
            proof = dict(cur.fetchone())
            cur.execute(
                """
                SELECT stage_name, trace_id, otlp_delivery_status, duration_ms
                FROM ops_trace_spans
                WHERE job_id = %s
                ORDER BY start_time_ns ASC, span_id ASC
                """,
                (job_id,),
            )
            spans = [dict(r) for r in cur.fetchall()]

    out = {
        "tenant_id": tid,
        "job_id": str(proof["job_id"]),
        "trace_id": proof["trace_id"],
        "killed_pid": killed_pid,
        "natural_wait_seconds": natural_wait_seconds,
        "status": proof["status"],
        "fencing_token": int(proof["fencing_token"]),
        "attempt_count": int(proof["attempt_count"]),
        "stale_rejected": stale.stale_rejected,
        "auth_count": int(proof["auth_count"]),
        "paid_base_units": float(proof["paid_base_units"]),
        "total_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "spans": [
            {
                "stage": s["stage_name"],
                "trace_id": s["trace_id"],
                "otlp_delivery_status": s["otlp_delivery_status"],
                "dur_ms": round(float(s["duration_ms"]), 3),
            }
            for s in spans
        ],
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
