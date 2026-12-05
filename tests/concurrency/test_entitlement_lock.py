import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn, get_dsn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.verification import kernel


def test_50_threaded_settlements_commit_only_once(monkeypatch):
    tenant_id = f"conc-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tenant_id)
    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    extraction = try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub)
    jobs = [uuid.uuid4() for _ in range(50)]
    barrier = threading.Barrier(50)

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO verification_jobs
                    (job_id, tenant_id, payload_sha256, status, fencing_token, lease_until, raw_text)
                VALUES (%s, %s, 'same-invoice', 'PROCESSING', 1, NOW() + INTERVAL '60 seconds', %s)
                """,
                [(job_id, tenant_id, STRUCTURED_EDI_JSON) for job_id in jobs],
            )

    @contextmanager
    def independent_connection():
        with psycopg.connect(get_dsn(), row_factory=dict_row) as conn:
            barrier.wait(timeout=30)
            yield conn

    monkeypatch.setattr(kernel, "db_conn", independent_connection)

    def settle(job_id):
        return kernel.evaluate_and_commit(
            job_id=str(job_id), tenant_id=tenant_id, fencing_token=1,
            scrub=scrub, extraction=extraction, job_update_fields={},
        )

    with ThreadPoolExecutor(max_workers=50) as executor:
        verdicts = list(executor.map(settle, jobs))

    assert sum(v.status == "AUTHORIZED" for v in verdicts) == 1
    assert sum(v.status == "BLOCKED" and v.reason_code == "DUPLICATE_INVOICE_REPLAY" for v in verdicts) == 49
    with db_conn() as conn:
        assert conn.execute(
            "SELECT COUNT(*) AS count FROM payment_authorizations WHERE tenant_id = %s", (tenant_id,)
        ).fetchone()["count"] == 1
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tenant_id,)
        ).fetchone()["paid_base_units"] == 48
        assert conn.execute(
            "SELECT COUNT(*) AS count FROM verification_jobs WHERE tenant_id = %s AND status = 'BLOCKED'", (tenant_id,)
        ).fetchone()["count"] == 49
