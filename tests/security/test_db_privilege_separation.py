import hashlib
import os
import time
import uuid
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg.errors import InsufficientPrivilege, InvalidParameterValue
from psycopg.rows import dict_row

from payproof.ledger.db import db_conn, get_dsn, init_db


def _api_dsn() -> str:
    parsed = urlparse(get_dsn())
    api_pw = os.getenv("API_DB_PASSWORD", "payproof_api_local")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    netloc = f"payproof_api:{api_pw}@{host}:{port}"
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def test_api_role_has_zero_direct_table_writes_and_enqueues_via_rpc_only():
    init_db()
    with psycopg.connect(_api_dsn(), autocommit=False, row_factory=dict_row) as api_conn:
        for statement in (
            "INSERT INTO sandbox_tenants (tenant_id) VALUES ('forged-tenant')",
            "INSERT INTO catalog_skus (sku_id, vendor_id, name, base_unit, pack_conversions, contract_unit_price_minor) VALUES ('SKU-FORGED', 'VND-FORGED', 'Forged', 'case', '{}'::jsonb, 100)",
            "INSERT INTO vendors (tenant_id, vendor_id, legal_name, verified_bank_account, verified_ifsc, verified_bank_label, gstin, active) VALUES ('x', 'VND-EVIL', 'Evil', '999999999999', 'ICIC0009999', 'Evil Bank', '27AABCS1429B1Z5', TRUE)",
            "INSERT INTO purchase_orders (tenant_id, po_id, vendor_id, currency, status) VALUES ('x', 'PO-EVIL', 'VND-EVIL', 'INR', 'OPEN')",
            "INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor, tax_bps, tolerance_bps) VALUES ('x', 'PO-EVIL', 1, 'SKU-VALVE-204', 999, 100, 0, 50)",
            "INSERT INTO goods_receipts (tenant_id, grn_id, po_id, dock_officer) VALUES ('x', 'GRN-EVIL', 'PO-EVIL', 'Attacker')",
            "INSERT INTO grn_lines (tenant_id, grn_id, po_id, line_no, sku_id, received_base_units) VALUES ('x', 'GRN-EVIL', 'PO-EVIL', 1, 'SKU-VALVE-204', 999)",
            f"INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, raw_text, verdict_json) VALUES ('{uuid.uuid4()}', 'x', 'abc', 'operated', 'AUTHORIZED', 'forged', '{{\"status\":\"AUTHORIZED\"}}'::jsonb)",
            f"INSERT INTO ops_trace_spans (span_id, trace_id, job_id, tenant_id, stage_name, status, duration_ms) VALUES ('{uuid.uuid4()}', 't1', '{uuid.uuid4()}', 'x', 'forged', 'ok', 1.0)",
            f"INSERT INTO payment_authorizations (auth_id, tenant_id, vendor_id, normalized_invoice_no, po_id, authorized_amount_minor, beneficiary_bank_masked, beneficiary_ifsc, beneficiary_source, job_id, fencing_token) VALUES ('{uuid.uuid4()}', 'x', 'VND-SHARMA', 'INV1', 'PO-7782', 100, '••4201', 'HDFC0001428', 'TRUSTED_REGISTRY', '{uuid.uuid4()}', 1)",
            "UPDATE payment_authorizations SET authorized_amount_minor = 1",
            "DELETE FROM payment_authorizations",
            "UPDATE po_lines SET paid_base_units = 0",
            "UPDATE verification_jobs SET status = 'AUTHORIZED'",
            "INSERT INTO provider_usage_ledger (job_id, tenant_id) VALUES (NULL, 'x')",
            "DELETE FROM provider_usage_ledger",
            "INSERT INTO worker_heartbeats (worker_id) VALUES ('forged-api-hb')",
        ):
            with pytest.raises(InsufficientPrivilege):
                api_conn.execute(statement)
            api_conn.rollback()

        tid = f"sec-rpc-{uuid.uuid4().hex[:8]}"
        job_id = str(uuid.uuid4())
        span_id = str(uuid.uuid4())
        payload_sha = hashlib.sha256(b"sample invoice").hexdigest()
        now_ns = time.time_ns()

        with pytest.raises(InvalidParameterValue):
            api_conn.execute(
                "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (tid, str(uuid.uuid4()), payload_sha, "operated", "__crash_recovery_probe__", False, True, "sample invoice", "t" * 32, "sha", "pol", str(uuid.uuid4()), 1.0, now_ns, now_ns + 1000),
            )
        api_conn.rollback()

        api_conn.execute(
            "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (tid, job_id, payload_sha, "operated", "custom", False, True, "sample invoice", "a" * 32, "sha-r6", "v1.0", span_id, 0.75, now_ns, now_ns + 750000),
        )
        api_conn.commit()

        job_row = api_conn.execute(
            "SELECT status, fencing_token, verdict_json, extraction_json FROM verification_jobs WHERE job_id = %s",
            (job_id,),
        ).fetchone()
        assert job_row == {"status": "QUEUED", "fencing_token": 0, "verdict_json": None, "extraction_json": None}
        vendor_count = api_conn.execute(
            "SELECT COUNT(*) AS cnt FROM vendors WHERE tenant_id = %s", (tid,)
        ).fetchone()["cnt"]
        assert vendor_count == 2

    with db_conn() as admin_conn:
        admin_conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
        admin_conn.commit()
