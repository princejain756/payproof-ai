import os
import uuid
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest
from psycopg.errors import InsufficientPrivilege

from payproof.ledger.db import get_dsn, init_db


def _api_dsn() -> str:
    parsed = urlparse(get_dsn())
    api_pw = os.getenv("API_DB_PASSWORD", "payproof_api_local")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    netloc = f"payproof_api:{api_pw}@{host}:{port}"
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def test_api_role_cannot_write_authorizations_or_debts():
    init_db()
    with psycopg.connect(_api_dsn(), autocommit=False) as api_conn:
        for statement in (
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
