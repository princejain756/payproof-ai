import re
import uuid
from contextlib import contextmanager

import psycopg
import pytest
from psycopg import sql
from psycopg.errors import CheckViolation, ForeignKeyViolation, UniqueViolation
from psycopg.rows import dict_row

from payproof.ledger import db
from payproof.ledger.schema import SCHEMA_SQL


def test_init_db_migrates_existing_ledger_in_place(monkeypatch):
    schema = f"legacy_{uuid.uuid4().hex[:8]}"
    legacy_schema = SCHEMA_SQL.replace(
        " CONSTRAINT chk_positive_auth_amount CHECK (authorized_amount_minor > 0)", ""
    )
    legacy_columns = (
        "gstin", "is_demo", "trace_id TEXT NOT NULL DEFAULT", "commit_sha TEXT NOT NULL DEFAULT '',", "policy_version",
        "attempt_count", "provider_attempts", "allow_cache", "start_time_ns", "end_time_ns",
        "CONSTRAINT uq_po_lines_sku", "CONSTRAINT fk_", "CONSTRAINT chk_", "CONSTRAINT uq_goods_receipts_",
        "CREATE INDEX IF NOT EXISTS idx_provider_usage_demo_recorded",
    )
    legacy_schema = "\n".join(
        line for line in legacy_schema.splitlines()
        if not line.lstrip().startswith(legacy_columns)
    )
    legacy_schema = re.sub(r",(\s*\n\s*\);)", r"\1", legacy_schema)
    with db.db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

    @contextmanager
    def legacy_connection():
        with psycopg.connect(db.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as conn:
            yield conn

    try:
        job_id = uuid.uuid4()
        with legacy_connection() as conn:
            conn.execute(legacy_schema)
            conn.execute("""
                INSERT INTO sandbox_tenants (tenant_id) VALUES ('existing');
                INSERT INTO vendors (tenant_id, vendor_id, legal_name, verified_bank_account, verified_ifsc, verified_bank_label)
                VALUES ('existing', 'VND-SHARMA', 'Sharma', 'bank-a', 'ifsc-a', 'bank-a'),
                       ('existing', 'VND-APEX', 'Apex', 'bank-b', 'ifsc-b', 'bank-b');
                INSERT INTO catalog_skus (sku_id, vendor_id, name, base_unit, pack_conversions, contract_unit_price_minor)
                VALUES ('old-sku', 'VND-APEX', 'Bearing', 'box', '{"box": "1"}', 100);
                INSERT INTO purchase_orders (tenant_id, po_id, vendor_id) VALUES ('existing', 'PO-OLD', 'VND-APEX');
                INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor)
                VALUES ('existing', 'PO-OLD', 1, 'old-sku', 20, 100);
            """)
            conn.execute(
                "INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, raw_text) VALUES (%s, 'existing', 'old', 'old')",
                (job_id,),
            )
            insert_auth = """
                INSERT INTO payment_authorizations (
                    auth_id, tenant_id, vendor_id, normalized_invoice_no, po_id, authorized_amount_minor,
                    beneficiary_bank_masked, beneficiary_ifsc, beneficiary_source, job_id, fencing_token
                ) VALUES (%s, 'existing', 'VND-APEX', %s, 'PO-OLD', %s, 'bank', 'ifsc', 'TRUSTED_REGISTRY', %s, 1)
            """
            conn.execute(insert_auth, (uuid.uuid4(), "legacy-negative", -10, job_id))
            conn.execute(
                """
                INSERT INTO ops_trace_spans (span_id, trace_id, job_id, tenant_id, stage_name, status, duration_ms)
                VALUES (%s, 'old-trace', %s, 'existing', 'legacy', 'ok', 3.125)
                """,
                (uuid.uuid4(), job_id),
            )

        with monkeypatch.context() as patch:
            patch.setattr(db, "db_conn", legacy_connection)
            patch.setattr(db, "_pg_trgm_available", None)
            db.init_db()
            db.init_db()

        with legacy_connection() as conn:
            assert conn.execute("SELECT vendor_id, gstin FROM vendors ORDER BY vendor_id").fetchall() == [
                {"vendor_id": "VND-APEX", "gstin": "29AABCA8810K1Z2"},
                {"vendor_id": "VND-SHARMA", "gstin": "27AABCS1429B1Z5"},
            ]
            job = conn.execute(
                "SELECT trace_id, commit_sha, policy_version, attempt_count, provider_attempts, allow_cache FROM verification_jobs"
            ).fetchone()
            assert job == {
                "trace_id": "", "commit_sha": "", "policy_version": "",
                "attempt_count": 0, "provider_attempts": 0, "allow_cache": True,
            }
            span = conn.execute("SELECT start_time_ns, end_time_ns FROM ops_trace_spans").fetchone()
            assert span["end_time_ns"] - span["start_time_ns"] == 3_125_000
            assert conn.execute(
                "SELECT is_demo FROM sandbox_tenants WHERE tenant_id = 'existing'"
            ).fetchone()["is_demo"] is True
            assert conn.execute(
                "SELECT 1 FROM information_schema.columns WHERE table_schema = %s AND table_name = 'provider_usage_ledger' AND column_name = 'is_demo'",
                (schema,),
            ).fetchone() is not None
            for con in (
                "fk_tcs_vendor", "fk_po_vendor", "fk_grn_po", "fk_grn_lines_grn_po",
                "fk_grn_lines_po_sku", "uq_goods_receipts_tenant_grn_po", "chk_po_lines_ordered_pos",
            ):
                assert conn.execute(
                    "SELECT 1 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = %s AND c.conname = %s",
                    (schema, con),
                ).fetchone() is not None
            assert conn.execute(
                "SELECT authorized_amount_minor FROM payment_authorizations"
            ).fetchone()["authorized_amount_minor"] == -10
            with pytest.raises(CheckViolation), conn.transaction():
                conn.execute(insert_auth, (uuid.uuid4(), "new-zero", 0, job_id))
            with pytest.raises(UniqueViolation), conn.transaction():
                conn.execute("""
                    INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor)
                    VALUES ('existing', 'PO-OLD', 2, 'old-sku', 20, 100)
                """)
            # Clean constraints are automatically validated during init_db; dirty legacy row keeps chk_positive_auth_amount NOT VALID.
            unval = [
                r["conname"]
                for r in conn.execute(
                    "SELECT c.conname FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = %s AND NOT c.convalidated",
                    (schema,),
                ).fetchall()
            ]
            assert unval == ["chk_positive_auth_amount"]
            with monkeypatch.context() as patch:
                patch.setattr(db, "db_conn", legacy_connection)
                assert db.list_unvalidated_constraints() == ["payment_authorizations.chk_positive_auth_amount"]
                with pytest.raises(CheckViolation):
                    db.validate_migrated_constraints(strict=True)
                conn.execute("DELETE FROM payment_authorizations WHERE authorized_amount_minor <= 0")
                conn.commit()
                assert db.validate_migrated_constraints(strict=True) == []
                assert db.list_unvalidated_constraints() == []
            assert conn.execute(
                "SELECT c.conname FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = %s AND NOT c.convalidated",
                (schema,),
            ).fetchall() == []
    finally:
        with db.db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


def test_r15_concurrent_reference_vendor_write_skew_prevented():
    import threading
    import time

    from payproof.ledger.seed import enroll_production_reference_data, provision_production_tenant

    db.init_db()
    tid = f"org-skew-{uuid.uuid4().hex[:6]}"
    provision_production_tenant(tid)
    try:
        enroll_production_reference_data(
            tid,
            vendors=[
                {
                    "vendor_id": "VND-A",
                    "legal_name": "Alpha Supplies",
                    "gstin": "27AAAAA0000A1Z5",
                    "verified_bank_account": "111122223333",
                    "verified_ifsc": "HDFC0000001",
                    "verified_bank_label": "Alpha",
                },
                {
                    "vendor_id": "VND-B",
                    "legal_name": "Beta Supplies",
                    "gstin": "29BBBBB0000B1Z5",
                    "verified_bank_account": "444455556666",
                    "verified_ifsc": "ICIC0000002",
                    "verified_bank_label": "Beta",
                },
            ],
            catalog_skus=[
                {
                    "sku_id": "SKU-A",
                    "vendor_id": "VND-A",
                    "name": "Alpha Part",
                    "base_unit": "unit",
                    "pack_conversions": {"unit": 1},
                    "contract_unit_price_minor": 1000,
                }
            ],
            purchase_orders=[{"po_id": "PO-SKEW-1", "vendor_id": "VND-A", "currency": "INR"}],
            po_lines=[],
            goods_receipts=[],
            grn_lines=[],
        )

        tx1_locked = threading.Event()
        tx2_exc: list[BaseException] = []

        def insert_line():
            tx1_locked.wait(timeout=5)
            time.sleep(0.05)
            with psycopg.connect(db.get_dsn(), autocommit=False, row_factory=dict_row) as c2:
                try:
                    c2.execute(
                        "INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor) VALUES (%s, 'PO-SKEW-1', 1, 'SKU-A', 10, 1000)",
                        (tid,),
                    )
                    c2.commit()
                except BaseException as exc:
                    c2.rollback()
                    tx2_exc.append(exc)

        t = threading.Thread(target=insert_line, daemon=True)
        t.start()
        with psycopg.connect(db.get_dsn(), autocommit=False, row_factory=dict_row) as c1:
            c1.execute("UPDATE purchase_orders SET vendor_id = 'VND-B' WHERE tenant_id = %s AND po_id = 'PO-SKEW-1'", (tid,))
            tx1_locked.set()
            time.sleep(0.2)
            c1.commit()
        t.join(timeout=5)
        assert len(tx2_exc) == 1 and isinstance(tx2_exc[0], ForeignKeyViolation)
    finally:
        with db.db_conn() as conn:
            conn.execute("DELETE FROM payment_authorizations WHERE tenant_id = %s", (tid,))
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()
