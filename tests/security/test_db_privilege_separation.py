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


def _worker_dsn() -> str:
    parsed = urlparse(get_dsn())
    worker_pw = os.getenv("WORKER_DB_PASSWORD", "payproof_worker_local")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    netloc = f"payproof_worker:{worker_pw}@{host}:{port}"
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def test_api_role_has_zero_direct_table_access_and_uses_tenant_isolated_rpcs():
    init_db()
    with psycopg.connect(_api_dsn(), autocommit=False, row_factory=dict_row) as api_conn:
        for statement in (
            "SELECT * FROM sandbox_tenants LIMIT 1",
            "SELECT * FROM tenant_catalog_skus LIMIT 1",
            "SELECT * FROM vendors LIMIT 1",
            "SELECT * FROM purchase_orders LIMIT 1",
            "SELECT * FROM po_lines LIMIT 1",
            "SELECT * FROM goods_receipts LIMIT 1",
            "SELECT * FROM grn_lines LIMIT 1",
            "SELECT * FROM verification_jobs LIMIT 1",
            "SELECT * FROM payment_authorizations LIMIT 1",
            "SELECT * FROM ops_trace_spans LIMIT 1",
            "SELECT * FROM provider_usage_ledger LIMIT 1",
            "SELECT * FROM worker_heartbeats LIMIT 1",
            "INSERT INTO sandbox_tenants (tenant_id) VALUES ('forged-tenant')",
            "INSERT INTO catalog_skus (sku_id, vendor_id, name, base_unit, pack_conversions, contract_unit_price_minor) VALUES ('SKU-FORGED', 'VND-FORGED', 'Forged', 'case', '{}'::jsonb, 100)",
            "INSERT INTO tenant_catalog_skus (tenant_id, sku_id, vendor_id, name, base_unit, pack_conversions, contract_unit_price_minor) VALUES ('x', 'SKU-FORGED', 'VND-FORGED', 'Forged', 'case', '{}'::jsonb, 100)",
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
            (tid, job_id, payload_sha, "operated", "custom", False, True, "sample invoice", "a" * 32, "sha-r7", "v1.0", span_id, 0.75, now_ns, now_ns + 750000),
        )
        api_conn.commit()

        denied = api_conn.execute(
            "SELECT get_sandbox_job_bundle(%s, %s) AS res",
            ("other-tenant", job_id),
        ).fetchone()["res"]
        assert denied == {"access": "forbidden"}

        missing_hdr = api_conn.execute(
            "SELECT get_sandbox_job_bundle(%s, %s) AS res",
            (None, job_id),
        ).fetchone()["res"]
        assert missing_hdr == {"access": "forbidden"}

        bundle = api_conn.execute(
            "SELECT get_sandbox_job_bundle(%s, %s) AS res",
            (tid, job_id),
        ).fetchone()["res"]
        assert bundle["access"] == "ok"
        assert bundle["job"]["status"] == "QUEUED"
        assert bundle["job"]["fencing_token"] == 0

        metrics = api_conn.execute("SELECT get_api_health_and_metrics() AS m").fetchone()["m"]
        assert "total_jobs" in metrics and "active_workers" in metrics

    with db_conn() as admin_conn:
        admin_conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
        admin_conn.commit()


def test_worker_role_is_non_superuser_and_least_privilege(monkeypatch):
    import asyncio
    from payproof import worker as worker_mod
    from payproof.fixtures_data import STRUCTURED_EDI_JSON
    from payproof.ledger import seed as seed_mod

    init_db()
    seed_mod.ensure_catalog_seeded()

    with psycopg.connect(_worker_dsn(), autocommit=False, row_factory=dict_row) as w_conn:
        role_row = w_conn.execute(
            "SELECT current_user AS u, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        assert role_row["u"] == "payproof_worker"
        assert role_row["rolsuper"] is False
        assert role_row["rolcreaterole"] is False
        assert role_row["rolcreatedb"] is False
        assert role_row["rolbypassrls"] is False

        for forbidden_stmt in (
            "CREATE TABLE evil_worker_tbl (id INT)",
            "ALTER TABLE payment_authorizations ADD COLUMN evil TEXT",
            "ALTER TABLE payment_authorizations DISABLE TRIGGER trg_prevent_payment_auth_mutation",
            "DROP TRIGGER trg_prevent_payment_auth_mutation ON payment_authorizations",
            "UPDATE payment_authorizations SET authorized_amount_minor = 1",
            "DELETE FROM payment_authorizations",
            "UPDATE po_lines SET unit_price_minor = 1",
            "DELETE FROM po_lines",
            "DELETE FROM provider_usage_ledger",
            "UPDATE provider_token_usage_events SET prompt_tokens = 0",
            "DELETE FROM provider_token_usage_events",
            "INSERT INTO tenant_catalog_skus (tenant_id, sku_id, vendor_id, name, base_unit, pack_conversions, contract_unit_price_minor) VALUES ('x', 'SKU-X', 'V', 'N', 'case', '{}'::jsonb, 10)",
            "DELETE FROM catalog_skus",
        ):
            with pytest.raises(InsufficientPrivilege):
                w_conn.execute(forbidden_stmt)
            w_conn.rollback()

    # Worker runtime path (enqueue -> claim -> reserve -> settle -> cleanup) runs cleanly as payproof_worker.
    tid = f"worker-lp-{uuid.uuid4().hex[:8]}"
    with psycopg.connect(_api_dsn(), autocommit=False, row_factory=dict_row) as api_conn:
        jid = str(uuid.uuid4())
        sha = hashlib.sha256(STRUCTURED_EDI_JSON.encode("utf-8")).hexdigest()
        now_ns = time.time_ns()
        api_conn.execute(
            "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (tid, jid, sha, "operated", "structured_fastpath", False, True, STRUCTURED_EDI_JSON, "w" * 32, "sha", "v1", str(uuid.uuid4()), 0.5, now_ns, now_ns + 500_000),
        )
        api_conn.commit()

    worker_pool = None
    try:
        from psycopg_pool import ConnectionPool
        from contextlib import contextmanager

        worker_pool = ConnectionPool(
            conninfo=_worker_dsn(), min_size=1, max_size=4, kwargs={"row_factory": dict_row, "autocommit": False}
        )

        @contextmanager
        def worker_db_conn():
            with worker_pool.connection() as conn:
                yield conn

        for mod in (
            __import__("payproof.worker", fromlist=["worker"]),
            __import__("payproof.verification.kernel", fromlist=["kernel"]),
            __import__("payproof.telemetry.otlp", fromlist=["otlp"]),
            __import__("payproof.extraction.extractor", fromlist=["extractor"]),
            __import__("payproof.ledger.seed", fromlist=["seed"]),
            __import__("payproof.extraction.retrieval", fromlist=["retrieval"]),
        ):
            if hasattr(mod, "db_conn"):
                monkeypatch.setattr(mod, "db_conn", worker_db_conn)

        claimed = worker_mod.claim_next_job("lp-worker", target_job_id=jid)
        assert claimed is not None
        assert worker_mod._reserve_provider_attempt(jid, claimed["fencing_token"]) is True
        res = asyncio.run(worker_mod.execute_claimed_job(claimed, defer_otlp=True))
        assert res["status"] == "AUTHORIZED"

        with worker_db_conn() as wc:
            wc.execute("UPDATE sandbox_tenants SET expires_at = clock_timestamp() - INTERVAL '1 minute' WHERE tenant_id = %s", (tid,))
            wc.commit()
        assert worker_mod._cleanup_expired_sandboxes() >= 1
    finally:
        if worker_pool is not None:
            worker_pool.close()
        with db_conn() as admin_conn:
            admin_conn.execute("DELETE FROM provider_usage_ledger WHERE job_id = %s", (jid,))
            admin_conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            admin_conn.commit()


def test_payproof_api_temp_table_shadowing_and_digest_binding():
    init_db()
    tid = f"temp-shadow-{uuid.uuid4().hex[:6]}"
    job_id = str(uuid.uuid4())
    span_id = str(uuid.uuid4())
    raw_text = "Sample invoice text for digest and pg_temp shadowing test."
    valid_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    now_ns = time.time_ns()

    with psycopg.connect(_api_dsn(), autocommit=False, row_factory=dict_row) as api_conn:
        # Attacker session creates pg_temp shadow tables with spoofed tenant/job/auth records.
        api_conn.execute("CREATE TEMP TABLE sandbox_tenants (tenant_id TEXT, expires_at TIMESTAMPTZ)")
        api_conn.execute("INSERT INTO pg_temp.sandbox_tenants VALUES ('spoof', NOW() + INTERVAL '1 day')")
        api_conn.execute(
            "CREATE TEMP TABLE verification_jobs (job_id UUID, tenant_id TEXT, status TEXT, preset TEXT, "
            "lease_until TIMESTAMPTZ, created_at TIMESTAMPTZ, prompt_tokens BIGINT, completion_tokens BIGINT, "
            "billed_usd DOUBLE PRECISION, estimated_tariff_usd DOUBLE PRECISION)"
        )
        api_conn.execute(
            "INSERT INTO pg_temp.verification_jobs VALUES (%s, 'spoof', 'AUTHORIZED', 'custom', "
            "NOW() + INTERVAL '1 minute', NOW(), 987654321, 987654321, 99.0, 99.0)",
            (job_id,),
        )
        api_conn.execute("CREATE TEMP TABLE ops_trace_spans (span_id UUID, trace_id TEXT, stage_name TEXT, status TEXT, duration_ms DOUBLE PRECISION, start_time_ns BIGINT, end_time_ns BIGINT, attributes JSONB, otlp_delivery_status TEXT, created_at TIMESTAMPTZ, job_id UUID)")
        api_conn.execute("CREATE TEMP TABLE payment_authorizations (auth_id UUID, job_id UUID)")
        api_conn.execute("CREATE TEMP TABLE worker_heartbeats (last_seen_at TIMESTAMPTZ)")
        api_conn.execute("INSERT INTO pg_temp.worker_heartbeats VALUES (NOW())")

        # Privileged RPCs must NOT read pg_temp shadow tables.
        spoofed_bundle = api_conn.execute(
            "SELECT get_sandbox_job_bundle(%s, %s) AS res",
            ("spoof", job_id),
        ).fetchone()["res"]
        assert spoofed_bundle == {"access": "not_found"}

        shadowed_metrics = api_conn.execute("SELECT get_api_health_and_metrics() AS m").fetchone()["m"]
        assert shadowed_metrics["total_prompt_tokens"] < 987654321

        # Direct CREATE in app/public schema must be denied for payproof_api.
        with pytest.raises(InsufficientPrivilege):
            api_conn.execute("CREATE TABLE evil_public_table (id INT)")
        api_conn.rollback()

        # Re-establish pg_temp shadows after rollback and verify digest binding + DB clock duration.
        api_conn.execute("CREATE TEMP TABLE verification_jobs (job_id UUID)")
        with pytest.raises(InvalidParameterValue):
            api_conn.execute(
                "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (tid, job_id, "0" * 64, "operated", "custom", False, True, raw_text, "a" * 32, "sha-r8", "v1.0", span_id, 0.0, now_ns, now_ns),
            )
        api_conn.rollback()

        api_conn.execute(
            "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (tid, job_id, valid_sha, "operated", "custom", False, True, raw_text, "a" * 32, "sha-r8", "v1.0", span_id, 0.0, now_ns, now_ns),
        )
        api_conn.commit()

        bundle = api_conn.execute(
            "SELECT get_sandbox_job_bundle(%s, %s) AS res",
            (tid, job_id),
        ).fetchone()["res"]
        assert bundle["access"] == "ok"
        assert bundle["job"]["payload_sha256"] == valid_sha
        assert bundle["spans"][0]["duration_ms"] >= 0.0
        assert bundle["spans"][0]["end_time_ns"] >= bundle["spans"][0]["start_time_ns"]

    with db_conn() as admin_conn:
        admin_conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
        admin_conn.commit()


def test_init_db_fails_loudly_under_unprivileged_role(monkeypatch):
    from contextlib import contextmanager
    from payproof.ledger import db as db_mod

    init_db()

    @contextmanager
    def worker_conn():
        with psycopg.connect(_worker_dsn(), autocommit=False, row_factory=dict_row) as conn:
            yield conn

    monkeypatch.setattr(db_mod, "db_conn", worker_conn)
    with pytest.raises(InsufficientPrivilege):
        db_mod.init_db()


def test_assert_runtime_privileges_catches_unexpected_drift():
    from payproof.ledger.db import _assert_runtime_privileges

    init_db()
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_schema() AS sch")
            sch = str(cur.fetchone()["sch"])
            _assert_runtime_privileges(cur, sch)

            cur.execute(f"GRANT SELECT ON {sch}.vendors TO payproof_api")
            with pytest.raises(RuntimeError, match="payproof_api unexpectedly holds SELECT"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT UPDATE (unit_price_minor) ON {sch}.po_lines TO payproof_worker")
            with pytest.raises(RuntimeError, match="unit_price_minor"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT SELECT (verified_bank_account) ON {sch}.vendors TO payproof_api")
            with pytest.raises(RuntimeError, match="payproof_api unexpectedly holds SELECT"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT UPDATE (po_id) ON {sch}.po_lines TO payproof_worker")
            with pytest.raises(RuntimeError, match="po_lines.po_id UPDATE privilege mismatch"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT UPDATE (vendor_id) ON {sch}.vendors TO payproof_worker")
            with pytest.raises(RuntimeError, match="vendors.vendor_id UPDATE privilege mismatch"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(
                f"CREATE FUNCTION {sch}.get_sandbox_job_bundle(p_tenant_id TEXT) RETURNS JSONB "
                "LANGUAGE sql SECURITY DEFINER AS $$ SELECT '{}'::jsonb $$"
            )
            cur.execute(f"GRANT EXECUTE ON FUNCTION {sch}.get_sandbox_job_bundle(TEXT) TO payproof_api")
            with pytest.raises(RuntimeError, match="EXECUTE privilege mismatch"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT CREATE ON SCHEMA {sch} TO payproof_worker")
            with pytest.raises(RuntimeError, match="CREATE"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"CREATE VIEW {sch}.v_priv_drift AS SELECT 1 AS ok")
            cur.execute(f"GRANT SELECT ON {sch}.v_priv_drift TO payproof_api")
            with pytest.raises(RuntimeError, match="payproof_api unexpectedly holds SELECT on .*v_priv_drift"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"CREATE VIEW {sch}.v_priv_drift_w AS SELECT 1 AS ok")
            cur.execute(f"GRANT SELECT ON {sch}.v_priv_drift_w TO payproof_worker")
            with pytest.raises(RuntimeError, match="payproof_worker privilege mismatch for SELECT on .*v_priv_drift_w"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT USAGE ON SEQUENCE {sch}.provider_usage_ledger_usage_id_seq TO payproof_api")
            with pytest.raises(RuntimeError, match="payproof_api unexpectedly holds USAGE on sequence"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT UPDATE ON SEQUENCE {sch}.provider_usage_ledger_usage_id_seq TO payproof_worker")
            with pytest.raises(RuntimeError, match="payproof_worker sequence privilege mismatch for UPDATE"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT EXECUTE ON FUNCTION {sch}.get_api_health_and_metrics() TO payproof_worker")
            with pytest.raises(RuntimeError, match="payproof_worker unexpectedly holds EXECUTE"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()

            cur.execute(f"GRANT SELECT ON {sch}.vendors TO payproof_worker WITH GRANT OPTION")
            with pytest.raises(RuntimeError, match="payproof_worker unexpectedly holds SELECT WITH GRANT OPTION"):
                _assert_runtime_privileges(cur, sch)
            conn.rollback()


def test_r21_get_sandbox_job_bundle_is_stable_single_snapshot():
    import psycopg
    from psycopg.rows import dict_row
    from payproof.ledger.db import get_dsn, init_db
    from payproof.ledger.seed import ensure_tenant_seeded
    from payproof.verification.kernel import evaluate_and_commit
    from payproof.extraction.extractor import try_parse_structured_edi
    from payproof.extraction.scrubber import scrub_pii
    from payproof.fixtures_data import STRUCTURED_EDI_JSON
    import payproof.worker as worker
    import main as main_mod

    init_db()
    with psycopg.connect(get_dsn(), row_factory=dict_row) as conn:
        rows = conn.execute(
            """
            SELECT p.proname, p.provolatile
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public'
              AND p.proname IN ('get_sandbox_job_bundle', 'get_sandbox_job_status', 'get_api_health_and_metrics')
            """
        ).fetchall()
        prov = {r["proname"]: r["provolatile"] for r in rows}
        assert prov.get("get_sandbox_job_bundle") == "s", prov
        assert prov.get("get_sandbox_job_status") == "s", prov
        assert prov.get("get_api_health_and_metrics") == "s", prov

    tid = f"r21-snap-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    jid = main_mod._enqueue_job(tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath", mode="operated", simulate_upstream_timeout=False)
    cl = worker.claim_next_job("r21-snap-w", target_job_id=jid)
    sc = scrub_pii(STRUCTURED_EDI_JSON)
    v = evaluate_and_commit(
        job_id=jid,
        tenant_id=tid,
        fencing_token=int(cl["fencing_token"]),
        scrub=sc,
        extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, sc),
        commit_entitlement=True,
        job_update_fields={"tokenized_text": sc.tokenized_text, "parsed_format": "structured_edi_json"},
    )
    assert v.status == "AUTHORIZED"

    bundle = main_mod._load_job_bundle(jid, (tid, None))
    assert bundle is not None
    assert bundle["status"] == "AUTHORIZED"
    assert bundle["authorization"] is not None and bundle["authorization"]["auth_id"] == v.auth_id

    status_row = main_mod._load_job_status(jid, (tid, None))
    assert status_row is not None
    assert status_row["status"] == "AUTHORIZED"
    assert status_row["spans_count"] >= 1
    assert "raw_text" not in status_row and "verdict" not in status_row

    with psycopg.connect(_api_dsn(), row_factory=dict_row) as api_conn:
        assert api_conn.execute("SELECT get_sandbox_job_status(%s, %s) AS res", ("wrong-tenant", jid)).fetchone()["res"] == {"access": "forbidden"}
    with psycopg.connect(_worker_dsn(), row_factory=dict_row) as worker_conn:
        with pytest.raises(InsufficientPrivilege):
            worker_conn.execute("SELECT get_sandbox_job_status(%s, %s)", (tid, jid))
        worker_conn.rollback()

    with psycopg.connect(get_dsn()) as conn:
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
        conn.commit()
