"""Database pool, schema initialization, and pg_trgm discovery."""

import os
from contextlib import contextmanager
import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from payproof.ledger.schema import SCHEMA_SQL

_pool: ConnectionPool | None = None
_pg_trgm_available: bool | None = None


def get_dsn() -> str:
    return os.getenv("DATABASE_URL", "postgresql://payproof:payproof_local@localhost:5432/payproof")


def get_pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            conninfo=get_dsn(),
            min_size=1,
            max_size=20,
            kwargs={"row_factory": dict_row, "autocommit": False},
        )
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def db_conn():
    with get_pool().connection() as conn:
        yield conn


def has_pg_trgm() -> bool:
    global _pg_trgm_available
    if _pg_trgm_available is not None:
        return _pg_trgm_available
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok")
                row = cur.fetchone()
                _pg_trgm_available = bool(row and row["ok"])
    except Exception:
        _pg_trgm_available = False
    return _pg_trgm_available


def init_db() -> bool:
    """Bootstrap schema, optional pg_trgm extension, and trigram GIN index."""
    global _pg_trgm_available
    with db_conn() as conn:
        with conn.cursor() as cur:
            # API and worker can bootstrap the same database concurrently.
            cur.execute("SELECT pg_advisory_xact_lock(794101)")
            cur.execute(SCHEMA_SQL)
            cur.execute("""
                ALTER TABLE vendors ADD COLUMN IF NOT EXISTS gstin TEXT NOT NULL DEFAULT '';
                CREATE UNIQUE INDEX IF NOT EXISTS uq_po_lines_sku ON po_lines (tenant_id, po_id, sku_id);
                ALTER TABLE verification_jobs
                    ADD COLUMN IF NOT EXISTS trace_id TEXT NOT NULL DEFAULT '',
                    ADD COLUMN IF NOT EXISTS commit_sha TEXT NOT NULL DEFAULT '',
                    ADD COLUMN IF NOT EXISTS policy_version TEXT NOT NULL DEFAULT '',
                    ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0,
                    ADD COLUMN IF NOT EXISTS provider_attempts INT NOT NULL DEFAULT 0,
                    ADD COLUMN IF NOT EXISTS allow_cache BOOLEAN NOT NULL DEFAULT TRUE;
                ALTER TABLE ops_trace_spans
                    ADD COLUMN IF NOT EXISTS start_time_ns BIGINT,
                    ADD COLUMN IF NOT EXISTS end_time_ns BIGINT;
                DO $$ BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = 'chk_positive_auth_amount'
                          AND conrelid = 'payment_authorizations'::regclass
                    ) THEN
                        ALTER TABLE payment_authorizations ADD CONSTRAINT chk_positive_auth_amount
                            CHECK (authorized_amount_minor > 0) NOT VALID;
                    END IF;
                END $$;
                ALTER TABLE catalog_skus ADD COLUMN IF NOT EXISTS search_text TEXT NOT NULL DEFAULT '';
                UPDATE catalog_skus
                SET search_text = sku_id || ' ' || name || ' ' || array_to_string(aliases, ' ')
                WHERE search_text = '';
                UPDATE vendors SET gstin = '27AABCS1429B1Z5' WHERE vendor_id = 'VND-SHARMA' AND gstin = '';
                UPDATE vendors SET gstin = '29AABCA8810K1Z2' WHERE vendor_id = 'VND-APEX' AND gstin = '';
                UPDATE ops_trace_spans
                SET end_time_ns = COALESCE(end_time_ns, (EXTRACT(EPOCH FROM created_at) * 1000000000)::bigint),
                    start_time_ns = COALESCE(start_time_ns,
                        COALESCE(end_time_ns, (EXTRACT(EPOCH FROM created_at) * 1000000000)::bigint)
                        - (GREATEST(0, duration_ms) * 1000000)::bigint)
                WHERE start_time_ns IS NULL OR end_time_ns IS NULL;
            """)
            conn.commit()
            try:
                api_pw = os.getenv("API_DB_PASSWORD", "payproof_api_local")
                cur.execute("SELECT set_config('payproof.api_pw', %s, true)", (api_pw,))
                cur.execute("""
                    DO $$
                    DECLARE
                        pw TEXT := current_setting('payproof.api_pw', true);
                        sch TEXT := current_schema();
                    BEGIN
                        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payproof_api') THEN
                            EXECUTE format('CREATE ROLE payproof_api LOGIN PASSWORD %L', pw);
                        ELSE
                            EXECUTE format('ALTER ROLE payproof_api WITH LOGIN PASSWORD %L', pw);
                        END IF;
                        EXECUTE format('GRANT USAGE ON SCHEMA %I TO payproof_api', sch);
                        EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO payproof_api', sch);
                        EXECUTE format(
                            'GRANT INSERT ON %I.sandbox_tenants, %I.vendors, %I.purchase_orders, %I.po_lines, %I.goods_receipts, %I.grn_lines, %I.verification_jobs, %I.ops_trace_spans TO payproof_api',
                            sch, sch, sch, sch, sch, sch, sch, sch
                        );
                        EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON %I.payment_authorizations FROM payproof_api', sch);
                        EXECUTE format(
                            'REVOKE UPDATE, DELETE ON %I.po_lines, %I.verification_jobs, %I.worker_heartbeats, %I.provider_usage_ledger, %I.sandbox_tenants, %I.vendors, %I.catalog_skus, %I.purchase_orders, %I.goods_receipts, %I.grn_lines FROM payproof_api',
                            sch, sch, sch, sch, sch, sch, sch, sch, sch, sch
                        );
                        EXECUTE format(
                            'REVOKE INSERT ON %I.catalog_skus, %I.worker_heartbeats, %I.provider_usage_ledger FROM payproof_api',
                            sch, sch, sch
                        );
                    EXCEPTION WHEN insufficient_privilege THEN
                        NULL;
                    END $$;
                """)
                conn.commit()
            except Exception:
                conn.rollback()
            try:
                cur.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_catalog_skus_name_trgm ON catalog_skus USING gin (name gin_trgm_ops)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_catalog_skus_search_trgm ON catalog_skus USING gin (search_text gin_trgm_ops)")
                conn.commit()
                _pg_trgm_available = True
            except Exception:
                conn.rollback()
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok")
                row = cur.fetchone()
                _pg_trgm_available = bool(row and row["ok"])
    return bool(_pg_trgm_available)
