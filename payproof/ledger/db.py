"""Database pool, schema initialization, and pg_trgm discovery."""

from contextlib import contextmanager
import logging
import os
import psycopg
from psycopg import sql
from psycopg.errors import CheckViolation, ForeignKeyViolation
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from payproof.ledger.schema import SCHEMA_SQL

logger = logging.getLogger(__name__)

_pool: ConnectionPool | None = None
_pg_trgm_available: bool | None = None


def get_dsn() -> str:
    return os.getenv("DATABASE_URL", "postgresql://payproof:payproof_local@localhost:5432/payproof")


def _db_int_env(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def get_pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        statement_timeout_ms = _db_int_env("PAYPROOF_DB_STATEMENT_TIMEOUT_MS", 15000, 1000)
        lock_timeout_ms = _db_int_env("PAYPROOF_DB_LOCK_TIMEOUT_MS", 5000, 500)
        connect_timeout_s = _db_int_env("PAYPROOF_DB_CONNECT_TIMEOUT_SECONDS", 5, 1)
        pool_timeout_s = float(_db_int_env("PAYPROOF_DB_POOL_TIMEOUT_SECONDS", 10, 1))
        _pool = ConnectionPool(
            conninfo=get_dsn(),
            min_size=1,
            max_size=20,
            timeout=pool_timeout_s,
            kwargs={
                "row_factory": dict_row,
                "autocommit": False,
                "connect_timeout": connect_timeout_s,
                "options": f"-c statement_timeout={statement_timeout_ms} -c lock_timeout={lock_timeout_ms}",
            },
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
                ALTER TABLE sandbox_tenants ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT TRUE;
                ALTER TABLE sandbox_tenants ALTER COLUMN expires_at DROP NOT NULL;
                ALTER TABLE provider_usage_ledger ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT TRUE;
                CREATE INDEX IF NOT EXISTS idx_provider_usage_tenant_recorded ON provider_usage_ledger (tenant_id, recorded_at);
                CREATE INDEX IF NOT EXISTS idx_provider_usage_demo_recorded ON provider_usage_ledger (is_demo, recorded_at);
                CREATE UNIQUE INDEX IF NOT EXISTS uq_po_lines_sku ON po_lines (tenant_id, po_id, sku_id);
                CREATE UNIQUE INDEX IF NOT EXISTS uq_po_tenant_canonical_id ON purchase_orders (tenant_id, UPPER(po_id));
                UPDATE provider_usage_ledger pul
                SET is_demo = FALSE
                FROM sandbox_tenants st
                WHERE st.tenant_id = pul.tenant_id
                  AND st.is_demo IS FALSE
                  AND pul.is_demo IS TRUE;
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
                ALTER TABLE payment_authorizations
                    ADD COLUMN IF NOT EXISTS beneficiary_registry_hash TEXT NOT NULL DEFAULT '';
                DO $$ BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = 'chk_positive_auth_amount'
                          AND conrelid = 'payment_authorizations'::regclass
                    ) THEN
                        ALTER TABLE payment_authorizations ADD CONSTRAINT chk_positive_auth_amount
                            CHECK (authorized_amount_minor > 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = 'chk_processing_requires_lease'
                          AND conrelid = 'verification_jobs'::regclass
                    ) THEN
                        ALTER TABLE verification_jobs ADD CONSTRAINT chk_processing_requires_lease
                            CHECK (status <> 'PROCESSING' OR lease_until IS NOT NULL) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_tcs_price_pos' AND conrelid = 'tenant_catalog_skus'::regclass) THEN
                        ALTER TABLE tenant_catalog_skus ADD CONSTRAINT chk_tcs_price_pos CHECK (contract_unit_price_minor > 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_tcs_tax_bps' AND conrelid = 'tenant_catalog_skus'::regclass) THEN
                        ALTER TABLE tenant_catalog_skus ADD CONSTRAINT chk_tcs_tax_bps CHECK (tax_bps >= 0 AND tax_bps <= 10000) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_tcs_tol_bps' AND conrelid = 'tenant_catalog_skus'::regclass) THEN
                        ALTER TABLE tenant_catalog_skus ADD CONSTRAINT chk_tcs_tol_bps CHECK (tolerance_bps >= 0 AND tolerance_bps <= 10000) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_tcs_vendor' AND conrelid = 'tenant_catalog_skus'::regclass) THEN
                        ALTER TABLE tenant_catalog_skus ADD CONSTRAINT fk_tcs_vendor FOREIGN KEY (tenant_id, vendor_id) REFERENCES vendors(tenant_id, vendor_id) ON DELETE CASCADE NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_po_vendor' AND conrelid = 'purchase_orders'::regclass) THEN
                        ALTER TABLE purchase_orders ADD CONSTRAINT fk_po_vendor FOREIGN KEY (tenant_id, vendor_id) REFERENCES vendors(tenant_id, vendor_id) ON DELETE CASCADE NOT VALID;
                    END IF;
                    IF EXISTS (
                        SELECT 1 FROM pg_constraint
                        WHERE conname = 'chk_po_id_format'
                          AND conrelid = 'purchase_orders'::regclass
                          AND pg_get_constraintdef(oid) ~ 'A-Za-z'
                    ) THEN
                        ALTER TABLE purchase_orders DROP CONSTRAINT chk_po_id_format;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_id_format' AND conrelid = 'purchase_orders'::regclass) THEN
                        ALTER TABLE purchase_orders ADD CONSTRAINT chk_po_id_format CHECK (po_id ~ '^[A-Z0-9](?:[A-Z0-9/_-]{0,62}[A-Z0-9])?$') NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_currency' AND conrelid = 'purchase_orders'::regclass) THEN
                        ALTER TABLE purchase_orders ADD CONSTRAINT chk_po_currency CHECK (currency ~ '^[A-Z]{3}$') NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_status' AND conrelid = 'purchase_orders'::regclass) THEN
                        ALTER TABLE purchase_orders ADD CONSTRAINT chk_po_status CHECK (status IN ('OPEN', 'CLOSED', 'CANCELLED')) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_lines_ordered_pos' AND conrelid = 'po_lines'::regclass) THEN
                        ALTER TABLE po_lines ADD CONSTRAINT chk_po_lines_ordered_pos CHECK (ordered_base_units > 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_lines_price_pos' AND conrelid = 'po_lines'::regclass) THEN
                        ALTER TABLE po_lines ADD CONSTRAINT chk_po_lines_price_pos CHECK (unit_price_minor > 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_lines_tax_bps' AND conrelid = 'po_lines'::regclass) THEN
                        ALTER TABLE po_lines ADD CONSTRAINT chk_po_lines_tax_bps CHECK (tax_bps >= 0 AND tax_bps <= 10000) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_lines_tol_bps' AND conrelid = 'po_lines'::regclass) THEN
                        ALTER TABLE po_lines ADD CONSTRAINT chk_po_lines_tol_bps CHECK (tolerance_bps >= 0 AND tolerance_bps <= 10000) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_po_lines_paid_nonneg' AND conrelid = 'po_lines'::regclass) THEN
                        ALTER TABLE po_lines ADD CONSTRAINT chk_po_lines_paid_nonneg CHECK (paid_base_units >= 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_goods_receipts_tenant_grn_po' AND conrelid = 'goods_receipts'::regclass) THEN
                        ALTER TABLE goods_receipts ADD CONSTRAINT uq_goods_receipts_tenant_grn_po UNIQUE (tenant_id, grn_id, po_id);
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_grn_po' AND conrelid = 'goods_receipts'::regclass) THEN
                        ALTER TABLE goods_receipts ADD CONSTRAINT fk_grn_po FOREIGN KEY (tenant_id, po_id) REFERENCES purchase_orders(tenant_id, po_id) ON DELETE CASCADE NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_grn_lines_received_nonneg' AND conrelid = 'grn_lines'::regclass) THEN
                        ALTER TABLE grn_lines ADD CONSTRAINT chk_grn_lines_received_nonneg CHECK (received_base_units >= 0) NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_grn_lines_grn_po' AND conrelid = 'grn_lines'::regclass) THEN
                        ALTER TABLE grn_lines ADD CONSTRAINT fk_grn_lines_grn_po FOREIGN KEY (tenant_id, grn_id, po_id) REFERENCES goods_receipts(tenant_id, grn_id, po_id) ON DELETE CASCADE NOT VALID;
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_grn_lines_po_sku' AND conrelid = 'grn_lines'::regclass) THEN
                        ALTER TABLE grn_lines ADD CONSTRAINT fk_grn_lines_po_sku FOREIGN KEY (tenant_id, po_id, sku_id) REFERENCES po_lines(tenant_id, po_id, sku_id) ON DELETE CASCADE NOT VALID;
                    END IF;
                END $$;
                ALTER TABLE po_lines DROP CONSTRAINT IF EXISTS po_lines_sku_id_fkey;
                ALTER TABLE grn_lines DROP CONSTRAINT IF EXISTS grn_lines_sku_id_fkey;
                ALTER TABLE catalog_skus ADD COLUMN IF NOT EXISTS search_text TEXT NOT NULL DEFAULT '';
                UPDATE catalog_skus
                SET search_text = sku_id || ' ' || name || ' ' || array_to_string(aliases, ' ')
                WHERE search_text = '';
                UPDATE vendors v
                SET gstin = '27AABCS1429B1Z5'
                FROM sandbox_tenants st
                WHERE st.tenant_id = v.tenant_id
                  AND st.is_demo IS TRUE
                  AND v.vendor_id = 'VND-SHARMA'
                  AND v.gstin = '';
                UPDATE vendors v
                SET gstin = '29AABCA8810K1Z2'
                FROM sandbox_tenants st
                WHERE st.tenant_id = v.tenant_id
                  AND st.is_demo IS TRUE
                  AND v.vendor_id = 'VND-APEX'
                  AND v.gstin = '';
                UPDATE ops_trace_spans
                SET end_time_ns = COALESCE(end_time_ns, (EXTRACT(EPOCH FROM created_at) * 1000000000)::bigint),
                    start_time_ns = COALESCE(start_time_ns,
                        COALESCE(end_time_ns, (EXTRACT(EPOCH FROM created_at) * 1000000000)::bigint)
                        - (GREATEST(0, duration_ms) * 1000000)::bigint)
                WHERE start_time_ns IS NULL OR end_time_ns IS NULL;
            """)
            conn.commit()
            cur.execute("SELECT current_schema() AS sch")
            schema_name = str(cur.fetchone()["sch"])
            sch_id = sql.Identifier(schema_name)
            api_pw = os.getenv("API_DB_PASSWORD", "payproof_api_local")
            worker_pw = os.getenv("WORKER_DB_PASSWORD", "payproof_worker_local")
            cur.execute("SELECT set_config('payproof.api_pw', %s, true)", (api_pw,))
            cur.execute("SELECT set_config('payproof.worker_pw', %s, true)", (worker_pw,))
            cur.execute("""
                DO $$
                DECLARE
                    api_pw TEXT := current_setting('payproof.api_pw', true);
                    worker_pw TEXT := current_setting('payproof.worker_pw', true);
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payproof_api') THEN
                        EXECUTE format('CREATE ROLE payproof_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', api_pw);
                    ELSE
                        EXECUTE format('ALTER ROLE payproof_api WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', api_pw);
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'payproof_worker') THEN
                        EXECUTE format('CREATE ROLE payproof_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', worker_pw);
                    ELSE
                        EXECUTE format('ALTER ROLE payproof_worker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', worker_pw);
                    END IF;
                END $$;
            """)
            conn.commit()
            cur.execute(
                sql.SQL("""
                CREATE OR REPLACE FUNCTION {sch}.enqueue_sandbox_verification(
                        p_tenant_id TEXT,
                        p_job_id UUID,
                        p_payload_sha256 TEXT,
                        p_mode TEXT,
                        p_preset TEXT,
                        p_simulate_upstream_timeout BOOLEAN,
                        p_allow_cache BOOLEAN,
                        p_raw_text TEXT,
                        p_trace_id TEXT,
                        p_commit_sha TEXT,
                        p_policy_version TEXT,
                        p_span_id UUID,
                        p_duration_ms DOUBLE PRECISION,
                        p_start_time_ns BIGINT,
                        p_end_time_ns BIGINT
                    ) RETURNS VOID
                    LANGUAGE plpgsql
                    SECURITY DEFINER
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    DECLARE
                        v_computed_sha256 TEXT;
                        v_end_time_ns BIGINT;
                        v_duration_ms DOUBLE PRECISION;
                        v_inflight_count BIGINT;
                        v_is_demo BOOLEAN;
                        v_global_demo_inflight BIGINT;
                        v_demo_tenant_count BIGINT;
                    BEGIN
                        IF p_tenant_id IS NULL OR length(p_tenant_id) NOT BETWEEN 1 AND 64 OR p_tenant_id !~ '^[A-Za-z0-9_-]+$' THEN
                            RAISE EXCEPTION 'Invalid tenant_id' USING ERRCODE = '22023';
                        END IF;
                        IF p_job_id IS NULL OR p_span_id IS NULL THEN
                            RAISE EXCEPTION 'Job and span IDs are required' USING ERRCODE = '22023';
                        END IF;
                        IF p_payload_sha256 IS NULL OR p_payload_sha256 !~ '^[0-9a-f]{{64}}$' THEN
                            RAISE EXCEPTION 'Invalid payload hash' USING ERRCODE = '22023';
                        END IF;
                        IF p_mode NOT IN ('operated', 'reference', 'retrieval_only', 'routing_only') THEN
                            RAISE EXCEPTION 'Invalid mode' USING ERRCODE = '22023';
                        END IF;
                        IF p_preset NOT IN ('legitimate', 'fraudulent', 'fraudulent_preview', 'structured_fastpath', 'degraded_timeout', 'custom') THEN
                            RAISE EXCEPTION 'Invalid preset' USING ERRCODE = '22023';
                        END IF;
                        IF p_raw_text IS NULL OR length(p_raw_text) > 25000 THEN
                            RAISE EXCEPTION 'Invalid invoice text payload' USING ERRCODE = '22023';
                        END IF;

                        v_computed_sha256 := pg_catalog.encode(
                            pg_catalog.sha256(pg_catalog.convert_to(p_raw_text, 'UTF8')),
                            'hex'
                        );
                        IF p_payload_sha256 <> v_computed_sha256 THEN
                            RAISE EXCEPTION 'Payload SHA-256 mismatch' USING ERRCODE = '22023';
                        END IF;

                        SELECT is_demo
                        INTO v_is_demo
                        FROM {sch}.sandbox_tenants
                        WHERE tenant_id = p_tenant_id;

                        IF lower(p_tenant_id) LIKE 'org-%' THEN
                            IF v_is_demo IS NOT FALSE THEN
                                RAISE EXCEPTION 'Production organization tenant must be pre-provisioned' USING ERRCODE = '42501';
                            END IF;
                            PERFORM pg_catalog.pg_advisory_xact_lock(794103, pg_catalog.hashtext(p_tenant_id));
                            SELECT COUNT(*)
                            INTO v_inflight_count
                            FROM {sch}.verification_jobs
                            WHERE tenant_id = p_tenant_id
                              AND status IN ('QUEUED', 'PROCESSING');
                            IF v_inflight_count >= 25 THEN
                                RAISE EXCEPTION 'Tenant in-flight queue limit exceeded' USING ERRCODE = '53300';
                            END IF;
                        ELSE
                            PERFORM pg_catalog.pg_advisory_xact_lock(794104, 0);
                            PERFORM pg_catalog.pg_advisory_xact_lock(794103, pg_catalog.hashtext(p_tenant_id));
                            SELECT COUNT(*)
                            INTO v_global_demo_inflight
                            FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo = TRUE
                              AND vj.status IN ('QUEUED', 'PROCESSING');
                            IF v_global_demo_inflight >= 200 THEN
                                RAISE EXCEPTION 'Global demo queue limit exceeded' USING ERRCODE = '53300';
                            END IF;
                            IF v_is_demo IS NULL THEN
                                SELECT COUNT(*)
                                INTO v_demo_tenant_count
                                FROM {sch}.sandbox_tenants
                                WHERE is_demo = TRUE
                                  AND (expires_at IS NULL OR expires_at > pg_catalog.clock_timestamp());
                                IF v_demo_tenant_count >= 2000 THEN
                                    RAISE EXCEPTION 'Global demo tenant limit exceeded' USING ERRCODE = '53300';
                                END IF;
                                INSERT INTO {sch}.sandbox_tenants (tenant_id, is_demo, expires_at)
                                VALUES (p_tenant_id, TRUE, pg_catalog.clock_timestamp() + INTERVAL '24 hours')
                                ON CONFLICT (tenant_id) DO NOTHING;
                                SELECT is_demo
                                INTO v_is_demo
                                FROM {sch}.sandbox_tenants
                                WHERE tenant_id = p_tenant_id;
                            END IF;
                            SELECT COUNT(*)
                            INTO v_inflight_count
                            FROM {sch}.verification_jobs
                            WHERE tenant_id = p_tenant_id
                              AND status IN ('QUEUED', 'PROCESSING');
                            IF v_inflight_count >= 25 THEN
                                RAISE EXCEPTION 'Tenant in-flight queue limit exceeded' USING ERRCODE = '53300';
                            END IF;
                        END IF;

                        IF v_is_demo IS TRUE THEN
                            INSERT INTO {sch}.catalog_skus (
                                sku_id, vendor_id, name, aliases, search_text, base_unit,
                                pack_conversions, contract_unit_price_minor, tax_bps, tolerance_bps
                            ) VALUES
                                ('SKU-VALVE-204', 'VND-SHARMA', 'Industrial Brass Valve 2-inch', ARRAY['2-inch brass gate valve', 'Brass Valve 2in', 'IBV-204', 'Heavy Duty Brass Valve'], 'SKU-VALVE-204 Industrial Brass Valve 2-inch 2-inch brass gate valve Brass Valve 2in IBV-204 Heavy Duty Brass Valve', 'case', '{{"pallet": "24", "case": "1", "half_pallet": "12"}}'::jsonb, 438750, 1800, 50),
                                ('SKU-FLANGE-118', 'VND-SHARMA', 'Forged Steel Pipe Flange DN50', ARRAY['Steel Flange 50mm', 'FSF-118', 'PN16 Pipe Flange'], 'SKU-FLANGE-118 Forged Steel Pipe Flange DN50 Steel Flange 50mm FSF-118 PN16 Pipe Flange', 'case', '{{"pallet": "20", "case": "1"}}'::jsonb, 312000, 1800, 50),
                                ('SKU-GASKET-309', 'VND-SHARMA', 'PTFE Spiral Wound Gasket 2-inch', ARRAY['PTFE Gasket 2in', 'Spiral Gasket 309'], 'SKU-GASKET-309 PTFE Spiral Wound Gasket 2-inch PTFE Gasket 2in Spiral Gasket 309', 'box', '{{"case": "12", "box": "1"}}'::jsonb, 84500, 1800, 50),
                                ('SKU-BEARING-412', 'VND-APEX', 'Deep Groove Ball Bearing 6208-2RS', ARRAY['Ball Bearing 6208', '6208-2RS Sealed'], 'SKU-BEARING-412 Deep Groove Ball Bearing 6208-2RS Ball Bearing 6208 6208-2RS Sealed', 'box', '{{"case": "10", "box": "1"}}'::jsonb, 142000, 1800, 50),
                                ('SKU-HOSE-505', 'VND-APEX', 'Hydraulic Braided Hose 3/4-inch', ARRAY['Hydraulic Hose 0.75in', 'SAE 100R2 Hose'], 'SKU-HOSE-505 Hydraulic Braided Hose 3/4-inch Hydraulic Hose 0.75in SAE 100R2 Hose', 'coil', '{{"pallet": "8", "coil": "1"}}'::jsonb, 625000, 1800, 50)
                            ON CONFLICT (sku_id) DO NOTHING;

                            INSERT INTO {sch}.vendors (
                                tenant_id, vendor_id, legal_name, verified_bank_account, verified_ifsc, verified_bank_label, gstin, active
                            ) VALUES
                                (p_tenant_id, 'VND-SHARMA', 'Sharma Industrial Supplies Pvt. Ltd.', '409281734201', 'HDFC0001428', 'HDFC Bank ·•4201', '27AABCS1429B1Z5', TRUE),
                                (p_tenant_id, 'VND-APEX', 'Apex Precision Bearings LLP', '771900248810', 'SBIN0004412', 'SBI ·•8810', '29AABCA8810K1Z2', TRUE)
                            ON CONFLICT (tenant_id, vendor_id) DO NOTHING;

                            INSERT INTO {sch}.purchase_orders (tenant_id, po_id, vendor_id, currency, status)
                            VALUES
                                (p_tenant_id, 'PO-7782', 'VND-SHARMA', 'INR', 'OPEN'),
                                (p_tenant_id, 'PO-7781', 'VND-SHARMA', 'INR', 'OPEN'),
                                (p_tenant_id, 'PO-7790', 'VND-SHARMA', 'INR', 'OPEN'),
                                (p_tenant_id, 'PO-7791', 'VND-SHARMA', 'INR', 'OPEN'),
                                (p_tenant_id, 'PO-7792', 'VND-APEX', 'INR', 'OPEN')
                            ON CONFLICT (tenant_id, po_id) DO NOTHING;

                            INSERT INTO {sch}.po_lines (
                                tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor, tax_bps, tolerance_bps
                            ) VALUES
                                (p_tenant_id, 'PO-7782', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                                (p_tenant_id, 'PO-7781', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                                (p_tenant_id, 'PO-7790', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                                (p_tenant_id, 'PO-7791', 1, 'SKU-FLANGE-118', 40, 312000, 1800, 50),
                                (p_tenant_id, 'PO-7792', 1, 'SKU-BEARING-412', 30, 142000, 1800, 50)
                            ON CONFLICT (tenant_id, po_id, line_no) DO NOTHING;

                            INSERT INTO {sch}.goods_receipts (tenant_id, grn_id, po_id, dock_officer)
                            VALUES
                                (p_tenant_id, 'GRN-4095', 'PO-7782', 'R. Deshmukh (Receiving Bay 2)'),
                                (p_tenant_id, 'GRN-4092', 'PO-7781', 'R. Deshmukh (Receiving Bay 2)'),
                                (p_tenant_id, 'GRN-4099', 'PO-7790', 'K. Nair (Receiving Bay 1)'),
                                (p_tenant_id, 'GRN-4100', 'PO-7791', 'A. Verma'),
                                (p_tenant_id, 'GRN-4101', 'PO-7792', 'M. Iyer')
                            ON CONFLICT (tenant_id, grn_id) DO NOTHING;

                            INSERT INTO {sch}.grn_lines (tenant_id, grn_id, po_id, line_no, sku_id, received_base_units)
                            VALUES
                                (p_tenant_id, 'GRN-4095', 'PO-7782', 1, 'SKU-VALVE-204', 48),
                                (p_tenant_id, 'GRN-4092', 'PO-7781', 1, 'SKU-VALVE-204', 44),
                                (p_tenant_id, 'GRN-4099', 'PO-7790', 1, 'SKU-VALVE-204', 48),
                                (p_tenant_id, 'GRN-4100', 'PO-7791', 1, 'SKU-FLANGE-118', 40),
                                (p_tenant_id, 'GRN-4101', 'PO-7792', 1, 'SKU-BEARING-412', 30)
                            ON CONFLICT (tenant_id, grn_id, line_no) DO NOTHING;
                        END IF;

                        INSERT INTO {sch}.verification_jobs (
                            job_id, tenant_id, payload_sha256, mode, status,
                            preset, simulate_upstream_timeout, allow_cache, raw_text,
                            trace_id, commit_sha, policy_version, fencing_token,
                            extraction_json, verdict_json
                        ) VALUES (
                            p_job_id, p_tenant_id, v_computed_sha256, p_mode, 'QUEUED',
                            p_preset, COALESCE(p_simulate_upstream_timeout, FALSE), COALESCE(p_allow_cache, TRUE), p_raw_text,
                            COALESCE(p_trace_id, ''), COALESCE(p_commit_sha, ''), COALESCE(p_policy_version, ''), 0,
                            NULL, NULL
                        );

                        v_end_time_ns := GREATEST(
                            COALESCE(p_end_time_ns, 0),
                            (EXTRACT(EPOCH FROM pg_catalog.clock_timestamp()) * 1000000000.0)::bigint
                        );
                        v_duration_ms := round(
                            GREATEST(
                                COALESCE(p_duration_ms, 0.0),
                                ((v_end_time_ns - COALESCE(p_start_time_ns, v_end_time_ns))::double precision / 1000000.0)
                            )::numeric,
                            3
                        )::double precision;

                        INSERT INTO {sch}.ops_trace_spans (
                            span_id, trace_id, job_id, tenant_id, stage_name, status,
                            duration_ms, start_time_ns, end_time_ns, attributes, otlp_delivery_status
                        ) VALUES (
                            p_span_id, COALESCE(p_trace_id, ''), p_job_id, p_tenant_id, 'request_validation_and_enqueue', 'ok',
                            v_duration_ms, p_start_time_ns, v_end_time_ns,
                            jsonb_build_object('preset', p_preset, 'mode', p_mode, 'payload_sha256', left(v_computed_sha256, 12)),
                            'recorded_local'
                        );
                    END;
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.get_sandbox_job_bundle(
                        p_tenant_id TEXT,
                        p_job_id UUID
                    ) RETURNS JSONB
                    LANGUAGE sql
                    STABLE
                    SECURITY DEFINER
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    WITH j AS (
                        SELECT *
                        FROM {sch}.verification_jobs
                        WHERE job_id = p_job_id
                    ),
                    st AS (
                        SELECT COALESCE(
                            pg_catalog.bool_or(NOT s.is_demo OR s.expires_at IS NULL OR s.expires_at > NOW()),
                            FALSE
                        ) AS active
                        FROM {sch}.sandbox_tenants s
                        JOIN j ON j.tenant_id = s.tenant_id
                    ),
                    spans_agg AS (
                        SELECT COALESCE(pg_catalog.jsonb_agg(sp ORDER BY sp.created_at ASC), '[]'::jsonb) AS spans
                        FROM (
                            SELECT span_id, trace_id, stage_name, status, duration_ms, start_time_ns, end_time_ns,
                                   attributes, otlp_delivery_status, created_at
                            FROM {sch}.ops_trace_spans
                            WHERE job_id = p_job_id
                            ORDER BY created_at ASC
                        ) sp
                    ),
                    auth_row AS (
                        SELECT pg_catalog.to_jsonb(a) AS auth
                        FROM {sch}.payment_authorizations a
                        WHERE a.job_id = p_job_id
                        LIMIT 1
                    )
                    SELECT COALESCE(
                        (
                            SELECT CASE
                                WHEN NOT (SELECT active FROM st) THEN pg_catalog.jsonb_build_object('access', 'not_found')
                                WHEN p_tenant_id IS NULL OR j.tenant_id <> p_tenant_id THEN pg_catalog.jsonb_build_object('access', 'forbidden')
                                ELSE pg_catalog.jsonb_build_object(
                                    'access', 'ok',
                                    'job', pg_catalog.to_jsonb(j),
                                    'spans', (SELECT spans FROM spans_agg),
                                    'authorization', (SELECT auth FROM auth_row)
                                )
                            END
                            FROM j
                            LIMIT 1
                        ),
                        pg_catalog.jsonb_build_object('access', 'not_found')
                    );
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.get_sandbox_job_status(
                        p_tenant_id TEXT,
                        p_job_id UUID
                    ) RETURNS JSONB
                    LANGUAGE sql
                    STABLE
                    SECURITY DEFINER
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    WITH j AS (
                        SELECT job_id, tenant_id, status, fencing_token, attempt_count, provider_attempts, updated_at
                        FROM {sch}.verification_jobs
                        WHERE job_id = p_job_id
                    ),
                    st AS (
                        SELECT COALESCE(
                            pg_catalog.bool_or(NOT s.is_demo OR s.expires_at IS NULL OR s.expires_at > NOW()),
                            FALSE
                        ) AS active
                        FROM {sch}.sandbox_tenants s
                        JOIN j ON j.tenant_id = s.tenant_id
                    ),
                    spans_cnt AS (
                        SELECT COUNT(*)::bigint AS cnt
                        FROM {sch}.ops_trace_spans
                        WHERE job_id = p_job_id
                    )
                    SELECT COALESCE(
                        (
                            SELECT CASE
                                WHEN NOT (SELECT active FROM st) THEN pg_catalog.jsonb_build_object('access', 'not_found')
                                WHEN p_tenant_id IS NULL OR j.tenant_id <> p_tenant_id THEN pg_catalog.jsonb_build_object('access', 'forbidden')
                                ELSE pg_catalog.jsonb_build_object(
                                    'access', 'ok',
                                    'job_id', j.job_id,
                                    'status', j.status,
                                    'fencing_token', j.fencing_token,
                                    'attempt_count', j.attempt_count,
                                    'provider_attempts', j.provider_attempts,
                                    'spans_count', (SELECT cnt FROM spans_cnt),
                                    'updated_at', j.updated_at
                                )
                            END
                            FROM j
                            LIMIT 1
                        ),
                        pg_catalog.jsonb_build_object('access', 'not_found')
                    );
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.get_api_health_and_metrics()
                    RETURNS JSONB
                    LANGUAGE sql
                    STABLE
                    SECURITY DEFINER
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    SELECT jsonb_build_object(
                        'stalled_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                              AND vj.status = 'QUEUED' AND vj.preset NOT IN ('crash_recovery_test', 'holdout_security_eval')
                              AND vj.created_at < NOW() - INTERVAL '30 seconds'
                        ),
                        'expired_processing_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                              AND vj.status = 'PROCESSING' AND vj.preset NOT IN ('crash_recovery_test', 'holdout_security_eval')
                              AND (vj.lease_until IS NULL OR vj.lease_until < pg_catalog.clock_timestamp() - INTERVAL '30 seconds')
                        ),
                        'production_queue_unhealthy', (
                            SELECT EXISTS (
                                SELECT 1 FROM {sch}.verification_jobs vj
                                JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                                WHERE st.is_demo IS FALSE
                                  AND vj.preset NOT IN ('crash_recovery_test', 'holdout_security_eval')
                                  AND (
                                      (vj.status = 'QUEUED' AND vj.created_at < NOW() - INTERVAL '30 seconds')
                                      OR (vj.status = 'PROCESSING' AND (vj.lease_until IS NULL OR vj.lease_until < pg_catalog.clock_timestamp() - INTERVAL '30 seconds'))
                                  )
                            )
                        ),
                        'active_workers', (
                            SELECT COUNT(*) FROM {sch}.worker_heartbeats
                            WHERE last_seen_at > NOW() - INTERVAL '20 seconds'
                        ),
                        'total_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                        ),
                        'authorized_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                              AND vj.status = 'AUTHORIZED'
                              AND EXISTS (SELECT 1 FROM {sch}.payment_authorizations pa WHERE pa.job_id = vj.job_id)
                        ),
                        'blocked_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE AND vj.status = 'BLOCKED'
                        ),
                        'degraded_jobs', (
                            SELECT COUNT(*) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE AND vj.status = 'HELD_UPSTREAM_DEGRADED'
                        ),
                        'total_prompt_tokens', (
                            SELECT COALESCE(SUM(vj.prompt_tokens), 0) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                        ),
                        'total_completion_tokens', (
                            SELECT COALESCE(SUM(vj.completion_tokens), 0) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                        ),
                        'total_billed_usd', (
                            SELECT COALESCE(SUM(vj.billed_usd), 0) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                        ),
                        'total_tariff_usd', (
                            SELECT COALESCE(SUM(vj.estimated_tariff_usd), 0) FROM {sch}.verification_jobs vj
                            JOIN {sch}.sandbox_tenants st ON st.tenant_id = vj.tenant_id
                            WHERE st.is_demo IS TRUE
                        )
                    );
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.prevent_payment_auth_mutation()
                    RETURNS TRIGGER
                    LANGUAGE plpgsql
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    DECLARE
                        v_is_demo BOOLEAN;
                    BEGIN
                        IF TG_OP = 'UPDATE' THEN
                            RAISE EXCEPTION 'Payment authorizations are immutable' USING ERRCODE = '55000';
                        END IF;
                        SELECT is_demo INTO v_is_demo
                        FROM {sch}.sandbox_tenants
                        WHERE tenant_id = OLD.tenant_id;
                        IF v_is_demo IS FALSE THEN
                            RAISE EXCEPTION 'Production payment authorizations cannot be deleted' USING ERRCODE = '55000';
                        END IF;
                        RETURN OLD;
                    END;
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.prevent_production_tenant_delete()
                    RETURNS TRIGGER
                    LANGUAGE plpgsql
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    BEGIN
                        IF TG_OP = 'UPDATE' THEN
                            IF OLD.is_demo IS FALSE AND (NEW.is_demo IS DISTINCT FROM FALSE OR NEW.expires_at IS NOT NULL) THEN
                                RAISE EXCEPTION 'Production tenant classification cannot be weakened' USING ERRCODE = '55000';
                            END IF;
                            RETURN NEW;
                        END IF;
                        IF OLD.is_demo IS FALSE AND EXISTS (
                            SELECT 1 FROM {sch}.payment_authorizations WHERE tenant_id = OLD.tenant_id
                        ) THEN
                            RAISE EXCEPTION 'Production tenant with committed payment authorizations cannot be deleted' USING ERRCODE = '55000';
                        END IF;
                        RETURN OLD;
                    END;
                    $fn$;

                    DROP TRIGGER IF EXISTS trg_prevent_payment_auth_mutation ON {sch}.payment_authorizations;
                    CREATE TRIGGER trg_prevent_payment_auth_mutation
                        BEFORE UPDATE OR DELETE ON {sch}.payment_authorizations
                        FOR EACH ROW EXECUTE FUNCTION {sch}.prevent_payment_auth_mutation();

                    DROP TRIGGER IF EXISTS trg_prevent_production_tenant_delete ON {sch}.sandbox_tenants;
                    CREATE TRIGGER trg_prevent_production_tenant_delete
                        BEFORE UPDATE OR DELETE ON {sch}.sandbox_tenants
                        FOR EACH ROW EXECUTE FUNCTION {sch}.prevent_production_tenant_delete();

                    CREATE OR REPLACE FUNCTION {sch}.enforce_sku_tenant_ownership()
                    RETURNS TRIGGER
                    LANGUAGE plpgsql
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    DECLARE
                        v_is_demo BOOLEAN;
                        v_sku_vendor TEXT;
                        v_po_vendor TEXT;
                    BEGIN
                        SELECT is_demo INTO v_is_demo
                        FROM {sch}.sandbox_tenants
                        WHERE tenant_id = NEW.tenant_id;

                        IF v_is_demo IS FALSE THEN
                            PERFORM pg_advisory_xact_lock(hashtext('payproof_ref_vendor:' || NEW.tenant_id));
                        END IF;

                        SELECT vendor_id INTO v_sku_vendor
                        FROM {sch}.tenant_catalog_skus
                        WHERE tenant_id = NEW.tenant_id AND sku_id = NEW.sku_id;
                        IF FOUND THEN
                            IF v_is_demo IS FALSE AND TG_TABLE_NAME IN ('po_lines', 'grn_lines') THEN
                                SELECT vendor_id INTO v_po_vendor
                                FROM {sch}.purchase_orders
                                WHERE tenant_id = NEW.tenant_id AND po_id = NEW.po_id;
                                IF v_po_vendor IS NOT NULL AND v_po_vendor <> v_sku_vendor THEN
                                    RAISE EXCEPTION 'SKU % vendor % does not match PO % vendor %',
                                        NEW.sku_id, v_sku_vendor, NEW.po_id, v_po_vendor
                                        USING ERRCODE = '23503';
                                END IF;
                            END IF;
                            RETURN NEW;
                        END IF;

                        IF v_is_demo IS TRUE AND EXISTS (
                            SELECT 1 FROM {sch}.catalog_skus
                            WHERE sku_id = NEW.sku_id
                        ) THEN
                            RETURN NEW;
                        END IF;

                        RAISE EXCEPTION 'SKU % is not enrolled for tenant %', NEW.sku_id, NEW.tenant_id
                            USING ERRCODE = '23503';
                    END;
                    $fn$;

                    CREATE OR REPLACE FUNCTION {sch}.enforce_reference_vendor_consistency()
                    RETURNS TRIGGER
                    LANGUAGE plpgsql
                    SET search_path = pg_catalog, {sch}, pg_temp
                    AS $fn$
                    DECLARE
                        v_is_demo BOOLEAN;
                    BEGIN
                        SELECT is_demo INTO v_is_demo
                        FROM {sch}.sandbox_tenants
                        WHERE tenant_id = NEW.tenant_id;
                        IF v_is_demo IS NOT FALSE THEN
                            RETURN NEW;
                        END IF;

                        PERFORM pg_advisory_xact_lock(hashtext('payproof_ref_vendor:' || NEW.tenant_id));

                        IF TG_TABLE_NAME = 'purchase_orders' THEN
                            IF EXISTS (
                                SELECT 1
                                FROM {sch}.po_lines pl
                                JOIN {sch}.tenant_catalog_skus tcs
                                  ON tcs.tenant_id = pl.tenant_id AND tcs.sku_id = pl.sku_id
                                WHERE pl.tenant_id = NEW.tenant_id
                                  AND pl.po_id = NEW.po_id
                                  AND tcs.vendor_id <> NEW.vendor_id
                            ) OR EXISTS (
                                SELECT 1
                                FROM {sch}.grn_lines gl
                                JOIN {sch}.tenant_catalog_skus tcs
                                  ON tcs.tenant_id = gl.tenant_id AND tcs.sku_id = gl.sku_id
                                WHERE gl.tenant_id = NEW.tenant_id
                                  AND gl.po_id = NEW.po_id
                                  AND tcs.vendor_id <> NEW.vendor_id
                            ) THEN
                                RAISE EXCEPTION 'PO % vendor % conflicts with enrolled line SKU vendor',
                                    NEW.po_id, NEW.vendor_id
                                    USING ERRCODE = '23503';
                            END IF;
                        ELSIF TG_TABLE_NAME = 'tenant_catalog_skus' THEN
                            IF EXISTS (
                                SELECT 1
                                FROM {sch}.po_lines pl
                                JOIN {sch}.purchase_orders po
                                  ON po.tenant_id = pl.tenant_id AND po.po_id = pl.po_id
                                WHERE pl.tenant_id = NEW.tenant_id
                                  AND pl.sku_id = NEW.sku_id
                                  AND po.vendor_id <> NEW.vendor_id
                            ) OR EXISTS (
                                SELECT 1
                                FROM {sch}.grn_lines gl
                                JOIN {sch}.purchase_orders po
                                  ON po.tenant_id = gl.tenant_id AND po.po_id = gl.po_id
                                WHERE gl.tenant_id = NEW.tenant_id
                                  AND gl.sku_id = NEW.sku_id
                                  AND po.vendor_id <> NEW.vendor_id
                            ) THEN
                                RAISE EXCEPTION 'SKU % vendor % conflicts with enrolled PO vendor',
                                    NEW.sku_id, NEW.vendor_id
                                    USING ERRCODE = '23503';
                            END IF;
                        END IF;
                        RETURN NEW;
                    END;
                    $fn$;

                    DROP TRIGGER IF EXISTS trg_enforce_po_lines_sku_ownership ON {sch}.po_lines;
                    CREATE TRIGGER trg_enforce_po_lines_sku_ownership
                        BEFORE INSERT OR UPDATE OF tenant_id, po_id, sku_id ON {sch}.po_lines
                        FOR EACH ROW EXECUTE FUNCTION {sch}.enforce_sku_tenant_ownership();

                    DROP TRIGGER IF EXISTS trg_enforce_grn_lines_sku_ownership ON {sch}.grn_lines;
                    CREATE TRIGGER trg_enforce_grn_lines_sku_ownership
                        BEFORE INSERT OR UPDATE OF tenant_id, po_id, sku_id ON {sch}.grn_lines
                        FOR EACH ROW EXECUTE FUNCTION {sch}.enforce_sku_tenant_ownership();

                    DROP TRIGGER IF EXISTS trg_enforce_po_vendor_consistency ON {sch}.purchase_orders;
                    CREATE TRIGGER trg_enforce_po_vendor_consistency
                        BEFORE UPDATE OF vendor_id ON {sch}.purchase_orders
                        FOR EACH ROW EXECUTE FUNCTION {sch}.enforce_reference_vendor_consistency();

                    DROP TRIGGER IF EXISTS trg_enforce_tcs_vendor_consistency ON {sch}.tenant_catalog_skus;
                    CREATE TRIGGER trg_enforce_tcs_vendor_consistency
                        BEFORE UPDATE OF vendor_id ON {sch}.tenant_catalog_skus
                        FOR EACH ROW EXECUTE FUNCTION {sch}.enforce_reference_vendor_consistency();
                    """).format(sch=sch_id)
            )
            cur.execute(
                sql.SQL("""
                DO $$
                BEGIN
                    REVOKE ALL ON ALL TABLES IN SCHEMA {sch} FROM payproof_api;
                    REVOKE ALL ON ALL SEQUENCES IN SCHEMA {sch} FROM payproof_api;
                    REVOKE CREATE ON SCHEMA {sch} FROM payproof_api;
                    REVOKE CREATE ON SCHEMA public FROM payproof_api;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {sch} FROM payproof_api;
                    REVOKE EXECUTE ON FUNCTION {sch}.enqueue_sandbox_verification(
                        TEXT, UUID, TEXT, TEXT, TEXT, BOOLEAN, BOOLEAN, TEXT, TEXT, TEXT, TEXT, UUID, DOUBLE PRECISION, BIGINT, BIGINT
                    ) FROM PUBLIC;
                    REVOKE EXECUTE ON FUNCTION {sch}.get_sandbox_job_bundle(TEXT, UUID) FROM PUBLIC;
                    REVOKE EXECUTE ON FUNCTION {sch}.get_sandbox_job_status(TEXT, UUID) FROM PUBLIC;
                    REVOKE EXECUTE ON FUNCTION {sch}.get_api_health_and_metrics() FROM PUBLIC;
                    GRANT USAGE ON SCHEMA {sch} TO payproof_api;
                    GRANT EXECUTE ON FUNCTION {sch}.enqueue_sandbox_verification(
                        TEXT, UUID, TEXT, TEXT, TEXT, BOOLEAN, BOOLEAN, TEXT, TEXT, TEXT, TEXT, UUID, DOUBLE PRECISION, BIGINT, BIGINT
                    ) TO payproof_api;
                    GRANT EXECUTE ON FUNCTION {sch}.get_sandbox_job_bundle(TEXT, UUID) TO payproof_api;
                    GRANT EXECUTE ON FUNCTION {sch}.get_sandbox_job_status(TEXT, UUID) TO payproof_api;
                    GRANT EXECUTE ON FUNCTION {sch}.get_api_health_and_metrics() TO payproof_api;

                    REVOKE ALL ON ALL TABLES IN SCHEMA {sch} FROM payproof_worker;
                    REVOKE ALL ON ALL SEQUENCES IN SCHEMA {sch} FROM payproof_worker;
                    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {sch} FROM payproof_worker;
                    REVOKE CREATE ON SCHEMA {sch} FROM payproof_worker;
                    REVOKE CREATE ON SCHEMA public FROM payproof_worker;
                    GRANT USAGE ON SCHEMA {sch} TO payproof_worker;
                    GRANT SELECT ON {sch}.catalog_skus, {sch}.tenant_catalog_skus TO payproof_worker;
                    GRANT SELECT, INSERT, UPDATE, DELETE ON {sch}.sandbox_tenants TO payproof_worker;
                    GRANT SELECT, INSERT ON {sch}.vendors, {sch}.purchase_orders, {sch}.goods_receipts, {sch}.grn_lines TO payproof_worker;
                    GRANT SELECT, INSERT ON {sch}.po_lines TO payproof_worker;
                    GRANT UPDATE (paid_base_units) ON {sch}.po_lines TO payproof_worker;
                    GRANT SELECT, INSERT, UPDATE ON {sch}.verification_jobs, {sch}.ops_trace_spans, {sch}.worker_heartbeats TO payproof_worker;
                    GRANT SELECT, INSERT ON {sch}.payment_authorizations, {sch}.provider_usage_ledger, {sch}.provider_token_usage_events TO payproof_worker;
                    GRANT USAGE, SELECT ON SEQUENCE {sch}.provider_usage_ledger_usage_id_seq TO payproof_worker;
                    GRANT USAGE, SELECT ON SEQUENCE {sch}.provider_token_usage_events_event_id_seq TO payproof_worker;
                END $$;
                """).format(sch=sch_id)
            )
            _assert_runtime_privileges(cur, schema_name)
            _validate_unvalidated_constraints(cur, schema_name, strict=False)
            conn.commit()
            try:
                cur.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_catalog_skus_name_trgm ON catalog_skus USING gin (name gin_trgm_ops)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_catalog_skus_search_trgm ON catalog_skus USING gin (search_text gin_trgm_ops)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_tenant_catalog_skus_name_trgm ON tenant_catalog_skus USING gin (name gin_trgm_ops)")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_tenant_catalog_skus_search_trgm ON tenant_catalog_skus USING gin (search_text gin_trgm_ops)")
                conn.commit()
                _pg_trgm_available = True
            except Exception:
                conn.rollback()
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok")
                row = cur.fetchone()
                _pg_trgm_available = bool(row and row["ok"])
    return bool(_pg_trgm_available)


def _validate_unvalidated_constraints(cur, schema_name: str, *, strict: bool) -> list[str]:
    """Validate NOT VALID constraints in schema; in non-strict mode log dirty legacy constraints for remediation."""
    cur.execute(
        """
        SELECT c.conname, cls.relname AS table_name
        FROM pg_constraint c
        JOIN pg_class cls ON cls.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = c.connamespace
        WHERE n.nspname = %s
          AND NOT c.convalidated
        ORDER BY cls.relname, c.conname
        """,
        (schema_name,),
    )
    rows = cur.fetchall()
    remaining: list[str] = []
    sch_id = sql.Identifier(schema_name)
    for idx, row in enumerate(rows):
        conname = str(row["conname"])
        table_name = str(row["table_name"])
        stmt = sql.SQL("ALTER TABLE {sch}.{tbl} VALIDATE CONSTRAINT {con}").format(
            sch=sch_id,
            tbl=sql.Identifier(table_name),
            con=sql.Identifier(conname),
        )
        if strict:
            cur.execute(stmt)
            continue
        sp_name = sql.Identifier(f"val_con_{idx}")
        cur.execute(sql.SQL("SAVEPOINT {sp}").format(sp=sp_name))
        try:
            cur.execute(stmt)
            cur.execute(sql.SQL("RELEASE SAVEPOINT {sp}").format(sp=sp_name))
        except (CheckViolation, ForeignKeyViolation) as exc:
            cur.execute(sql.SQL("ROLLBACK TO SAVEPOINT {sp}").format(sp=sp_name))
            cur.execute(sql.SQL("RELEASE SAVEPOINT {sp}").format(sp=sp_name))
            logger.warning(
                "Constraint %s.%s.%s remains NOT VALID due to legacy data; remediate rows and run python -m payproof.ledger.migrate --validate-constraints (%s)",
                schema_name, table_name, conname, type(exc).__name__,
            )
            remaining.append(f"{table_name}.{conname}")
    return remaining


def validate_migrated_constraints(*, strict: bool = True) -> list[str]:
    """Validate any unvalidated constraints in the current schema."""
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_schema() AS sch")
            schema_name = str(cur.fetchone()["sch"])
            remaining = _validate_unvalidated_constraints(cur, schema_name, strict=strict)
            conn.commit()
            return remaining


def list_unvalidated_constraints() -> list[str]:
    """Return any constraints currently marked NOT VALID in the active schema."""
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_schema() AS sch")
            schema_name = str(cur.fetchone()["sch"])
            cur.execute(
                """
                SELECT c.conname, cls.relname AS table_name
                FROM pg_constraint c
                JOIN pg_class cls ON cls.oid = c.conrelid
                JOIN pg_namespace n ON n.oid = c.connamespace
                WHERE n.nspname = %s
                  AND NOT c.convalidated
                ORDER BY cls.relname, c.conname
                """,
                (schema_name,),
            )
            return [f"{row['table_name']}.{row['conname']}" for row in cur.fetchall()]


def _assert_runtime_privileges(cur, schema_name: str) -> None:
    """Assert mandatory least-privilege role flags, memberships, schema, full-table, column, and RPC privileges."""
    cur.execute(
        """
        SELECT rolname, rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication
        FROM pg_roles
        WHERE rolname IN ('payproof_api', 'payproof_worker')
        ORDER BY rolname
        """
    )
    roles = {r["rolname"]: r for r in cur.fetchall()}
    for name in ("payproof_api", "payproof_worker"):
        role = roles.get(name)
        if (
            not role
            or not role["rolcanlogin"]
            or role["rolsuper"]
            or role["rolcreaterole"]
            or role["rolcreatedb"]
            or role["rolbypassrls"]
            or role["rolreplication"]
        ):
            raise RuntimeError(f"Mandatory runtime role {name} failed least-privilege verification")

    cur.execute(
        """
        SELECT r.rolname AS member, g.rolname AS granted
        FROM pg_auth_members m
        JOIN pg_roles r ON r.oid = m.member
        JOIN pg_roles g ON g.oid = m.roleid
        WHERE r.rolname IN ('payproof_api', 'payproof_worker')
        """
    )
    memberships = cur.fetchall()
    if memberships:
        raise RuntimeError(f"Unexpected role memberships detected for runtime roles: {memberships}")

    for role_name in ("payproof_api", "payproof_worker"):
        cur.execute("SELECT has_schema_privilege(%s, %s, 'USAGE') AS ok", (role_name, schema_name))
        if not cur.fetchone()["ok"]:
            raise RuntimeError(f"{role_name} missing USAGE on schema {schema_name}")
        cur.execute("SELECT has_schema_privilege(%s, %s, 'USAGE WITH GRANT OPTION') AS ok", (role_name, schema_name))
        if cur.fetchone()["ok"]:
            raise RuntimeError(f"{role_name} unexpectedly holds USAGE WITH GRANT OPTION on schema {schema_name}")
        for protected_sch in (schema_name, "public"):
            cur.execute("SELECT has_schema_privilege(%s, %s, 'CREATE') AS ok", (role_name, protected_sch))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"{role_name} unexpectedly holds CREATE on schema {protected_sch}")

    cur.execute(
        """
        SELECT c.relname AS tablename, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.objid = c.oid AND d.deptype = 'e'
          )
        ORDER BY c.relname
        """,
        (schema_name,),
    )
    all_tables = [str(r["tablename"]) for r in cur.fetchall()]
    if not all_tables:
        raise RuntimeError(f"No relations found in schema {schema_name} during privilege verification")

    expected_worker_privs: dict[str, set[str]] = {
        "catalog_skus": {"SELECT"},
        "tenant_catalog_skus": {"SELECT"},
        "sandbox_tenants": {"SELECT", "INSERT", "UPDATE", "DELETE"},
        "vendors": {"SELECT", "INSERT"},
        "purchase_orders": {"SELECT", "INSERT"},
        "goods_receipts": {"SELECT", "INSERT"},
        "grn_lines": {"SELECT", "INSERT"},
        "po_lines": {"SELECT", "INSERT"},
        "verification_jobs": {"SELECT", "INSERT", "UPDATE"},
        "ops_trace_spans": {"SELECT", "INSERT", "UPDATE"},
        "worker_heartbeats": {"SELECT", "INSERT", "UPDATE"},
        "payment_authorizations": {"SELECT", "INSERT"},
        "provider_usage_ledger": {"SELECT", "INSERT"},
        "provider_token_usage_events": {"SELECT", "INSERT"},
    }
    all_privs = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
    for tbl in all_tables:
        qname = f"{schema_name}.{tbl}"
        for priv in all_privs:
            cur.execute("SELECT has_table_privilege('payproof_api', %s, %s) AS ok", (qname, priv))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_api unexpectedly holds {priv} on {qname}")
            cur.execute("SELECT has_table_privilege('payproof_api', %s, %s) AS ok", (qname, f"{priv} WITH GRANT OPTION"))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_api unexpectedly holds {priv} WITH GRANT OPTION on {qname}")
        allowed = expected_worker_privs.get(tbl, set())
        for priv in all_privs:
            cur.execute("SELECT has_table_privilege('payproof_worker', %s, %s) AS ok", (qname, priv))
            has_priv = bool(cur.fetchone()["ok"])
            if has_priv is not (priv in allowed):
                raise RuntimeError(f"payproof_worker privilege mismatch for {priv} on {qname}: {has_priv}")
            cur.execute("SELECT has_table_privilege('payproof_worker', %s, %s) AS ok", (qname, f"{priv} WITH GRANT OPTION"))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_worker unexpectedly holds {priv} WITH GRANT OPTION on {qname}")

    expected_worker_update_cols: dict[str, set[str] | None] = {
        "sandbox_tenants": None,
        "verification_jobs": None,
        "ops_trace_spans": None,
        "worker_heartbeats": None,
        "po_lines": {"paid_base_units"},
    }
    cur.execute(
        """
        SELECT c.relname AS table_name, a.attname AS column_name
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s
          AND c.relname = ANY(%s)
          AND a.attnum > 0
          AND NOT a.attisdropped
        ORDER BY c.relname, a.attnum
        """,
        (schema_name, all_tables),
    )
    cols_by_table: dict[str, list[str]] = {}
    for row in cur.fetchall():
        cols_by_table.setdefault(str(row["table_name"]), []).append(str(row["column_name"]))
    for tbl in all_tables:
        tbl_cols = cols_by_table.get(tbl, [])
        if not tbl_cols:
            raise RuntimeError(f"Columns missing for table {tbl} during privilege check")
        qname = f"{schema_name}.{tbl}"
        worker_privs = expected_worker_privs.get(tbl, set())
        allowed_upd_cols = expected_worker_update_cols.get(tbl, set())
        for col_name in tbl_cols:
            for col_priv in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                cur.execute(
                    "SELECT has_column_privilege('payproof_api', %s, %s, %s) AS ok",
                    (qname, col_name, col_priv),
                )
                if cur.fetchone()["ok"]:
                    raise RuntimeError(f"payproof_api unexpectedly holds {col_priv} on {qname}.{col_name}")
                cur.execute(
                    "SELECT has_column_privilege('payproof_api', %s, %s, %s) AS ok",
                    (qname, col_name, f"{col_priv} WITH GRANT OPTION"),
                )
                if cur.fetchone()["ok"]:
                    raise RuntimeError(f"payproof_api unexpectedly holds {col_priv} WITH GRANT OPTION on {qname}.{col_name}")

                cur.execute(
                    "SELECT has_column_privilege('payproof_worker', %s, %s, %s) AS ok",
                    (qname, col_name, col_priv),
                )
                has_col_priv = bool(cur.fetchone()["ok"])
                if col_priv in ("SELECT", "INSERT"):
                    expected_col_priv = col_priv in worker_privs
                elif col_priv == "UPDATE":
                    expected_col_priv = (
                        True if allowed_upd_cols is None else col_name in allowed_upd_cols
                    )
                else:
                    expected_col_priv = False
                if has_col_priv is not expected_col_priv:
                    raise RuntimeError(
                        f"payproof_worker {tbl}.{col_name} {col_priv} privilege mismatch: {has_col_priv}"
                    )
                cur.execute(
                    "SELECT has_column_privilege('payproof_worker', %s, %s, %s) AS ok",
                    (qname, col_name, f"{col_priv} WITH GRANT OPTION"),
                )
                if cur.fetchone()["ok"]:
                    raise RuntimeError(
                        f"payproof_worker unexpectedly holds {col_priv} WITH GRANT OPTION on {qname}.{col_name}"
                    )

    expected_worker_sequences: dict[str, set[str]] = {
        "provider_usage_ledger_usage_id_seq": {"USAGE", "SELECT"},
        "provider_token_usage_events_event_id_seq": {"USAGE", "SELECT"},
    }
    cur.execute(
        """
        SELECT c.relname AS seqname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = %s
          AND c.relkind = 'S'
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.objid = c.oid AND d.deptype = 'e'
          )
        ORDER BY c.relname
        """,
        (schema_name,),
    )
    all_sequences = [str(r["seqname"]) for r in cur.fetchall()]
    missing_seqs = set(expected_worker_sequences) - set(all_sequences)
    if missing_seqs:
        raise RuntimeError(f"Missing expected sequences in schema {schema_name}: {missing_seqs}")
    for seq_name in all_sequences:
        sqname = f"{schema_name}.{seq_name}"
        allowed_seq_privs = expected_worker_sequences.get(seq_name, set())
        for seq_priv in ("USAGE", "SELECT", "UPDATE"):
            cur.execute("SELECT has_sequence_privilege('payproof_api', %s, %s) AS ok", (sqname, seq_priv))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_api unexpectedly holds {seq_priv} on sequence {sqname}")
            cur.execute("SELECT has_sequence_privilege('payproof_api', %s, %s) AS ok", (sqname, f"{seq_priv} WITH GRANT OPTION"))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_api unexpectedly holds {seq_priv} WITH GRANT OPTION on sequence {sqname}")
            cur.execute("SELECT has_sequence_privilege('payproof_worker', %s, %s) AS ok", (sqname, seq_priv))
            has_seq_priv = bool(cur.fetchone()["ok"])
            if has_seq_priv is not (seq_priv in allowed_seq_privs):
                raise RuntimeError(f"payproof_worker sequence privilege mismatch for {seq_priv} on {sqname}: {has_seq_priv}")
            cur.execute("SELECT has_sequence_privilege('payproof_worker', %s, %s) AS ok", (sqname, f"{seq_priv} WITH GRANT OPTION"))
            if cur.fetchone()["ok"]:
                raise RuntimeError(f"payproof_worker unexpectedly holds {seq_priv} WITH GRANT OPTION on sequence {sqname}")

    expected_api_sigs = {
        "enqueue_sandbox_verification(text, uuid, text, text, text, boolean, boolean, text, text, text, text, uuid, double precision, bigint, bigint)",
        "get_sandbox_job_bundle(text, uuid)",
        "get_sandbox_job_status(text, uuid)",
        "get_api_health_and_metrics()",
    }
    cur.execute(
        """
        SELECT
            p.oid::regprocedure::text AS sig,
            p.proname || '(' || oidvectortypes(p.proargtypes) || ')' AS canon_sig
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = %s
          AND p.prorettype <> 'trigger'::regtype
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.objid = p.oid AND d.deptype = 'e'
          )
        ORDER BY p.proname, canon_sig
        """,
        (schema_name,),
    )
    funcs = cur.fetchall()
    seen_sigs: set[str] = set()
    for fn in funcs:
        sig = str(fn["sig"])
        canon_sig = str(fn["canon_sig"])
        cur.execute("SELECT has_function_privilege('payproof_api', %s, 'EXECUTE') AS ok", (sig,))
        has_exec = bool(cur.fetchone()["ok"])
        expected_exec = canon_sig in expected_api_sigs
        if has_exec is not expected_exec:
            raise RuntimeError(f"payproof_api EXECUTE privilege mismatch on {sig} ({canon_sig}): {has_exec}")
        cur.execute("SELECT has_function_privilege('payproof_api', %s, 'EXECUTE WITH GRANT OPTION') AS ok", (sig,))
        if cur.fetchone()["ok"]:
            raise RuntimeError(f"payproof_api unexpectedly holds EXECUTE WITH GRANT OPTION on {sig} ({canon_sig})")
        cur.execute("SELECT has_function_privilege('payproof_worker', %s, 'EXECUTE') AS ok", (sig,))
        if cur.fetchone()["ok"]:
            raise RuntimeError(f"payproof_worker unexpectedly holds EXECUTE on {sig} ({canon_sig})")
        cur.execute("SELECT has_function_privilege('payproof_worker', %s, 'EXECUTE WITH GRANT OPTION') AS ok", (sig,))
        if cur.fetchone()["ok"]:
            raise RuntimeError(f"payproof_worker unexpectedly holds EXECUTE WITH GRANT OPTION on {sig} ({canon_sig})")
        if expected_exec:
            seen_sigs.add(canon_sig)
    if seen_sigs != expected_api_sigs:
        raise RuntimeError(f"Missing expected API RPCs: {expected_api_sigs - seen_sigs}")
