"""PostgreSQL schema definitions and bootstrapper for PayProof."""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sandbox_tenants (
    tenant_id TEXT PRIMARY KEY,
    is_demo BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ DEFAULT (NOW() + INTERVAL '24 hours')
);

CREATE TABLE IF NOT EXISTS catalog_skus (
    sku_id TEXT PRIMARY KEY,
    vendor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    aliases TEXT[] NOT NULL DEFAULT '{}',
    search_text TEXT NOT NULL DEFAULT '',
    base_unit TEXT NOT NULL,
    pack_conversions JSONB NOT NULL,
    contract_unit_price_minor BIGINT NOT NULL,
    tax_bps INT NOT NULL DEFAULT 1800,
    tolerance_bps INT NOT NULL DEFAULT 50
);

CREATE TABLE IF NOT EXISTS vendors (
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    vendor_id TEXT NOT NULL,
    legal_name TEXT NOT NULL,
    gstin TEXT NOT NULL DEFAULT '',
    verified_bank_account TEXT NOT NULL,
    verified_ifsc TEXT NOT NULL,
    verified_bank_label TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (tenant_id, vendor_id)
);

CREATE TABLE IF NOT EXISTS tenant_catalog_skus (
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    sku_id TEXT NOT NULL,
    vendor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    aliases TEXT[] NOT NULL DEFAULT '{}',
    search_text TEXT NOT NULL DEFAULT '',
    base_unit TEXT NOT NULL,
    pack_conversions JSONB NOT NULL,
    contract_unit_price_minor BIGINT NOT NULL,
    tax_bps INT NOT NULL DEFAULT 1800,
    tolerance_bps INT NOT NULL DEFAULT 50,
    PRIMARY KEY (tenant_id, sku_id),
    CONSTRAINT fk_tcs_vendor FOREIGN KEY (tenant_id, vendor_id) REFERENCES vendors(tenant_id, vendor_id) ON DELETE CASCADE,
    CONSTRAINT chk_tcs_price_pos CHECK (contract_unit_price_minor > 0),
    CONSTRAINT chk_tcs_tax_bps CHECK (tax_bps >= 0 AND tax_bps <= 10000),
    CONSTRAINT chk_tcs_tol_bps CHECK (tolerance_bps >= 0 AND tolerance_bps <= 10000)
);

CREATE TABLE IF NOT EXISTS purchase_orders (
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    po_id TEXT NOT NULL,
    vendor_id TEXT NOT NULL,
    currency TEXT NOT NULL DEFAULT 'INR',
    status TEXT NOT NULL DEFAULT 'OPEN',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, po_id),
    CONSTRAINT fk_po_vendor FOREIGN KEY (tenant_id, vendor_id) REFERENCES vendors(tenant_id, vendor_id) ON DELETE CASCADE,
    CONSTRAINT chk_po_id_format CHECK (po_id ~ '^[A-Z0-9](?:[A-Z0-9/_-]{0,62}[A-Z0-9])?$'),
    CONSTRAINT chk_po_currency CHECK (currency ~ '^[A-Z]{3}$'),
    CONSTRAINT chk_po_status CHECK (status IN ('OPEN', 'CLOSED', 'CANCELLED'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_po_tenant_canonical_id ON purchase_orders (tenant_id, UPPER(po_id));

CREATE TABLE IF NOT EXISTS po_lines (
    tenant_id TEXT NOT NULL,
    po_id TEXT NOT NULL,
    line_no INT NOT NULL,
    sku_id TEXT NOT NULL,
    ordered_base_units NUMERIC(18, 6) NOT NULL,
    unit_price_minor BIGINT NOT NULL,
    tax_bps INT NOT NULL DEFAULT 1800,
    tolerance_bps INT NOT NULL DEFAULT 50,
    paid_base_units NUMERIC(18, 6) NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, po_id, line_no),
    CONSTRAINT uq_po_lines_sku UNIQUE (tenant_id, po_id, sku_id),
    CONSTRAINT chk_po_lines_ordered_pos CHECK (ordered_base_units > 0),
    CONSTRAINT chk_po_lines_price_pos CHECK (unit_price_minor > 0),
    CONSTRAINT chk_po_lines_tax_bps CHECK (tax_bps >= 0 AND tax_bps <= 10000),
    CONSTRAINT chk_po_lines_tol_bps CHECK (tolerance_bps >= 0 AND tolerance_bps <= 10000),
    CONSTRAINT chk_po_lines_paid_nonneg CHECK (paid_base_units >= 0),
    FOREIGN KEY (tenant_id, po_id) REFERENCES purchase_orders(tenant_id, po_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS goods_receipts (
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    grn_id TEXT NOT NULL,
    po_id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    dock_officer TEXT NOT NULL,
    PRIMARY KEY (tenant_id, grn_id),
    CONSTRAINT uq_goods_receipts_tenant_grn_po UNIQUE (tenant_id, grn_id, po_id),
    CONSTRAINT fk_grn_po FOREIGN KEY (tenant_id, po_id) REFERENCES purchase_orders(tenant_id, po_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS grn_lines (
    tenant_id TEXT NOT NULL,
    grn_id TEXT NOT NULL,
    po_id TEXT NOT NULL,
    line_no INT NOT NULL,
    sku_id TEXT NOT NULL,
    received_base_units NUMERIC(18, 6) NOT NULL,
    PRIMARY KEY (tenant_id, grn_id, line_no),
    CONSTRAINT chk_grn_lines_received_nonneg CHECK (received_base_units >= 0),
    CONSTRAINT fk_grn_lines_grn_po FOREIGN KEY (tenant_id, grn_id, po_id) REFERENCES goods_receipts(tenant_id, grn_id, po_id) ON DELETE CASCADE,
    CONSTRAINT fk_grn_lines_po_sku FOREIGN KEY (tenant_id, po_id, sku_id) REFERENCES po_lines(tenant_id, po_id, sku_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS verification_jobs (
    job_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    payload_sha256 TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'operated',
    extractor_version TEXT NOT NULL DEFAULT 'v1.0',
    status TEXT NOT NULL DEFAULT 'QUEUED',
    preset TEXT NOT NULL DEFAULT 'custom',
    simulate_upstream_timeout BOOLEAN NOT NULL DEFAULT FALSE,
    allow_cache BOOLEAN NOT NULL DEFAULT TRUE,
    lease_owner TEXT,
    lease_until TIMESTAMPTZ,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    trace_id TEXT NOT NULL DEFAULT '',
    commit_sha TEXT NOT NULL DEFAULT '',
    policy_version TEXT NOT NULL DEFAULT '',
    attempt_count INT NOT NULL DEFAULT 0,
    provider_attempts INT NOT NULL DEFAULT 0,
    raw_text TEXT NOT NULL,
    tokenized_text TEXT NOT NULL DEFAULT '',
    parsed_format TEXT NOT NULL DEFAULT 'unstructured_text',
    provider_request_id TEXT,
    prompt_tokens INT NOT NULL DEFAULT 0,
    completion_tokens INT NOT NULL DEFAULT 0,
    billed_usd NUMERIC(12, 6) NOT NULL DEFAULT 0,
    estimated_tariff_usd NUMERIC(12, 6) NOT NULL DEFAULT 0,
    cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
    extraction_json JSONB,
    verdict_json JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_jobs_status_lease ON verification_jobs (status, lease_until);
CREATE INDEX IF NOT EXISTS idx_jobs_replay ON verification_jobs (tenant_id, payload_sha256, mode, extractor_version, status);

CREATE TABLE IF NOT EXISTS payment_authorizations (
    auth_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES sandbox_tenants(tenant_id) ON DELETE CASCADE,
    vendor_id TEXT NOT NULL,
    normalized_invoice_no TEXT NOT NULL,
    po_id TEXT NOT NULL,
    authorized_amount_minor BIGINT NOT NULL CONSTRAINT chk_positive_auth_amount CHECK (authorized_amount_minor > 0),
    currency TEXT NOT NULL DEFAULT 'INR',
    beneficiary_bank_masked TEXT NOT NULL,
    beneficiary_ifsc TEXT NOT NULL,
    beneficiary_source TEXT NOT NULL CHECK (beneficiary_source = 'TRUSTED_REGISTRY'),
    beneficiary_registry_hash TEXT NOT NULL DEFAULT '',
    job_id UUID NOT NULL REFERENCES verification_jobs(job_id) ON DELETE CASCADE,
    fencing_token BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, vendor_id, normalized_invoice_no)
);

CREATE TABLE IF NOT EXISTS ops_trace_spans (
    span_id UUID PRIMARY KEY,
    trace_id TEXT NOT NULL,
    job_id UUID NOT NULL REFERENCES verification_jobs(job_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    stage_name TEXT NOT NULL,
    status TEXT NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL,
    start_time_ns BIGINT,
    end_time_ns BIGINT,
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    otlp_delivery_status TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_spans_job ON ops_trace_spans (job_id, created_at);

CREATE TABLE IF NOT EXISTS worker_heartbeats (
    worker_id TEXT PRIMARY KEY,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    commit_sha TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS provider_usage_ledger (
    usage_id BIGSERIAL PRIMARY KEY,
    job_id UUID,
    tenant_id TEXT NOT NULL,
    is_demo BOOLEAN NOT NULL DEFAULT TRUE,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_provider_usage_recorded_at ON provider_usage_ledger (recorded_at);
CREATE INDEX IF NOT EXISTS idx_provider_usage_tenant_recorded ON provider_usage_ledger (tenant_id, recorded_at);

CREATE TABLE IF NOT EXISTS provider_token_usage_events (
    event_id BIGSERIAL PRIMARY KEY,
    job_id UUID,
    tenant_id TEXT NOT NULL,
    is_demo BOOLEAN NOT NULL DEFAULT TRUE,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    prompt_tokens INT NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    completion_tokens INT NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_provider_token_usage_job ON provider_token_usage_events (job_id, recorded_at);
CREATE INDEX IF NOT EXISTS idx_provider_token_usage_tenant ON provider_token_usage_events (tenant_id, recorded_at);
"""
