# PayProof Architecture

PayProof separates untrusted document parsing from deterministic financial authorization across three runtime Docker services (`api-web`, `verify-worker`, and PostgreSQL 16 with `pg_trgm`) plus a one-shot schema migration service (`db-migrate`, executing `python -m payproof.ledger.migrate`).

```mermaid
flowchart TB
  UI["React 19 Operator Console (apps/web/src/)"] -->|POST/GET /api/runs (64 KiB body cap, bounded IP/SSE)| API["api-web (FastAPI, payproof_api)"]
  API -->|EXECUTE 3 SECURITY DEFINER RPCs (advisory-locked cap 25, pg_temp last)| DB[("PostgreSQL 16 + pg_trgm (db-migrate owner)")]
  W["verify-worker (payproof_worker, non-superuser DML, 60s lease, prod-priority)"] -->|FOR UPDATE SKIP LOCKED| DB
  W -->|1. Scrub PII & quarantine directives pre-LLM| S["scrubber.py"]
  S -->|2. Duplicate-key-safe EDI / SHA-256 cache / pg_trgm top-5| E["extractor.py"]
  E -->|Masked text + 5 candidate SKUs (tenant 120/24h cap)| LLM["OpenAI-Compat Failover"]
  LLM -->|Untrusted extraction claims| K["SettlementKernel (kernel.py)"]
  DB -->|Row locks + role-grounded supplier + GRN + pack conversions| K
  K -->|Single Tx (pre & post-INSERT lease): debit + auth + job| DB
  W -->|Attempt-fenced local spans + off-settlement OTLP drain| OTLP["Infriqa Agent Ops OTLP"]
```

![Infriqa Managed Studio 3-Node Architecture](assets/infriqa-studio-canvas.png)

## System Dataflow

1. **Ingress, Authentication, Admission & Role Separation (`main.py`, `db-migrate`, PostgreSQL)**:
   - Serves `POST /api/runs`, `POST /api/selftest`, `POST /api/runs/crash-recovery-test`, `/health/ready`, `/api/capabilities`, `/api/operate/metrics`, and centralized tenant-authenticated reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`) on `https://payproof.prince.sh`. Enforces an ASGI `MAX_REQUEST_BODY_BYTES=65536` HTTP `413` guard before JSON parsing, bounded LRU per-IP write (`90 rpm`) and read (`240 rpm`) rate limiters (`MAX_TRACKED_IPS=4096`), bounded global (`32`) and per-IP (`4`) SSE stream caps (`0.5s` poll interval), coalesced `/api/capabilities` probes (`asyncio.Lock` + TTL cache keyed by upstream config hash), universal HTTP `403` reservation of `diag-*` against caller-supplied `X-Sandbox-Run-Id` or query `tenant_id`, and demo-scoped `/health/ready` (`metrics_scope: demo_only` returning `queue_healthy: false` + `503` on production stalls without leaking production job counts). Diagnostic worker probes authenticate with `X-Worker-Internal-Token` (`hmac.compare_digest`).
   - Runs three isolated database roles: bootstrap/migration owner (`payproof`, executing schema DDL and seeding via `payproof.ledger.migrate`), `payproof_api` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`, zero direct table `SELECT/INSERT/UPDATE/DELETE` privileges, `EXECUTE` ONLY on 3 `SECURITY DEFINER` RPCs configured with `SET search_path = pg_catalog, {sch}, pg_temp`, DB-computed `pg_catalog.sha256`, `25`-job per-tenant + `200`-job global demo caps, refusal to auto-provision `org-*` or insert demo fixtures), and `payproof_worker` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`, denied all DDL/trigger mutation/authorization `UPDATE`/`DELETE`/PO price updates/usage deletion, granted runtime claim/reserve/`po_lines(paid_base_units)` update/append-only authorization/expired demo cleanup DML only).
   - Enforces composite reference-data FKs (`fk_tcs_vendor`, `fk_po_vendor`, `fk_grn_po`, `fk_grn_lines_grn_po`, `fk_grn_lines_po_sku`), domain CHECK constraints (`chk_tcs_*`, `chk_po_*`, `chk_po_lines_*`, `chk_grn_lines_*`), `uq_goods_receipts_tenant_grn_po`, cross-vendor SKU checks in `enforce_sku_tenant_ownership()`, and explicit attribute-conflict `ValueError` validation across ALL enrolled entities (`vendors`, `tenant_catalog_skus`, `purchase_orders`, `po_lines`, `goods_receipts`, `grn_lines`) in `enroll_production_reference_data`, while keeping `init_db()` fixture GSTIN backfills restricted to `is_demo = TRUE`. Note: `api-web` validates bearer tokens at the HTTP tier and supplies caller-verified tenant IDs to RPCs, while `is_demo = TRUE` and `is_demo = FALSE` share the single Compose PostgreSQL/worker host (prioritized at claim/quota time rather than hardware-isolated).

2. **Durable Queue, Production-Priority Leases & Durable Quota Accounting (`payproof/worker.py`, `payproof/crash_probe.py`)**:
   - Claims queued or expired jobs (`lease_until IS NULL OR lease_until < clock_timestamp()`) under `chk_processing_requires_lease`, sorting `st.is_demo ASC` FIRST so pre-provisioned `org-*` production traffic preempts demo bursts before applying per-tenant fairness, `60s` initial leases, `15s` heartbeats, `3`-attempt ceilings, and bounded crash probes (`diag-crash-% < 10`, HTTP `429`).
   - Persists an immutable `is_demo` boolean directly on `provider_usage_ledger` (indexed via `idx_provider_usage_demo_recorded`) so expired demo sandbox deletion (`_cleanup_expired_sandboxes`) NEVER erases demo inference usage from the 24-hour `MAX_DEMO_LLM_CALLS` headroom (`3500` live / `1750` Compose default out of `5000` / `2500` `MAX_GLOBAL_LLM_CALLS`).

3. **Pre-LLM PII & Directive Scrubber (`payproof/extraction/scrubber.py`)**:
   - Scans raw invoice text before any LLM invocation as best-effort defense-in-depth alongside structural kernel gates, masking standard GSTINs, IFSCs, IBANs, numeric accounts, emails, Indian mobile phones, and regex override directives (`[QUARANTINED_DIRECTIVE_n]`), while extracting raw bank/IFSC/GSTIN/PO/ISO-4217 total signatures and detecting supported unresolved adjustment grammars (`has_unresolved_adjustment`, `has_embedded_adjustment`, suffix-currency boundary guards protecting bearing codes like `6208-2RS`).

4. **Privilege-Separated Extractor (`payproof/extraction/extractor.py`, `retrieval.py`)**:
   - Performs duplicate-key-safe JSON parsing (`object_pairs_hook=_no_duplicate_keys`) on BOTH EDI ingestion (`\uXXXX` escaped-schema recognition + early `_valid_invoice_lines` checks before line traversal + `null`-safe optional remittance extraction avoiding `"None"` strings) and `_parse_provider_invoice`, rejecting malformed or non-list-`lines` envelopes fail-closed as `malformed_edi_json` across all four operating modes before SHA-256 replay lookup or tenant-isolated `pg_trgm` top-5 pruning (`tenant_catalog_skus` vs `catalog_skus`).

5. **Single-Transaction SettlementKernel (`payproof/verification/kernel.py`)**:
   - Rejects malformed `payproof.edi.invoice.v1` envelopes (`MALFORMED_EDI_ENVELOPE`) upfront across all operating modes before evaluating `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one transactional boundary.
   - Binds ALL canonical decoded EDI fields (`subtotal_minor`, `tax_minor`, `total_minor`, `po_number`, `currency`, `vendor_id`, decoded `remittance_account`/`remittance_ifsc`, and `\uXXXX`-decoded embedded currencies/accounts/IFSCs) independently of extractor mode so LLM normalization in `reference`/`retrieval_only` cannot launder contradictory structured documents; enforces `gl.po_id = g.po_id` on GRN joins; enforces free-text unaccounted financial-row completeness in `_ground_line_item_rows` (holding documents with unextracted `Line \d+`, `SKU-`, or non-summary monetary rows while permitting verified `$0` discount/logistics lines); validates positive PO price limits with tolerance, authoritative `po_lines.tax_bps` math, and row-level quantities/rates/specs; and enforces centralized wall-clock `lease_until > clock_timestamp()` checks across financial, blocked, and contention-loser commits.

6. **Attempt-Fenced Local Trace Store & Bounded Causal OTLP Writer (`payproof/telemetry/otlp.py`)**:
   - Records lease-attempt-fenced (`fencing_token`) local spans (`start_time_ns`, `end_time_ns`) in `ops_trace_spans` (`INSERT ... SELECT ... FROM verification_jobs WHERE status = 'PROCESSING' AND fencing_token = ... AND lease_until > clock_timestamp()`) so expired workers cannot pollute job traces; attaches root `parentSpanId`, inspects `partialSuccess.rejectedSpans`, applies best-effort PII redaction, and drains bounded (`24`-hour retry window), potentially duplicate `resourceSpans` batches off the hot path to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json`.
