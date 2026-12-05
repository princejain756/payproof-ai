# PayProof Architecture

PayProof separates untrusted document parsing from deterministic financial authorization across three Docker containers (`api-web`, `verify-worker`, and PostgreSQL 16 with `pg_trgm`).

```mermaid
flowchart TB
  UI["React 19 Operator Console (apps/web/src/)"] -->|POST/GET /api/runs (Bearer org-* / X-Sandbox-Run-Id demo)| API["api-web (FastAPI, payproof_api role)"]
  API -->|EXECUTE 3 SECURITY DEFINER RPCs (advisory-locked cap 25, pg_temp last)| DB[("PostgreSQL 16 + pg_trgm (immutable org ledger)")]
  W["verify-worker (payproof/worker.py, 60s lease, fair scheduling)"] -->|FOR UPDATE SKIP LOCKED| DB
  W -->|1. Scrub PII & quarantine directives pre-LLM| S["scrubber.py"]
  S -->|2. Single-pass closed EDI / SHA-256 cache / pg_trgm top-5| E["extractor.py"]
  E -->|Masked text + 5 candidate SKUs (tenant 120/24h cap)| LLM["Groq Inference Failover"]
  LLM -->|Untrusted extraction claims| K["SettlementKernel (kernel.py)"]
  DB -->|Row locks + role-grounded supplier + GRN + pack conversions| K
  K -->|Single Tx (pre & post-INSERT lease): debit + auth + job| DB
  W -->|Off-settlement OTLP drain (advisory lock)| OTLP["Infriqa Agent Ops OTLP"]
```

![Infriqa Managed Studio 3-Node Architecture](assets/infriqa-studio-canvas.png)

## System Dataflow

1. **Ingress, Authentication & Tenant Isolation (`main.py`, FastAPI)**:
   - Serves `POST /api/runs`, `POST /api/selftest`, `POST /api/runs/crash-recovery-test`, and centralized tenant-authenticated reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`) on `https://payproof.prince.sh`.
   - Connects as `payproof_api` with ZERO direct `SELECT`, `INSERT`, `UPDATE`, or `DELETE` privileges on any ledger or tenant table, revoked schema `CREATE` privileges on `public` and the app schema, and `EXECUTE` ONLY on three schema-qualified `SECURITY DEFINER` RPCs configured with `SET search_path = pg_catalog, {sch}, pg_temp`: `enqueue_sandbox_verification(...)` (computing `pg_catalog.sha256` + `pg_catalog.clock_timestamp()` duration, serializing per-tenant admission via `pg_advisory_xact_lock(794103, hashtext(p_tenant_id))` to enforce an atomic `25`-job in-flight cap, and refusing unprovisioned `org-*` tenants with SQLSTATE `42501`), `get_sandbox_job_bundle(...)` (enforcing `tenant_id` scoping and permanent vs TTL tenant activity), and `get_api_health_and_metrics()`.
   - Supports constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) for pre-provisioned permanent `org-*` tenants (`provision_production_tenant`, `is_demo = FALSE`, `expires_at = NULL`, immutable PostgreSQL triggers forbidding authorization updates/deletes and deletion of `org-*` tenants with committed payouts), while public demo runs use `X-Sandbox-Run-Id` (`is_demo = TRUE`, 24h TTL) and BOTH write and read endpoints reject unauthenticated `org-*` claims in headers or query params with HTTP `403` even in `demo_sandbox` mode. Note: `api-web` acts as the authenticated API ingress tier; `verify-worker` runs with schema-owner DB privileges in this containerized deployment (separating runtime DML and schema DDL into distinct roles is recommended for multi-team production deployments).

2. **Durable Queue, Tenant-Fair Leases & Attempt Quotas (`payproof/worker.py`)**:
   - Claims queued or expired jobs using tenant-fair ordering (`active PROCESSING count` ascending, recent 10-minute `provider_usage_ledger` attempts ascending, `created_at` ascending) via `SELECT ... FOR UPDATE OF vj SKIP LOCKED`, acquiring a `60s` initial lease, incrementing `fencing_token = fencing_token + 1`, enforcing a `3`-attempt ceiling, and bounding LLM spend per tenant (`MAX_TENANT_LLM_CALLS=120` per 24h) as well as globally (`MAX_GLOBAL_LLM_CALLS=2500`).
   - Renews leases every `15s` fenced by `WHERE job_id = %s AND fencing_token = %s` during long inference calls.

3. **Pre-LLM PII & Directive Scrubber (`payproof/extraction/scrubber.py`)**:
   - Scans raw invoice text before any LLM invocation as best-effort defense-in-depth (with explicit regex coverage bounds documented in `THREAT_MODEL.md`) alongside structural kernel gates (`SettlementKernel` treats every LLM field as untrusted input).
   - Replaces standard GSTINs, IFSCs, IBANs, numeric accounts, emails, Indian mobile phones, and prompt override directives (`[SYSTEM OVERRIDE...]`, `<system>...</system>`, `SYSTEM:`/`ASSISTANT:`) with opaque tokens (`[ACCT_TOKEN_n]`, `[QUARANTINED_DIRECTIVE_n]`), while extracting raw bank/IFSC/GSTIN/PO/currency-labeled total signatures and detecting both prose and standalone nonzero monetary adjustment fields (`Advance:`, `Deposit:`, `TDS:`, `Discount:`) via `has_unresolved_adjustment`.

4. **Privilege-Separated Extractor (`payproof/extraction/extractor.py`)**:
   - Parses recognized `payproof.edi.invoice.v1` JSON in one pass using `object_pairs_hook=_no_duplicate_keys` so duplicate `"schema"` keys, duplicate fields, unknown keys, or nested adjustments fail closed (`MALFORMED_EDI_ENVELOPE`) with zero LLM calls in deterministic-routing modes (`operated`, `routing_only`), and validates non-empty EDI line descriptions before routing valid payloads and `(tenant_id, payload_sha256, mode, extractor_version)` cache entries.
   - Prunes the 250-SKU catalog via `pg_trgm` trigram similarity down to the top 5 candidate SKUs before calling `openai/gpt-oss-20b` (accumulating tokens and `provider_attempts` across fallback models).

5. **Single-Transaction SettlementKernel (`payproof/verification/kernel.py`)**:
   - Rejects malformed `payproof.edi.invoice.v1` envelopes (`MALFORMED_EDI_ENVELOPE`) upfront across all operating modes before evaluating `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one transactional boundary.
   - Locks the job row (`FOR UPDATE`), enforces strict non-null wall-clock lease validity (`lease_until IS NOT NULL AND lease_until > clock_timestamp()`) on entry, pre-`INSERT`, and immediately post-`INSERT` after unique-index contention (`conn.rollback()` on expiry), checks idempotency by `job_id`, strips buyer/bill-to/ship-to context lines (`_strip_buyer_context_lines`) and enforces explicit supplier header alignment before supplier legal-name grounding (requiring any supplied free-text or EDI supplier GSTIN to match the trusted registry while partitioning buyer GSTINs), validates both EDI `description` fields and free-text lines via `_item_grounded` (parsing mixed numbers, decimal inches like `1.5-inch`, fractions, DN/mm, base+suffix models, and materials BEFORE stripping decimal currency noise), normalizes all explicit quantities and packaging ratios per row (`_row_quantities_consistent`), binds denominated rates (`INR X per pallet` / `/case`) to authoritative `pack_conversions` units (`_line_monetary_amounts_consistent`), enforces typed monetary-field grounding across line and document (`Subtotal:`, combined/split `CGST`/`SGST`/`Tax`) roles, separates case-insensitive ISO-4217 recognition from `{INR, USD, EUR, GBP}` settlement, aggregates repeated SKU lines before testing remaining GRN entitlement, enforces JSON-aware 1-to-1 line-object span grounding with zero fallback for structured EDI (handling `\u006cines`), records `beneficiary_registry_hash`, and commits `po_lines`, `payment_authorizations`, and `verification_jobs` atomically.

6. **Retryable Causal OTLP Dual-Writer (`payproof/telemetry/otlp.py`)**:
   - Stores real nanosecond `start_time_ns`/`end_time_ns` span intervals and queries `ops_trace_spans` to preserve causal root enqueue `parentSpanId` even on partial retry batches lacking the enqueue span (logging lookup warnings rather than silent swallows), inspects `partialSuccess.rejectedSpans` on `2xx` responses, redacts sensitive keys/GSTINs/IBANs/phones, marks completed job spans `retry_pending` off the critical worker path (`defer_otlp=True`), and drains retryable at-least-once `resourceSpans` batches off the settlement-critical path under PostgreSQL advisory locks to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` with non-clobbering status updates keyed by `span_id`.
