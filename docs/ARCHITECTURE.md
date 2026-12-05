# PayProof Architecture

PayProof separates untrusted document parsing from deterministic financial authorization across three Docker containers (`api-web`, `verify-worker`, and PostgreSQL 16 with `pg_trgm`).

```mermaid
flowchart TB
  UI["React 19 Operator Console (apps/web/src/)"] -->|POST /api/runs + X-Sandbox-Run-Id| API["api-web (FastAPI, payproof_api role)"]
  API -->|EXECUTE 3 SECURITY DEFINER RPCs (pg_temp last)| DB[("PostgreSQL 16 + pg_trgm")]
  W["verify-worker (60s lease + 15s heartbeat)"] -->|FOR UPDATE SKIP LOCKED| DB
  W -->|1. Scrub PII & quarantine directives pre-LLM| S["scrubber.py"]
  S -->|2. Single-pass closed EDI / SHA-256 cache / pg_trgm top-5| E["extractor.py"]
  E -->|Masked text + 5 candidate SKUs| LLM["Groq Inference Failover"]
  LLM -->|Untrusted extraction claims| K["SettlementKernel (kernel.py)"]
  DB -->|Row locks + GSTIN + GRN + currency + registry hash| K
  K -->|Single Tx (clock_timestamp lease): debit + auth + job| DB
  W -->|Marks retry_pending -> advisory-locked async drain| OTLP["Infriqa Agent Ops OTLP"]
```

![Infriqa Managed Studio 3-Node Architecture](assets/infriqa-studio-canvas.png)

## System Dataflow

1. **Ingress & Sandbox Isolation (`api-web`, FastAPI)**:
   - Serves `POST /api/runs`, `POST /api/selftest`, `POST /api/runs/crash-recovery-test`, and demo-bearer reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`) on `https://payproof.prince.sh`.
   - Connects as `payproof_api` with ZERO direct `SELECT`, `INSERT`, `UPDATE`, or `DELETE` privileges on any ledger or tenant table, revoked schema `CREATE` privileges on `public` and the app schema, and `EXECUTE` ONLY on three schema-qualified `SECURITY DEFINER` RPCs configured with `SET search_path = pg_catalog, {sch}, pg_temp`: `enqueue_sandbox_verification(...)` (computing and verifying `pg_catalog.sha256` + `pg_catalog.clock_timestamp()` duration at the DB boundary), `get_sandbox_job_bundle(...)` (enforcing `tenant_id` scoping), and `get_api_health_and_metrics()`. Public demo runs use `X-Sandbox-Run-Id` demo bearer tokens with `24h` retention; production deployments authenticate real tenant identities and disable tenant TTL.

2. **Durable Queue, Renewable Leases & Attempt Cap (`verify-worker`, Python 3.11)**:
   - Claims queued or expired jobs via `SELECT ... FOR UPDATE SKIP LOCKED` with a `60s` initial lease, atomic `fencing_token = fencing_token + 1`, and a `3`-attempt ceiling so malformed jobs terminate as `BLOCKED`.
   - Renews leases every `15s` fenced by `WHERE job_id = %s AND fencing_token = %s` during long inference calls.

3. **Pre-LLM PII & Directive Scrubber (`payproof/extraction/scrubber.py`)**:
   - Scans raw invoice text before any LLM invocation as defense-in-depth alongside structural role separation (`SettlementKernel` treats every LLM field as untrusted input).
   - Replaces GSTINs, IFSCs, IBANs, accounts, emails, phones, and prompt override directives (`[SYSTEM OVERRIDE...]`, `<system>...</system>`, `SYSTEM:`/`ASSISTANT:`) with opaque tokens (`[ACCT_TOKEN_n]`, `[QUARANTINED_DIRECTIVE_n]`), while extracting raw bank/IFSC/GSTIN/PO/currency-labeled total signatures for kernel cross-verification.

4. **Privilege-Separated Extractor (`payproof/extraction/extractor.py`)**:
   - Parses recognized `payproof.edi.invoice.v1` JSON in one pass using `object_pairs_hook=_no_duplicate_keys` so duplicate `"schema"` keys, duplicate fields, unknown keys, or nested adjustments fail closed (`MALFORMED_EDI_ENVELOPE`) with zero LLM calls in deterministic-routing modes (`operated`, `routing_only`), and validates non-empty EDI line descriptions before routing valid payloads and `(tenant_id, payload_sha256, mode, extractor_version)` cache entries.
   - Prunes the 250-SKU catalog via `pg_trgm` trigram similarity down to the top 5 candidate SKUs before calling `openai/gpt-oss-20b` (accumulating tokens and `provider_attempts` across fallback models).

5. **Single-Transaction SettlementKernel (`payproof/verification/kernel.py`)**:
   - Rejects malformed `payproof.edi.invoice.v1` envelopes (`MALFORMED_EDI_ENVELOPE`) upfront across all operating modes before evaluating `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one transactional boundary.
   - Locks the job row (`FOR UPDATE`), verifies both `fencing_token` AND wall-clock lease validity (`lease_until > clock_timestamp()`) both on entry and immediately before financial writes after `po_lines FOR UPDATE` lock acquisition, checks idempotency by `job_id`, enforces strict buyer + vendor + GSTIN matching, validates both EDI `description` fields and free-text lines via `_item_grounded` (parsing mixed numbers, decimal inches like `1.5-inch`, fractions, DN/mm, base+suffix models, and materials BEFORE stripping decimal currency noise), separates case-insensitive ISO-4217 recognition from supported 2-decimal settlement currencies (`{INR, USD, EUR, GBP}`), aggregates repeated SKU lines before testing remaining GRN entitlement, enforces JSON-aware 1-to-1 line-object span grounding with zero fallback for structured EDI (handling escaped keys like `\u006cines` and reporting nullable mixed-unit aggregates plus per-SKU `line_items` in receipts), records `beneficiary_registry_hash`, and commits `po_lines`, `payment_authorizations`, and `verification_jobs` atomically together.

6. **Retryable Causal OTLP Dual-Writer (`payproof/telemetry/otlp.py`)**:
   - Stores real nanosecond `start_time_ns`/`end_time_ns` span intervals and queries `ops_trace_spans` to preserve causal root enqueue `parentSpanId` even on partial retry batches lacking the enqueue span (logging lookup warnings rather than silent swallows), inspects `partialSuccess.rejectedSpans` on `2xx` responses, redacts sensitive keys/GSTINs/IBANs/phones, marks completed job spans `retry_pending` off the critical worker path (`defer_otlp=True`), and drains retryable at-least-once `resourceSpans` batches under PostgreSQL advisory locks to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` with non-clobbering status updates keyed by `span_id`.
