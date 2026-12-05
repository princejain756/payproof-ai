# PayProof Architecture

PayProof separates untrusted document parsing from deterministic financial authorization across three Docker containers (`api-web`, `verify-worker`, and PostgreSQL 16 with `pg_trgm`).

```mermaid
flowchart TB
  UI["React 19 Operator Console"] -->|POST /api/runs + X-Sandbox-Run-Id| API["api-web (FastAPI, payproof_api role)"]
  API -->|SELECT enqueue_sandbox_verification(...) RPC| DB[("PostgreSQL 16 + pg_trgm")]
  W["verify-worker (60s lease + 15s heartbeat)"] -->|FOR UPDATE SKIP LOCKED| DB
  W -->|1. Scrub PII & quarantine directives pre-LLM| S["scrubber.py"]
  S -->|2. Strict EDI parser / SHA-256 cache / pg_trgm top-5| E["extractor.py"]
  E -->|Masked text + 5 candidate SKUs| LLM["Groq Inference Failover"]
  LLM -->|Untrusted extraction claims| K["SettlementKernel (kernel.py)"]
  DB -->|Row locks + GSTIN + GRN + currency| K
  K -->|Single Tx: debit + payment_authorizations + verification_jobs| DB
  W -->|Marks retry_pending -> async _otlp_drain_loop| OTLP["Infriqa Agent Ops OTLP"]
```

![Infriqa Managed Studio 3-Node Architecture](assets/infriqa-studio-canvas.png)

## System Dataflow

1. **Ingress & Sandbox Isolation (`api-web`, FastAPI)**:
   - Serves `POST /api/runs`, `POST /api/selftest`, `POST /api/runs/crash-recovery-test`, and tenant-authenticated reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`) on `https://payproof.prince.sh`.
   - Connects as `payproof_api` with `SELECT` on all tables and `EXECUTE` ONLY on the `SECURITY DEFINER` function `enqueue_sandbox_verification(...)` (revoking every direct table `INSERT`, `UPDATE`, `DELETE` and enforcing `X-Sandbox-Run-Id` + `24h` public demo sandbox retention, while production deployments disable tenant TTL).

2. **Durable Queue, Renewable Leases & Attempt Cap (`verify-worker`, Python 3.11)**:
   - Claims queued or expired jobs via `SELECT ... FOR UPDATE SKIP LOCKED` with a `60s` initial lease, atomic `fencing_token = fencing_token + 1`, and a `3`-attempt ceiling so malformed jobs terminate as `BLOCKED`.
   - Renews leases every `15s` fenced by `WHERE job_id = %s AND fencing_token = %s` during long inference calls.

3. **Pre-LLM PII & Directive Scrubber (`payproof/extraction/scrubber.py`)**:
   - Scans raw invoice text before any LLM invocation.
   - Replaces GSTINs, IFSCs, IBANs, accounts, emails, phones, and prompt override directives (`[SYSTEM OVERRIDE...]`, `<system>...</system>`, `SYSTEM:`/`ASSISTANT:`) with opaque tokens (`[ACCT_TOKEN_n]`, `[QUARANTINED_DIRECTIVE_n]`), while extracting raw bank/IFSC/GSTIN/PO/total signatures for kernel cross-verification.

4. **Privilege-Separated Extractor (`payproof/extraction/extractor.py`)**:
   - Validates and routes structured `payproof.edi.invoice.v1` JSON feeds to a zero-token deterministic parser and hits `(tenant_id, payload_sha256, mode, extractor_version)` cache entries.
   - Prunes the 250-SKU catalog via `pg_trgm` trigram similarity down to the top 5 candidate SKUs before calling `openai/gpt-oss-20b` (accumulating tokens and `provider_attempts` across fallback models).

5. **Single-Transaction SettlementKernel (`payproof/verification/kernel.py`)**:
   - Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one transactional boundary that locks the job row (`FOR UPDATE` verifying `fencing_token`), checks idempotency by `job_id`, enforces strict vendor + GSTIN matching, aggregates repeated SKU lines before testing remaining GRN entitlement, verifies currency and positive minor-unit bounds, grounds invoice/PO/money quotes in raw text, and commits `po_lines`, `payment_authorizations`, and `verification_jobs` atomically together.

6. **Non-Blocking Single-Trace OTLP Dual-Writer (`payproof/telemetry/otlp.py`)**:
   - Stores real nanosecond `start_time_ns`/`end_time_ns` span intervals in `ops_trace_spans`, masks sensitive digits/IFSCs/emails, marks completed job spans `retry_pending` off the critical worker claim path (`defer_otlp=True`), and drains complete `resourceSpans` batches asynchronously to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (marking delivery status strictly by exported `span_id`).
