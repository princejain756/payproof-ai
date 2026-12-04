# PayProof Architecture

PayProof separates probabilistic document parsing from deterministic financial authorization across three containers (`api-web`, `verify-worker`, and `postgres` 16 with `pg_trgm`).

## System Dataflow

1. **Ingress & Sandbox Isolation (`api-web`, FastAPI)**:
   - Accepts `POST /api/runs`, `POST /api/selftest`, and `POST /api/runs/crash-recovery-test` on `https://payproof.prince.sh`.
   - Enforces per-IP rate limiting (`90 RPM`) and scopes every run to a tenant derived from `X-Sandbox-Run-Id` (or an ephemeral UUID tenant) so concurrent judges never share PO balances or duplicate keys.
   - Persists job state in `verification_jobs` and records initial validation telemetry in `ops_trace_spans`.

2. **Durable Queue & Fencing (`verify-worker`, Python 3.11)**:
   - Polls `verification_jobs` using `SELECT ... FOR UPDATE SKIP LOCKED` with a `20s` lease window (`lease_owner`, `lease_until`).
   - Atomically increments `fencing_token = fencing_token + 1` on every claim or lease reclamation.
   - Any late or split-brain writer holding an older `fencing_token` matches `0` rows on `UPDATE ... WHERE job_id = %s AND fencing_token = %s` and cannot commit an authorization.

3. **Deterministic PII Scrubber (`payproof/extraction/scrubber.py`)**:
   - Scans raw invoice text before any model call.
   - Replaces bank account numbers, IFSC codes, GSTINs, emails, and phone numbers with opaque reversible tokens (`[ACCT_TOKEN_n]`, `[IFSC_TOKEN_n]`).
   - Independently extracts raw account references, IFSC codes, PO references, and grand totals for cross-verification inside the kernel.

4. **Privilege-Separated Extractor (`payproof/extraction/extractor.py`)**:
   - Routes `payproof.edi.invoice.v1` JSON payloads to a zero-token deterministic parser.
   - Checks `(tenant_id, payload_sha256, mode, extractor_version)` in PostgreSQL for replay-cache hits before calling an LLM.
   - Uses `pg_trgm` trigram similarity (`payproof/extraction/retrieval.py`) to prune the 250-SKU industrial catalog down to the top 5 candidates before invoking `openai/gpt-oss-20b` (with automatic `429`/`413`/`503` model failover and fail-safe `HELD_UPSTREAM_DEGRADED` on exhaustion).

5. **Transactional Settlement Kernel (`payproof/verification/kernel.py`)**:
   - Evaluates the payment invariant conjunction `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E`:
     - `S`: Active supplier exists in `vendors`
     - `P`: Open Purchase Order matches vendor with zero conflicting PO references in source text
     - `R`: Billed quantity in base units converted via `fractions.Fraction` fits within remaining `GRN_received - already_paid`
     - `M`: Unit rate within contract `tolerance_bps`, plus exact `Decimal` (`ROUND_HALF_EVEN`) minor-unit subtotal, tax, and source grand total match
     - `B`: Requested account/IFSC matches trusted registry (`TRUSTED_REGISTRY` binding; source discrepancies flagged directly from `raw_text`)
     - `U`: `FOR UPDATE` row lock on `po_lines`, current `fencing_token` match, and unique constraint on `(tenant_id, vendor_id, normalized_invoice_no)`
     - `E`: PO reference, invoice number, and extracted evidence quotes ground verbatim in `raw_text`, while injection directives are quarantined.

6. **Observability Dual-Writer (`payproof/telemetry/otlp.py`)**:
   - Sanitizes all span attributes to strip raw bank numbers, IFSCs, and emails.
   - Persists spans locally in `ops_trace_spans` and exports OTLP JSON batches to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json`.
