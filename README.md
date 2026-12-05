# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), supplier-role identity & optional-if-absent GSTIN matching, supported uniform currency, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST/GET /api/runs (Bearer org-* / X-Sandbox-Run-Id demo)"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 SECURITY DEFINER RPCs (advisory-locked 25-job cap, pg_temp last)"| PG["PostgreSQL 16 + pg_trgm (immutable org ledger)"]
  W["verify-worker (payproof/worker.py, 60s lease, fair scheduling)"] -->|"FOR UPDATE SKIP LOCKED"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM (defense in depth)"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Duplicate-key-safe EDI / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs (tenant 120/24h cap)"| LLM["OpenAI-Compat LLM Failover (Gemini / Groq)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx + pre/post-INSERT lease)"]
  PG -->|"FOR UPDATE po_lines + vendors + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations (registry_hash) + job"| PG
  Worker -->|"Off-settlement OTLP drain (24h bounded retryable)"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces standard bank accounts (prioritizing bank-context 10-digit numbers), IFSCs, IBANs, GSTINs, emails, Indian mobile phones, and regex override directives pre-LLM as best-effort defense in depth (kernel never relies solely on scrubber sanitization) | Extracts raw GSTIN, account, IFSC, PO, full ISO-4217 labeled currency-bound payable totals, and phrase, standalone, parenthesized, and EDI-embedded monetary adjustment signals (`Advance: (INR 50,000.00)`, `TDS (2%): (4,212.00)`, `Freight Charge:`, `Discount:`) independently |
| 2. Router & Retriever | Uses deterministic, duplicate-key-safe JSON parsing (`object_pairs_hook` rejection of duplicate keys, syntax errors, and invalid schemas) for `payproof.edi.invoice.v1`, hits tenant-scoped SHA-256 replay cache, and prunes 250 SKUs via `pg_trgm`; `payproof/worker.py` schedules across tenants fairly under per-tenant (`120/24h`) and global LLM quotas | Rejects malformed or duplicate-key EDI envelopes fail-closed as `MALFORMED_EDI_ENVELOPE` with zero LLM calls across all operating modes (`operated`, `routing_only`, `retrieval_only`, `reference`); fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction enforcing strict non-null wall-clock lease validity (`lease_until IS NOT NULL AND lease_until > clock_timestamp()`) on entry, pre-`INSERT`, and immediately post-`INSERT` across unique-index contention (`chk_processing_requires_lease` + worker stale-lease checks) | Normalizes ALL explicit row quantities and packaging ratios into authoritative base units (`2 pallets (44 cases)` and `1 pallet = 30 cases` fail closed), rejects ANY unknown or mismatched rate denomination via `pack_conversions` (`per pallet`, `per crate`), enforces typed monetary-field roles across line and document (`Subtotal:`, combined/split `CGST`/`SGST`/`Tax`) levels, validates specs before aliases, separates full ISO-4217 recognition from `{INR, USD, EUR, GBP}` settlement, vetoes contradictory explicit supplier headers unconditionally, strips buyer blocks cleanly, and isolates `payproof_api` via `SECURITY DEFINER` RPCs |
| 4. Bounded Causal OTLP Writer | Records durable local `ops_trace_spans` with nanosecond intervals, queries DB to preserve root enqueue `parentSpanId` across partial retry batches, inspects `partialSuccess.rejectedSpans`, applies best-effort regex/key redaction, and drains retryable batches off the hot path under PostgreSQL advisory locks (24h retry window) | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across all spans; verified live via CI Compose adjacent-commit (`HEAD~1`) rollback (compatible with prior security baseline) |

## Live Verification Controls (`https://payproof.prince.sh`)

Public demo scenarios run inside isolated sandboxes (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with advisory-locked 25-job per-tenant cap and 200-job / 2,000-tenant global demo bounds), whereas production organization tenants require admin pre-provisioning (`provision_production_tenant` + explicit `enroll_production_reference_data` with zero demo fixture seeding on submit) and constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) across BOTH writes (`POST /api/runs`, `/selftest`, `/crash-recovery-test` executed inside reserved `diag-*` namespaces with `X-Worker-Internal-Token`) and reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`), rejecting unauthenticated `org-*` headers or query parameters with HTTP `403` even in `demo_sandbox` mode and blocking updates/deletes/class downgrades on production payouts via PostgreSQL triggers:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201` with `beneficiary_registry_hash`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Equal-Capacity 4-Arm Rotated & DB-Reconciled Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `3b74822`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=3b74822`) recorded at `2026-12-05T16:00:52Z` (`benchmarks/reports/latest_report.json`) executing via Google Gemini's OpenAI-compatible endpoint (`gemini-3.5-flash-lite` primary + `gemini-2.5-flash` / `gemini-3.8-flash` fallbacks, `$0.00` free tier) with post-run `--reconcile-db` verification against live PostgreSQL (`72/72` jobs reconciled, `26` unique `auth_id`s, `₹39,60,906.00` / `396,090,600` minor units across `4` arms, `956.0` paid base units debited, `0` discrepancies, `0` degraded holds across all `72` cases). **Key result:** **`18/18` (`100.0%`) of `operated` cases settled or blocked accurately on the very first attempt (`100.0%` eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/8` adversarial bypasses), while `12` of `18` avoided LLM inference completely (`10` valid/adversarial EDI JSON feeds + `1` malformed EDI envelope + `1` SHA-256 replay cache hit).**

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each LLM-bound submission (pacing wait excluded from per-job latency), records first-request latency separately from retry-inclusive processing latency, and directly reconciles API outcomes with persisted PostgreSQL `verification_jobs`, `payment_authorizations`, and `po_lines.paid_base_units` rows. Modeled tariff uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Gemini's `$0.00` free tier. Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --reconcile-db` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Replay / Bad-EDI | Degraded Holds (1st / Final) | Prompt Tok / Doc | Total Mixed p50 (p95) | Cold Text p50 | EDI / Replay p50 | Est. Tariff (Billed) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 18 (18 / 17) | 0 / 0 / 1 | 0 / 0 | 8,126.8 | 2,848.0 ms (3,673.2) | 2,685.6 ms | 3,207.2 / 2,449.4 ms | $0.027396 ($0) | 100.0% / 100.0% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 17) | 0 / 0 / 1 | 0 / 0 | 857.4 | 3,062.0 ms (4,268.3) | 2,448.8 ms | 3,212.8 / 4,123.3 ms | $0.007868 ($0) | 88.9% / 88.9% |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6) | 10 / 1 / 1 | 0 / 0 | 2,855.9 | 315.1 ms (4,335.3) | 3,526.8 ms | 312.9 / 313.9 ms | $0.009842 ($0) | 100.0% / 100.0% |
| **`operated` (full stack)** | **18 (18 / 6)** | **10 / 1 / 1** | **0 / 0** | **289.9** | **315.7 ms (3,453.0)** | **3,090.7 ms** | **313.0 / 160.0 ms** | **$0.002891 ($0)** | **100.0% / 100.0%** |

*\*Equal-capacity causal isolation: with zero rate-limit throttling across all four arms, `reference` achieves `100%` accuracy only at `146,283` prompt tokens (`28.0x` more tokens than `operated`), `retrieval_only` cuts tokens `-89.4%` (`15,433`) via `pg_trgm` yet suffers `2` false rejects on valid EDI JSON (`88.9%` accuracy) when forced through text extraction, and `routing_only` matches `315.1 ms` `p50` accuracy (`100%`) yet still burns `51,407` tokens (`9.9x` more than `operated`) on cold unstructured invoices. Combining all three stages in **`operated`** delivers `100.0%` (`18/18`) accuracy, `-96.4%` prompt tokens vs `reference` (`-89.8%` vs `routing_only`, `-66.2%` vs `retrieval_only` down to `5,218` total / `289.9` per doc), `-89.4%` modeled tariff vs `reference` (`-63.3%` vs `retrieval_only`), and **9.7x** faster mixed `p50` vs `retrieval_only` (`9.0x` vs `reference`), with `0` false authorizations and `0` bypasses on this curated benchmark.*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Groq or Gemini OpenAI-compatible key)
docker compose up -d --build
# Run pytest (173 specs in 12.09s CI Run 47538781753 / 14.33s isolated VPS payproof_test Postgres 16)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/, 1/1 Node UTF-16 regression in 68.54ms CI)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
