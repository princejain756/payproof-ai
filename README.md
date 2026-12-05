# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every payment authorization in integer minor units against registered reference data.**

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
| 1. PII & Directive Scrubber | Replaces standard bank accounts (prioritizing bank-context 10-digit numbers), IFSCs, IBANs, GSTINs, emails, Indian mobile phones, and regex override directives pre-LLM as best-effort defense in depth (kernel never relies solely on scrubber sanitization) | Extracts raw GSTIN, account, IFSC, PO, full ISO-4217 labeled currency-bound payable totals, and phrase, standalone, parenthesized, and EDI-embedded monetary adjustment signals (`Advance: (INR 50,000.00)`, `TDS (2%): (4,212.00)`, `Freight Charge:`, `Discount:`) independently with suffix-currency boundary guards |
| 2. Router & Retriever | Uses duplicate-key-safe JSON parsing (`object_pairs_hook`, including `\uXXXX` escaped-schema malformed EDI recognition) for `payproof.edi.invoice.v1`, hits tenant-scoped SHA-256 replay cache, and prunes tenant-isolated (`tenant_catalog_skus` for `org-*`, 250-SKU `catalog_skus` for demo) catalogs via `pg_trgm`; `payproof/worker.py` enforces `MAX_DEMO_LLM_CALLS` headroom reserving production `org-*` LLM capacity | Rejects malformed, duplicate-key, or escaped-schema invalid EDI envelopes fail-closed as `MALFORMED_EDI_ENVELOPE` with zero LLM calls across all operating modes (`operated`, `routing_only`, `retrieval_only`, `reference`); fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction enforcing centralized wall-clock lease validity (`status = 'PROCESSING' AND lease_until IS NOT NULL AND lease_until > clock_timestamp()`) across financial commits, non-financial blocked transitions, and unique-index contention (`chk_processing_requires_lease` + `_persist_job_in_tx`) | Enforces JSON field-level supplier vs buyer GSTIN partitioning (`vendor_gstin` vs `gstin` alias conflicts fail closed), checks EDI `description` strings with the same quantity, pack-ratio, and monetary-rate-denomination rules as free text, normalizes explicit quantities (`2 pallets (44 cases)` / `1 pallet = 30 cases` fail closed), binds rates via `pack_conversions`, enforces authoritative `po_lines.tax_bps` rates (18% GST in the demonstrated workload), validates specs before aliases, isolates `tenant_catalog_skus` via PostgreSQL triggers, and isolates `payproof_api` via `SECURITY DEFINER` RPCs |
| 4. Bounded Causal OTLP Writer | Records durable local `ops_trace_spans` job-stage intervals, queries DB to preserve root enqueue `parentSpanId` across partial retry batches, inspects `partialSuccess.rejectedSpans`, applies best-effort regex/key redaction, and drains retryable batches off the hot path under PostgreSQL advisory locks (24h retry window, best-effort) | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across spans; verified via CI Compose adjacent-commit (`HEAD~1`) rollback (compatible with prior security baseline) |

## Live Verification Controls (`https://payproof.prince.sh`)

Public demo scenarios use caller-chosen sandbox namespace identifiers (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with advisory-locked 25-job per-tenant cap and 200-job / 2,000-tenant global demo bounds, plus `metrics_scope: demo_only` public `/api/operate/metrics`), whereas production organization tenants require admin pre-provisioning (`provision_production_tenant` + explicit `enroll_production_reference_data` writing organization SKUs strictly into `tenant_catalog_skus`, with `init_db()` GSTIN backfills restricted to demo tenants only) and constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) across writes (`POST /api/runs`, `/selftest`, `/crash-recovery-test` isolated inside `diag-*` with bounded admission and `X-Worker-Internal-Token`) and reads (`GET /api/runs/{job_id}`, `/receipt`, `/events`), rejecting unauthenticated `org-*` claims in headers or query parameters with HTTP `403` even in `demo_sandbox` mode and blocking updates/deletes/class downgrades on production payouts via PostgreSQL triggers:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% authoritative PO GST rate), commits one registry-bound payment authorization ledger record locked to `HDFC Bank ••4201` with `beneficiary_registry_hash` (without initiating external bank rail transfers), and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Equal-Capacity 4-Arm Rotated & DB-Reconciled Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `6511235`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=6511235`) recorded at `2026-12-05T17:05:37Z` (`benchmarks/reports/latest_report.json`) executing via Google Gemini's OpenAI-compatible endpoint (`gemini-3.5-flash-lite` primary + `gemini-2.5-flash` / `gemini-3.8-flash` fallbacks, configured Gemini free-tier billing mode `configured_gemini_free_tier`) with enhanced post-run `--reconcile-db` verification against live PostgreSQL (`72/72` jobs reconciled, `26` unique `auth_id`s, `398,427,000` authorized minor units across `4` benchmark arms, `946.0` expected == `946.0` actual `paid_base_units` across `300` verified `po_lines` rows, `beneficiary_and_currency_verified: true`, `blocked_tenants_zero_debit_verified: true`, `0` discrepancies, `0` degraded holds across all `72` cases). **Key result:** **`18/18` (`100.0%`) of `operated` cases settled or blocked accurately on the very first attempt (`100.0%` eventual accuracy, `0` degraded holds, `0` false authorizations observed across the 8 curated adversarial vectors in the tested corpus, `0` false rejects, `0` bypasses), while `12` of `18` avoided LLM inference completely (`10` valid/adversarial EDI JSON feeds + `1` malformed EDI envelope + `1` SHA-256 replay cache hit).**

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each inference-bound submission (pacing wait excluded from measured per-job latency), records first-request latency separately from total processing latency, and directly reconciles API outcomes with persisted PostgreSQL `verification_jobs`, `payment_authorizations` (beneficiary, IFSC, currency, PO, hash), and per-`(tenant_id, po_id, sku_id)` `po_lines.paid_base_units` debits. Modeled tariff uses illustrative GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while running under configured Gemini free-tier mode (external provider billing statements are not metered inside the harness). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --reconcile-db` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Replay / Bad-EDI | Degraded Holds (1st / Final) | Prompt Tok / Doc | Total Mixed p50 (p95) | Cold Text p50 | EDI / Replay p50 | Illustrative Tariff (Mode) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 18 (18 / 18) | 0 / 0 / 1 | 0 / 0 | 8,127.1 | 3,467.2 ms (5,932.8) | 3,467.2 ms | 2,459.6 / 3,988.3 ms | $0.027728 (free tier) | 94.4% / 94.4% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 17) | 0 / 0 / 1 | 0 / 0 | 857.6 | 3,025.9 ms (3,589.1) | 3,157.6 ms | 2,761.7 / 2,150.5 ms | $0.007978 (free tier) | 94.4% / 94.4% |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6) | 10 / 1 / 1 | 0 / 0 | 2,856.0 | 318.2 ms (3,765.4) | 3,390.8 ms | 314.4 / 315.2 ms | $0.009843 (free tier) | 100.0% / 100.0% |
| **`operated` (full stack)** | **18 (18 / 6)** | **10 / 1 / 1** | **0 / 0** | **289.9** | **317.9 ms (3,505.9)** | **3,141.2 ms** | **317.0 / 313.0 ms** | **$0.002873 (free tier)** | **100.0% / 100.0%** |

*\*Equal-capacity causal isolation: with zero rate-limit throttling across all four arms, `reference` burns `146,287` prompt tokens (`28.0x` more than `operated`) and suffers `1` false reject (`94.4%` accuracy) when forcing JSON EDI text through LLM extraction; `retrieval_only` cuts tokens `-89.4%` (`15,437`) via `pg_trgm` yet likewise suffers `1` false reject on valid EDI JSON (`94.4%` accuracy); and `routing_only` achieves `100.0%` accuracy and `318.2 ms` mixed `p50` yet still burns `51,408` tokens (`9.9x` more than `operated`) on cold unstructured invoices. Combining all three stages in **`operated`** delivers `100.0%` (`18/18`) accuracy, `-96.4%` prompt tokens vs `reference` (`-89.8%` vs `routing_only`, `-66.2%` vs `retrieval_only` down to `5,219` total / `289.9` per doc), `-89.6%` modeled tariff vs `reference` (`-64.0%` vs `retrieval_only`), and **10.9x** faster mixed `p50` vs `reference` (`9.5x` vs `retrieval_only`; driven by deterministic EDI and replay routing while cold text remains LLM-bound), with `0` false authorizations observed across the 8 curated adversarial vectors in this benchmark.*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Groq or Gemini OpenAI-compatible key)
docker compose up -d --build
# Run pytest (183 specs in 17.09s CI Run 47545062797 / 18.05s isolated VPS payproof_test Postgres 16)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/, 1/1 Node UTF-16 regression in 103.71ms CI)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
