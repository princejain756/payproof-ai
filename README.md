# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every payment authorization in integer minor units against registered reference data.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment authorization prototype (without external bank-rail settlement) for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), supplier-role identity & optional-if-absent GSTIN matching, supported uniform currency, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST/GET /api/runs (Bearer org-* / X-Sandbox-Run-Id demo, 64 KiB cap, bounded IP/SSE)"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 SECURITY DEFINER RPCs (advisory-locked 25-job cap, pg_temp last)"| PG["PostgreSQL 16 + pg_trgm (payproof.ledger.migrate owner)"]
  W["verify-worker (payproof_worker, non-superuser DML, 60s lease, prod-priority)"] -->|"FOR UPDATE SKIP LOCKED"| PG
  W -->|"1. Scrub PII + quarantine directives pre-LLM (defense in depth)"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Duplicate-key-safe EDI / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs (tenant 120/24h cap)"| LLM["OpenAI-Compat LLM Failover (Gemini / Groq)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx + pre/post-INSERT lease)"]
  PG -->|"FOR UPDATE po_lines + vendors + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations (registry_hash) + job"| PG
  W -->|"Attempt-fenced local spans + off-settlement OTLP drain"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Performs JSON-aware decoded-field tokenization on `payproof.edi.invoice.v1` (scanning JSON keys, string values preserving exact `\uXXXX` character-offset maps, and non-allowlisted unquoted integer scalars) and regex pre-scrubbing + labeled remittance parsing on free text across GSTINs, case-insensitive/independent-boundary separated IFSCs/IBANs, numeric accounts, emails, Indian phones, and override directives within the supported input domain (API and worker remain trusted runtime components; kernel never relies solely on scrubber sanitization) | Extracts normalized bank/IFSC/GSTIN refs, PO-*/labeled PO formats (including short labeled POs), full ISO-4217 labeled currency-bound payable totals, and supported unresolved adjustment forms (`Advance: (INR 50,000.00)`, `TDS (2%): (4,212.00)`, `Freight Charge:`, `Discount:`) independently with suffix-currency boundary guards |
| 2. Router & Retriever | Uses duplicate-key-safe JSON parsing (`object_pairs_hook`, including `\uXXXX` escaped-schema malformed EDI recognition) for `payproof.edi.invoice.v1`, hits tenant-scoped SHA-256 replay cache, and prunes tenant-isolated (`tenant_catalog_skus` for `org-*`, 250-SKU `catalog_skus` for demo) catalogs via `pg_trgm`; `payproof/worker.py` persists durable `is_demo` quotas (`provider_usage_ledger`) and immutable token spend events (`provider_token_usage_events`, surviving expired demo sandbox cleanup) | Rejects malformed, duplicate-key, non-list `lines`, or escaped-schema invalid EDI envelopes fail-closed as `MALFORMED_EDI_ENVELOPE` AND gates EDI envelopes carrying unsupported keys/adjustments or payable conflicts BEFORE any provider inference across ALL 4 modes; fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one atomic, row-locked and lease-fenced PostgreSQL transaction under least-privilege `payproof_worker` (`NOSUPERUSER`, schema-migration separated via `db-migrate` with `NOT VALID` validation + `list_unvalidated_constraints()` / `--validate-constraints` + full-schema `_assert_runtime_privileges`), enforcing centralized wall-clock lease validity across financial, blocked, and contention-loser paths | Enforces canonical decoded EDI `subtotal_minor`/`tax_minor`/`total_minor`, `chk_po_id_format` + full enrolled-PO scanning (incl. `< 4`-char POs), currency, and decoded remittance/IFSC checks across ALL 4 modes; runs whole-row + table-header-state `_classify_freetext_row` (`HEADER \| METADATA \| ITEM \| SUMMARY \| ADJUSTMENT \| UNKNOWN`) failing closed on pipe/tab/spaced integer & monetary rows or unrecognized item-table rows; enforces composite FKs/CHECKs, `pg_advisory_xact_lock`-serialized `enforce_reference_vendor_consistency` triggers, and `payproof_api` RPCs (`SECURITY DEFINER`) |
| 4. Bounded Causal OTLP Writer | Records `FOR UPDATE`-locked and post-lock wall-clock lease-revalidated (`fencing_token` + `clock_timestamp()`) local `ops_trace_spans`, queries DB to preserve root enqueue `parentSpanId`, inspects `partialSuccess.rejectedSpans`, applies best-effort regex/key redaction (case-insensitive boundary-independent IFSC/IBAN ahead of digit redaction), and drains bounded (`24`-hour retry window for permanent `org-*` tenants; ephemeral `is_demo = TRUE` sandboxes cascade-delete at their 24h TTL) batches off the hot path under PostgreSQL advisory locks | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across spans; verified via CI Compose adjacent-commit (`HEAD~1`) rollback (compatible with prior security baseline) |

## Live Verification Controls (`https://payproof.prince.sh`)

The API and worker remain trusted runtime components. Database role separation prevents unauthorized direct API table access and runtime DDL, while tenant authentication and financial authorization are enforced through the application and transactional kernel. Public demo scenarios use caller-chosen sandbox namespace identifiers (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with advisory-locked 25-job per-tenant cap and 200-job / 2,000-tenant global demo bounds, plus `metrics_scope: demo_only` on `/api/operate/metrics` and rate-limited cached `/health/ready`), whereas production organization tenants require admin pre-provisioning (`provision_production_tenant` + explicit `enroll_production_reference_data` validating all entity conflicts + composite FKs/CHECKs + `enforce_sku_tenant_ownership` / `enforce_reference_vendor_consistency` DB triggers, with `init_db()` GSTIN backfills restricted to demo tenants only and mandatory role/RPC verification failing loudly on insufficient privilege) and constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) across writes and reads (`64 KiB` body limit returning HTTP `413`, bounded per-IP write/read rate limiters, coalesced `/api/capabilities` & `/health/ready` probes, non-allocating SSE concurrency caps, reserved `diag-*` prefix returning HTTP `403`, and production-priority worker scheduling). Note that `db-migrate` runs schema initialization once, while `verify-worker` (`payproof_worker`) and `api-web` (`payproof_api`) run as non-superuser roles so production authorizations are protected against both ordinary DML mutation and runtime trigger tampering:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% authoritative PO GST rate), commits one registry-bound payment authorization ledger record locked to `HDFC Bank ••4201` with `beneficiary_registry_hash` (without initiating external bank rail transfers), and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Equal-Capacity 4-Arm Rotated & DB-Reconciled Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `0d99f7c`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=0d99f7c`) recorded at `2026-12-05T19:39:04Z` (`benchmarks/reports/latest_report.json`) executing via Google Gemini's OpenAI-compatible endpoint (`gemini-3.5-flash-lite` primary + `gemini-2.5-flash` / `gemini-3.8-flash` fallbacks, configured Gemini free-tier billing mode `configured_gemini_free_tier`) with enhanced post-run `--reconcile-db` verification against live PostgreSQL (`72/72` jobs reconciled with tenant equality, `25` unique `auth_id`s with explicit 1-to-1 per-job and tenant cardinality parity, `391,063,800` authorized minor units across `4` benchmark arms, recomputed `beneficiary_registry_hash` SHA-256 verification, `926.0` expected == `926.0` actual `paid_base_units` across `300` verified `po_lines` rows, `beneficiary_and_currency_verified: true`, `blocked_tenants_zero_debit_verified: true`, `0` discrepancies, `0` degraded holds across all `72` cases). **Key result:** **`18/18` (`100.0%`) of `operated` cases settled or blocked accurately on attempt 1 (`100.0%` eventual accuracy, `0` degraded holds, `0` false authorizations observed across the 8 curated adversarial vectors in this benchmark, `0` false rejects, `0` bypasses), while `12` of `18` avoided LLM inference completely (`10` valid/adversarial EDI JSON feeds + `1` malformed EDI envelope + `1` SHA-256 replay cache hit).**

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each inference-bound submission (pacing wait excluded from measured per-job latency), records first-request latency separately from total processing latency, and directly reconciles API outcomes with persisted PostgreSQL rows and recomputed beneficiary registry hashes. Illustrative tariff uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while running under configured Gemini free-tier mode (external provider billing statements are not metered inside the harness). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --reconcile-db` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Replay / Bad-EDI | Degraded Holds (1st / Final) | Prompt Tok / Doc | Total Mixed p50 (p95) | Cold Text p50 | EDI / Replay p50 | Illustrative Tariff (Mode) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | ---: | :---: | :---: | :---: | ---: | :---: |
| `reference` (250-SKU unpruned) | 18 (18 / 17) | 0 / 0 / 1 | 0 / 0 | 8,127.1 | 1,993.7 ms (2,224.1) | 1,998.7 ms | 1,847.1 / 1,845.7 ms | $0.027344 (free tier) | 88.9% / 88.9% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 17) | 0 / 0 / 1 | 0 / 0 | 857.6 | 1,619.1 ms (1,840.0) | 1,691.7 ms | 1,394.0 / 1,693.7 ms | $0.007673 (free tier) | 94.4% / 94.4% |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6) | 10 / 1 / 1 | 0 / 0 | 2,856.0 | 315.2 ms (2,294.8) | 1,999.7 ms | 175.1 / 311.3 ms | $0.009814 (free tier) | 100.0% / 100.0% |
| **`operated` (full stack)** | **18 (18 / 6)** | **10 / 1 / 1** | **0 / 0** | **289.9** | **316.9 ms (1,868.5)** | **1,766.7 ms** | **315.1 / 314.2 ms** | **$0.002914 (free tier)** | **100.0% / 100.0%** |

*\*Equal-capacity causal isolation: with zero rate-limit throttling across all four arms, `reference` burns `146,287` prompt tokens (`28.0x` more than `operated`) and suffers `2` false rejects (`88.9%` accuracy) when forcing JSON EDI text through LLM extraction; `retrieval_only` cuts tokens `-89.4%` (`15,437`) via `pg_trgm` yet likewise suffers `1` false reject (`94.4%` accuracy); and `routing_only` achieves `100.0%` accuracy and `315.2 ms` mixed `p50` yet still burns `51,408` tokens (`9.8x` more than `operated`) on cold unstructured invoices. Combining all three stages in **`operated`** delivers `100.0%` (`18/18`) accuracy, `-96.4%` prompt tokens vs `reference` (`-89.8%` vs `routing_only`, `-66.2%` vs `retrieval_only` down to `5,219` total / `289.9` per doc), `-89.3%` modeled tariff vs `reference` (`-62.0%` vs `retrieval_only`), and **6.3x** faster mixed `p50` vs `reference` (`5.1x` vs `retrieval_only`; driven by deterministic EDI and replay routing while cold text runs `1,766.7 ms`), with `0` false authorizations observed across the 8 curated adversarial vectors in this benchmark.*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Groq or Gemini OpenAI-compatible key)
docker compose up -d --build
# Run pytest (274 specs in 17.51s CI Run 47559367960 / 20.45s isolated VPS payproof_test_r16 Postgres 16)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/, 1/1 Node UTF-16 regression in 125.77ms CI / 68.41ms local)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [SUBMISSION_PACKET.md](docs/SUBMISSION_PACKET.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
