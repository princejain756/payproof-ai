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
  Extractor -->|"Masked invoice + top-5 SKUs (tenant 120/24h cap)"| LLM["OpenAI-Compat LLM Failover (Mistral / Gemini)"]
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
| 1. PII & Directive Scrubber | Performs JSON-aware decoded-field tokenization on `payproof.edi.invoice.v1` (scanning JSON keys, string values preserving exact `\uXXXX` character-offset maps, and non-allowlisted unquoted integer scalars) and unified linear-time single-line `[ \t-]` regex pre-scrubbing + labeled remittance parsing across `scrub_pii()`, Invariant `B`, and OTLP `redact_sensitive_text()` covering GSTINs, case-insensitive/independent-boundary separated IFSCs/IBANs, numeric/unlabeled-separated accounts, and bank/IFSC `Ref:` or slash-delimited labels (`Account Ref:`, `Bank Reference:`, `Beneficiary Ref:`, `IFSC Ref:` via `_BANK_LABEL_PREFIX_RE` precedence over generic document `Ref:` exclusions, while keeping `+`-prefixed phones, invoice/PO/waybill IDs, dates, decimals, and tab rows protected) within the supported input domain | Extracts normalized bank/IFSC/GSTIN refs, PO-*/labeled PO formats (including short labeled POs), full ISO-4217 labeled currency-bound payable totals, and supported unresolved adjustment forms (`Advance: (INR 50,000.00)`, `TDS (2%): (4,212.00)`, `Freight Charge:`, `Discount:`) independently with suffix-currency boundary guards |
| 2. Router & Retriever | Uses duplicate-key-safe JSON parsing (`object_pairs_hook`, including `\uXXXX` escaped-schema malformed EDI recognition) for `payproof.edi.invoice.v1`, hits tenant-scoped SHA-256 replay cache, and prunes tenant-isolated (`tenant_catalog_skus` for `org-*`, 250-SKU `catalog_skus` for demo) catalogs via `pg_trgm`; `payproof/worker.py` persists durable `is_demo` quotas (`provider_usage_ledger`) and immutable token spend events (`provider_token_usage_events`, surviving expired demo sandbox cleanup) | Rejects malformed, duplicate-key, non-list `lines`, or escaped-schema invalid EDI envelopes fail-closed as `MALFORMED_EDI_ENVELOPE` AND gates EDI envelopes carrying unsupported keys/adjustments or payable conflicts BEFORE any provider inference across ALL 4 modes; fails safe to `HELD_UPSTREAM_DEGRADED` on quota/upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one atomic, row-locked and lease-fenced PostgreSQL transaction under least-privilege `payproof_worker` (`NOSUPERUSER`, schema-migration separated via `db-migrate` with `NOT VALID` validation + `list_unvalidated_constraints()` / `--validate-constraints` + `_assert_runtime_privileges` across non-extension `pg_depend.deptype != 'e'` `public` relations/views/materialized views/foreign tables, columns, sequences, `WITH GRANT OPTION`, and non-extension non-trigger `prorettype != 'trigger'::regtype` functions, while `pg_trgm` and session-local `pg_temp` objects sit outside the check and persistent `CREATE` on `public` is denied), enforcing centralized wall-clock lease validity across financial, blocked, and contention-loser paths | Enforces canonical decoded EDI `subtotal_minor`/`tax_minor`/`total_minor`, `chk_po_id_format` + shared `_po_matches_freetext` scanning (requiring explicit PO labels on numeric free-text POs on both conflict checks and positive grounding), currency, and decoded remittance/IFSC checks across ALL 4 modes; runs whole-row + active-table buyer-isolated `_ground_line_item_rows` / `_classify_freetext_row` failing closed on pipe/tab/spaced integer & monetary rows or mid-table unrecognized/buyer rows without a `From:` header; enforces composite FKs/CHECKs, `pg_advisory_xact_lock`-serialized triggers, and `payproof_api` RPCs (`SECURITY DEFINER`) |
| 4. Bounded Causal OTLP Writer | Records `FOR UPDATE`-locked and post-lock wall-clock lease-revalidated (`fencing_token` + `clock_timestamp()`) local `ops_trace_spans`, queries DB to preserve root enqueue `parentSpanId`, inspects `partialSuccess.rejectedSpans`, shares `scrubber.redact_sensitive_text()` (unified bank-account/IFSC/IBAN redaction, preserving UUIDs), and drains bounded `24h` background retries (`verification_jobs.updated_at > NOW() - INTERVAL '24 hours'` with `23h50m` `keep_retrying` cutoff) while local `ops_trace_spans` persist indefinitely for `org-*` tenants (`is_demo = TRUE` cascade-delete at 24h TTL) | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across spans; verified via CI Compose adjacent-commit (`HEAD~1`) rollback (compatible with prior security baseline) |

## Live Verification Controls (`https://payproof.prince.sh`)

The API and worker remain trusted runtime components. Database role separation prevents unauthorized direct API table access and runtime DDL, while tenant authentication and financial authorization are enforced through the application and transactional kernel. Public demo scenarios use caller-chosen sandbox namespace identifiers (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL retention with advisory-locked 25-job per-tenant cap and 200-job / 2,000-tenant global demo bounds, plus `metrics_scope: demo_only` on `/api/operate/metrics` and rate-limited cached `/health/ready`), whereas production organization tenants require admin pre-provisioning (`provision_production_tenant` + explicit `enroll_production_reference_data` validating all entity conflicts + composite FKs/CHECKs + `enforce_sku_tenant_ownership` / `enforce_reference_vendor_consistency` DB triggers, with `init_db()` GSTIN backfills restricted to demo tenants only and mandatory role/RPC verification failing loudly on insufficient privilege) and constant-time `Authorization: Bearer` tokens (`PAYPROOF_TENANT_KEYS_JSON`, optional `PAYPROOF_AUTH_MODE=strict_bearer`) across writes and reads (`64 KiB` body limit returning HTTP `413`, bounded per-IP write/read rate limiters, coalesced `/api/capabilities` & `/health/ready` probes, non-allocating SSE concurrency caps, reserved `diag-*` prefix returning HTTP `403`, and production-priority worker scheduling). Note that `db-migrate` runs schema initialization once, while `verify-worker` (`payproof_worker`) and `api-web` (`payproof_api`) run as non-superuser roles so production authorizations are protected against both ordinary DML mutation and runtime trigger tampering:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% authoritative PO GST rate), commits one registry-bound payment authorization ledger record locked to `HDFC Bank ••4201` with `beneficiary_registry_hash` (without initiating external bank rail transfers), and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Equal-Capacity 4-Arm Rotated & DB-Reconciled Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `286b2c3`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=286b2c3`) recorded at `2026-12-05T22:41:51Z` (`benchmarks/reports/latest_report.json`) executing cold provider inference with application-level replay caching enabled (`allow_cache=True`) via Mistral's OpenAI-compatible endpoint (`https://api.mistral.ai/v1`, `ministral-14b-latest` primary + fallbacks, billing mode `configured_free_tier_mode`) with strict `--reconcile-db` verification against live PostgreSQL (`73` verified jobs across `72` scored cases requiring valid 64-hex DB `payload_sha256` without spec fallback and tenant equality, `23` unique `auth_id`s with explicit 1-to-1 per-job and tenant cardinality parity, `356,548,800` authorized minor units across `4` benchmark arms, expected-amount & `normalized_invoice_no` parity, recomputed `beneficiary_registry_hash` SHA-256 verification, `842.0` expected == `842.0` actual `paid_base_units` across `300` verified `po_lines` rows, `beneficiary_and_currency_verified: true`, `blocked_tenants_zero_debit_verified: true`, `0` discrepancies, and `0` final degraded holds across all `72` cases). **Key result:** **`18/18` (`100.0%`) attempt-1 and eventual accuracy on `operated` (`0` degraded holds, `0` false authorizations observed across the 8 curated adversarial vectors in this benchmark, `0` false rejects, `0` reason-code mismatches, `0` bypasses), while `12` of `18` avoided LLM inference completely (`10` valid/adversarial EDI JSON feeds + `1` malformed EDI envelope + `1` SHA-256 replay cache hit).**

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each inference-bound submission (pacing wait excluded from measured per-job latency), records first-request latency separately from total processing latency, and directly reconciles API outcomes with persisted PostgreSQL rows and recomputed beneficiary registry hashes. Illustrative tariff uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) under `billing_mode: configured_free_tier_mode` (external provider billing statements are not metered inside the harness). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --reconcile-db` to reproduce.

| Operating Arm | Scored (Sub. / LLM Jobs / Prov. Att.) | EDI / Replay / Bad-EDI | Degraded Holds (1st / Final) | Prompt Tok / Doc | Total Mixed p50 (p95) | Cold Text p50 (Settled) | EDI / Replay p50 | Illustrative Tariff (Mode) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | ---: | :---: | :---: | :---: | ---: | :---: |
| `reference` (250-SKU unpruned) | 18 (19 / 18 / 38) | 0 / 0 / 1 | 1 / 0 | 8,212.4 | 7,101.6 ms (12,470.5) | 7,486.0 ms | 6,258.8 / 7,792.0 ms | $0.027211 (`configured_free_tier_mode`) | 55.6% / 55.6% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 17 / 28) | 0 / 0 / 1 | 0 / 0 | 893.4 | 6,721.2 ms (10,251.1) | 7,099.9 ms | 6,891.1 / 4,438.8 ms | $0.008318 (`configured_free_tier_mode`) | 77.8% / 77.8% |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6 / 13) | 10 / 1 / 1 | 0 / 0 | 2,891.2 | 315.8 ms (8,377.2) | 5,883.2 ms | 315.3 / 312.9 ms | $0.009775 (`configured_free_tier_mode`) | 100.0% / 100.0% |
| **`operated` (full stack)** | **18 (18 / 6 / 11)** | **10 / 1 / 1** | **0 / 0** | **289.9** | **313.8 ms (7,816.2)** | **5,429.4 ms (5,429.4 1st)** | **175.0 / 311.6 ms** | **$0.002688 (`configured_free_tier_mode`)** | **100.0% / 100.0%** |

*\*Equal-capacity causal isolation (`0` final degraded holds across all 72 cases): `reference` burns `147,823` prompt tokens (`28.3x` more than `operated`) and records `8` misses (`55.6%` accuracy): `4` EDI false rejects + `4` reason-code mismatches (`replay_edi_0`, `replay_edi_1`, `adv_edi_spec_mismatch`, `adv_edi_bearing_suffix_swap` returning `ARITHMETIC_MISMATCH`); `retrieval_only` cuts tokens `-89.1%` (`16,082`) via `pg_trgm` yet records `4` misses (`77.8%` accuracy): `2` EDI false rejects + `1` `replay_edi_1` single-settlement fallback artifact after `structured_edi_po-7791_1` was false-rejected (`0` double-pay in Postgres) + `1` `adv_edi_bearing_suffix_swap` reason-code mismatch (`ARITHMETIC_MISMATCH`); and `routing_only` reaches `100.0%` accuracy and `315.8 ms` mixed `p50` yet still burns `52,042` tokens (`10.0x` more than `operated`) on cold unstructured invoices. Combining all three stages in **`operated`** delivers `100.0%` (`18/18`) attempt-1 and eventual accuracy (`6` LLM jobs / `11` provider attempts), `-96.5%` prompt tokens vs `reference` (`-90.0%` vs `routing_only`, `-67.5%` vs `retrieval_only` down to `5,219` total / `289.9` per doc), `-90.1%` modeled tariff vs `reference` (`-67.7%` vs `retrieval_only`), **22.6x** faster mixed `p50` vs `reference` (**21.4x** vs `retrieval_only`; driven by deterministic EDI and replay routing), and `-27.5%` faster cold-text `p50` (`5,429.4 ms` vs `7,486.0 ms`), with `0` false authorizations observed across the 8 curated adversarial vectors in this benchmark.*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Mistral, Gemini, or Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (279 specs in 27.25s isolated VPS payproof_test_r19 Postgres 16 / 24.16s CI Run 47576998111)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/, 1/1 Node UTF-16 regression in 81.69ms local)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [SUBMISSION_PACKET.md](docs/SUBMISSION_PACKET.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
