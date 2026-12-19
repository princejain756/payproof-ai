# PayProof

**AI interprets unstructured vendor invoices. Deterministic verification invariants inside a single lease-fenced PostgreSQL transaction control every payment authorization in integer minor units against registered reference data.**

- **Infriqa Managed Live App:** https://payproof-ai-dev.infriqa.ai (`payproof-ai`, `Session 872120d1`, `WORKER_MODE=inline`, ACR `infriqacr.azurecr.io/payproof-ai:dev-1797656861`, TLS Postgres 16 `pg_trgm=true`, `HEALTH 100%`)
- **Split-Role Production Mirror:** https://payproof.prince.sh (`ext-mx9evr6c` / `PayProof Production`, co-located `api-web` + `verify-worker` + Postgres 16)
- **Walkthrough Video:** https://youtu.be/YzjR4uFNjhg
- **Infriqa AI Operations:** Verified agent `payproof-firewall` (`agent-160e681a3a58` bound to `payproof-ai`, `100%` OTel match across `66` tagged spans / `14` traces, OTLP `HTTP 201 Created`)
- **Verified Live Deploy (`fa14ff9`):** [Code CI `50453643766`](https://github.com/princejain756/payproof-ai/actions/runs/50453643766) (`success`, `frontend-build` `14s`, `backend-tests` `2m47s`, `289/289` pytest + isolated non-superuser `payproof_worker` `80/80` holdout) · Benchmark baseline (`d5100ce`): [Code CI `47589941167`](https://github.com/princejain756/payproof-ai/actions/runs/47589941167) Artifact [`15962800289`](https://github.com/princejain756/payproof-ai/actions/runs/47589941167/artifacts/15962800289)

[![PayProof Walkthrough Video](docs/assets/payproof-video-thumbnail.png)](https://youtu.be/YzjR4uFNjhg)

*Walkthrough video recorded on the initial v1 release (`48` benchmark runs, `14` backend tests); live production repo (`d5100ce`) has since been hardened to `289` pytest specs, `80/80` non-superuser `payproof_worker` holdout cases in CI, and `72` DB-reconciled benchmark runs.*

PayProof is a privilege-separated supplier payment authorization prototype (without external bank-rail settlement) for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic PostgreSQL kernel (`payproof/verification/kernel.py`) commits or blocks every payout inside a single row-locked, lease-fenced transaction against Purchase Orders, Goods Received Notes (GRNs), supplier GSTIN identity, currency parity, and registered vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST/GET /api/runs (Bearer org-* / X-Sandbox-Run-Id demo, 64 KiB cap, bounded IP/SSE)"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"4 SECURITY DEFINER RPCs (advisory-locked 25-job cap, pg_temp last)"| PG["PostgreSQL 16 + pg_trgm (payproof bootstrap owner)"]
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

### Infriqa Managed Hosting Live (`https://payproof-ai-dev.infriqa.ai`)

![Infriqa Cloud Live Overview for payproof-ai](docs/assets/infriqa-cloud-live.png)

*Live Infriqa Managed Hosting overview showing `payproof-ai` `LIVE` (`Heartbeat connected`, `HEALTH 100%`, `RISK 0`, `OPEN FINDINGS 0`) at `https://payproof-ai-dev.infriqa.ai` (TLS active, connected to isolated TLS PostgreSQL 16 `payproof_infriqa_app` with `pg_trgm=true`, preview card synced to the Forensic AP Workstation Review Desk). Verified live `POST /api/selftest` returns `overall_passed: true` (`4/4` checks passed in `60.9s` in the Self-tests UI / `65.8s` API on `https://payproof-ai-dev.infriqa.ai`, and `12.9s` on the co-located split-role mirror `https://payproof.prince.sh`).*

## Live Production Console

![PayProof Review Desk Blocking Short Shipment with Reconstructed GRN-4092 Slip](docs/assets/payproof-live-console.png)

*Default Review Desk view showing the compact ruled decision bar (`₹2,48,508.00` on hold, `₹0.00` authorized), interactive `48 ordered / 44 received / 48 billed` comparison tiles, and the reconstructed `GRN-4092` goods receipt slip with `R. Deshmukh`'s dock count entry.*

![PayProof Tax Invoice View Showing Bank Account Comparison and Masked Quarantined Instruction](docs/assets/payproof-invoice-bank-swap.png)

*Invoice tab comparing the registered beneficiary (`HDFC Bank ••4201`) side-by-side against the invoice request (`••9182`, `ICIC0009182`) with the embedded prompt-injection instruction masked and quarantined before reaching the LLM.*

### Infriqa AI Operations OTel Attestation (`payproof-firewall`, `100%` Match)

![Infriqa AI Operations Attested OTel Verification for payproof-firewall](docs/assets/infriqa-ai-ops-verified.png)

*Live Infriqa AI Operations console showing `payproof-firewall` (`agent-160e681a3a58`, `mistral` / `ministral-14b-latest`) verified and bound to `payproof-ai` (`TRACES (24H): 14`, `TAGGED SPANS: 66`, `MATCH RATE: 100%` across `/api/runs` and `/api/capabilities` OTLP `HTTP 201` ingestion).*

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber (`scrubber.py`) | Tokenizes sensitive GSTIN, IFSC, IBAN, and bank-account spans across unstructured invoices and `\uXXXX`-decoded JSON `payproof.edi.invoice.v1` feeds using interval-union sweeping while recording exact raw `FinancialSpan` offsets. | Quarantines prompt-injection footers into `[QUARANTINED_DIRECTIVE_n]` and captures nested wrappers, multiline headers, and repeated-separator malformed accounts without leaking tails into prompts or telemetry. |
| 2. Router & Retriever (`extractor.py`) | Routes valid structured EDI invoices deterministically (0 LLM tokens), checks a tenant-scoped SHA-256 replay cache, and prunes the `250`-SKU catalog via PostgreSQL `pg_trgm` top-5 matching for cold unstructured bills. | Rejects malformed, duplicate-key, or adjustment-conflicting EDI envelopes pre-inference as `MALFORMED_EDI_ENVELOPE`, enforces durable per-tenant `120/24h` quotas, and holds cleanly on `HELD_UPSTREAM_DEGRADED`. |
| 3. Single-Tx Settlement Kernel (`kernel.py`, `db.py`) | Evaluates all seven invariants (`A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E`) inside one `FOR UPDATE` row-locked, `clock_timestamp()` lease-fenced PostgreSQL transaction using exact integer minor units (`Decimal`) and `Fraction` quantities. | Separates bootstrap DDL (`payproof`), zero-table API RPCs (`payproof_api`), and non-superuser DML (`payproof_worker`), locking `authorized_amount_minor` at `0` on short shipments, grade mismatches (`SS316`/`AISI 317`/`316L`), or unregistered bank swaps. |
| 4. Bounded Causal OTLP Writer (`worker.py`, `otlp.py`) | Writes `FOR UPDATE` + post-lock lease-revalidated local `ops_trace_spans`, preserves root enqueue `parentSpanId`, attaches Infriqa Phase 2 OTel tags (`application_id`, `agent_id`, `ai.agent.workflow`, `service.name`, `environment`, `attribution_method`, `gateway.route`) and `gen_ai.*` token attributes, redacts sensitive spans before export, and drains bounded `24h` retries to Infriqa (`/otel-json`). | Preserves exact `http_200`/`201`/`202` delivery telemetry, rejects `partialSuccess.rejectedSpans` silently passing, and proves compatibility across adjacent-commit (`HEAD~1`) rollback in CI. |

Full parser grammars, helper specifications, PostgreSQL RPC contracts, and IAM grants are documented in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Live Verification Controls (`https://payproof-ai-dev.infriqa.ai` & `https://payproof.prince.sh`)

PayProof isolates public demo sandboxes (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL, advisory-locked 25-job cap, `metrics_scope: demo_only`) from pre-provisioned production `org-*` tenants authenticated via constant-time `Authorization: Bearer` keys (`HTTP 403` on unauthenticated `org-*`/`diag-*` access). Public ingress enforces `64 KiB` body limits (`HTTP 413`), bounded per-IP rate limits, lightweight SQL status polling (`/api/runs/{id}/status`), atomic SSE capacity reservation, and allowlisted pseudonymized receipts (`shareable_redacted_pseudonymized_v1`), backed by bootstrap (`payproof`), zero-table API (`payproof_api`), and non-superuser worker (`payproof_worker`) roles.

Try the three zero-login proof controls live on Infriqa Managed Hosting (`https://payproof-ai-dev.infriqa.ai`, `WORKER_MODE=inline`) or the split-role production mirror (`https://payproof.prince.sh`, `WORKER_MODE=split`):

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% authoritative PO GST rate), commits one registry-bound authorization to `HDFC Bank ••4201`, and highlights source evidence spans.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` pre-inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `+₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and holds `authorized_amount_minor` at `0`.
3. **Self-Test Suite & Replay**: Runs 4 live checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Equal-Capacity 4-Arm Rotated & DB-Reconciled Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `d5100ce`)

Recorded live against `https://payproof.prince.sh` (`CODE_SHA=d5100ce`, `2026-12-06T01:05:54Z`, [latest_report.json](benchmarks/reports/latest_report.json)) running rotated-arm cold provider inference with `allow_cache=True` via Mistral (`ministral-14b-latest`, `billing_mode: configured_free_tier_mode`, `$0.00` billed spend; `4.0s` inter-job pacing excluded from per-job timing) and direct `--reconcile-db` verification against PostgreSQL:

- **PostgreSQL Reconciliation (`discrepancies: []`):** Verified `75` jobs across `72` scored cases, `24` unique `auth_id`s with 1-to-1 job/tenant parity, `383,736,000` authorized minor units, valid 64-hex DB `payload_sha256`, recomputed `beneficiary_registry_hash` digests, `880.0 == 880.0` `paid_base_units` across `300` `po_lines`, and `0` final degraded holds across all 4 arms (`1` first-attempt degraded hold in `retrieval_only` on `adv_edi_unsupported_currency` that resolved to `BLOCKED`).
- **Holdout Security Suite (`80/80`):** Separate seeded evaluation (`benchmarks/reports/holdout_security_report.json`, `--seed 20261206`, executed under non-superuser `payproof_worker` in both live Compose and [Code CI `47589941167`](https://github.com/princejain756/payproof-ai/actions/runs/47589941167) Artifact `15962800289`) passed `80/80` (`56` curated across `13` families + `24` seeded mutations across `4` families), enforcing reason codes, Invariant `B` raw spans, debits, and full + partial redaction with `0` leaks.
- **Operated Gains:** **`18/18` (`100.0%`)** binary decision accuracy (`0` false accepts, `0` false rejects, `0` bypasses) and **`17/18` (`94.4%`)** strict correctness (`1` fail-closed diagnostic variance on `adv_unstructured_suffix_conflict` returning `UNREGISTERED_BANK_ACCOUNT`), **`12/18` `zero_llm_cases`** (EDI + malformed EDI + SHA-256 replay), **`-96.7%` prompt tokens** vs `reference` (`5,216` vs `156,533`; `289.8` tok/doc), **`22.7x` faster mixed `p50`** (`321.9 ms` vs `7,310.9 ms`, driven by EDI/replay routing while cold unstructured text stays comparable at `7,273.5 ms` vs `7,616.6 ms`), and **`-90.4%` illustrative GPT-4o-mini modeled tariff** (`$0.002757` vs `$0.028835`, `$0.00` live free-tier spend).

| Operating Arm | Scored (Sub. / LLM Jobs / Prov. Att.) | Zero-LLM (`EDI` / `Replay` / `Bad-EDI`) | Degraded Holds (1st / Final) | Prompt Tok / Doc | Total Mixed p50 (p95) | Cold Text p50 (Settled) | EDI / Replay p50 | Modeled Tariff (`$0` Free-Tier) | 1st / Eventual Strict Acc. (Binary) |
| :--- | :---: | :---: | :---: | ---: | :---: | :---: | :---: | ---: | :---: |
| `reference` (250-SKU unpruned) | 18 (18 / 17 / 35) | 1 (0 / 0 / 1) | 0 / 0 | 8,696.3 | 7,310.9 ms (13,005.3) | 7,616.6 ms | 4,770.4 / 9,975.0 ms | $0.028835 (`configured_free_tier_mode`) | 83.3% / 83.3% (88.9%) |
| `retrieval_only` (`pg_trgm` top-5) | 18 (21 / 20 / 39) | 1 (0 / 0 / 1) | 1 / 0 | 1,095.6 | 6,743.3 ms (12,720.4) | 6,743.3 ms | 8,280.7 / 5,981.5 ms | $0.009740 (`configured_free_tier_mode`) | 61.1% / 66.7% (77.8%) |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6 / 12) | 12 (10 / 1 / 1) | 0 / 0 | 2,891.1 | 322.4 ms (8,877.2) | 6,220.3 ms | 318.3 / 319.8 ms | $0.009772 (`configured_free_tier_mode`) | 94.4% / 94.4% (100.0%) |
| **`operated` (full stack)** | **18 (18 / 6 / 11)** | **12 (10 / 1 / 1)** | **0 / 0** | **289.8** | **321.9 ms (8,441.2)** | **7,273.5 ms (7,273.5 1st)** | **320.3 / 319.5 ms** | **$0.002757 (`configured_free_tier_mode`)** | **94.4% / 94.4% (100.0%)** |

*Per-arm misses on non-operated arms: `reference` (`83.3%` strict / `88.9%` binary) hit `2` EDI false rejects + `1` `adv_unstructured_suffix_conflict` reason-code variance; `retrieval_only` (`66.7%` strict / `77.8%` binary) hit `3` EDI false rejects + `1` `replay_edi_0` case-level classification artifact where replay settled once after `po-7790_0` false-rejected (`0` DB double-pay) + `2` reason-code mismatches; `routing_only` matched `operated` accuracy (`100.0%` binary / `94.4%` strict) at `10.0x` more tokens (`52,039`).*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Mistral, Gemini, or Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (289 specs in 63.64s isolated VPS payproof_test_r22 Postgres 16 / 69.49s CI Run 47589941167)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
docker compose run --rm --no-deps -T verify-worker python3 benchmarks/run_holdout_security_eval.py --skip-db-init --seed 20261206
# Frontend checks (apps/web/src/ -> checked-in static/, 3/3 Node frontend regressions in 138.49ms local)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [SUBMISSION_PACKET.md](docs/SUBMISSION_PACKET.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
