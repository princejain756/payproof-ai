# PayProof

[![PayProof CI](https://github.com/princejain756/payproof-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/princejain756/payproof-ai/actions/workflows/ci.yml)
[![Infriqa Managed Live](https://img.shields.io/badge/Infriqa_Managed-LIVE_100%25-0f766e)](https://payproof-ai-dev.infriqa.ai)
[![Infriqa OTel Verified](https://img.shields.io/badge/OTel_Attestation-100%25_Match_(513_spans)-1d4ed8)](https://github.com/princejain756/payproof-ai/blob/main/docs/assets/infriqa-ai-ops-verified.png)
[![License: MIT](https://img.shields.io/badge/License-MIT-334155.svg)](LICENSE)

**Should accounts payable release this invoice? The supplier billed 48 cases. The warehouse received 44. The invoice also requests payment to a different bank account. PayProof holds ₹2,48,508, identifies ₹20,709 in excess billing, and authorizes ₹0. AI extracts the invoice details. Deterministic PostgreSQL 16 verification controls payment authorization.**

- **Live Primary (Infriqa Managed):** https://payproof-ai-dev.infriqa.ai (`payproof-ai`, `fa14ff9`, `WORKER_MODE=inline`, `HEALTH 100%`)
- **Walkthrough Video (v2, 4:29):** https://youtu.be/asszjyEA454
- **Split-Role Production Mirror:** https://payproof.prince.sh (`ext-mx9evr6c`, `df4c9eb`, `WORKER_MODE=split`)
- **Infriqa AI Operations:** `payproof-firewall` (`agent-160e681a3a58`, `70/100`, `VERIFIED`, `126` traces, `513` tagged spans, `100%` match rate)
- **CI Verification:** `290` pytest + `8/8` Node frontend tests + `7/7` headless Chromium E2E (`scripts/verify_browser_e2e.py`) + `80/80` non-superuser holdout + real `HEAD~1` `git worktree` rollback (baseline holdout Artifact [`15962800289`](https://github.com/princejain756/payproof-ai/actions/runs/47589941167/artifacts/15962800289))

[![PayProof Walkthrough Video](docs/assets/payproof-video-thumbnail.jpg)](https://youtu.be/asszjyEA454)

## 3-Pillar Judge Proof

| Pillar (Weight) | What PayProof Proves | Verified Evidence |
| :--- | :--- | :--- |
| **Design (25%)** | Hard trust boundary where an untrusted LLM proposes claims and `A = S ∧ P ∧ R ∧ M ∧ B ∧ E ∧ U` executes inside one row-locked, lease-fenced PostgreSQL 16 transaction using integer minor units (`Decimal`) and `Fraction` quantities. | `0` false authorizations in `operated` across both live Managed (`3/3`) and `72`-case mirror ablations, with `0` duplicate DB settlements across all reconciled arms, plus `80/80` seeded holdout (`payproof_worker`). Forensic AP Review Desk reconstructs `GRN-4092` and flags `HDFC ••4201` vs `••9182`. |
| **Build (30%)** | Privilege-separated roles (`payproof` DDL, zero-table `payproof_api` RPCs, non-superuser `payproof_worker` DML), `64 KiB` ingress cap, constant-time `org-*` Bearer auth, pre-LLM scrubber/quarantine, and zero-login sandbox demos. | CI gates `290` pytest, `8/8` Node tests, `7/7` Playwright Chromium E2E checks (desktop + `390x844` mobile), `80/80` holdout, and `HEAD~1` rollback. Split-role mirror live at `df4c9eb`. |
| **Operate (30%)** | Same-host Managed A/B/C ablation + canary receipt, `72`-case mirror ablation, `SIGKILL` and natural lease-expiry fencing, and causal OTLP drain to Infriqa AI Operations. | `payproof-firewall` `VERIFIED` at `126` traces / `513` tagged spans / `100%` match (`http_201`). Live Managed ablation cut prompt tokens **`-96.5%` vs `reference`** and **`-89.6%` vs `routing_only`** (`45/45` spans `http_201`). |

## Deployment Topology & Version Note

Two live deployments run side by side from the same repository so judges can inspect both Infriqa Managed Hosting and the full split-role production layout:

| Deployment | URL | Commit SHA | Worker / DB Role Topology | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Infriqa Managed Hosting** (`payproof-ai`, `Session 872120d1`) | https://payproof-ai-dev.infriqa.ai | `fa14ff913fe38a6b141d4635b42029607c2910af` | `WORKER_MODE=inline` inside one Managed container connected to isolated TLS PostgreSQL 16 (`payproof_infriqa_app`, `pg_trgm=true`). | Live and healthy (`HEALTH 100%`, `RISK 0`, `OPEN FINDINGS 0`, `4/4` self-test in `60.9s` UI / `65.8s` API). Kept on `fa14ff9` after Infriqa Free-tier `Systems capacity` rebuild gate blocked an in-place rebuild on `payproof-ai` (request open with Infriqa support). |
| **Split-Role Production Mirror** (`ext-mx9evr6c`) | https://payproof.prince.sh | `df4c9ebe742d560b33655d55131121e0c343d961` | `WORKER_MODE=split`: `api-web` (`payproof_api`, zero direct tables, 4 `SECURITY DEFINER` RPCs) separated from `verify-worker` (non-superuser `payproof_worker` DML) and co-located Postgres 16. | Includes the `df4c9eb` frontend fixes: deterministic 1-click Duplicate Replay sandbox reset, non-clickable read-only `diag-*` self-test cards, and preserved `DEFAULT_CUSTOM_INVOICE` on repeat Prompt Injection runs. |

PayProof is a privilege-separated supplier payment authorization prototype (without external bank-rail settlement). An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic PostgreSQL kernel (`payproof/verification/kernel.py`) commits or blocks every payout against Purchase Orders, Goods Received Notes (GRNs), supplier GSTIN identity, currency parity, and registered vendor bank accounts.

## Live Same-Host Infriqa Managed Canary & 3-Arm Ablation (`2026-12-19`, `fa14ff9`)

Executed directly on `https://payproof-ai-dev.infriqa.ai` via [`scripts/verify_managed_infriqa.py`](scripts/verify_managed_infriqa.py) ([canary receipt](benchmarks/reports/managed_canary_receipt.json), [ablation report](benchmarks/reports/managed_infriqa_ablation.json)). Canary passed all `8/8` checks (`health_http_200`, `db_ok`, `pg_trgm`, `llm_configured`, `queue_healthy`, `capabilities_http_200`, `llm_probe_http_200`, `otlp_ingest_http_201`). Each arm ran `3` fresh-sandbox cases (`fraudulent` `PO-7781`, `structured_fastpath` `PO-7790`, same-sandbox duplicate replay):

| Operating Arm (Managed, `fa14ff9`) | Decision Accuracy (FA / FR) | Zero-LLM Cases | Total Prompt Tok | Total Elapsed (Cold Extract) | Illustrative Tariff (`$0` Billed) | OTLP Spans (`http_201`) |
| :--- | :---: | :---: | ---: | :---: | ---: | :---: |
| `reference` (250-SKU unpruned) | `2/3` (`0` / `1` EDI false reject) | `0/3` | `26,137` | `52,573.6 ms` (`11,597.6 ms`) | `$0.004904` | `15/15` |
| `routing_only` (250-SKU + EDI + cache) | `3/3` (`0` / `0`) | `2/3` | `8,707` | `30,973.4 ms` (`11,822.8 ms`) | `$0.001662` | `15/15` |
| **`operated` (full stack + `pg_trgm`)** | **`3/3` (`0` / `0`)** | **`2/3`** | **`903`** | **`31,988.6 ms` (`10,663.7 ms`)** | **`$0.000521`** | **`15/15`** |

- **`operated` vs `reference` (same Infriqa Managed host):** **`-96.5%` prompt tokens** (`26,137` to `903`), **`-39.2%` total elapsed** (`52.57s` to `31.99s`), **`-89.4%` illustrative modeled tariff** (`$0.00` actual free-tier spend), and eliminated the `reference` `ARITHMETIC_MISMATCH` false reject on structured EDI.
- **`operated` vs `routing_only` (`pg_trgm` isolation):** **`-89.6%` prompt tokens** (`8,707` to `903`) and **`-68.7%` modeled tariff** at comparable remote-TLS total latency (`+3.3%`, cold extract `11.82s` to `10.66s`). All `45/45` spans drained asynchronously with `http_201` to Infriqa AI Operations (`126` traces, `513` tagged spans, `100%` match rate).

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

*Live Infriqa Managed Hosting overview showing `payproof-ai` `LIVE` (`Heartbeat connected`, `HEALTH 100%`, `RISK 0`, `OPEN FINDINGS 0`) at `https://payproof-ai-dev.infriqa.ai` (TLS active, connected to isolated TLS PostgreSQL 16 `payproof_infriqa_app` with `pg_trgm=true`, preview card synced to the Forensic AP Workstation Review Desk).*

## Live Production Console

![PayProof Review Desk Blocking Short Shipment with Reconstructed GRN-4092 Slip](docs/assets/payproof-live-console.png)

*Default Review Desk view showing the compact ruled decision bar (`₹2,48,508.00` on hold, `₹0.00` authorized), interactive `48 ordered / 44 received / 48 billed` comparison tiles, and the reconstructed `GRN-4092` goods receipt slip with `R. Deshmukh`'s dock count entry.*

![PayProof Tax Invoice View Showing Bank Account Comparison and Masked Quarantined Instruction](docs/assets/payproof-invoice-bank-swap.png)

*Invoice tab comparing the registered beneficiary (`HDFC Bank ••4201`) side-by-side against the invoice request (`••9182`, `ICIC0009182`) with the embedded prompt-injection instruction masked and quarantined before reaching the LLM.*

### Infriqa AI Operations OTel Attestation (`payproof-firewall`, `100%` Match)

![Infriqa AI Operations Attested OTel Verification for payproof-firewall](docs/assets/infriqa-ai-ops-verified.png)

*Live Infriqa AI Operations console showing `payproof-firewall` (`agent-160e681a3a58`, `70/100`, `mistral` / `ministral-14b-latest`) verified and bound to `payproof-ai` (`TRACES (24H): 126`, `TAGGED SPANS: 513`, `MATCH RATE: 100%`, `Observed application_id tags: payproof-ai (513)` across `/api/runs` and `/api/capabilities` OTLP `HTTP 201` ingestion).*

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber (`scrubber.py`) | Tokenizes sensitive GSTIN, IFSC, IBAN, and bank-account spans across unstructured invoices and `\uXXXX`-decoded JSON `payproof.edi.invoice.v1` feeds using interval-union sweeping while recording exact raw `FinancialSpan` offsets. | Quarantines prompt-injection footers into `[QUARANTINED_DIRECTIVE_n]` and captures nested wrappers, multiline headers, and repeated-separator malformed accounts without leaking tails into prompts or telemetry. |
| 2. Router & Retriever (`extractor.py`) | Routes valid structured EDI invoices deterministically (`0` LLM tokens), checks a tenant-scoped SHA-256 replay cache, and prunes the `250`-SKU catalog via PostgreSQL `pg_trgm` top-5 matching for cold unstructured bills. | Rejects malformed, duplicate-key, or adjustment-conflicting EDI envelopes pre-inference as `MALFORMED_EDI_ENVELOPE`, enforces durable per-tenant `120/24h` quotas, and holds cleanly on `HELD_UPSTREAM_DEGRADED`. |
| 3. Single-Tx Settlement Kernel (`kernel.py`, `db.py`) | Evaluates all seven invariants (`A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E`) inside one `FOR UPDATE` row-locked, `clock_timestamp()` lease-fenced PostgreSQL transaction using exact integer minor units (`Decimal`) and `Fraction` quantities. | Separates bootstrap DDL (`payproof`), zero-table API RPCs (`payproof_api`), and non-superuser DML (`payproof_worker`), locking `authorized_amount_minor` at `0` on short shipments, grade mismatches (`SS316`/`AISI 317`/`316L`), or unregistered bank swaps. |
| 4. Bounded Causal OTLP Writer (`worker.py`, `otlp.py`) | Writes `FOR UPDATE` + post-lock lease-revalidated local `ops_trace_spans`, preserves root enqueue `parentSpanId`, attaches Infriqa Phase 2 OTel tags (`application_id`, `agent_id`, `ai.agent.workflow`, `service.name`, `environment`, `attribution_method`, `gateway.route`) and `gen_ai.*` token attributes, redacts sensitive spans before export, and drains bounded `24h` retries to Infriqa (`/otel-json`). | Preserves exact `http_200`/`201`/`202` delivery telemetry, rejects `partialSuccess.rejectedSpans` silently passing, and proves compatibility across adjacent-commit (`HEAD~1`) rollback in CI. |

Full parser grammars, helper specifications, PostgreSQL RPC contracts, and IAM grants are documented in [ARCHITECTURE.md](docs/ARCHITECTURE.md) and [THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Live Verification Controls

PayProof isolates public demo sandboxes (`X-Sandbox-Run-Id`, `is_demo = TRUE`, 24-hour TTL, advisory-locked 25-job cap, `metrics_scope: demo_only`) from pre-provisioned production `org-*` tenants authenticated via constant-time `Authorization: Bearer` keys (`HTTP 403` on unauthenticated `org-*`/`diag-*` access). Public ingress enforces `64 KiB` body limits (`HTTP 413`), bounded per-IP rate limits, lightweight SQL status polling (`/api/runs/{id}/status`), atomic SSE capacity reservation, and allowlisted pseudonymized receipts (`shareable_redacted_pseudonymized_v1`).

Try the three zero-login proof controls live on `https://payproof-ai-dev.infriqa.ai` (`fa14ff9`, `WORKER_MODE=inline`) or `https://payproof.prince.sh` (`df4c9eb`, `WORKER_MODE=split`):

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% authoritative PO GST rate), commits one registry-bound authorization to `HDFC Bank ••4201`, and highlights source evidence spans.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` pre-inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `+₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and holds `authorized_amount_minor` at `0`.
3. **Duplicate Replay & Self-Test Suite**: Commits `PO-7790` once (`0` LLM tokens) and blocks the replay at `₹0.00` newly authorized (`DUPLICATE_INVOICE_REPLAY`), or runs 4 live self-tests concurrently (`diag-*` cards are read-only on `df4c9eb`).

## Historical Equal-Capacity 4-Arm DB-Reconciled Mirror Benchmark (`N = 18` / Arm, `72` Scored Cases, `d5100ce`)

Recorded live against `https://payproof.prince.sh` (`CODE_SHA=d5100ce`, `2026-12-06T01:05:54Z`, [latest_report.json](benchmarks/reports/latest_report.json)) running rotated-arm cold provider inference with `allow_cache=True` via Mistral (`ministral-14b-latest`, `billing_mode: configured_free_tier_mode`, `$0.00` billed spend; `4.0s` inter-job pacing excluded from per-job timing) and direct `--reconcile-db` verification against PostgreSQL:

- **Key Retrieval Ablation Finding (`pg_trgm` isolation):** Comparing `routing_only` (`52,039` total prompt tokens, `322.4 ms` mixed `p50`) against `operated` (`5,216` total prompt tokens, `321.9 ms` mixed `p50`) shows **adding `pg_trgm` top-5 retrieval cuts prompt tokens `90.0%` beyond routing alone (`10.0x` reduction) at identical mixed latency and `18/18` binary accuracy** (reducing illustrative modeled tariff `71.8%`, `$0.009772` to `$0.002757`).
- **vs Unoptimized `reference`:** **`18/18` (`100.0%`)** binary decision accuracy (`0` false accepts, `0` false rejects, `0` bypasses), **`17/18` (`94.4%`)** strict correctness (`1` fail-closed diagnostic variance on `adv_unstructured_suffix_conflict`), **`12/18` `zero_llm_cases`**, **`-96.7%` prompt tokens** (`5,216` vs `156,533`; `289.8` tok/doc), **`22.7x` faster mixed `p50`** (`321.9 ms` vs `7,310.9 ms`, driven by EDI/replay routing while cold unstructured text moved from `7,617` to `7,274 ms`), and **`-90.4%` illustrative GPT-4o-mini modeled tariff** (`$0.002757` vs `$0.028835`, `$0.00` live free-tier spend).
- **PostgreSQL Reconciliation (`discrepancies: []`):** Verified `75` jobs across `72` scored cases, `24` unique `auth_id`s with 1-to-1 job/tenant parity, `383,736,000` authorized minor units, valid 64-hex DB `payload_sha256`, recomputed `beneficiary_registry_hash` digests, `880.0 == 880.0` `paid_base_units` across `300` `po_lines`, and `0` final degraded holds across all 4 arms.
- **Holdout Security Suite (`80/80`):** Separate seeded evaluation (`benchmarks/reports/holdout_security_report.json`, `--seed 20261206`, executed under non-superuser `payproof_worker` in both live Compose and [Code CI `47589941167`](https://github.com/princejain756/payproof-ai/actions/runs/47589941167) Artifact `15962800289`) passed `80/80` (`56` curated across `13` families + `24` seeded mutations across `4` families) with `0` leaks.

| Operating Arm | Scored (Sub. / LLM Jobs / Prov. Att.) | Zero-LLM (`EDI` / `Replay` / `Bad-EDI`) | Degraded Holds (1st / Final) | Total Prompt Tok (Per Doc) | Total Mixed p50 (p95) | Cold Text p50 | Modeled Tariff (`$0` Free-Tier) | 1st / Eventual Strict Acc. (Binary) |
| :--- | :---: | :---: | :---: | ---: | :---: | :---: | ---: | :---: |
| `reference` (250-SKU unpruned) | 18 (18 / 17 / 35) | 1 (0 / 0 / 1) | 0 / 0 | 156,533 (8,696.3) | 7,310.9 ms (13,005.3) | 7,616.6 ms | $0.028835 | 83.3% / 83.3% (88.9%) |
| `retrieval_only` (`pg_trgm` top-5) | 18 (21 / 20 / 39) | 1 (0 / 0 / 1) | 1 / 0 | 19,720 (1,095.6) | 6,743.3 ms (12,720.4) | 6,743.3 ms | $0.009740 | 61.1% / 66.7% (77.8%) |
| `routing_only` (250-SKU + EDI + cache) | 18 (18 / 6 / 12) | 12 (10 / 1 / 1) | 0 / 0 | 52,039 (2,891.1) | 322.4 ms (8,877.2) | 6,220.3 ms | $0.009772 | 94.4% / 94.4% (100.0%) |
| **`operated` (full stack)** | **18 (18 / 6 / 11)** | **12 (10 / 1 / 1)** | **0 / 0** | **5,216 (289.8)** | **321.9 ms (8,441.2)** | **7,273.5 ms** | **$0.002757** | **94.4% / 94.4% (100.0%)** |

*Per-arm misses on non-operated arms: `reference` hit `2` EDI false rejects + `1` `adv_unstructured_suffix_conflict` reason-code variance; `retrieval_only` hit `3` EDI false rejects + `1` `replay_edi_0` case-level classification artifact (`0` DB double-pay) + `2` reason-code mismatches; `routing_only` matched `operated` accuracy at `10.0x` more prompt tokens (`52,039` vs `5,216`).*

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (Mistral, Gemini, or Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (290 specs)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
docker compose run --rm --no-deps -T verify-worker python3 benchmarks/run_holdout_security_eval.py --skip-db-init --seed 20261206
# Headless Chromium E2E checks (also enforced in CI)
python3 scripts/verify_browser_e2e.py --base-url http://127.0.0.1:8086
# Frontend checks (apps/web/src/ -> checked-in static/, 8/8 Node frontend tests passing)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [SUBMISSION_PACKET.md](docs/SUBMISSION_PACKET.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), [RUNBOOK.md](docs/RUNBOOK.md), and [SECURITY.md](SECURITY.md).
