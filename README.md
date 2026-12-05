# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), GSTINs, supported uniform currency, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (apps/web/src/)"] -->|"POST /api/runs + X-Sandbox-Run-Id"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 SECURITY DEFINER RPCs (pg_temp last)"| PG["PostgreSQL 16 + pg_trgm"]
  Worker["verify-worker (60s renewable lease + fencing_token)"] -->|"FOR UPDATE SKIP LOCKED (owner role)"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM (defense in depth)"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Single-pass closed EDI / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs"| LLM["Groq LLM Failover (gpt-oss-20b)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx + clock_timestamp lease)"]
  PG -->|"FOR UPDATE po_lines + vendors.gstin + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations (registry_hash) + job"| PG
  Worker -->|"Lock-guarded OTLP drain (parentSpanId + non-clobbering 24h retry)"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces bank accounts (prioritizing bank-context 10-digit numbers over phone tokens), IFSCs, IBANs, GSTINs, emails, phones, and regex override directives pre-LLM as defense in depth | Extracts raw GSTIN, account, IFSC, PO, labeled currency-bound payable totals, and unresolved adjustment signals independently |
| 2. Router & Retriever | Parses recognized `payproof.edi.invoice.v1` JSON in one pass (`object_pairs_hook` duplicate-key rejection + closed schema + recursive adjustment check), hits tenant-scoped SHA-256 replay cache, and prunes 250 SKUs via `pg_trgm` | Fails closed without calling the LLM on recognized malformed/duplicate-key EDI in deterministic-routing modes; `SettlementKernel` enforces `MALFORMED_EDI_ENVELOPE` across all arms; fails safe to `HELD_UPSTREAM_DEGRADED` on upstream exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction re-checking `lease_until > clock_timestamp()` after acquiring PO locks | Validates EDI line descriptions against catalog SKU specs (imperial fraction, DN/mm, model suffix, material), enforces supported ISO currency policy, checks free-text conflicts BEFORE aliases, enforces 1-to-1 EDI JSON object spans, and isolates `payproof_api` with `SET search_path = pg_catalog, {sch}, pg_temp`, schema-qualified SQL, and DB-computed SHA-256 |
| 4. Retryable Causal OTLP Writer | Records nanosecond-interval `ops_trace_spans`, queries `ops_trace_spans` so retry batches preserve root enqueue `parentSpanId`, redacts sensitive keys/PII, and drains under advisory locks | Never overwrites `http_200/201/202` delivery statuses; frontend reports exact delivered/pending/failed counts across all spans; verified live via CI Compose adjacent-commit (`HEAD~1`) rollback |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated demo sandbox (`X-Sandbox-Run-Id`) enforced inside PostgreSQL RPC `get_sandbox_job_bundle` with automatic 24-hour retention in the public demo (clearing temporary demo rows after 24h; production deployments replace demo bearer IDs with authenticated tenant identities and disable tenant TTL for permanent invoice idempotency):

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201` with `beneficiary_registry_hash`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Rotated Benchmark (`N = 18` Cases / Arm, `72` Scored Cases, `144` Submitted Jobs, `eb9d76d`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=eb9d76d`) recorded at `2026-12-05T12:44:03Z` (`benchmarks/reports/latest_report.json`). **Key result:** `12` of `18` `operated` cases avoided LLM inference (`11` structured EDI cases incl. `4` adversarial EDI vectors + `1` SHA-256 replay cache hit), and all `18` produced the exact expected ledger outcome on the first attempt (`100.0%` first-attempt and eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/8` distinct adversarial vectors).

The runner rotates arm execution order per workload item (`arm_order_rotated: true`) across `18` cases per arm (`6` cold unstructured text invoices with `2` clean and `4` distinct adversarial vectors, `9` structured `payproof.edi.invoice.v1` JSON feeds including `4` adversarial EDI defects, and `3` exact replays), sleeps `4.0s` before each LLM-bound submission (pacing wait excluded from per-job latency), records first-request latency separately from retry-inclusive processing latency, and verifies persisted `payment_authorizations` rows (`authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, plus asserting blocked runs commit `0` authorization rows). Modeled cost uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier (`$0.00` actual billed). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff (Billed) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 18 (69 / 207) | 0 / 0 | 17 (1st: 17) | 381.1* | 6,419.4 ms (25,670.5) | 25,596.5 ms | 25,648.8 / 25,811.4 ms | $0.001779 ($0) | 5.6% / 5.6% |
| `retrieval_only` (`pg_trgm` top-5) | 18 (18 / 32) | 0 / 0 | 0 (1st: 0) | 870.1 | 4,722.9 ms (4,722.9) | 4,495.1 ms | 4,764.8 / 4,767.9 ms | $0.010337 ($0) | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 18 (39 / 84) | 11 / 0 | 7 (1st: 7) | 0.0* | 314.1 ms (314.1) | 25,786.8 ms | 234.3 / 197.6 ms | $0.000000 ($0) | 61.1% / 61.1% |
| **`operated` (full stack)** | **18 (18 / 11)** | **11 / 1** | **0 (1st: 0)** | **280.5** | **357.3 ms (357.3)** | **4,656.7 ms** | **347.1 / 348.9 ms** | **$0.003131 ($0)** | **100.0% / 100.0%** |

*\*Note on unpruned prompts & curated scope: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM quota rejects unpruned ~6,860-token 250-SKU prompts (`UPSTREAM_HTTP_429`). Only `1/18` `reference` case succeeded (`unstructured_clean_valve`, `6,860` prompt tokens) while `17/18` held fail-closed, and `0/7` LLM-bound `routing_only` cases succeeded (`11/11` EDI cases passed; `0` false authorizations across all `144` submitted jobs and `334` provider attempts). This 72-case curated ablation demonstrates operational latency and token trade-offs under Groq free-tier rate limits rather than a random production population sample.*

Side-by-side latency and token attribution against `retrieval_only` (`18` retrieval submissions / `32` provider attempts, `100.0%` first-attempt and eventual accuracy): full `operated` cuts prompt tokens **67.8%** (`870.1` to `280.5` tok/doc; `15,661` to `5,049` total prompt tokens), cuts modeled GPT-4o-mini tariff **69.7%** (`$0.010337` to `$0.003131`; `$0.00` realized on Groq free tier), and shifts mixed-workload `p50` latency **13.2x** (`4,722.9 ms` to `357.3 ms`) because `12/18` EDI and replay cases bypass inference. On the `6` cold unstructured free-text cases alone (`4,656.7 ms` vs `4,495.1 ms`), inference dominates latency as expected, whereas on the matched `unstructured_clean_valve` invoice `pg_trgm` top-5 pruning cut prompt tokens **87.6%** (`6,860` unpruned on `reference` down to `848` on `operated` and `retrieval_only`) so cold-text inference stayed within Groq's TPM quota.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (124 specs incl. pg_temp shadowing, EDI spec contradictions & lock-contention tests) against isolated payproof_test DB
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
# Frontend checks (apps/web/src/ -> checked-in static/)
cd apps/web && node ./node_modules/typescript/bin/tsc --noEmit && node --test ../../tests/frontend/*.test.mjs
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
