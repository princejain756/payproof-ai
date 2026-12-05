# PayProof

**AI interprets unstructured invoice text. Deterministic verification invariants inside a fenced PostgreSQL transaction control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts candidate line items and character-offset citations from pre-scrubbed invoice text, while a deterministic Python `SettlementKernel` (`payproof/verification/kernel.py`) commits or blocks every payout inside a single lease-fenced PostgreSQL transaction against Purchase Orders, Goods Received Notes (GRNs), GSTINs, single-currency payable totals, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (React 19 Console)"] -->|"POST /api/runs + X-Sandbox-Run-Id"| API["api-web (FastAPI, zero-table payproof_api)"]
  API -->|"3 narrow SECURITY DEFINER RPCs only"| PG["PostgreSQL 16 + pg_trgm"]
  Worker["verify-worker (60s renewable lease + fencing_token)"] -->|"FOR UPDATE SKIP LOCKED (owner role)"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM (defense in depth)"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Closed-schema EDI JSON / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs"| LLM["Groq LLM Failover (gpt-oss-20b)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx + lease_until > NOW)"]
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
| 2. Router & Retriever | Enforces duplicate-key rejection and a strict closed schema on `payproof.edi.invoice.v1` JSON (recursive adjustment/balance check), hits tenant-scoped SHA-256 replay cache, and prunes 250 SKUs via `pg_trgm` to top 5 candidates | Fails closed without calling the LLM on malformed/duplicate-key EDI; fails safe to `HELD_UPSTREAM_DEGRADED` on upstream exhaustion; counts attempts in durable `provider_usage_ledger` |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` inside one `FOR UPDATE` PostgreSQL transaction enforcing unexpired lease (`lease_until > NOW()`) and `fencing_token` | Checks conflicting size/model specs BEFORE accepting SKU aliases, verifies mixed-currency absence, enforces row-bound per-line money consistency + distinct 1-to-1 citations (free text and EDI), and gives `api-web` (`payproof_api`) zero direct table `SELECT/INSERT/UPDATE/DELETE` access |
| 4. Non-Blocking Causal OTLP Writer | Records nanosecond-interval `ops_trace_spans`, links child spans to `request_validation_and_enqueue` (`parentSpanId`), redacts sensitive keys/GSTINs/IBANs/phones, and drains off the claim loop under PostgreSQL advisory locks | Prevents concurrent drainers from clobbering `http_201` status; verified live with `POST /api/runs`, `POST /api/selftest`, crash-recovery probe, and real `git worktree` prior-commit rollback CI |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated tenant (`X-Sandbox-Run-Id`) enforced inside PostgreSQL RPC `get_sandbox_job_bundle` with automatic 24-hour sandbox expiry in the public demo (clearing temporary demo replay/ledger rows after 24h; production deployments disable tenant TTL for permanent invoice idempotency):

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201` with `beneficiary_registry_hash`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Quarantines `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0` (while displaying `Pending` / `Not evaluated` until terminal settlement).
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Benchmark (`N = 13` Cases / Arm, `52` Scored Cases, `106` Submitted Jobs, `9f7e4f4`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=9f7e4f4`) recorded at `2026-12-05T11:33:18Z` (`benchmarks/reports/latest_report.json`). **Key result:** `8` of `13` `operated` cases avoided LLM inference (`7` deterministic EDI + `1` SHA-256 replay cache hit), and all `13` produced the exact expected ledger outcome on the first attempt (`100.0%` first-attempt and eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial vectors).

The runner interleaves `13` cases per arm (`5` cold unstructured text invoices with `2` clean and `3` distinct adversarial vectors, `5` structured `payproof.edi.invoice.v1` JSON feeds, and `3` exact replays), sleeps `4.0s` before each LLM-bound submission (pacing wait excluded from per-job latency), records first-request latency separately from retry-inclusive processing latency, and verifies persisted `payment_authorizations` rows (`authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, plus checking blocked rows never persist authorizations). Modeled cost uses GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier (`$0.00` actual billed). Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff (Billed) | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 13 (49 / 147) | 0 / 0 | 12 (1st: 12) | 527.7* | 6,451.0 ms (25,662.2) | 6,456.4 ms (1st) | 25,518.3 / 25,646.8 ms | $0.001862 ($0) | 7.7% / 7.7% |
| `retrieval_only` (`pg_trgm` top-5) | 13 (13 / 25) | 0 / 0 | 0 (1st: 0) | 866.6 | 4,780.7 ms (4,780.7) | 4,780.7 ms | 4,472.9 / 5,092.6 ms | $0.006660 ($0) | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 13 (31 / 72) | 7 / 0 | 6 (1st: 6) | 0.0* | 399.9 ms (399.9) | 6,315.6 ms (1st) | 353.0 / 371.6 ms | $0.000000 ($0) | 53.8% / 53.8% |
| **`operated` (full stack)** | **13 (13 / 9)** | **7 / 1** | **0 (1st: 0)** | **321.8** | **358.2 ms (358.2)** | **4,769.3 ms** | **205.3 / 353.1 ms** | **$0.002650 ($0)** | **100.0% / 100.0%** |

*\*Note on unpruned prompts: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM quota rejects unpruned ~6,860-token 250-SKU prompts (`UPSTREAM_HTTP_429`). Only `1/13` `reference` case succeeded (`unstructured_clean_valve`, `6,860` prompt tokens) while `12/13` held fail-closed, and `0/6` LLM-bound `routing_only` cases succeeded (`7/7` EDI cases passed; `0` false authorizations across all `106` submitted jobs and `253` provider attempts).*

Side-by-side latency and token attribution against `retrieval_only` (`13` retrieval submissions / `25` provider attempts, `100.0%` first-attempt and eventual accuracy): full `operated` cuts prompt tokens **62.9%** (`866.6` to `321.8` tok/doc; `11,266` to `4,183` total prompt tokens), cuts modeled GPT-4o-mini tariff **60.2%** (`$0.006660` to `$0.002650`; `$0.00` realized on Groq free tier), and shifts mixed-workload `p50` latency **13.3x** (`4,780.7 ms` to `358.2 ms`) because `8/13` EDI and replay cases bypass inference. On the `5` cold unstructured free-text cases alone, `operated` (`4,769.3 ms`) stayed essentially equal (`-11.4 ms`) to `retrieval_only` (`4,780.7 ms`), whereas on the matched `unstructured_clean_valve` invoice `pg_trgm` top-5 pruning cut prompt tokens **87.6%** (`6,860` unpruned on `reference` down to `848` on `operated` and `867` on `retrieval_only`) so cold-text inference stayed within Groq's TPM quota.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest (116 specs incl. adversarial financial-correctness corpus) against isolated payproof_test DB
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
