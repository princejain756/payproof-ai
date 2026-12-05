# PayProof

**AI interprets unstructured invoice text. Deterministic PostgreSQL invariants control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts structured line items and character-offset citations from pre-scrubbed invoice text, while a transactional PostgreSQL `SettlementKernel` commits or blocks every payout inside a single lease-fenced transaction against Purchase Orders, Goods Received Notes (GRNs), GSTINs, contract currencies, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (React 19 Console)"] -->|"POST /api/runs + X-Sandbox-Run-Id"| API["api-web (FastAPI)"]
  API -->|"Enqueue + initial span"| PG["PostgreSQL 16 + pg_trgm"]
  Worker["verify-worker (60s renewable lease + fencing_token)"] -->|"FOR UPDATE SKIP LOCKED (owner role)"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Zero-LLM EDI JSON / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs"| LLM["Groq LLM Failover (gpt-oss-20b)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx)"]
  PG -->|"FOR UPDATE po_lines + vendors.gstin + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations + verification_jobs"| PG
  Worker -->|"Sanitized stored-timestamp spans (24h retry drain)"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

|Stage|Responsibility|Failure Guard|
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces bank accounts (prioritizing bank-context 10-digit numbers over phone tokens), IFSCs, IBANs, GSTINs, emails, phones, and override directives pre-LLM | Extracts raw GSTIN, account, IFSC, PO, labeled payable totals, and unresolved adjustment signals independently before overlap masking |
| 2. Router & Retriever | Routes `payproof.edi.invoice.v1` JSON to a strict deterministic parser (blocking EDI credit/deposit/TDS/balance-due conflicts) and hits tenant-scoped SHA-256 replay cache; prunes 250 SKUs via `pg_trgm` to top 5 candidates | Schema-validates every EDI field; failovers across fallback models and holds closed (`HELD_UPSTREAM_DEGRADED`) on exhaustion; counts usage in append-only `provider_usage_ledger` |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` using exact `Fraction` dimensional math, minor-unit `Decimal` arithmetic, and aggregated per-SKU GRN limits | Partitions buyer vs supplier GSTINs, enforces unambiguous labeled payable totals, distinct 1-to-1 line citations, and RPC-only `payproof_api` DB writes (`enqueue_sandbox_verification`, zero direct table `INSERT/UPDATE/DELETE`) |
| 4. Non-Blocking OTLP Writer | Records nanosecond `ops_trace_spans` and defers HTTP OTLP shipping off the claim loop (`defer_otlp=True`) to `_otlp_drain_loop` with 24h retry persistence and continuous 5s heartbeats | Verified live via `POST /api/runs`, `POST /api/selftest`, isolated crash-recovery probe, multi-cycle `503` OTLP drain, and verbatim `docker compose` + rollback CI |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated tenant (`X-Sandbox-Run-Id`) verified on reads with automatic 24-hour sandbox expiry in the public demo (clearing temporary demo replay/ledger rows after 24h; production deployments disable tenant TTL for permanent invoice idempotency):

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Strips `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0`.
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Benchmark (`N = 13` Cases / Arm, `52` Scored Cases, `109` Submitted Jobs, `f59f21f`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=f59f21f`) recorded at `2026-12-05T10:56:30Z` (`benchmarks/reports/latest_report.json`). **Key result:** `8` of `13` `operated` cases avoided LLM inference (`7` deterministic EDI + `1` SHA-256 replay cache hit), and all `13` produced the exact expected ledger outcome on the first attempt (`100.0%` first-attempt and eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses).

The runner interleaves `13` cases per arm (`5` cold unstructured text invoices with `2` clean and `3` distinct adversarial vectors, `5` structured `payproof.edi.invoice.v1` JSON feeds, and `3` exact replays), spaces every LLM-bound submission by `4.0s`, records first-request latency separately from total retry-inclusive latency, and checks real persisted `payment_authorizations` rows (exact authorized minor amounts, beneficiary IFSCs, masked bank accounts, plus checking blocked cases never persist any authorization row). Modeled tariffs use GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier. Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 13 (52 / 156) | 0 / 0 | 13 (1st: 13) | 0.0* | 6,363.4 ms (25,611.0) | 6,385.4 ms (1st) | 25,611.0 / 25,546.6 ms | $0.000000 | 0.0% / 0.0% |
| `retrieval_only` (`pg_trgm` top-5) | 13 (13 / 26) | 0 / 0 | 0 (1st: 0) | 933.6 | 4,796.5 ms (4,796.5) | 4,664.0 ms | 4,796.5 / 4,840.5 ms | $0.006994 | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 13 (31 / 72) | 7 / 0 | 6 (1st: 6) | 0.0* | 381.8 ms (381.8) | 6,474.5 ms (1st) | 230.9 / 381.8 ms | $0.000000 | 53.8% / 53.8% |
| **`operated` (full stack)** | **13 (13 / 9)** | **7 / 1** | **0 (1st: 0)** | **321.8** | **384.5 ms (384.5)** | **4,480.7 ms** | **366.2 / 231.5 ms** | **$0.002675** | **100.0% / 100.0%** |

*\*Note on unpruned prompts: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM quota rejects unpruned 250-SKU prompts (`UPSTREAM_HTTP_429`). All `13/13` `reference` cases (`52` submissions, `156` provider attempts) and all `6/6` LLM-bound `routing_only` cases (`24` attempts across `6` cases) held fail-closed (`7/7` `routing_only` EDI fast-path cases passed; `0` false authorizations across all `109` submitted jobs and `263` provider attempts).*

Side-by-side latency and token attribution against `retrieval_only` (`13` retrieval submissions / `26` provider attempts, `100.0%` first-attempt and eventual accuracy): full `operated` cuts prompt tokens **65.5%** (`933.6` to `321.8` tok/doc; `12,137` to `4,183` total prompt tokens), cuts modeled tariff **61.8%** (`$0.006994` to `$0.002675`), and cuts mixed-workload `p50` latency **12.5x** (`4,796.5 ms` to `384.5 ms`) by routing `8/13` EDI and replay cases past LLM inference. On the `5` cold unstructured free-text cases alone, `operated` (`4,480.7 ms` cold-text `p50`) ran `183.3 ms` faster than `retrieval_only` (`4,664.0 ms`), while `pg_trgm` top-5 pruning kept every cold-text prompt (`848` prompt tokens on clean valve extraction vs `933.6` arm avg on `retrieval_only`) under Groq's TPM ceiling where `100%` of unpruned 250-SKU LLM calls hit `HTTP 429`.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest against a dedicated isolated Postgres database (never the live demo DB)
docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
docker compose exec -T verify-worker python3 scripts/verify_natural_lease_expiry.py
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
