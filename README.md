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
  Worker["verify-worker (60s renewable lease + fencing_token)"] -->|"FOR UPDATE SKIP LOCKED"| PG
  Worker -->|"1. Scrub PII + quarantine directives pre-LLM"| Scrubber["scrubber.py"]
  Scrubber -->|"2. Zero-LLM EDI JSON / SHA-256 replay / pg_trgm top-5"| Extractor["extractor.py"]
  Extractor -->|"Masked invoice + top-5 SKUs"| LLM["Groq LLM Failover (gpt-oss-20b)"]
  LLM -->|"Untrusted candidate claims"| Kernel["SettlementKernel (Single Atomic Tx)"]
  PG -->|"FOR UPDATE po_lines + vendors.gstin + grn_lines"| Kernel
  Kernel -->|"Atomic debit + payment_authorizations + verification_jobs"| PG
  Worker -->|"Sanitized stored-timestamp spans"| Infriqa["Infriqa Agent Ops OTLP (/otel-json)"]
```

![Infriqa Managed Studio Proposal Canvas (External Multi-Container App ext-mx9evr6c)](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces bank accounts, IFSCs, IBANs, GSTINs, emails, phones, and override directives (`[SYSTEM OVERRIDE...]`, `<system>`, role prefixes) pre-LLM | Extracts raw GSTIN, account, IFSC, PO, and total tokens independently before overlap masking |
| 2. Router & Retriever | Routes `payproof.edi.invoice.v1` JSON to a strict deterministic parser and hits tenant-scoped SHA-256 replay cache; prunes 250 SKUs via `pg_trgm` to top 5 candidates | Schema-validates every EDI field; failovers across fallback models and holds closed (`HELD_UPSTREAM_DEGRADED`) on exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` using exact `Fraction` dimensional math, minor-unit `Decimal` arithmetic, and aggregated per-SKU GRN limits | Requires source-grounded supplier identity, GSTIN verification across text and EDI when present, row-bound pricing and per-line evidence citations (`all_lines_cited`), and worker fencing inside one commit |
| 4. Single-Trace OTLP Writer | Records nanosecond `ops_trace_spans` and exports redacted OTLP JSON under one continuous `trace_id` per job to Infriqa Agent Ops, draining transient `retry_pending` batches cleanly on the worker loop | Verified live via `POST /api/runs`, `POST /api/selftest`, background worker drain, and `test_telemetry_spans_never_contain_raw_pii` |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated tenant (`X-Sandbox-Run-Id`) verified on reads with 24-hour expiry:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Strips `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0`.
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Benchmark (`N = 13` Cases / Arm, `52` Scored Cases, `109` Submitted Jobs, `f593f01`)

Live run on `https://payproof.prince.sh` (`CODE_SHA=f593f01`) recorded at `2026-12-05T09:31:26Z` (`benchmarks/reports/latest_report.json`). The runner interleaves `13` cases per arm (`5` cold unstructured text invoices with `2` clean and `3` distinct adversarial vectors, `5` structured `payproof.edi.invoice.v1` JSON feeds, and `3` exact replays), spaces every LLM-bound submission by `4.0s`, records first-request latency separately from total retry-inclusive latency, and checks real persisted `payment_authorizations` rows (exact authorized minor amounts, beneficiary IFSCs, masked bank accounts) plus expected policy block reasons. Modeled tariffs use GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier. Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 13 (52 / 156) | 0 / 0 | 13 | 0.0* | 6,361.2 ms (25,659.3) | 6,352.0 ms (1st) | n/a (TPM holds) | $0.000000 | 0.0% / 0.0% |
| `retrieval_only` (`pg_trgm` top-5) | 13 (13 / 25) | 0 / 0 | 0 | 854.8 | 4,668.7 ms (4,668.7) | 4,668.7 ms | 4,671.0 / 4,513.1 ms | $0.006991 | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 13 (31 / 72) | 7 / 0 | 6 | 0.0* | 816.3 ms (822.6) | 6,432.6 ms (1st) | 536.0 / 822.6 ms | $0.000000 | 53.8% / 53.8% |
| **`operated` (full stack)** | **13 (13 / 9)** | **7 / 1** | **0** | **317.9** | **523.9 ms (523.9)** | **4,547.8 ms** | **383.3 / 523.9 ms** | **$0.002479** | **100.0% / 100.0%** |

*\*Note on failed unpruned calls: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM limit rejects unpruned 250-SKU prompts (`UPSTREAM_HTTP_429`). All `13/13` `reference` cases and all `6/6` LLM-bound `routing_only` cases held fail-closed (`7/7` EDI fast-path cases on `routing_only` succeeded; `0` false authorizations across all `109` submitted jobs and `262` provider attempts).*

Compared against `retrieval_only` (`13/13` completed cleanly via `pg_trgm` top-5 GIN index pruning at `100.0%` verified ledger-backed accuracy), full `operated` cuts prompt tokens **62.8%** (`854.8` to `317.9` tok/doc; `11,113` to `4,133` total prompt tokens), cuts modeled tariff **64.5%** (`$0.006991` to `$0.002479`), and cuts mixed-workload `p50` latency **8.9x** (`4,668.7 ms` to `523.9 ms`, `0` retries) while maintaining **100.0%** first-attempt and eventual accuracy (`0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses). On cold unstructured free-text alone, `operated` executes in `4,547.8 ms` `p50` (`retrieval_only`: `4,668.7 ms`), whereas unpruned `reference` (`0.0%` completion) and LLM-bound `routing_only` fail closed at provider TPM limits, proving `pg_trgm` pruning (`854.8` tok/doc) is operationally mandatory.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest against a clean isolated Postgres DB (or trap-unpause verify-worker locally)
trap 'docker compose unpause verify-worker >/dev/null 2>&1 || true' EXIT
docker compose pause verify-worker && docker compose exec -T api-web pytest -v tests/
docker compose exec -T api-web python3 scripts/verify_natural_lease_expiry.py
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
