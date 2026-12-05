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
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` using exact `Fraction` dimensional math, minor-unit `Decimal` arithmetic, and aggregated per-SKU GRN limits | Requires source-grounded supplier identity, GSTIN verification when present, labeled source invoice ID, per-line monetary evidence, and worker fencing inside one commit |
| 4. Single-Trace OTLP Writer | Records nanosecond `ops_trace_spans` and exports redacted OTLP JSON under one continuous `trace_id` per job to Infriqa Agent Ops | Verified live via `POST /api/runs`, `POST /api/selftest`, and `test_telemetry_spans_never_contain_raw_pii` |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated tenant (`X-Sandbox-Run-Id`) verified on reads with 24-hour expiry:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Strips `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0`.
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Benchmark (`N = 13` Cases / Arm, `52` Scored Cases, `106` Submitted Jobs)

Live run on `https://payproof.prince.sh` recorded at `2026-12-05T08:48:56Z` (`benchmarks/reports/latest_report.json`). The runner interleaves `13` cases per arm (`5` cold unstructured text invoices with `2` clean and `3` distinct adversarial vectors, `5` structured `payproof.edi.invoice.v1` JSON feeds, and `3` exact replays), spaces every LLM-bound submission by `4.0s`, records first-request latency separately from total retry-inclusive latency, and checks exact authorized minor amounts, beneficiary IFSCs, masked bank accounts, and expected policy block reasons. Modeled tariffs use GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier. Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | Scored (Submitted / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) | Cold Text p50 | EDI / Replay p50 | Est. Tariff | 1st / Eventual Acc. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 13 (49 / 147) | 0 / 0 | 12 | 526.8* | 6,369.7 ms (25,536.3) | 6,359.5 ms (1st) | n/a (TPM holds) | $0.001793 | 7.7% / 7.7% |
| `retrieval_only` (`pg_trgm` top-5) | 13 (13 / 23) | 0 / 0 | 0 | 853.0 | 4,659.9 ms (4,659.9) | 4,509.8 ms | 4,644.0 / 4,678.5 ms | $0.006749 | 100.0% / 100.0% |
| `routing_only` (250-SKU + EDI + cache) | 13 (31 / 72) | 7 / 0 | 6 | 0.0* | 816.3 ms (816.3) | 6,380.8 ms (1st) | 508.6 / 816.3 ms | $0.000000 | 53.8% / 53.8% |
| **`operated` (full stack)** | **13 (13 / 10)** | **7 / 1** | **0** | **319.6** | **517.7 ms (517.7)** | **4,650.1 ms** | **361.3 / 513.8 ms** | **$0.002432** | **100.0% / 100.0%** |

*\*Note on failed unpruned calls: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM limit rejects ~6,848-token 250-SKU prompts. Only `1/13` `reference` cases completed (`6,848` prompt tokens; `12/13` held fail-closed) and `0/6` LLM-bound `routing_only` cases completed (`7/7` EDI fast-path cases succeeded; `0` false authorizations across all `106` submitted jobs and `252` provider attempts).*

Compared against `retrieval_only` (`13/13` completed cleanly via `pg_trgm` top-5 pruning at `100.0%` verified accuracy), full `operated` cuts prompt tokens **62.5%** (`853.0` to `319.6` tok/doc), cuts modeled tariff **64.0%** (`$0.006749` to `$0.002432`), and cuts mixed-workload `p50` latency **9.0x** (`4,659.9 ms` to `517.7 ms`, `0` retries) while maintaining **100.0%** first-attempt and eventual accuracy (`0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses). On cold unstructured free-text alone, `operated` executes in `4,650.1 ms` `p50` (`retrieval_only`: `4,509.8 ms`) vs `6,359.5 ms` first-request `p50` on unpruned `reference`, where `pg_trgm` trims unpruned prompts by **87.5%** (`6,848` tokens on the completed `reference` doc to `853.0` avg on `retrieval_only`) so calls stay within provider TPM quotas.

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
# Run pytest against a clean Postgres container (or pause verify-worker first)
docker compose pause verify-worker && docker compose exec -T api-web pytest -v tests/ && docker compose unpause verify-worker
docker compose exec -T api-web python3 scripts/verify_natural_lease_expiry.py
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
