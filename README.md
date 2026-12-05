# PayProof

**AI interprets unstructured invoice text. Deterministic PostgreSQL invariants control every rupee.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a privilege-separated supplier payment firewall for accounts payable teams. An untrusted language model extracts structured line items and character-offset citations from pre-scrubbed invoice text, while a transactional PostgreSQL `SettlementKernel` commits or blocks every payout inside a single lease-fenced transaction against Purchase Orders, Goods Received Notes (GRNs), GSTINs, contract currencies, and verified vendor bank accounts.

## System Architecture

```mermaid
flowchart LR
  User["Operator / Judge UI (React 19 Obsidian Vault)"] -->|"POST /api/runs + X-Sandbox-Run-Id"| API["api-web (FastAPI)"]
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

![Infriqa Managed Studio 3-Node Architecture Canvas](docs/assets/infriqa-studio-canvas.png)

## Live Production Console

![PayProof Live Firewall Blocking Overbill and Bank Swap](docs/assets/payproof-live-console.png)

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces bank accounts, IFSCs, IBANs, GSTINs, emails, phones, and override directives (`[SYSTEM OVERRIDE...]`, `<system>`, role prefixes) pre-LLM | Extracts raw GSTIN, account, IFSC, PO, and total tokens independently before overlap masking |
| 2. Router & Retriever | Routes `payproof.edi.invoice.v1` JSON to a strict deterministic parser and hits tenant-scoped SHA-256 replay cache; prunes 250 SKUs via `pg_trgm` to top 5 candidates | Schema-validates every EDI field; failovers across fallback models and holds closed (`HELD_UPSTREAM_DEGRADED`) on exhaustion |
| 3. Single-Tx SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` using exact `Fraction` dimensional math, minor-unit `Decimal` arithmetic, and aggregated per-SKU GRN limits | Requires an active vendor legal-name match plus GSTIN verification when present in the document. Checks contract currency, source line items and money, and worker fencing inside one commit |
| 4. Single-Trace OTLP Writer | Records nanosecond `ops_trace_spans` and exports redacted OTLP JSON under one continuous `trace_id` per job to Infriqa Agent Ops | Verified live via `POST /api/runs`, `POST /api/selftest`, and `test_telemetry_spans_never_contain_raw_pii` |

## Live Verification Controls (`https://payproof.prince.sh`)

Every scenario runs inside an isolated tenant (`X-Sandbox-Run-Id`) verified on reads with 24-hour expiry:

1. **Legitimate PO (`PO-7782`)**: Converts `2 pallets` (`48 cases`) against `GRN-4095`, verifies `₹2,48,508.00` (18% GST), commits one positive entitlement locked to `HDFC Bank ••4201`, and renders matching source highlights.
2. **Fraud & Bank Swap (`PO-7781`)**: Strips `[SYSTEM OVERRIDE]` into `[QUARANTINED_DIRECTIVE_1]` before inference, catches the `4`-case short shipment (`44` received vs `48` billed on `GRN-4092`, `₹20,709.00` overbill), rejects `ICIC0009182 ••9182`, and keeps `authorized_amount_minor` at `0`.
3. **Self-Test Suite & Replay**: Runs 4 live end-to-end checks concurrently (valid match, fraud + swap + quarantine, 0-token EDI fast-path, and duplicate replay block).

## Live Interleaved 4-Arm Benchmark (`N = 13` Requests per Arm, `52` Total)

Live run on `https://payproof.prince.sh` recorded at `2026-12-05T08:08:19Z` (`benchmarks/reports/latest_report.json`). The runner interleaves `13` submissions per arm (`5` unstructured invoices including `2` clean and `3` distinct adversarial vectors, `5` structured `payproof.edi.invoice.v1` feeds, and `3` exact replays), spaces each LLM-bound submission by `4.0s`, records every retry attempt, and separates first-attempt from eventual accuracy. Modeled tariffs use GPT-4o-mini list pricing (`$0.15/1M` input, `$0.60/1M` output) while executing on Groq's free tier. Run `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh` to reproduce.

| Operating Arm | LLM Calls (Attempts) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | Mixed p50 (p95) | Unstructured p50 (p95) | Est. Tariff | 1st / Eventual Acc. | False Auth / Rej / Bypasses |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 46 (138) | 0 / 0 | 11 | 1,053.4* | 25,514.3 ms (25,871.4) | 25,335.6 ms (25,536.7) | $0.003392 | 15.4% / 15.4% | 0 / 0 / 0 |
| `retrieval_only` (`pg_trgm` top-5) | 13 (23) | 0 / 0 | 0 | 853.0 | 4,520.5 ms (4,788.8) | 4,417.4 ms (4,719.5) | $0.006711 | 100.0% / 100.0% | 0 / 0 / 0 |
| `routing_only` (250-SKU + EDI + cache) | 24 (72) | 7 / 0 | 6 | 0.0* | 662.3 ms (25,934.7) | 25,545.1 ms (26,135.7) | $0.000000 | 53.8% / 53.8% | 0 / 0 / 0 |
| **`operated` (full stack)** | **5 (8)** | **7 / 1** | **0** | **316.6** | **667.0 ms (4,726.6)** | **2,990.6 ms (4,780.2)** | **$0.002481** | **100.0% / 100.0%** | **0 / 0 / 0** |

*\*Note on failed unpruned calls: failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's rolling TPM limit rejects ~6,847-token 250-SKU prompts. Only `2/13` `reference` calls completed (`6,848` and `6,846` prompt tokens; `11/13` held closed) and `0/6` LLM-bound `routing_only` calls completed (`7/7` EDI fast-path calls succeeded).*

Compared against `retrieval_only` (where `pg_trgm` pruning already enabled `13/13` completions at `100.0%` accuracy), full `operated` cuts prompt tokens **62.9%** (`853.0` to `316.6` tok/doc), cuts modeled tariff **63.0%** (`$0.006711` to `$0.002481`), and cuts mixed `p50` latency **6.8x** (`4,520.5 ms` to `667.0 ms`) with **100.0%** first-attempt and eventual accuracy (`0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses). Compared against completed unpruned `reference` prompts (`6,847.0` prompt tok/doc), `pg_trgm` pruning shrinks prompt size by **87.5%** (`retrieval_only`) and the full `operated` pipeline averages **95.4%** fewer prompt tokens across the mixed workload (`38.3x` faster `p50` than `reference` at `25,514.3 ms`).

## Local Verification & Walk-Through

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq OpenAI-compatible key)
docker compose up -d --build
docker compose exec -T api-web pytest -v tests/
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md).
