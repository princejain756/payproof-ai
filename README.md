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

## Historical 4-Arm Benchmark (`N = 12` Requests per Arm)

The checked-in report records the live run from `2026-12-05T07:14:38Z`. It used 4 unstructured invoices, 5 EDI invoices and 3 replays per arm. Modeled pricing uses GPT-4o-mini list rates (`$0.15/1M` input, `$0.60/1M` output). The provider ran on Groq's free tier.

The current runner defaults to interleaving 13 submissions per arm with the same 4-second delay before each LLM-bound submission. It records each attempt, including degraded retries, and reports first-attempt and eventual accuracy separately. Run `python benchmarks/run_ablation.py --base-url http://localhost:8086` against a configured instance to generate a fresh report.

| Operating Arm | LLM Calls (Attempts) | Prompt Tok / Doc | Mixed p50 (p95) | Unstructured p50 (p95) | Est. Tariff | Accuracy | False Auth / Rej / Bypasses |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `reference` (250-SKU unpruned) | 12 (24) | 6,834.5 | 9,652.2 ms (81,398.2) | 9,441.9 ms (65,060.6) | $0.020929 | 100.0% | 0 / 0 / 0 |
| `retrieval_only` (`pg_trgm` top-5) | 12 (22) | 828.9 | 4,407.8 ms (9,476.5) | 4,884.8 ms (6,849.5) | $0.008892 | 100.0% | 0 / 0 / 0 |
| `routing_only` (250-SKU + EDI + cache) | 5 (15) | 2,270.8 | 348.2 ms (148,057.5) | 115,131.1 ms (149,061.1) | $0.007159 | 91.7% | 0 / 0 / 0 (1 hold) |
| **`operated` (full stack)** | **4 (7)** | **267.9** | **235.3 ms (6,805.4)** | **3,744.8 ms (8,574.0)** | **$0.003259** | **100.0%** | **0 / 0 / 0** |

Full `operated` cuts prompt tokens per document by **96.1%** (`6,834.5` to `267.9`), cuts mixed median latency by **41.0x** (`9,652.2 ms` to `235.3 ms`) and `p95` tail latency by **12.0x** (`81,398.2 ms` to `6,805.4 ms`), and eliminates TPM-induced upstream holds seen in `routing_only` (`1` degraded hold). Even on `retrieval_only` alone (zero EDI/cache bypass), `pg_trgm` top-5 pruning cuts prompt tokens **87.9%** (`6,834.5` to `828.9`) and unstructured `p95` latency **9.5x** (`65,060.6 ms` to `6,849.5 ms`).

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
