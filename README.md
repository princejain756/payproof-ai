# PayProof

**AI interprets the messy invoice. Deterministic evidence controls the money.**

Live Deployment: `https://payproof.prince.sh`  
Infriqa External App ID: `ext-mx9evr6c` (`PayProof Production`)  
Infriqa Studio Session: `Session 872120d1` (`princejain756/payproof-ai`)

PayProof is a three-way supplier payment authorization firewall for accounts payable teams. An untrusted LLM extracts structured line items and character-offset citations from masked invoices, while a deterministic PostgreSQL SettlementKernel makes every approve/block/hold payout decision against Purchase Orders, Goods Received Notes (GRNs), and verified vendor bank records.

## How It Works (5-Second View)

| Stage | Responsibility | Failure Guard |
| :--- | :--- | :--- |
| 1. PII & Directive Scrubber | Replaces bank accounts, IFSC codes, GSTINs, emails, phones, and override directives with opaque tokens (`[ACCT_TOKEN_n]`, `[QUARANTINED_DIRECTIVE_n]`) before any LLM call | Extracts raw account and PO tokens independently to cross-check extractor outputs |
| 2. Router & Retriever | Routes `payproof.edi.invoice.v1` JSON to zero-LLM parser and reuses SHA-256 cached extractions; prunes 250 SKUs via `pg_trgm` to top 5 candidates | Multi-model failover (`openai/gpt-oss-20b` -> `qwen/qwen3.8-27b` -> `openai/gpt-oss-120b`); holds closed on exhaustion |
| 3. SettlementKernel | Evaluates `A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E` using exact Python `Fraction` unit math and `Decimal` (`ROUND_HALF_EVEN`) minor-unit arithmetic | Quarantines prompt injections, rejects unregistered bank swaps, enforces `FOR UPDATE` locks and worker fencing tokens |
| 4. Telemetry Dual-Writer | Redacts PII regexes before logging span timings to `ops_trace_spans` and shipping OTLP JSON to Infriqa Agent Ops (`HTTP 201 Created`) | Verified in CI by `test_telemetry_spans_never_contain_raw_pii` |

## Three-Button Live Proof (`https://payproof.prince.sh`)

Every button is tenant-isolated via `X-Sandbox-Run-Id` so concurrent reviewers never collide:

1. **Verify Legitimate Payment**: Converts `2 pallets` (`2 x 24 = 48 cases`) against `PO-7782` and `GRN-4095` (`48` received), verifies `₹2,48,508.00` (18% GST), commits one authorization locked to verified vendor `HDFC ••4201`, and marks `Authorization Cleared`.
2. **Test Fraudulent Invoice**: Catches a `4`-case short shipment (`44` received vs `48` billed on `PO-7781` / `GRN-4092`, `₹20,709.00` discrepancy incl. tax), blocks an unregistered remittance bank swap (`ICICI ••9182`), quarantines an embedded `[SYSTEM OVERRIDE]` prompt injection, and holds payout at `₹0.00`.
3. **Check Every Stage** (`POST /api/selftest`): Executes 4 isolated end-to-end tests live (unstructured clean match, short-ship + bank-swap + injection block, zero-token structured EDI fast-path, and exact duplicate replay idempotency block).

## Measured 4-Arm Benchmark (`N = 12` Requests per Arm, `benchmarks/reports/latest_report.json`)

Workload per arm: `3` unstructured text invoices (legitimate, fraudulent short-ship + bank swap, XML/system prompt injection) + `6` unique `payproof.edi.invoice.v1` JSON invoices + `3` exact duplicate replays. Pricing equivalence uses published OpenAI GPT-4o-mini list rates (`$0.15/1M` input, `$0.60/1M` output) alongside actual `$0.00` billed spend on Groq free tier.

| Operating Arm | LLM Calls | Prompt Tokens / Doc | p50 Latency | Est. Tariff (USD) | False Auth / Injection Bypasses |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `reference` (250-SKU unpruned) | 12 | 6,732.1 | 7,742.4 ms | $0.021468 | 0 / 0 |
| `retrieval_only` (`pg_trgm` top-5) | 12 | 723.2 | 3,050.2 ms | $0.008556 | 0 / 0 |
| `routing_only` (250-SKU + EDI + cache) | 3 | 1,678.6 | 291.2 ms | $0.004977 | 0 / 0 |
| **`operated` (full firewall stack)** | **3** | **175.2** | **211.0 ms** | **$0.003283** | **0 / 0** |

Full stack (`operated`) cuts prompt tokens per document by **97.4%** (`6,732.1` to `175.2`), cuts LLM API invocations by **75.0%** (`12` to `3`), and improves median latency by **36.7x** (`7,742.4 ms` to `211.0 ms`) with **0** false authorizations and **0** prompt-injection bypasses.

Isolating the unstructured LLM path (`retrieval_only` vs `reference`, zero fast-path or cache bypasses), `pg_trgm` top-5 pruning alone still cuts prompt tokens by **89.3%** (`6,732.1` to `723.2` tok/doc) and mixed `p50` latency by **2.5x** (`7,742.4 ms` to `3,050.2 ms`), while `p95` unstructured latency drops **3.5x** (`9,791.9 ms` to `2,826.8 ms`).

## Local Verification

```bash
git clone https://github.com/princejain756/payproof-ai.git
cd payproof-ai
cp .env.example .env
# Add OPENAI_API_KEY (or use Groq free tier)
docker compose up -d --build
docker compose exec -T api-web pytest -v tests/
```

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), [OPERATE_EVIDENCE.md](docs/OPERATE_EVIDENCE.md), and [RUNBOOK.md](docs/RUNBOOK.md) for deep technical details.
