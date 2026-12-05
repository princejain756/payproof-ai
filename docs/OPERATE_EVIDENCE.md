# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (3-node architecture canvas: PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion**: `payproof/telemetry/otlp.py` strips sensitive digits/IFSCs/emails via regex, writes sanitized spans locally to `ops_trace_spans`, and dual-ships OTLP JSON to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`).

## 2. Production Ablation Benchmark (`2026-12-04T20:07:51Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

| Arm | N | LLM Calls | EDI Fast-Path | Replay Cache Hits | Total Prompt Tokens | Tokens / Doc | p50 ms | p95 ms | Est. List Tariff | Billed Spend | False Auth | Injection Bypasses |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `reference` | 12 | 12 | 0 | 0 | 80,785 | 6,732.1 | 7,742.4 | 9,791.9 | $0.021468 | $0.00 | 0 | 0 |
| `retrieval_only` | 12 | 12 | 0 | 0 | 8,679 | 723.2 | 3,050.2 | 6,881.9 | $0.008556 | $0.00 | 0 | 0 |
| `routing_only` | 12 | 3 | 8 | 1 | 20,143 | 1,678.6 | 291.2 | 9,372.7 | $0.004977 | $0.00 | 0 | 0 |
| `operated` | 12 | 3 | 8 | 1 | 2,102 | 175.2 | 211.0 | 2,826.8 | $0.003283 | $0.00 | 0 | 0 |

Workload mix (`N=12` per arm): `3` unstructured text invoices (`25%`), `6` structured `payproof.edi.invoice.v1` feeds (`50%`), and `3` exact duplicate replays (`25%`). Even on the `100%` LLM-executed `retrieval_only` arm (no EDI fast-path, no cache), `pg_trgm` top-5 pruning cuts prompt tokens by **89.3%** (`6,732.1 -> 723.2` tok/doc) and lowers `p50` latency **2.5x** (`7,742.4 ms -> 3,050.2 ms`), while full `operated` cuts tail `p95` latency **3.5x** (`9,791.9 ms -> 2,826.8 ms`).

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-aeb73204-f542-4525-a6ab-e488ff183bf7`
- `chatcmpl-fad2ddec-d96c-428c-8b4d-085ad9b3e6c1`
- `chatcmpl-5d7bc423-ca00-4645-904a-f58a5b16ab0e`

## 3. Reliability, Crash Recovery & Concurrency Evidence

- **Worker `SIGKILL` Lease Recovery** (`POST /api/runs/crash-recovery-test`): Spawns an isolated Python process claiming a job at `fencing_token = 1`, terminates it via `SIGKILL`, expires the lease, reclaims via `verify-worker` at `fencing_token = 2`, runs a SQL write probe at `WHERE fencing_token = 1` (`0` rows affected), and commits `1` authorization.
- **50-Way Concurrent Lock** (`tests/concurrency/test_entitlement_lock.py`): Launches 50 async tasks submitting the identical invoice simultaneously; PostgreSQL `FOR UPDATE` row locks + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` ensure `1` committed authorization and `49` clean duplicate blocks.
- **Full Pytest Suite**: `14/14` passing in `1.32s` inside `payproof-api-web-1` against `postgres:16-alpine` (`pg_trgm` enabled).
