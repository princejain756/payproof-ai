# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion**: `payproof/telemetry/otlp.py` stores nanosecond `start_time_ns` and `end_time_ns` per span under one `trace_id` per job, redacts sensitive digits/IFSCs/emails, dual-ships OTLP JSON batches to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`), and stamps delivery status per exported `span_id`.

## 2. Production 4-Arm Per-Row Auditable Benchmark (`2026-12-05T07:14:38Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

Workload (`N=12` per arm): `4` unstructured text invoices (clean `PO-7782` valve, held-out `PO-7791` `SKU-FLANGE-118`, fraud short-ship+swap `PO-7781`, XML prompt injection), `5` varied `payproof.edi.invoice.v1` JSON feeds across `PO-7790`/`PO-7791`/`PO-7792` and `VND-SHARMA`/`VND-APEX`, and `3` exact duplicate replays. Every row's expected/actual outcome, token count, provider attempts, and wall-clock elapsed time (including retries) is recorded in `benchmarks/reports/latest_report.json`.

| Arm | N | LLM Calls (Attempts) | EDI Fast-Path | Replay Cache Hits | Degraded Holds | Prompt Tok / Doc | Mixed p50 (p95) ms | Unstructured p50 (p95) ms | Est. Tariff | Accuracy | False Auth / Rej / Bypasses |
| :--- | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :---: | ---: | ---: | :---: |
| `reference` | 12 | 12 (24) | 0 | 0 | 0 | 6,834.5 | 9,652.2 (81,398.2) | 9,441.9 (65,060.6) | $0.020929 | 100.0% | 0 / 0 / 0 |
| `retrieval_only` | 12 | 12 (22) | 0 | 0 | 0 | 828.9 | 4,407.8 (9,476.5) | 4,884.8 (6,849.5) | $0.008892 | 100.0% | 0 / 0 / 0 |
| `routing_only` | 12 | 5 (15) | 7 | 0 | 1 | 2,270.8 | 348.2 (148,057.5) | 115,131.1 (149,061.1) | $0.007159 | 91.7% | 0 / 0 / 0 |
| `operated` | 12 | 4 (7) | 7 | 1 | 0 | 267.9 | 235.3 (6,805.4) | 3,744.8 (8,574.0) | $0.003259 | 100.0% | 0 / 0 / 0 |

Key takeaways:
- Full `operated` cuts prompt tokens **96.1%** (`6,834.5` to `267.9`), cuts mixed median latency **41.0x** (`9,652.2 ms` to `235.3 ms`), and cuts `p95` tail latency **12.0x** (`81,398.2 ms` to `6,805.4 ms`) with **100.0%** decision accuracy (`0/48` false auth, `0` false rejects, `0/12` adversarial bypasses).
- `routing_only` suffered `1` `HELD_UPSTREAM_DEGRADED` rate/token exhaustion on `unstructured_fraud_bank_swap` (`91.7%` accuracy) because its unpruned 250-SKU prompt burned ~6,800 tokens, proving why `pg_trgm` retrieval is operationally mandatory alongside fast-path routing.
- On `retrieval_only` alone (`100%` LLM execution, zero fast-path), `pg_trgm` top-5 pruning cut prompt tokens **87.9%** (`6,834.5` to `828.9`) and unstructured `p95` tail latency **9.5x** (`65,060.6 ms` to `6,849.5 ms`).

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-c0589bae-09ee-4383-b7e8-88b6144528a1`
- `chatcmpl-1effafe2-4e63-4e61-b12f-073f55c12e79`
- `chatcmpl-6433292a-dbb7-4e84-b453-ae5cb2b137fe`

## 3. Reliability, Crash Recovery & Concurrency Evidence

- **Worker `SIGKILL` Commit-Boundary Lease Recovery** (`POST /api/runs/crash-recovery-test` + `tests/integration/test_worker_recovery.py`): Spawns an isolated Python process claiming a job at `fencing_token = 1`, terminates it via `SIGKILL`, forces lease expiry, completes atomic settlement via `recovery-worker-2` at `fencing_token = 2`, and proves a stale token-1 `evaluate_and_commit` call is rejected (`stale_rejected: true`, `1` authorization, `48` paid units).
- **50-OS-Thread Concurrent Lock** (`tests/concurrency/test_entitlement_lock.py`): Synchronizes 50 independent OS threads (`threading.Barrier(50)` with separate `psycopg.connect` database connections) submitting the same invoice simultaneously; `SELECT ... FOR UPDATE` + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` enforce `1` `AUTHORIZED`, `49` `BLOCKED`, and exactly `48` debited units.
- **Full Pytest Suite**: `61/61` passing in `3.14s` inside `payproof-api-web-1` against `postgres:16-alpine` (`pg_trgm` enabled).
