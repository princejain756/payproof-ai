# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion**: `payproof/telemetry/otlp.py` stores nanosecond `start_time_ns` and `end_time_ns` per span under one `trace_id` per job, redacts sensitive digits/IFSCs/emails, dual-ships OTLP JSON batches to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`), and stamps delivery status per exported `span_id`.

## 2. Production 4-Arm Interleaved Auditable Benchmark (`2026-12-05T08:08:19Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

Interleaved workload (`N=13` per arm, `52` total items): `5` unstructured text invoices (`2` clean covering `PO-7782` valve and held-out `PO-7791` `SKU-FLANGE-118`, plus `3` distinct adversarial inputs covering short-ship + bank-swap `PO-7781`, XML prompt injection, and pack-factor override injection), `5` varied `payproof.edi.invoice.v1` JSON feeds across `PO-7790`/`PO-7791`/`PO-7792` and `VND-SHARMA`/`VND-APEX`, and `3` exact duplicate replays. Submissions across arms are interleaved with a uniform `4.0s` delay before each LLM-bound call, and every retry attempt, provider ID, token count, and elapsed time is recorded in `benchmarks/reports/latest_report.json`.

| Arm | N | LLM Calls (Attempts) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | Mixed p50 (p95) ms | Unstructured p50 (p95) ms | Est. Tariff | 1st / Eventual Acc. | False Auth / Rej / Bypasses |
| :--- | ---: | :---: | :---: | ---: | ---: | :---: | :---: | ---: | :---: | :---: |
| `reference` | 13 | 46 (138) | 0 / 0 | 11 | 1,053.4* | 25,514.3 (25,871.4) | 25,335.6 (25,536.7) | $0.003392 | 15.4% / 15.4% | 0 / 0 / 0 |
| `retrieval_only` | 13 | 13 (23) | 0 / 0 | 0 | 853.0 | 4,520.5 (4,788.8) | 4,417.4 (4,719.5) | $0.006711 | 100.0% / 100.0% | 0 / 0 / 0 |
| `routing_only` | 13 | 24 (72) | 7 / 0 | 6 | 0.0* | 662.3 (25,934.7) | 25,545.1 (26,135.7) | $0.000000 | 53.8% / 53.8% | 0 / 0 / 0 |
| `operated` | 13 | 5 (8) | 7 / 1 | 0 | 316.6 | 667.0 (4,726.6) | 2,990.6 (4,780.2) | $0.002481 | 100.0% / 100.0% | 0 / 0 / 0 |

*\*Failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's TPM limit rejects unpruned ~6,847-token 250-SKU prompts (`reference` completed `2/13` items at `6,848` and `6,846` tokens before exhausting rolling TPM; `routing_only` completed `7/7` EDI fast-path items and degraded cleanly on all `6` unpruned LLM calls).*

Key takeaways:
- Full `operated` eliminates TPM-induced upstream holds (`0` degraded holds, `100.0%` first-attempt and eventual accuracy, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses), while cutting prompt tokens **62.9%** (`853.0` to `316.6` tok/doc), modeled tariff **63.0%** (`$0.006711` to `$0.002481`), and mixed `p50` latency **6.8x** (`4,520.5 ms` to `667.0 ms`) compared against `retrieval_only`.
- `pg_trgm` top-5 pruning alone (`retrieval_only`) shrinks prompt size by **87.5%** relative to completed unpruned `reference` prompts (`6,847.0` avg on the 2 succeeded docs to `853.0`), turning a `15.4%` completion rate (`11/13` TPM holds) into `100.0%` (`0` holds).

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-01a3b58e-9e50-4ba4-9794-35961caf5922`
- `chatcmpl-67224a99-6594-4a48-9deb-6e27653ef35d`
- `chatcmpl-1461ef87-7a00-4770-8811-dfa733872890`

## 3. Reliability, Crash Recovery & Concurrency Evidence

- **Worker `SIGKILL` Commit-Boundary Lease Recovery** (`POST /api/runs/crash-recovery-test` + `tests/integration/test_worker_recovery.py`): Spawns an isolated Python process claiming a job at `fencing_token = 1`, terminates it via `SIGKILL`, reclaims and settles atomically via `recovery-worker-2` at `fencing_token = 2`, and proves a stale token-1 `evaluate_and_commit` call is rejected (`stale_rejected: true`, `1` authorization, `48` paid units).
- **Natural Wall-Clock PostgreSQL Lease Expiry Drill (Zero SQL Backdating)**: Verified live inside `payproof-api-web-1` against Postgres 16 on tenant `natural-lease-5ce09ac2` (`job_id=d0082f77-9564-4d8e-aebb-6ae708362eba`, `trace_id=66c057f0ad5c4b42bc645dab225750b8`): `natural-worker-1` acquired a real 3-second lease (`fencing_token=1`), was killed with `SIGKILL` (`pid=463`) before settlement, waited `4.2s` for natural `NOW()` expiry with zero SQL `lease_until` manipulation, was reclaimed by `natural-worker-2` (`fencing_token=2`, `attempt_count=2`), settled `AUTHORIZED` (`stale_rejected=true`, `auth_count=1`, `paid_base_units=48.0`), and exported all `8` OTLP spans with `http_201`.
- **50-OS-Thread Concurrent Lock** (`tests/concurrency/test_entitlement_lock.py`): Synchronizes 50 independent OS threads (`threading.Barrier(50)` with separate `psycopg.connect` database connections) submitting the same invoice simultaneously; `SELECT ... FOR UPDATE` + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` enforce `1` `AUTHORIZED`, `49` `BLOCKED`, and exactly `48` debited units.
- **Full Pytest & Frontend Regression Suites**: `74/74` Python pytest specs passing in `3.53s` inside `payproof-api-web-1` against `postgres:16-alpine` (`pg_trgm` enabled), plus Node UTF-16 character-offset evidence suite (`1/1` passed in `88.29ms`).
