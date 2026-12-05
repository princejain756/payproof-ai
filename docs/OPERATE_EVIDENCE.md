# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion**: `payproof/telemetry/otlp.py` stores nanosecond `start_time_ns` and `end_time_ns` per span under one `trace_id` per job, redacts sensitive digits/IFSCs/emails, performs a bounded single-attempt hot-path OTLP export (`1.5s` timeout) to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`), and marks transient failures as `retry_pending` for asynchronous `drain_pending_otlp_traces()` retries on the `verify-worker` loop.

## 2. Production 4-Arm Interleaved Auditable Benchmark (`f593f01`, `2026-12-05T09:31:26Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

Interleaved workload (`52` scored cases across `4` arms = `13` cases/arm, `109` total submitted jobs, `262` provider attempts on commit `f593f01`): `5` cold unstructured text invoices (`2` clean covering `PO-7782` valve and held-out `PO-7791` `SKU-FLANGE-118`, plus `3` distinct adversarial inputs covering short-ship + bank-swap `PO-7781`, XML prompt injection, and pack-factor override injection), `5` varied `payproof.edi.invoice.v1` JSON feeds across `PO-7790`/`PO-7791`/`PO-7792` and `VND-SHARMA`/`VND-APEX`, and `3` exact duplicate replays. Submissions across arms interleave with a uniform `4.0s` delay before each LLM-bound call, record first-request latency separately from total retry latency, and validate real persisted `payment_authorizations` rows (exact `authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, and expected policy reason codes) in `benchmarks/reports/latest_report.json`.

| Arm | Scored (Sub. / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) ms | Cold Text p50 (1st) ms | EDI / Replay p50 ms | Est. Tariff | 1st / Eventual Acc. | False Auth / Rej / Bypasses |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :---: | :---: |
| `reference` | 13 (52 / 156) | 0 / 0 | 13 | 0.0* | 6,361.2 (25,659.3) | 6,352.0 (1st) | n/a | $0.000000 | 0.0% / 0.0% | 0 / 0 / 0 |
| `retrieval_only` | 13 (13 / 25) | 0 / 0 | 0 | 854.8 | 4,668.7 (4,668.7) | 4,668.7 | 4,671.0 / 4,513.1 | $0.006991 | 100.0% / 100.0% | 0 / 0 / 0 |
| `routing_only` | 13 (31 / 72) | 7 / 0 | 6 | 0.0* | 816.3 (822.6) | 6,432.6 (1st) | 536.0 / 822.6 | $0.000000 | 53.8% / 53.8% | 0 / 0 / 0 |
| `operated` | 13 (13 / 9) | 7 / 1 | 0 | 317.9 | 523.9 (523.9) | 4,547.8 | 383.3 / 523.9 | $0.002479 | 100.0% / 100.0% | 0 / 0 / 0 |

*\*Failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's TPM limit rejects unpruned 250-SKU prompts (`UPSTREAM_HTTP_429`): all `13/13` `reference` cases and all `6/6` LLM-bound `routing_only` cases held fail-closed, while `7/7` `routing_only` EDI fast-path cases completed deterministically.*

Key takeaways:
- Full `operated` eliminates TPM-induced upstream holds (`0` degraded holds, `100.0%` first-attempt and eventual accuracy across exact ledger authorizations, beneficiaries, and block reason verification; `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses), while cutting prompt tokens **62.8%** (`854.8` to `317.9` tok/doc; `11,113` to `4,133` total prompt tokens), modeled tariff **64.5%** (`$0.006991` to `$0.002479`), and mixed first-request `p50` latency **8.9x** (`4,668.7 ms` to `523.9 ms`) compared against 100%-completed `retrieval_only`.
- `pg_trgm` GIN-indexed top-5 pruning (`retrieval_only`) keeps unstructured prompts at `854.8` avg prompt tokens/doc, lifting LLM completion from `0.0%` (`13/13` TPM holds on unpruned `reference`) to `100.0%` (`0` holds).

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-3ec3b222-1fdf-476e-8841-c814bee9b5cd`
- `chatcmpl-c688794d-aa28-475f-84b0-189d8dde2ce4`
- `chatcmpl-40d706f9-726e-4f70-a43e-655353955242`

## 3. Reliability, Crash Recovery & Concurrency Evidence

- **Worker `SIGKILL` Commit-Boundary Lease Recovery** (`POST /api/runs/crash-recovery-test` + `tests/integration/test_worker_recovery.py`): Guarded by concurrency semaphore (`2` slots), runs an accelerated fencing probe (`probe_mode="accelerated_fencing_probe"`) that spawns an isolated Python process claiming a job at `fencing_token = 1`, terminates it via `SIGKILL`, reclaims and settles atomically via `recovery-worker-2` at `fencing_token = 2`, and proves a stale token-1 `evaluate_and_commit` call is rejected (`stale_rejected: true`, `1` authorization, `48` paid units).
- **Standalone Natural Wall-Clock PostgreSQL Lease Expiry Script (`scripts/verify_natural_lease_expiry.py`)**: Verified live inside `payproof-api-web-1` against Postgres 16 (`f593f01`) in an isolated test sandbox (`job_id=081143bc-eb8d-4c5e-87c8-71df298b6357`, `trace_id=5615766de953421db24b7ac198a482dd`, sandbox bearer redacted): `natural-worker-1` acquired a real 3-second lease (`fencing_token=1`), was killed with `SIGKILL` (`pid=41`) before settlement, waited `4.2s` for natural `NOW()` expiry with zero SQL `lease_until` manipulation, was reclaimed by `natural-worker-2` (`fencing_token=2`, `attempt_count=2`), settled `AUTHORIZED` (`stale_rejected=true`, `auth_count=1`, `paid_base_units=48.0`), and exported all `8` OTLP spans with `http_201`. Also covered automatically in `tests/integration/test_worker_recovery.py::test_natural_lease_expiry_without_sql_backdating`.
- **50-OS-Thread Concurrent Lock** (`tests/concurrency/test_entitlement_lock.py`): Synchronizes 50 independent OS threads (`threading.Barrier(50)` with separate `psycopg.connect` database connections) submitting the same invoice simultaneously; `SELECT ... FOR UPDATE` + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` enforce `1` `AUTHORIZED`, `49` `BLOCKED`, and exactly `48` debited units.
- **Full Pytest & Frontend Regression Suites**: `86/86` Python pytest specs passing in `6.06s` inside `payproof-api-web-1` against `postgres:16-alpine` (`pg_trgm` enabled), plus Node UTF-16 character-offset evidence suite (`1/1` passed in `117.75ms`).
