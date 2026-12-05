# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion**: `payproof/telemetry/otlp.py` stores nanosecond `start_time_ns` and `end_time_ns` per span under one `trace_id` per job, redacts sensitive digits/IFSCs/emails, retries transient export errors (`0.25s`, `0.75s` backoff) to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`), and stamps delivery status per exported `span_id`.

## 2. Production 4-Arm Interleaved Auditable Benchmark (`2026-12-05T08:48:56Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

Interleaved workload (`52` scored cases across `4` arms = `13` cases/arm, `106` total submitted jobs, `252` provider attempts): `5` cold unstructured text invoices (`2` clean covering `PO-7782` valve and held-out `PO-7791` `SKU-FLANGE-118`, plus `3` distinct adversarial inputs covering short-ship + bank-swap `PO-7781`, XML prompt injection, and pack-factor override injection), `5` varied `payproof.edi.invoice.v1` JSON feeds across `PO-7790`/`PO-7791`/`PO-7792` and `VND-SHARMA`/`VND-APEX`, and `3` exact duplicate replays. Submissions across arms interleave with a uniform `4.0s` delay before each LLM-bound call, record first-request latency separately from total retry latency, and validate exact `authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, and expected policy reason codes in `benchmarks/reports/latest_report.json`.

| Arm | Scored (Sub. / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) ms | Cold Text p50 (1st) ms | EDI / Replay p50 ms | Est. Tariff | 1st / Eventual Acc. | False Auth / Rej / Bypasses |
| :--- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | :---: | :---: |
| `reference` | 13 (49 / 147) | 0 / 0 | 12 | 526.8* | 6,369.7 (25,536.3) | 6,359.5 (1st) | n/a | $0.001793 | 7.7% / 7.7% | 0 / 0 / 0 |
| `retrieval_only` | 13 (13 / 23) | 0 / 0 | 0 | 853.0 | 4,659.9 (4,659.9) | 4,509.8 | 4,644.0 / 4,678.5 | $0.006749 | 100.0% / 100.0% | 0 / 0 / 0 |
| `routing_only` | 13 (31 / 72) | 7 / 0 | 6 | 0.0* | 816.3 (816.3) | 6,380.8 (1st) | 508.6 / 816.3 | $0.000000 | 53.8% / 53.8% | 0 / 0 / 0 |
| `operated` | 13 (13 / 10) | 7 / 1 | 0 | 319.6 | 517.7 (517.7) | 4,650.1 | 361.3 / 513.8 | $0.002432 | 100.0% / 100.0% | 0 / 0 / 0 |

*\*Failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's TPM limit rejects unpruned ~6,848-token 250-SKU prompts (`reference` completed `1/13` cases at `6,848` tokens before exhausting rolling TPM; `routing_only` completed `7/7` EDI fast-path cases and degraded cleanly fail-closed on all `6` unpruned LLM calls).*

Key takeaways:
- Full `operated` eliminates TPM-induced upstream holds (`0` degraded holds, `100.0%` first-attempt and eventual accuracy across exact amount, beneficiary, and block reason verification; `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses), while cutting prompt tokens **62.5%** (`853.0` to `319.6` tok/doc), modeled tariff **64.0%** (`$0.006749` to `$0.002432`), and mixed first-request `p50` latency **9.0x** (`4,659.9 ms` to `517.7 ms`) compared against 100%-completed `retrieval_only`.
- `pg_trgm` top-5 pruning alone (`retrieval_only`) shrinks prompt size by **87.5%** relative to the completed unpruned `reference` prompt (`6,848` to `853.0` avg), lifting completion from `7.7%` (`12/13` TPM holds) to `100.0%` (`0` holds).

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-841a79d7-268a-4400-9a92-da79a1133675`
- `chatcmpl-c3d7de89-177e-4968-ab11-a13835d6601c`
- `chatcmpl-ebb68028-9c67-41f3-aacf-3db0d4dbf666`

## 3. Reliability, Crash Recovery & Concurrency Evidence

- **Worker `SIGKILL` Commit-Boundary Lease Recovery** (`POST /api/runs/crash-recovery-test` + `tests/integration/test_worker_recovery.py`): Spawns an isolated Python process claiming a job at `fencing_token = 1`, terminates it via `SIGKILL`, reclaims and settles atomically via `recovery-worker-2` at `fencing_token = 2`, and proves a stale token-1 `evaluate_and_commit` call is rejected (`stale_rejected: true`, `1` authorization, `48` paid units).
- **Standalone Natural Wall-Clock PostgreSQL Lease Expiry Script (`scripts/verify_natural_lease_expiry.py`)**: Verified live inside `payproof-api-web-1` against Postgres 16 on tenant `natural-lease-23ec4d84` (`job_id=ea765fae-335d-4001-b3a6-0f1fff321337`, `trace_id=ac91139ea37a4403ae7b1e1b07c0b550`): `natural-worker-1` acquired a real 3-second lease (`fencing_token=1`), was killed with `SIGKILL` (`pid=110`) before settlement, waited `4.201s` for natural `NOW()` expiry with zero SQL `lease_until` manipulation, was reclaimed by `natural-worker-2` (`fencing_token=2`, `attempt_count=2`), settled `AUTHORIZED` (`stale_rejected=true`, `auth_count=1`, `paid_base_units=48.0`), and exported all `8` OTLP spans with `http_201`. Also covered automatically in `tests/integration/test_worker_recovery.py::test_natural_lease_expiry_without_sql_backdating`.
- **50-OS-Thread Concurrent Lock** (`tests/concurrency/test_entitlement_lock.py`): Synchronizes 50 independent OS threads (`threading.Barrier(50)` with separate `psycopg.connect` database connections) submitting the same invoice simultaneously; `SELECT ... FOR UPDATE` + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` enforce `1` `AUTHORIZED`, `49` `BLOCKED`, and exactly `48` debited units.
- **Full Pytest & Frontend Regression Suites**: `84/84` Python pytest specs passing in `6.09s` inside `payproof-api-web-1` against `postgres:16-alpine` (`pg_trgm` enabled), plus Node UTF-16 character-offset evidence suite (`1/1` passed in `69.79ms`).
