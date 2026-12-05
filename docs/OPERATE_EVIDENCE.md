# PayProof Operate Evidence

## 1. Infriqa Control Plane Integration

- **Infriqa Studio Repository**: `https://github.com/princejain756/payproof-ai` analyzed into `Session 872120d1` (PostgreSQL Database, FastAPI Backend, OpenAI/LLM Service).
- **Infriqa External App Registration**: Registered live deployment `https://payproof.prince.sh` under `PayProof Production` (`app_id=ext-mx9evr6c`). Why external multi-container hosting: Infriqa Free BETA Managed slots cap apps at `1` container and `512 MB`, returning `400 MANAGED_DOES_NOT_FIT` / `402 HOSTING_FREE_APP_LIMIT` on 3-container Docker Compose stacks (`api-web`, `verify-worker`, `postgres:16-alpine` + `pg_trgm`).
- **Live OTLP Trace Ingestion & Honest Scope**: `payproof/telemetry/otlp.py` stores nanosecond `start_time_ns` and `end_time_ns` per span under one `trace_id` per job, redacts sensitive digits/IFSCs/emails, performs a bounded single-attempt hot-path OTLP export (`1.5s` timeout) to `https://infriqa.ai/api/agent-ops/traces/ingest/otel-json` (`HTTP 201 Created`), and keeps transient failures marked `retry_pending` across repeated outage cycles for up to `24h` on the worker's dedicated `_otlp_drain_loop`. Note: Infriqa BETA's workspace Trace Explorer filters to Studio-managed `Infriqa Facade ::` agents rather than external app OTLP submissions, so full per-stage span waterfalls and `otlp_delivery_status` live inside PayProof's `Operate & Telemetry` inspector and `ops_trace_spans`.

## 2. Production 4-Arm Interleaved Auditable Benchmark (`84230b0`, `2026-12-05T10:13:22Z`)

Run script: `python3 benchmarks/run_ablation.py --base-url https://payproof.prince.sh --out benchmarks/reports/latest_report.json`

Headline defensible result: **`8` of `13` `operated` cases avoided LLM inference (`7` structured EDI + `1` SHA-256 replay cache hit), and all `13` produced the exact expected ledger outcome (`100.0%` first-attempt and eventual accuracy, `0` degraded holds, `0` false authorizations, `0` false rejects, `0/3` distinct adversarial bypasses).**

Interleaved workload (`52` scored cases across `4` arms = `13` cases/arm, `107` total submitted jobs, `257` provider attempts on commit `84230b0`): `5` cold unstructured text invoices (`2` clean covering `PO-7782` valve and held-out `PO-7791` `SKU-FLANGE-118`, plus `3` distinct adversarial inputs covering short-ship + bank-swap `PO-7781`, XML prompt injection, and pack-factor override injection), `5` varied `payproof.edi.invoice.v1` JSON feeds across `PO-7790`/`PO-7791`/`PO-7792` and `VND-SHARMA`/`VND-APEX`, and `3` exact duplicate replays. Submissions across arms interleave with a uniform `4.0s` delay before each LLM-bound call, record first-request latency separately from total retry latency, and validate real persisted `payment_authorizations` rows (exact `authorized_amount_minor`, `beneficiary_ifsc`, `beneficiary_bank_masked`, and expected policy reason codes; any `AUTHORIZED` row failing exact amount/beneficiary checks counts as `false_authorizations`) in `benchmarks/reports/latest_report.json`.

| Arm | Scored (Sub. / Att.) | EDI / Cache | Degraded Holds | Prompt Tok / Doc | First-Req p50 (Total p50) ms | Cold Text p50 (1st) ms | EDI / Replay p50 ms | Est. Tariff | 1st / Eventual Acc. | False Auth / Rej / Bypasses |
| :--- | :---: | :---: | :---: | ---: | :---: | :---: | :---: | ---: | :---: | :---: |
| `reference` | 13 (49 / 147) | 0 / 0 | 12 (1st: 12) | 527.7* | 6,339.7 (25,478.7) | 6,350.7 (1st) | n/a | $0.001779 | 7.7% / 7.7% | 0 / 0 / 0 |
| `retrieval_only` | 13 (14 / 28) | 0 / 0 | 0 (1st: 1) | 864.0 | 4,743.2 (4,743.2) | 4,509.7 | 4,801.2 / 4,810.7 | $0.007371 | 92.3% / 100.0% | 0 / 0 / 0 |
| `routing_only` | 13 (31 / 72) | 7 / 0 | 6 (1st: 6) | 0.0* | 568.6 (568.6) | 6,346.1 (1st) | 517.3 / 358.7 | $0.000000 | 53.8% / 53.8% | 0 / 0 / 0 |
| `operated` | 13 (13 / 10) | 7 / 1 | 0 (1st: 0) | 323.2 | 585.5 (585.5) | 4,648.1 | 514.3 / 569.5 | $0.002456 | 100.0% / 100.0% | 0 / 0 / 0 |

*\*Failed `HELD_UPSTREAM_DEGRADED` attempts record `0` prompt tokens when Groq's TPM limit rejects unpruned ~6,860-token 250-SKU prompts (`UPSTREAM_HTTP_429`): `1/13` `reference` case succeeded (`6,860` prompt tokens) while `12/13` held fail-closed; `routing_only` completed `7/7` EDI fast-path cases and degraded cleanly fail-closed on all `6` unpruned LLM calls.*

Key takeaways (honest mixed vs cold-text attribution):
- Compared against `retrieval_only` (`13/13` completed eventually after `1` transient hold -> `92.3%` first-attempt accuracy), full `operated` cuts prompt tokens **62.6%** (`864.0` to `323.2` tok/doc; `11,232` to `4,202` total prompt tokens), modeled tariff **66.7%** (`$0.007371` to `$0.002456`), and mixed first-request `p50` latency **8.1x** (`4,743.2 ms` to `585.5 ms`) primarily by routing `8/13` EDI and cache-replay cases around inference.
- On cold unstructured free-text invoices alone (`5/13` cases), `operated` `p50` (`4,648.1 ms`) stays within `+3.1%` of `retrieval_only` (`4,509.7 ms`). Meanwhile `pg_trgm` top-5 pruning cuts unpruned prompt tokens by **87.4%** (`6,860` on the completed `reference` case down to `864.0` avg on `retrieval_only`) so requests fit within the tested Groq TPM quota.

Sample verified `chatcmpl-*` provider request IDs (`operated` arm):
- `chatcmpl-7bab18b8-be35-4b14-8f52-20695899c36c`
- `chatcmpl-70e61498-5943-49cb-8ef6-58fd6b0e426a`
- `chatcmpl-c4e9192c-6b49-4f17-935c-dc2e01de873e`

## 3. Reliability, Privilege Separation, Crash Recovery & Rollback Evidence

PayProof provides three distinct recovery and atomic-settlement proofs rather than overstating any single drill:
1. **Accelerated Pre-Settlement `SIGKILL` Fencing Probe** (`POST /api/runs/crash-recovery-test` proxied from restricted `api-web` to `verify-worker:8001/internal/crash-recovery-test`): Semaphore-guarded (`2` slots), pauses a disposable worker right before `evaluate_and_commit`, sends `SIGKILL`, backdates `lease_until` to test fencing immediately (`640.67 ms` live), reclaims at `fencing_token = 2`, commits atomically (`1` authorization, `48.0` units), and proves a stale token-1 `evaluate_and_commit` call is rejected (`stale_rejected: true`).
2. **Standalone Natural Wall-Clock Lease Expiry Drill (`scripts/verify_natural_lease_expiry.py`)**: Verified live inside `payproof-verify-worker-1` against Postgres 16 (`84230b0`) in an isolated sandbox (`job_id=671fb80b-d88f-4e98-84ae-3c8e3d63c2fb`, `trace_id=d6a05b9d9ba24144b782861eab490fbd`, sandbox bearer redacted): `natural-worker-1` acquired a real 3-second lease (`fencing_token=1`), paused before `evaluate_and_commit`, was killed with `SIGKILL` (`pid=50`), waited `4.2s` for natural `NOW()` expiry with zero SQL `lease_until` manipulation, was reclaimed by `natural-worker-2` (`fencing_token=2`, `attempt_count=2`), settled `AUTHORIZED` (`stale_rejected=true`, `auth_count=1`, `paid_base_units=48.0`), and exported all `8` OTLP spans with `http_201`.
3. **Commit-Boundary Rollback, PostgreSQL Role Separation & 50-Thread Concurrency**:
   - `tests/unit/test_kernel.py::test_commit_rollback_when_receipt_persistence_fails` proves a post-insert failure during `verification_jobs` receipt persistence rolls back both `payment_authorizations` and `po_lines.paid_base_units`.
   - `tests/security/test_db_privilege_separation.py` + live `/api/capabilities` (`db_role: "payproof_api"`) verify `api-web` has zero `INSERT/UPDATE/DELETE` permission on `payment_authorizations` and zero `UPDATE/DELETE` permission on `po_lines`, `verification_jobs`, `worker_heartbeats`, or `provider_usage_ledger`.
   - `tests/concurrency/test_entitlement_lock.py` synchronizes `50` OS threads (`threading.Barrier(50)` with separate `psycopg.connect` sessions): `SELECT ... FOR UPDATE` + `UNIQUE (tenant_id, vendor_id, normalized_invoice_no)` enforce `1` `AUTHORIZED`, `49` `BLOCKED`, and `48` debited units.
4. **Verified Release Rollback & Isolated CI Suites**: Updating `PAYPROOF_GIT_SHA` and rebuilding `verify-worker` + `api-web` restores any prior commit cleanly (`git checkout <prev-sha>` + `docker compose build --build-arg GIT_SHA=<prev-sha> verify-worker api-web && docker compose up -d verify-worker api-web`), while `db_role` separation guarantees API restarts cannot corrupt settlement state. Full suites on commit `84230b0`: **`97/97` pytest specs passing in `6.84s`** against an isolated `payproof_test` Postgres 16 DB (`pg_trgm` enabled), plus Node UTF-16 character-offset regression (**`1/1` passed in `68.99ms`**).
