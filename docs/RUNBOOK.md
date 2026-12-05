# PayProof Runbook

## Service Endpoints (`https://payproof.prince.sh`)

- `GET /`: React 19 operator console (served from `static/`, verified in CI against `apps/web/src/`)
- `GET /health/live`: Process liveness probe (`commit_sha`)
- `GET /health/ready`: Checks PostgreSQL connectivity, `pg_trgm`, `worker_mode`, fresh worker heartbeat count (`active_workers`), LLM key configuration, `stalled_queued_jobs`, and `expired_processing_jobs` (returns HTTP `503` when no active split worker heartbeat is recent, queued jobs sit unclaimed, or processing leases expire past `30s`)
- `GET /api/capabilities`: Live probe of `verify-worker` (`http://verify-worker:8001/healthz`), Groq `/models`, and Infriqa OTLP `/otel-json` ingestion (valid 1-span probe cached 60s)
- `POST /api/runs`: Enqueues a verification job scoped to `X-Sandbox-Run-Id` and waits for terminal state (`AUTHORIZED`, `BLOCKED`, or `HELD_UPSTREAM_DEGRADED`)
- `GET /api/runs/{job_id}`, `/receipt`, `/events`: Sandbox bearer-isolated run inspection (requires matching `X-Sandbox-Run-Id` or `?tenant_id=` and non-expired 24h sandbox)
- `POST /api/selftest`: Runs 4 isolated end-to-end checks concurrently against live Postgres, worker, and LLM
- `POST /api/runs/crash-recovery-test`: Semaphore-guarded (`2` concurrent slots) accelerated fencing probe (`probe_mode="accelerated_fencing_probe"`) that spawns a worker subprocess acquiring `fencing_token=1`, delivers `SIGKILL`, reclaims lease at `fencing_token=2`, executes atomic settlement, and rejects a stale token-1 `evaluate_and_commit` attempt with zero extra rows committed
- `GET /api/operate/metrics`: Returns live database job dispositions alongside per-row auditable `benchmarks/reports/latest_report.json`

## Local & Docker Startup

```bash
cp .env.example .env
# Populate OPENAI_API_KEY and DATABASE_URL in .env
docker compose up -d --build
```

## Incident Failure Drills

1. **Worker process crashes mid-invoice**:
   - Lease renews every `15s` on healthy jobs (`60s` window) and expires after crash. A peer `verify-worker` reclaims via `FOR UPDATE SKIP LOCKED`, bumps `fencing_token`, and finishes atomically (up to `3` max attempts).
   - Verify fenced settlement on an isolated test job via UI button `Simulate Worker Crash` or `POST /api/runs/crash-recovery-test`, or run the full natural wall-clock lease-expiry drill: `python3 scripts/verify_natural_lease_expiry.py`.
2. **Upstream LLM returns 429 / 413 / 503**:
   - `extractor.py` fails over sequentially across `OPENAI_MODEL`, `OPENAI_FALLBACK_MODEL_1`, and `OPENAI_FALLBACK_MODEL_2`.
   - If all fail, job transitions to `HELD_UPSTREAM_DEGRADED` with `0` disbursements committed.
3. **Database & test suite verification** (run against a dedicated CI/test Postgres database rather than a live worker's application DB; if pausing `verify-worker` locally, use an exit trap so `/health/ready` recovers immediately):
   ```bash
   DATABASE_URL=postgresql://payproof:payproof_ci_password@127.0.0.1:5432/payproof pytest -v tests/
   ```
