# PayProof Runbook

## Service Endpoints (`https://payproof.prince.sh`)

- `GET /`: React 19 Obsidian Vault operator console (served from `static/`, verified in CI against `apps/web/src/`)
- `GET /health/live`: Process liveness probe (`commit_sha`)
- `GET /health/ready`: Checks PostgreSQL connectivity, `pg_trgm`, `worker_mode`, LLM key configuration, and `stalled_queued_jobs` (returns HTTP `503` when queued jobs sit unclaimed past threshold)
- `GET /api/capabilities`: Live probe of `verify-worker` (`http://verify-worker:8001/healthz`), Groq `/models`, and Infriqa OTLP `/otel-json` ingestion (valid 1-span probe cached 60s)
- `POST /api/runs`: Enqueues a verification job scoped to `X-Sandbox-Run-Id` and waits for terminal state (`AUTHORIZED`, `BLOCKED`, or `HELD_UPSTREAM_DEGRADED`)
- `GET /api/runs/{job_id}`, `/receipt`, `/events`: Tenant-authenticated run inspection (requires matching `X-Sandbox-Run-Id` / `?tenant_id=` and non-expired sandbox)
- `POST /api/selftest`: Runs 4 isolated end-to-end checks concurrently against live Postgres, worker, and LLM
- `POST /api/runs/crash-recovery-test`: Spawns a worker subprocess acquiring `fencing_token=1`, delivers `SIGKILL`, reclaims lease at `fencing_token=2`, executes atomic settlement, and rejects a stale token-1 `evaluate_and_commit` attempt with zero extra rows committed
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
   - Verify live via UI button `Simulate Worker Crash` or `POST /api/runs/crash-recovery-test`.
2. **Upstream LLM returns 429 / 413 / 503**:
   - `extractor.py` fails over sequentially across `OPENAI_MODEL`, `OPENAI_FALLBACK_MODEL_1`, and `OPENAI_FALLBACK_MODEL_2`.
   - If all fail, job transitions to `HELD_UPSTREAM_DEGRADED` with `0` disbursements committed.
3. **Database & test suite verification**:
   ```bash
   docker compose exec -T api-web pytest -v tests/
   ```
