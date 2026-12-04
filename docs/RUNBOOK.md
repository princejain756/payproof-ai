# PayProof Runbook

## Service Endpoints (`https://payproof.prince.sh`)

- `GET /`: React 19 Swiss Ceramic operator console (served from `static/`)
- `GET /health/live`: Process liveness probe (`commit_sha`)
- `GET /health/ready`: Checks PostgreSQL connectivity, `pg_trgm` availability, worker mode, and LLM key configuration
- `GET /api/capabilities`: Live probe of `verify-worker` (`http://verify-worker:8001/healthz`), Groq `/models`, and Infriqa OTLP endpoint reachability
- `POST /api/runs`: Enqueues a verification job scoped to `X-Sandbox-Run-Id` and waits for terminal state (`AUTHORIZED`, `BLOCKED`, or `HELD_UPSTREAM_DEGRADED`)
- `POST /api/selftest`: Runs 4 isolated end-to-end verification checks concurrently against live DB, worker, and LLM
- `POST /api/runs/crash-recovery-test`: Spawns a subprocess acquiring `fencing_token=1`, terminates it via `SIGKILL`, reclaims lease as `fencing_token=2`, executes a stale-token write probe, and verifies single commitment
- `GET /api/operate/metrics`: Returns live database job dispositions alongside `benchmarks/reports/latest_report.json`

## Local & Docker Startup

```bash
cp .env.example .env
# Populate OPENAI_API_KEY and DATABASE_URL in .env
docker compose up -d --build
```

## Incident Failure Drills

1. **Worker process crashes mid-invoice**:
   - Lease expires after `lease_until` (`20s`). Any peer `verify-worker` reclaims via `FOR UPDATE SKIP LOCKED`, bumps `fencing_token`, and finishes safely without duplicate payout.
   - Verify live via UI button `Simulate Worker Crash` or `POST /api/runs/crash-recovery-test`.
2. **Upstream LLM returns 429 / 413 / 503**:
   - `extractor.py` fails over sequentially across `OPENAI_MODEL`, `OPENAI_FALLBACK_MODEL_1`, and `OPENAI_FALLBACK_MODEL_2`.
   - If all fail, job transitions to `HELD_UPSTREAM_DEGRADED` with `0` disbursements committed.
3. **Database inspection**:
   ```bash
   docker compose exec -T api-web pytest -v tests/
   ```
