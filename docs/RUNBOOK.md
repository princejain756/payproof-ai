# PayProof Runbook

## Service Endpoints (`https://payproof.prince.sh`)

- `GET /`: React 19 operator console (served from `static/`, verified in CI against `apps/web/src/`)
- `GET /health/live`: Process liveness probe (`commit_sha`)
- `GET /health/ready`: Rate-limited (`240 rpm`/IP read bucket) and coalesced via `_ready_lock` (`HEALTH_READY_CACHE_TTL_SECONDS`, default `2.0s`); checks PostgreSQL connectivity, `pg_trgm`, `worker_mode`, fresh worker heartbeat count (`active_workers`), LLM key configuration, `metrics_scope: demo_only`, `queue_healthy`, demo `stalled_queued_jobs`, and demo `expired_processing_jobs` (returns HTTP `503` when no active split worker heartbeat is recent, demo queues stall, or any production `org-*` job stalls past `30s` without exposing production job counts)
- `GET /api/capabilities`: Coalesced, TTL-cached probe (`asyncio.Lock`) reporting `db_role="payproof_api"`, `worker-health` (`worker_db_role="payproof_worker"`, `worker_is_superuser=false`), configured OpenAI-compatible `/models` (`llm_probe`), Infriqa OTLP `/otel-json` ingestion (`http_201`), and `max_demo_llm_calls` / `max_global_llm_calls` headroom
- `POST /api/runs`: Enforces `64 KiB` body limit (`HTTP 413`), bounded per-IP write rate limit (`HTTP 429`), and `HTTP 403` reservation of `diag-*` & unauthenticated `org-*`; enqueues verification job scoped to authenticated `org-*` bearer tenant or `X-Sandbox-Run-Id` demo tenant
- `GET /api/runs/{job_id}`, `/receipt`, `/events`: Enforces bounded per-IP read rate limits (`HTTP 429`), SSE concurrency caps (`32` global / `4` per-IP), consistent bearer auth for `org-*` tenants (HTTP `403`), reserved `diag-*` (`HTTP 403`), and sandbox isolation (`X-Sandbox-Run-Id` or `?tenant_id=`, 24h demo retention)
- `POST /api/selftest`: Runs 4 isolated end-to-end checks concurrently inside a reserved `diag-*` namespace (`triggered_by_tenant` recorded)
- `POST /api/runs/crash-recovery-test`: Proxied from `api-web` (`payproof_api`) to `verify-worker:8001/internal/crash-recovery-test` with `X-Worker-Internal-Token` `hmac.compare_digest` verification (semaphore-guarded `2` concurrent slots, advisory-locked `diag-crash-% < 10` + global demo cap returning HTTP `429` on exhaustion) in a reserved `diag-crash-*` namespace; spawns a disposable worker subprocess acquiring `fencing_token=1`, delivers `SIGKILL` pre-settlement, backdates `lease_until`, reclaims lease at `fencing_token=2`, executes atomic settlement, and rejects a stale token-1 `evaluate_and_commit` attempt with zero extra rows committed
- `GET /api/operate/metrics`: Returns demo-only (`metrics_scope: demo_only`, `is_demo = TRUE`) live database job dispositions alongside per-row, beneficiary/currency, and per-SKU DB-reconciled `benchmarks/reports/latest_report.json` (`benchmarks/run_ablation.py --reconcile-db`)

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
3. **Database, constraint validation & test suite verification** (run strictly against a dedicated isolated `payproof_test` database rather than the live application database so synthetic test jobs/heartbeats never pollute live metrics):
   ```bash
   docker compose run --rm -T db-migrate python -m payproof.ledger.migrate
   docker compose run --rm -T db-migrate python -m payproof.ledger.migrate --validate-constraints
   docker compose exec -T postgres psql -U payproof -d payproof -c "CREATE DATABASE payproof_test OWNER payproof;"
   docker compose exec -T -e DATABASE_URL="postgresql://payproof:payproof_local@postgres:5432/payproof_test" -e DISABLE_REMOTE_OTLP=true verify-worker pytest -v tests/
   docker compose exec -T postgres psql -U payproof -d payproof -c "DROP DATABASE IF EXISTS payproof_test;"
   ```
4. **Release rollback & privilege boundary check**:
    - Because `db-migrate` runs schema bootstrap once while `api-web` connects as zero-table `payproof_api` and `verify-worker` connects as `NOSUPERUSER` `payproof_worker`, adjacent-commit rollback verifies persisted PostgreSQL ledger/authorization survival across schema-compatible releases (production rollbacks must still target a security-compatible release so API/worker/admission protections are preserved):
    ```bash
    SHA=<previous-verified-sha>
    git worktree add --detach /tmp/payproof-rollback "$SHA"
    (cd /tmp/payproof-rollback && PAYPROOF_GIT_SHA="$SHA" docker compose -p payproof up -d --build --force-recreate verify-worker api-web)
    curl -sf http://127.0.0.1:8086/health/ready | jq -e --arg sha "$SHA" '.db == "ok" and .commit_sha == $sha and .active_workers >= 1'
    docker compose exec -T verify-worker python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8001/health/live').read().decode())" | jq -e --arg sha "$SHA" '.commit_sha == $sha'
    curl -sf http://127.0.0.1:8086/api/capabilities | jq -e '.db_role == "payproof_api" and .worker_health == "http_200"'
    ```
