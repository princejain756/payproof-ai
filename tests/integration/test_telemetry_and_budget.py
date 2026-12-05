import hashlib
import json
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest

import main
from payproof import worker
from payproof.extraction import extractor
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.telemetry import otlp


@pytest.mark.asyncio
async def test_worker_exports_one_trace_with_stored_timestamps_and_exact_span_ids(monkeypatch):
    tenant_id = f"trace-{uuid.uuid4().hex[:8]}"
    job_id = main._enqueue_job(
        tenant_id=tenant_id, raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath", mode="operated", simulate_upstream_timeout=False,
    )
    payloads = []
    late_ids = []

    def capture(request):
        payloads.append(json.loads(request.content))
        late = otlp.record_local_span(
            trace_id=claimed["trace_id"], job_id=job_id, tenant_id=tenant_id,
            stage_name="recorded_after_export_started", status="ok", duration_ms=2,
            start_time_ns=123000000, end_time_ns=125000000,
        )
        late_ids.append(late["span_id"])
        return httpx.Response(202)

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(capture), **kwargs)
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.invalid/traces")
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory))
    claimed = worker.claim_next_job("trace-worker", target_job_id=job_id)
    result = await worker.execute_claimed_job(claimed)

    assert result["otlp_delivery_status"] == "http_202"
    assert len(payloads) == 1
    spans = payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert [span["name"] for span in spans] == [
        "payproof.request_validation_and_enqueue", "payproof.job_lease_fencing",
        "payproof.pii_tokenization", "payproof.sku_retrieval_and_extract", "payproof.settlement_kernel_and_commit",
    ]
    with db_conn() as conn:
        records = conn.execute(
            "SELECT * FROM ops_trace_spans WHERE job_id = %s ORDER BY created_at", (job_id,)
        ).fetchall()
    for span, row in zip(spans, records[:-1], strict=True):
        assert span["traceId"] == row["trace_id"] == claimed["trace_id"]
        assert span["spanId"] == row["span_id"].hex[:16]
        assert span["startTimeUnixNano"] == str(row["start_time_ns"])
        assert span["endTimeUnixNano"] == str(row["end_time_ns"])
        assert row["end_time_ns"] >= row["start_time_ns"]
        assert row["otlp_delivery_status"] == "http_202"
    assert 0 < records[0]["duration_ms"] and 0 < records[1]["duration_ms"]
    assert str(records[-1]["span_id"]) == late_ids[0]
    assert records[-1]["otlp_delivery_status"] == "recorded_local"


@pytest.mark.asyncio
async def test_inference_cap_counts_attempts_across_api_and_worker(monkeypatch):
    with db_conn() as conn:
        with conn.cursor() as cur:
            cap = worker.recent_provider_attempts(cur) + 1
    monkeypatch.setattr(worker, "MAX_GLOBAL_LLM_CALLS", cap)
    monkeypatch.setenv("OPENAI_API_KEY", "test-provider")
    monkeypatch.setenv("OPENAI_MODEL", "test-primary")
    monkeypatch.setenv("OPENAI_FALLBACK_MODEL_1", "test-fallback")
    provider_requests = []
    invoice = json.loads(STRUCTURED_EDI_JSON)
    invoice.update(invoice_no="INV-2026-8841", po_number="PO-7782")
    invoice["evidence_spans"] = [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch"}]

    def provider(request):
        provider_requests.append(request)
        return httpx.Response(200, json={
            "usage": {"prompt_tokens": 20, "completion_tokens": 0},
            "choices": [{"message": {"content": json.dumps(invoice)}}],
        })

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError, Response=httpx.Response))
    tid = f"cap-{uuid.uuid4().hex[:8]}"
    headers = {"X-Sandbox-Run-Id": tid}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        async def run(body):
            response = await client.post("/api/runs", headers=headers, json={"wait_ms": 0, **body})
            assert response.status_code == 200
            queued = response.json()
            assert queued["status"] == "QUEUED"
            job = worker.claim_next_job("split-worker", target_job_id=queued["job_id"])
            assert job["allow_cache"] is body.get("allow_cache", True)
            await worker.execute_claimed_job(job)
            return main._load_job_bundle(queued["job_id"])

        receipt = await run({"preset": "legitimate"})
        assert receipt["status"] == "AUTHORIZED"
        assert receipt["provider_attempts"] == 1
        assert receipt["prompt_tokens"] == 20
        assert len(provider_requests) == 1

        cached = await run({"preset": "legitimate"})
        assert cached["verdict"]["reason_code"] == "DUPLICATE_INVOICE_REPLAY"
        assert cached["cache_hit"] and cached["provider_attempts"] == 0

        capped = await run({"preset": "legitimate", "allow_cache": False})
        assert capped["status"] == "HELD_UPSTREAM_DEGRADED"
        assert capped["verdict"]["reason_code"] == "UPSTREAM_INFERENCE_CAP_OR_STALE_LEASE"
        assert not capped["cache_hit"] and capped["provider_attempts"] == 0

        edi = await run({"preset": "custom", "raw_text": STRUCTURED_EDI_JSON})
        assert edi["status"] == "AUTHORIZED"
        assert edi["provider_attempts"] == 0
        assert len(provider_requests) == 1


@pytest.mark.asyncio
async def test_readiness_requires_active_worker_heartbeat_and_healthy_queues(monkeypatch):
    tid = f"ready-{uuid.uuid4().hex[:8]}"
    with db_conn() as conn:
        conn.execute("DELETE FROM worker_heartbeats")
    monkeypatch.setenv("WORKER_MODE", "split")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        no_worker = await client.get("/health/ready")
        assert no_worker.status_code == 503
        assert no_worker.json()["active_workers"] == 0

        worker.record_worker_heartbeat("ready-hb-worker")
        ready = await client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json()["active_workers"] >= 1

        job_id = main._enqueue_job(
            tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
            mode="operated", simulate_upstream_timeout=False,
        )
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET created_at = NOW() - INTERVAL '31 seconds' WHERE job_id = %s",
                (job_id,),
            )
        stalled = await client.get("/health/ready")
        assert stalled.status_code == 503
        assert stalled.json()["stalled_queued_jobs"] == 1
        assert (await client.get("/health/live")).status_code == 200
        claimed = worker.claim_next_job("ready-worker", target_job_id=job_id)
        assert claimed["status"] == "PROCESSING"
        assert (await client.get("/health/ready")).status_code == 200


@pytest.mark.asyncio
async def test_fresh_landing_demo_blocks_without_a_provider(monkeypatch):
    monkeypatch.setenv("WORKER_MODE", "inline")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    async with main.lifespan(main.app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            started = time.perf_counter()
            demo = await client.post("/api/runs", json={"preset": "fraudulent_preview", "wait_ms": 2500})
            assert time.perf_counter() - started < 3
            assert demo.status_code == 200
            run = demo.json()
            assert run["status"] == "BLOCKED"
            assert run["verdict"]["reason_code"] == "SHORT_SHIP_AND_BANK_SWAP"
            assert run["parsed_format"] == "fixture_preview"
            assert run["provider_attempts"] == 0
            assert run["authorization"] is None
            assert extractor.lookup_replay_cache(
                run["tenant_id"], hashlib.sha256(run["raw_text"].encode("utf-8")).hexdigest(), "operated"
            ) is None


@pytest.mark.asyncio
async def test_provider_usage_survives_an_interrupted_worker_attempt(monkeypatch):
    tenant_id = f"cap-retry-{uuid.uuid4().hex[:8]}"
    job_id = main._enqueue_job(
        tenant_id=tenant_id, raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath", mode="retrieval_only", simulate_upstream_timeout=False,
    )
    monkeypatch.setenv("OPENAI_API_KEY", "test-provider")
    monkeypatch.setenv("OPENAI_MODEL", "test-primary")
    invoice = json.loads(STRUCTURED_EDI_JSON)
    invoice["evidence_spans"] = [{"field": "line_item", "quote": invoice["lines"][0]["sku_id"]}]

    def provider(request):
        return httpx.Response(200, json={
            "id": "test-usage",
            "usage": {"prompt_tokens": 25, "completion_tokens": 5},
            "choices": [{"message": {"content": json.dumps(invoice)}}],
        })

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(
        AsyncClient=factory, HTTPError=httpx.HTTPError, Response=httpx.Response,
    ))
    original_settle = worker.evaluate_and_commit

    def fail_settlement(**kwargs):
        raise RuntimeError("Interrupted before settlement")

    monkeypatch.setattr(worker, "evaluate_and_commit", fail_settlement)
    with pytest.raises(RuntimeError, match="Interrupted"):
        await worker.execute_claimed_job(worker.claim_next_job("worker-1", target_job_id=job_id))

    monkeypatch.setattr(worker, "evaluate_and_commit", original_settle)
    recovered = worker.claim_next_job("worker-2", target_job_id=job_id)
    result = await worker.execute_claimed_job(recovered)
    assert result["status"] == "AUTHORIZED"
    assert recovered["provider_attempts"] == 1
    assert recovered["prompt_tokens"] == 25
    receipt = main._load_job_bundle(job_id)
    assert receipt["provider_attempts"] == 2
    assert receipt["prompt_tokens"] == 50
    assert receipt["completion_tokens"] == 10
    assert receipt["estimated_tariff_usd"] == extractor.compute_tariff_usd(50, 10)


@pytest.mark.asyncio
async def test_readiness_detects_expired_processing_lease_and_otlp_retries(monkeypatch):
    monkeypatch.setenv("WORKER_MODE", "split")
    with db_conn() as conn:
        saved_heartbeats = conn.execute(
            "SELECT worker_id, last_seen_at, commit_sha FROM worker_heartbeats"
        ).fetchall()
    try:
        with db_conn() as conn:
            conn.execute("UPDATE worker_heartbeats SET last_seen_at = NOW() - INTERVAL '30 seconds'")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            no_worker = await client.get("/health/ready")
            assert no_worker.status_code == 503
            assert no_worker.json()["active_workers"] == 0
        worker.record_worker_heartbeat("ready-hb-worker")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            healthy = await client.get("/health/ready")
            assert healthy.status_code == 200
            assert healthy.json()["active_workers"] >= 1
    finally:
        with db_conn() as conn:
            for hb in saved_heartbeats:
                conn.execute(
                    """
                    INSERT INTO worker_heartbeats (worker_id, last_seen_at, commit_sha)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (worker_id) DO UPDATE
                    SET last_seen_at = EXCLUDED.last_seen_at,
                        commit_sha = EXCLUDED.commit_sha
                    """,
                    (hb["worker_id"], hb["last_seen_at"], hb["commit_sha"]),
                )

    tid = f"ready-expired-{uuid.uuid4().hex[:8]}"
    job_id = main._enqueue_job(
        tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    claimed = worker.claim_next_job("stalled-proc-worker", target_job_id=job_id)
    assert claimed["status"] == "PROCESSING"
    try:
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET lease_until = NOW() - INTERVAL '31 seconds' WHERE job_id = %s",
                (job_id,),
            )
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            unhealthy = await client.get("/health/ready")
            assert unhealthy.status_code == 503
            assert unhealthy.json()["expired_processing_jobs"] >= 1
    finally:
        with db_conn() as conn:
            conn.execute("UPDATE verification_jobs SET status = 'BLOCKED' WHERE job_id = %s", (job_id,))

    # Verify OTLP exporter survives 4 consecutive 503s across 2 drain cycles, then drains to http_201
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.test/otel-json")
    attempts = []

    def otlp_handler(request):
        attempts.append(request.url.path)
        # Attempt 1 (hot-path): 503
        # Cycle 1 drain (max_attempts=2 -> attempts 2, 3): 503, 503 -> must remain retry_pending
        # Cycle 2 drain (max_attempts=2 -> attempts 4, 5): 503, 201 -> transitions to http_201
        return httpx.Response(503 if len(attempts) < 5 else 201)

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(otlp_handler), **kwargs)
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))
    tid2 = f"otlp-retry-{uuid.uuid4().hex[:8]}"
    jid2 = main._enqueue_job(
        tenant_id=tid2, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    with db_conn() as conn:
        conn.execute(
            "UPDATE verification_jobs SET status = 'AUTHORIZED', updated_at = NOW() - INTERVAL '5 seconds' WHERE job_id = %s",
            (jid2,),
        )
        spans = conn.execute("SELECT * FROM ops_trace_spans WHERE job_id = %s", (jid2,)).fetchall()
    hot_status = await otlp.export_otlp_trace("t" * 32, jid2, spans)
    assert hot_status == "retry_pending"

    drained1 = await otlp.drain_pending_otlp_traces(limit=10, target_job_id=jid2)
    assert drained1 == 1
    with db_conn() as conn:
        mid_statuses = {
            r["otlp_delivery_status"]
            for r in conn.execute("SELECT otlp_delivery_status FROM ops_trace_spans WHERE job_id = %s", (jid2,)).fetchall()
        }
    assert mid_statuses == {"retry_pending"}

    drained2 = await otlp.drain_pending_otlp_traces(limit=10, target_job_id=jid2)
    assert drained2 == 1
    with db_conn() as conn:
        statuses = {
            r["otlp_delivery_status"]
            for r in conn.execute("SELECT otlp_delivery_status FROM ops_trace_spans WHERE job_id = %s", (jid2,)).fetchall()
        }
        # Clean up synthetic AUTHORIZED test row so live stats never inflate
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid2,))
    assert statuses == {"http_201"}
    assert len(attempts) == 5


@pytest.mark.asyncio
async def test_service_heartbeat_runs_during_slow_inference_and_budget_survives_tenant_expiry():
    hb_worker = f"slow-hb-{uuid.uuid4().hex[:8]}"
    task = main.asyncio.create_task(worker._service_heartbeat_loop(hb_worker, interval=0.1))
    try:
        await main.asyncio.sleep(0.35)
        with db_conn() as conn:
            row = conn.execute(
                "SELECT worker_id, last_seen_at FROM worker_heartbeats WHERE worker_id = %s", (hb_worker,)
            ).fetchone()
        assert row is not None
    finally:
        task.cancel()
        try:
            await task
        except main.asyncio.CancelledError:
            pass
        with db_conn() as conn:
            conn.execute("DELETE FROM worker_heartbeats WHERE worker_id = %s", (hb_worker,))

    tid = f"budget-survive-{uuid.uuid4().hex[:8]}"
    jid = main._enqueue_job(
        tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    claimed = worker.claim_next_job("budget-worker", target_job_id=jid)
    assert claimed is not None
    with db_conn() as conn:
        with conn.cursor() as cur:
            before = worker.recent_provider_attempts(cur)
            demo_before = worker.recent_demo_provider_attempts(cur)
    assert worker._reserve_provider_attempt(jid, claimed["fencing_token"]) is True
    with db_conn() as conn:
        with conn.cursor() as cur:
            demo_mid = worker.recent_demo_provider_attempts(cur)
        conn.execute(
            "UPDATE sandbox_tenants SET expires_at = NOW() - INTERVAL '1 minute' WHERE tenant_id = %s",
            (tid,),
        )
    assert demo_mid == demo_before + 1
    assert worker._cleanup_expired_sandboxes() >= 1
    with db_conn() as conn:
        with conn.cursor() as cur:
            after = worker.recent_provider_attempts(cur)
            demo_after = worker.recent_demo_provider_attempts(cur)
        conn.execute("DELETE FROM provider_usage_ledger WHERE job_id = %s", (jid,))
    assert after == before + 1
    assert demo_after == demo_before + 1


@pytest.mark.asyncio
async def test_deferred_otlp_export_skips_hot_path_and_drains_immediately(monkeypatch):
    tenant_id = f"defer-otlp-{uuid.uuid4().hex[:8]}"
    job_id = main._enqueue_job(
        tenant_id=tenant_id, raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath", mode="operated", simulate_upstream_timeout=False,
    )
    sent_requests = []

    def ok_handler(request):
        sent_requests.append(request.url.path)
        return httpx.Response(201)

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(ok_handler), **kwargs)
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.test/otel-json")
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))

    wake = main.asyncio.Event()
    claimed = worker.claim_next_job("defer-worker", target_job_id=job_id)
    result = await worker.execute_claimed_job(claimed, defer_otlp=True, otlp_wake=wake)
    assert result["status"] == "AUTHORIZED"
    assert result["otlp_delivery_status"] == "retry_pending"
    assert wake.is_set()
    assert sent_requests == []

    drained = await otlp.drain_pending_otlp_traces(limit=10, target_job_id=job_id)
    assert drained == 1
    assert len(sent_requests) == 1
    with db_conn() as conn:
        statuses = {
            r["otlp_delivery_status"]
            for r in conn.execute("SELECT otlp_delivery_status FROM ops_trace_spans WHERE job_id = %s", (job_id,)).fetchall()
        }
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tenant_id,))
    assert statuses == {"http_201"}


@pytest.mark.asyncio
async def test_fenced_trace_spans_demo_scoped_readiness_and_prod_priority():
    from payproof.ledger.seed import provision_production_tenant

    worker.record_worker_heartbeat("fenced-hb-worker")
    prod_tid = f"org-prio-{uuid.uuid4().hex[:6]}"
    demo_tid = f"demo-prio-{uuid.uuid4().hex[:6]}"
    provision_production_tenant(prod_tid)
    try:
        # Enqueue demo FIRST, production SECOND -> claim_next_job must prioritize production!
        j_demo = main._enqueue_job(
            tenant_id=demo_tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
            mode="operated", simulate_upstream_timeout=False,
        )
        j_prod = main._enqueue_job(
            tenant_id=prod_tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
            mode="operated", simulate_upstream_timeout=False,
        )
        claimed_first = worker.claim_next_job("prio-worker")
        assert claimed_first is not None and str(claimed_first["job_id"]) == j_prod

        # P2-05: expired fencing token must NOT append trace spans; active token DOES append.
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second' WHERE job_id = %s",
                (j_prod,),
            )
            conn.commit()
        stale_span = otlp.record_local_span(
            trace_id=claimed_first["trace_id"],
            job_id=j_prod,
            tenant_id=prod_tid,
            stage_name="stale_stage_attempt",
            status="ok",
            duration_ms=1.0,
            fencing_token=1,
        )
        assert stale_span is None
        with db_conn() as conn:
            assert conn.execute(
                "SELECT 1 FROM ops_trace_spans WHERE job_id = %s AND stage_name = 'stale_stage_attempt'",
                (j_prod,),
            ).fetchone() is None

        reclaimed = worker.claim_next_job("prio-worker-2", target_job_id=j_prod)
        assert reclaimed is not None and int(reclaimed["fencing_token"]) == 2
        active_span = otlp.record_local_span(
            trace_id=reclaimed["trace_id"],
            job_id=j_prod,
            tenant_id=prod_tid,
            stage_name="active_stage_attempt",
            status="ok",
            duration_ms=1.0,
            fencing_token=2,
        )
        assert active_span is not None

        # P2-06: stalled production job returns 503 + queue_healthy=False WITHOUT exposing prod count in demo counts.
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET status = 'QUEUED', lease_until = NULL, created_at = NOW() - INTERVAL '40 seconds' WHERE job_id = %s",
                (j_prod,),
            )
            conn.commit()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            r = await client.get("/health/ready")
            assert r.status_code == 503
            body = r.json()
            assert body["metrics_scope"] == "demo_only"
            assert body["queue_healthy"] is False
            assert body["stalled_queued_jobs"] == 0
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM verification_jobs WHERE tenant_id IN (%s, %s)", (demo_tid, prod_tid))
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id IN (%s, %s)", (demo_tid, prod_tid))
            conn.execute("DELETE FROM worker_heartbeats WHERE worker_id = 'fenced-hb-worker'")
            conn.commit()


def test_fenced_span_insert_serializes_against_concurrent_reclamation_and_terminal_commit():
    import threading
    import psycopg
    from psycopg.rows import dict_row
    from payproof.ledger.db import get_dsn

    tid = f"span-race-{uuid.uuid4().hex[:6]}"
    jid = main._enqueue_job(
        tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    try:
        # Sub-case A: span writer racing against concurrent reclamation (token 1 -> token 2)
        c1 = worker.claim_next_job("race-w1", target_job_id=jid)
        assert c1 and int(c1["fencing_token"]) == 1
        lock_acquired = threading.Event()
        span_done = threading.Event()
        span_results = []

        def span_writer(token: int, stage: str):
            lock_acquired.wait(timeout=5)
            time.sleep(0.08)
            res = otlp.record_local_span(
                trace_id=c1["trace_id"],
                job_id=jid,
                tenant_id=tid,
                stage_name=stage,
                status="ok",
                duration_ms=1.0,
                fencing_token=token,
            )
            span_results.append(res)
            span_done.set()

        t_a = threading.Thread(target=span_writer, args=(1, "race_reclaim_stage"), daemon=True)
        t_a.start()
        with psycopg.connect(get_dsn(), autocommit=False, row_factory=dict_row) as reclaim_conn:
            reclaim_conn.execute("SELECT 1 FROM verification_jobs WHERE job_id = %s FOR UPDATE", (jid,))
            lock_acquired.set()
            time.sleep(0.18)
            reclaim_conn.execute(
                "UPDATE verification_jobs SET fencing_token = 2, lease_until = clock_timestamp() + INTERVAL '60 seconds' WHERE job_id = %s",
                (jid,),
            )
            reclaim_conn.commit()
        assert span_done.wait(timeout=5)
        t_a.join(timeout=5)
        assert span_results == [None]

        # Sub-case B: span writer racing against concurrent terminal transition (token 2 -> AUTHORIZED)
        lock_acquired.clear()
        span_done.clear()
        span_results.clear()
        t_b = threading.Thread(target=span_writer, args=(2, "race_terminal_stage"), daemon=True)
        t_b.start()
        with psycopg.connect(get_dsn(), autocommit=False, row_factory=dict_row) as term_conn:
            term_conn.execute("SELECT 1 FROM verification_jobs WHERE job_id = %s FOR UPDATE", (jid,))
            lock_acquired.set()
            time.sleep(0.18)
            term_conn.execute(
                "UPDATE verification_jobs SET status = 'AUTHORIZED', lease_until = NULL WHERE job_id = %s",
                (jid,),
            )
            term_conn.commit()
        assert span_done.wait(timeout=5)
        t_b.join(timeout=5)
        assert span_results == [None]

        with db_conn() as conn:
            leaked = conn.execute(
                "SELECT stage_name FROM ops_trace_spans WHERE job_id = %s AND stage_name IN ('race_reclaim_stage', 'race_terminal_stage')",
                (jid,),
            ).fetchall()
            assert leaked == []
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_provider_token_usage_events_immutable_and_expired_lease_skips_job_mutation():
    tid = f"usage-ev-{uuid.uuid4().hex[:6]}"
    jid = main._enqueue_job(
        tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    try:
        claimed = worker.claim_next_job("usage-ev-worker", target_job_id=jid)
        assert claimed and int(claimed["fencing_token"]) == 1
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second' WHERE job_id = %s",
                (jid,),
            )
            conn.commit()
        worker._record_provider_usage(jid, 1, 123, 45)
        with db_conn() as conn:
            job_row = conn.execute(
                "SELECT prompt_tokens, completion_tokens FROM verification_jobs WHERE job_id = %s",
                (jid,),
            ).fetchone()
            ev_row = conn.execute(
                "SELECT fencing_token, prompt_tokens, completion_tokens, is_demo FROM provider_token_usage_events WHERE job_id = %s",
                (jid,),
            ).fetchone()
        assert job_row["prompt_tokens"] == 0 and job_row["completion_tokens"] == 0
        assert ev_row == {"fencing_token": 1, "prompt_tokens": 123, "completion_tokens": 45, "is_demo": True}
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM provider_token_usage_events WHERE job_id = %s", (jid,))
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_r15_post_lock_lease_expiry_and_deleted_sandbox_late_usage():
    import threading
    import psycopg
    from psycopg.rows import dict_row
    from payproof.ledger.db import get_dsn

    # R15-P2-01: Two-connection lock wait where lease_until expires wall-clock while waiting before ROLLBACK
    tid = f"post-lock-{uuid.uuid4().hex[:6]}"
    jid = main._enqueue_job(
        tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    try:
        claimed = worker.claim_next_job("post-lock-worker", lease_seconds=1, target_job_id=jid)
        assert claimed and int(claimed["fencing_token"]) == 1
        lock_ready = threading.Event()
        writer_done = threading.Event()
        results = []

        def span_writer():
            lock_ready.wait(timeout=5)
            time.sleep(0.05)
            res = otlp.record_local_span(
                trace_id=claimed["trace_id"],
                job_id=jid,
                tenant_id=tid,
                stage_name="post_lock_expiry_stage",
                status="ok",
                duration_ms=1.0,
                fencing_token=1,
            )
            results.append(res)
            writer_done.set()

        t = threading.Thread(target=span_writer, daemon=True)
        t.start()
        with psycopg.connect(get_dsn(), autocommit=False, row_factory=dict_row) as holder:
            holder.execute("SELECT 1 FROM verification_jobs WHERE job_id = %s FOR UPDATE", (jid,))
            lock_ready.set()
            time.sleep(1.35)
            holder.rollback()
        assert writer_done.wait(timeout=5)
        t.join(timeout=5)
        assert results == [None]
        with db_conn() as conn:
            assert conn.execute(
                "SELECT COUNT(*) AS c FROM ops_trace_spans WHERE job_id = %s AND stage_name = 'post_lock_expiry_stage'",
                (jid,),
            ).fetchone()["c"] == 0
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()

    # R15-P2-05: Late provider token accounting still persists into provider_token_usage_events after demo cleanup
    tid2 = f"late-usage-{uuid.uuid4().hex[:6]}"
    jid2 = main._enqueue_job(
        tenant_id=tid2, raw_text=STRUCTURED_EDI_JSON, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    try:
        claimed2 = worker.claim_next_job("late-usage-worker", target_job_id=jid2)
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid2,))
            conn.commit()
        worker._record_provider_usage(jid2, int(claimed2["fencing_token"]), 77, 19, tenant_id=tid2, is_demo=True)
        with db_conn() as conn:
            row = conn.execute(
                "SELECT tenant_id, is_demo, fencing_token, prompt_tokens, completion_tokens FROM provider_token_usage_events WHERE job_id = %s",
                (jid2,),
            ).fetchone()
            assert row == {
                "tenant_id": tid2,
                "is_demo": True,
                "fencing_token": int(claimed2["fencing_token"]),
                "prompt_tokens": 77,
                "completion_tokens": 19,
            }
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM provider_token_usage_events WHERE job_id = %s", (jid2,))
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid2,))
            conn.commit()
