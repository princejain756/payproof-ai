import json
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
    monkeypatch.setattr(main, "MAX_GLOBAL_LLM_CALLS", cap)
    monkeypatch.setattr(worker, "MAX_GLOBAL_LLM_CALLS", cap)
    monkeypatch.setenv("OPENAI_API_KEY", "test-provider")
    monkeypatch.setenv("OPENAI_MODEL", "test-primary")
    monkeypatch.setenv("OPENAI_FALLBACK_MODEL_1", "test-fallback")
    monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
    provider_requests = []

    def provider(request):
        provider_requests.append(request)
        return httpx.Response(404, json={"usage": {"prompt_tokens": 20, "completion_tokens": 0}})

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError, Response=httpx.Response))
    tid = f"cap-{uuid.uuid4().hex[:8]}"
    headers = {"X-Sandbox-Run-Id": tid}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        first = await client.post("/api/runs", headers=headers, json={"preset": "legitimate"})
        assert first.status_code == 200
        receipt = first.json()
        assert receipt["status"] == "HELD_UPSTREAM_DEGRADED"
        assert receipt["provider_attempts"] == 1
        assert receipt["prompt_tokens"] == 20
        assert len(provider_requests) == 1
        capped = await client.post("/api/runs", headers=headers, json={"preset": "legitimate"})
        assert capped.status_code == 429
        edi = await client.post("/api/runs", headers=headers, json={"preset": "structured_fastpath"})
        assert edi.status_code == 200
        assert edi.json()["status"] == "AUTHORIZED"
        assert edi.json()["provider_attempts"] == 0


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
    invoice["evidence_spans"] = [{"field": "invoice_no", "quote": invoice["invoice_no"]}]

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
