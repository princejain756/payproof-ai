"""Unit tests for Infriqa Phase 2 OTel attestation and GenAI telemetry attributes."""

from types import SimpleNamespace
import httpx
import pytest

from payproof.telemetry import otlp


def _attr_map(attrs: list[dict]) -> dict[str, object]:
    out = {}
    for item in attrs:
        val = item["value"]
        if "stringValue" in val:
            out[item["key"]] = val["stringValue"]
        elif "intValue" in val:
            out[item["key"]] = int(val["intValue"])
        elif "boolValue" in val:
            out[item["key"]] = bool(val["boolValue"])
    return out


@pytest.mark.asyncio
async def test_export_otlp_emits_infriqa_attestation_and_genai_usage(monkeypatch, db_conn_patch=None):
    captured = []

    def handler(request):
        captured.append(
            {
                "headers": dict(request.headers),
                "json": request.read().decode("utf-8"),
            }
        )
        return httpx.Response(201, json={"accepted": True})

    class DummyCursor:
        def execute(self, *args, **kwargs):
            return None

        def fetchone(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class DummyConn:
        def cursor(self):
            return DummyCursor()

        def commit(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.test/api/agent-ops/traces/ingest/otel-json")
    monkeypatch.setenv("INFRIQA_APPLICATION_ID", "payproof-ai")
    monkeypatch.setenv("INFRIQA_AGENT_ID", "agent-160e681a3a58")
    monkeypatch.setenv("INFRIQA_WORKFLOW_NAME", "payproof-three-way-firewall")
    monkeypatch.setenv("INFRIQA_ENVIRONMENT", "prod")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://api.mistral.ai/v1")
    monkeypatch.setenv("OPENAI_MODEL", "ministral-14b-latest")

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))
    monkeypatch.setattr(otlp, "db_conn", lambda: DummyConn())

    spans = [
        {
            "span_id": "11111111-1111-1111-1111-111111111111",
            "stage_name": "request_validation_and_enqueue",
            "status": "ok",
            "start_time_ns": 1000,
            "end_time_ns": 2000,
            "attributes": {"mode": "operated"},
        },
        {
            "span_id": "22222222-2222-2222-2222-222222222222",
            "stage_name": "sku_retrieval_and_extract",
            "status": "ok",
            "start_time_ns": 2000,
            "end_time_ns": 5000,
            "attributes": {
                "models_tried": ["ministral-14b-latest"],
                "prompt_tokens": 887,
                "completion_tokens": 537,
                "raw_account_note": "Account: 98112233445566 IFSC: ICIC0009182",
            },
        },
    ]

    status = await otlp.export_otlp_trace("a" * 32, "00000000-0000-0000-0000-000000000001", spans)
    assert status == "http_201"
    assert len(captured) == 1

    import json
    payload = json.loads(captured[0]["json"])
    res_attrs = _attr_map(payload["resourceSpans"][0]["resource"]["attributes"])
    assert res_attrs["application_id"] == "payproof-ai"
    assert res_attrs["agent_id"] == "agent-160e681a3a58"
    assert res_attrs["ai.agent.workflow"] == "payproof-three-way-firewall"
    assert res_attrs["service.name"] == "payproof-firewall"
    assert res_attrs["deployment.environment"] == "prod"
    assert res_attrs["environment"] == "prod"
    assert res_attrs["attribution_method"] == "tagged"

    emitted_spans = payload["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(emitted_spans) == 2
    extract_attrs = _attr_map(emitted_spans[1]["attributes"])
    assert extract_attrs["application_id"] == "payproof-ai"
    assert extract_attrs["agent_id"] == "agent-160e681a3a58"
    assert extract_attrs["gateway.route"] == "/api/runs"
    assert extract_attrs["gen_ai.system"] == "mistral"
    assert extract_attrs["gen_ai.request.model"] == "ministral-14b-latest"
    assert extract_attrs["gen_ai.usage.input_tokens"] == 887
    assert extract_attrs["gen_ai.usage.output_tokens"] == 537
    assert "98112233445566" not in captured[0]["json"]
    assert "ICIC0009182" not in captured[0]["json"]
