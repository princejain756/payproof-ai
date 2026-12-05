import json
from types import SimpleNamespace

import httpx
import pytest

from payproof.extraction import extractor
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON


@pytest.mark.parametrize(
    "field,value",
    [
        ("vendor_id", 17), ("invoice_no", None), ("po_number", ""), ("currency", {}),
        ("vendor_name", 17), ("vendor_name", " "), ("vendor_name", None),
        ("subtotal_minor", None), ("tax_minor", 3.0), ("total_minor", "24850800"),
        ("lines", []), ("lines", [None]), ("lines", [{"sku_id": 12}]),
    ],
)
def test_edi_rejects_malformed_required_fields(field, value):
    edi = json.loads(STRUCTURED_EDI_JSON)
    edi[field] = value
    raw = json.dumps(edi)
    assert extractor.try_parse_structured_edi(raw, scrub_pii(raw)) is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("sku_id", "   "), ("billed_unit", None), ("billed_qty", "2 pallets"),
        ("billed_qty", True), ("billed_qty", "1/0"), ("billed_qty", "1e999999"),
        ("unit_price_minor", "438750"), ("unit_price_minor", 0), ("unit_price_minor", True),
    ],
)
def test_edi_rejects_malformed_line_fields(field, value):
    edi = json.loads(STRUCTURED_EDI_JSON)
    edi["lines"][0][field] = value
    raw = json.dumps(edi)
    assert extractor.try_parse_structured_edi(raw, scrub_pii(raw)) is None


@pytest.mark.asyncio
async def test_invalid_json_and_same_model_retry_count_every_provider_request(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-provider")
    monkeypatch.setenv("OPENAI_MODEL", "test-primary")
    monkeypatch.setenv("OPENAI_FALLBACK_MODEL_1", "test-fallback")
    monkeypatch.setattr(extractor, "retrieve_top_k_skus", lambda *args, **kwargs: ([], "test"))
    requests = []
    valid = json.loads(STRUCTURED_EDI_JSON)

    def provider(request):
        body = json.loads(request.content)
        requests.append(body)
        attempt = len(requests)
        if attempt == 1:
            return httpx.Response(400, json={"usage": {"prompt_tokens": 7, "completion_tokens": 1}})
        content = '{"malformed": }' if attempt == 2 else json.dumps(valid)
        return httpx.Response(200, json={
            "id": f"request-{attempt}",
            "usage": {"prompt_tokens": 10 * attempt, "completion_tokens": attempt},
            "choices": [{"message": {"content": content}}],
        })

    client_factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=client_factory, HTTPError=httpx.HTTPError, Response=httpx.Response))
    baseline = extractor.get_global_llm_attempts()
    output = await extractor.extract_invoice("unused", "unused", scrub_pii("invoice"), mode="retrieval_only")

    assert output.data == valid
    assert output.provider_request_id == "request-3"
    assert output.provider_attempts == 3
    assert output.models_tried == ["test-primary", "test-primary", "test-fallback"]
    assert output.prompt_tokens == 57
    assert output.completion_tokens == 6
    assert output.estimated_tariff_usd == extractor.compute_tariff_usd(57, 6)
    assert extractor.get_global_llm_attempts() - baseline == 3
    assert "response_format" not in requests[1]
    system_prompt = requests[0]["messages"][0]["content"]
    assert "INR 125.50 -> 12550" in system_prompt
    assert "INR 1,480.90 -> 148090" in system_prompt
    assert not any(leak in system_prompt for leak in ("438750", "24850800", "21060000"))


@pytest.mark.asyncio
async def test_read_timeout_fails_over_and_all_invalid_sets_upstream_error(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-provider")
    monkeypatch.setenv("OPENAI_MODEL", "model-timeout")
    monkeypatch.setenv("OPENAI_FALLBACK_MODEL_1", "model-recover")
    monkeypatch.setattr(extractor, "retrieve_top_k_skus", lambda *args, **kwargs: ([], "test"))
    valid = json.loads(STRUCTURED_EDI_JSON)
    models_seen = []

    def provider_timeout_then_ok(request):
        model = json.loads(request.content)["model"]
        models_seen.append(model)
        if model == "model-timeout":
            raise httpx.ReadTimeout("slow primary", request=request)
        return httpx.Response(200, json={
            "id": "recover-1",
            "usage": {"prompt_tokens": 12, "completion_tokens": 4},
            "choices": [{"message": {"content": json.dumps(valid)}}],
        })

    factory1 = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider_timeout_then_ok), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=factory1, HTTPError=httpx.HTTPError, Response=httpx.Response))
    out1 = await extractor.extract_invoice("t1", "h1", scrub_pii("invoice"), mode="retrieval_only")
    assert models_seen == ["model-timeout", "model-recover"]
    assert out1.upstream_error is None
    assert out1.data == valid

    def provider_all_invalid(request):
        return httpx.Response(200, json={
            "id": "bad-json",
            "usage": {"prompt_tokens": 8, "completion_tokens": 2},
            "choices": [{"message": {"content": "not json at all"}}],
        })

    factory2 = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider_all_invalid), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=factory2, HTTPError=httpx.HTTPError, Response=httpx.Response))
    out2 = await extractor.extract_invoice("t2", "h2", scrub_pii("invoice"), mode="retrieval_only")
    assert out2.data is None
    assert out2.upstream_error == "UPSTREAM_INVALID_PAYLOAD"
