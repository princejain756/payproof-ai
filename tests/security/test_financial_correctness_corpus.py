import hashlib
import json
from types import SimpleNamespace
import uuid

import httpx
import pytest

from main import _enqueue_job
from payproof import worker
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.telemetry import otlp
from payproof.verification.kernel import evaluate_and_commit


def _assert_zero_disbursement(tid: str, po_id: str) -> None:
    with db_conn() as conn:
        auths = conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(authorized_amount_minor), 0) AS total FROM payment_authorizations WHERE tenant_id = %s",
            (tid,),
        ).fetchone()
        assert int(auths["cnt"]) == 0
        assert int(auths["total"]) == 0
        paid = conn.execute(
            "SELECT COALESCE(SUM(paid_base_units), 0) AS paid FROM po_lines WHERE tenant_id = %s AND po_id = %s",
            (tid, po_id),
        ).fetchone()["paid"]
        assert paid == 0


def _edi_with_nested_credit():
    d = json.loads(STRUCTURED_EDI_JSON)
    d["invoice_no"] = "INV-EDI-NESTED"
    d["meta"] = {"credit_memo_minor": 100000}
    return json.dumps(d, indent=2), "PO-7790"


def _edi_with_unknown_line_field():
    d = json.loads(STRUCTURED_EDI_JSON)
    d["invoice_no"] = "INV-EDI-LINEUNK"
    d["lines"][0]["discount"] = 500
    return json.dumps(d, indent=2), "PO-7790"


def _edi_with_duplicate_keys():
    raw = STRUCTURED_EDI_JSON.replace(
        '"total_minor": 24850800,',
        '"total_minor": 24850800,\n  "total_minor": 100,',
    )
    return raw, "PO-7790"


@pytest.mark.parametrize(
    "case_name,payload_fn",
    [
        ("nested_edi_adjustment", _edi_with_nested_credit),
        ("unknown_edi_line_key", _edi_with_unknown_line_field),
        ("duplicate_edi_json_keys", _edi_with_duplicate_keys),
    ],
)
@pytest.mark.asyncio
async def test_adversarial_edi_corpus_fails_closed_through_worker(case_name, payload_fn):
    tid = f"corpus-edi-{case_name[:8]}-{uuid.uuid4().hex[:6]}"
    raw, po_id = payload_fn()
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=raw,
        preset="custom",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    claimed = worker.claim_next_job("corpus-worker", target_job_id=job_id)
    res = await worker.execute_claimed_job(claimed)
    assert res["status"] == "BLOCKED"
    assert res["verdict"]["authorized_amount_minor"] == 0
    _assert_zero_disbursement(tid, po_id)


@pytest.mark.parametrize(
    "case_name,po_id,raw,extraction",
    [
        (
            "sku_id_conflicting_dimension",
            "PO-7782",
            (
                "TAX INVOICE #INV-SPEC-1\n"
                "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
                "Purchase Order Reference: PO-7782\n"
                "Line 1: 2 pallets Industrial Brass Valve 4-inch (SKU-VALVE-204) @ INR 4,387.50 per case\n"
                "Line Subtotal: INR 2,10,600.00\nGrand Total Due: INR 2,48,508.00\n"
                "Remit to: 409281734201 IFSC: HDFC0001428\n"
            ),
            {
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-SPEC-1",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000, "tax_minor": 3790800, "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]", "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
            },
        ),
        (
            "alias_conflicting_dimension",
            "PO-7782",
            (
                "TAX INVOICE #INV-SPEC-2\n"
                "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
                "Purchase Order Reference: PO-7782\n"
                "Line 1: 2 pallets 2-inch brass gate valve (4-inch body) @ INR 4,387.50 per case\n"
                "Line Subtotal: INR 2,10,600.00\nGrand Total Due: INR 2,48,508.00\n"
                "Remit to: 409281734201 IFSC: HDFC0001428\n"
            ),
            {
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-SPEC-2",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000, "tax_minor": 3790800, "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]", "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "2-inch brass gate valve"}],
            },
        ),
        (
            "conflicting_bearing_model_with_sku",
            "PO-7792",
            (
                "TAX INVOICE #INV-SPEC-3\n"
                "From: Apex Precision Bearings LLP (GSTIN: 29AABCA8810K1Z2)\n"
                "Purchase Order Reference: PO-7792\n"
                "Line 1: 30 boxes Deep Groove Ball Bearing 6209 (SKU-BEARING-412) @ INR 1,420.00 per box\n"
                "Line Subtotal: INR 42,600.00\nGrand Total Due: INR 50,268.00\n"
                "Remit to: 771900248810 IFSC: SBIN0004412\n"
            ),
            {
                "vendor_name": "Apex Precision Bearings LLP",
                "invoice_no": "INV-SPEC-3",
                "po_number": "PO-7792",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-BEARING-412", "billed_qty": "30", "billed_unit": "box", "unit_price_minor": 142000}],
                "subtotal_minor": 4260000, "tax_minor": 766800, "total_minor": 5026800,
                "remittance_account_ref": "[ACCT_TOKEN_1]", "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "SKU-BEARING-412"}],
            },
        ),
        (
            "contradictory_line_unit_price",
            "PO-7782",
            (
                "TAX INVOICE #INV-CONTRA-1\n"
                "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
                "Purchase Order Reference: PO-7782\n"
                "Line 1: 2 pallets Industrial Brass Valve 2-inch @ INR 9,999.00 per case (SKU-VALVE-204)\n"
                "Line Subtotal: INR 2,10,600.00\nGrand Total Due: INR 2,48,508.00\n"
                "Remit to: 409281734201 IFSC: HDFC0001428\n"
            ),
            {
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-CONTRA-1",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000, "tax_minor": 3790800, "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]", "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
            },
        ),
        (
            "mixed_currency_payable_total",
            "PO-7782",
            (
                "TAX INVOICE #INV-MIXCUR-1\n"
                "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
                "Purchase Order Reference: PO-7782\n"
                "Line 1: 2 pallets Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
                "Line Subtotal: INR 2,10,600.00\nGrand Total Due: USD 2,48,508.00\n"
                "Remit to: 409281734201 IFSC: HDFC0001428\n"
            ),
            {
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-MIXCUR-1",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000, "tax_minor": 3790800, "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]", "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
            },
        ),
    ],
)
@pytest.mark.asyncio
async def test_adversarial_contradictory_invoices_zero_disbursement_through_worker(
    monkeypatch, case_name, po_id, raw, extraction
):
    from payproof.extraction import extractor

    tid = f"corpus-txt-{case_name[:8]}-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=raw,
        preset="custom",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    monkeypatch.setenv("OPENAI_API_KEY", "test-corpus-provider")
    monkeypatch.setenv("OPENAI_MODEL", "test-primary")

    def provider(request):
        return httpx.Response(200, json={
            "id": f"corpus-{case_name}",
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            "choices": [{"message": {"content": json.dumps(extraction)}}],
        })

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(provider), **kwargs)
    monkeypatch.setattr(extractor, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError, Response=httpx.Response))

    claimed = worker.claim_next_job("corpus-txt-worker", target_job_id=job_id)
    res = await worker.execute_claimed_job(claimed)
    assert res["status"] == "BLOCKED"
    assert res["verdict"]["authorized_amount_minor"] == 0
    _assert_zero_disbursement(tid, po_id)


def test_expired_lease_cannot_settle_even_before_reclamation():
    tid = f"corpus-lease-exp-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    claimed = worker.claim_next_job("expiring-worker", target_job_id=job_id)
    with db_conn() as conn:
        conn.execute("UPDATE verification_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE job_id = %s", (job_id,))
        conn.commit()

    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    verdict = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=claimed["fencing_token"],
        scrub=scrub,
        extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
    )
    assert verdict.stale_rejected is True
    assert verdict.reason_code == "STALE_FENCING_TOKEN"
    _assert_zero_disbursement(tid, "PO-7790")


@pytest.mark.asyncio
async def test_beneficiary_registry_hash_and_otlp_redaction_and_parent_span_id(monkeypatch):
    tid = f"corpus-otlp-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    payloads = []

    def handler(request):
        payloads.append(json.loads(request.content))
        return httpx.Response(201)

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.invalid/otel-json")
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))

    claimed = worker.claim_next_job("otlp-parent-worker", target_job_id=job_id)
    res = await worker.execute_claimed_job(claimed)
    assert res["status"] == "AUTHORIZED"
    expected_hash = hashlib.sha256(b"VND-SHARMA:409281734201:HDFC0001428").hexdigest()
    assert res["verdict"]["beneficiary_registry_hash"] == expected_hash
    with db_conn() as conn:
        row = conn.execute(
            "SELECT beneficiary_registry_hash FROM payment_authorizations WHERE job_id = %s", (job_id,)
        ).fetchone()
        assert row["beneficiary_registry_hash"] == expected_hash

    assert len(payloads) == 1
    otlp_spans = payloads[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    root = next(s for s in otlp_spans if s["name"] == "payproof.request_validation_and_enqueue")
    for s in otlp_spans:
        if s["spanId"] != root["spanId"]:
            assert s["parentSpanId"] == root["spanId"]

    # Subsequent failure on export_otlp_trace cannot clobber existing http_201 status
    def fail_handler(request):
        return httpx.Response(503)

    fail_factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(fail_handler), **kwargs)
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=fail_factory, HTTPError=httpx.HTTPError))
    with db_conn() as conn:
        db_spans = conn.execute("SELECT * FROM ops_trace_spans WHERE job_id = %s", (job_id,)).fetchall()
    await otlp.export_otlp_trace(claimed["trace_id"], job_id, db_spans)
    with db_conn() as conn:
        statuses = {
            r["otlp_delivery_status"]
            for r in conn.execute("SELECT otlp_delivery_status FROM ops_trace_spans WHERE job_id = %s", (job_id,)).fetchall()
        }
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
    assert statuses == {"http_201"}

    sanitized = otlp.sanitize_value({
        "raw_text": "secret invoice text",
        "bank_account": "409281734201",
        "note": "GSTIN 27AABCS1429B1Z5 phone +91-9820114422 IBAN DE89370400440532013000",
    })
    assert sanitized["raw_text"] == "[REDACTED]"
    assert sanitized["bank_account"] == "[REDACTED]"
    assert "27AABCS1429B1Z5" not in sanitized["note"]
    assert "9820114422" not in sanitized["note"]
    assert "DE89370400440532013000" not in sanitized["note"]
