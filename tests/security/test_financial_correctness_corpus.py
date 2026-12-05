import hashlib
import json
import time
from types import SimpleNamespace
import uuid

import httpx
import pytest

from main import _enqueue_job
from payproof import worker
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import LEGITIMATE_INVOICE_TEXT, STRUCTURED_EDI_JSON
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


@pytest.mark.parametrize(
    "case_name,po_id,vid,vname,sku_id,desc,qty,unit,price,sub,tax,tot,acct,ifsc",
    [
        (
            "edi_material_and_dim_contradiction",
            "PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "SKU-VALVE-204", "1-inch Bronze Gate Valve",
            "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428",
        ),
        (
            "edi_bearing_suffix_contradiction",
            "PO-7792", "VND-APEX", "Apex Precision Bearings LLP",
            "SKU-BEARING-412", "Deep Groove Ball Bearing 6208-ZZ",
            "3", "case", 142000, 4260000, 766800, 5026800, "771900248810", "SBIN0004412",
        ),
        (
            "edi_flange_dn_contradiction",
            "PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "SKU-FLANGE-118", "Forged Steel Pipe Flange DN100",
            "2", "pallet", 312000, 12480000, 2246400, 14726400, "409281734201", "HDFC0001428",
        ),
        (
            "edi_blank_description",
            "PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "SKU-VALVE-204", "   ",
            "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428",
        ),
    ],
)
@pytest.mark.asyncio
async def test_edi_contradictory_or_empty_description_blocks_settlement(
    monkeypatch, case_name, po_id, vid, vname, sku_id, desc, qty, unit, price, sub, tax, tot, acct, ifsc
):
    tid = f"corpus-edispec-{uuid.uuid4().hex[:6]}"
    doc = {
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": vid,
        "vendor_name": vname,
        "invoice_no": f"INV-SPEC-{uuid.uuid4().hex[:5].upper()}",
        "po_number": po_id,
        "currency": "INR",
        "lines": [
            {
                "sku_id": sku_id,
                "description": desc,
                "billed_qty": qty,
                "billed_unit": unit,
                "unit_price_minor": price,
            }
        ],
        "subtotal_minor": sub,
        "tax_minor": tax,
        "total_minor": tot,
        "remittance_account": acct,
        "remittance_ifsc": ifsc,
    }
    raw_text = json.dumps(doc, indent=2)
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    try:
        job_id = _enqueue_job(
            tenant_id=tid,
            raw_text=raw_text,
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed = worker.claim_next_job("corpus-edispec-worker", target_job_id=job_id)
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["authorized_amount_minor"] == 0
        _assert_zero_disbursement(tid, po_id)
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_clock_timestamp_lease_expiry_under_po_lock_contention():
    import psycopg
    import threading
    from payproof.ledger.db import get_dsn

    tid = f"corpus-lock-exp-{uuid.uuid4().hex[:6]}"
    try:
        job_id = _enqueue_job(
            tenant_id=tid,
            raw_text=STRUCTURED_EDI_JSON,
            preset="structured_fastpath",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed = worker.claim_next_job("lock-contention-worker", target_job_id=job_id, lease_seconds=1)
        scrub = scrub_pii(STRUCTURED_EDI_JSON)
        ext = try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub)

        lock_acquired = threading.Event()
        release_lock = threading.Event()

        def hold_po_lock():
            with psycopg.connect(get_dsn(), autocommit=False) as lock_conn:
                with lock_conn.cursor() as lcur:
                    lcur.execute(
                        "SELECT 1 FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790' FOR UPDATE",
                        (tid,),
                    )
                    lock_acquired.set()
                    release_lock.wait(timeout=3.0)
                lock_conn.rollback()

        holder = threading.Thread(target=hold_po_lock, daemon=True)
        holder.start()
        assert lock_acquired.wait(timeout=2.0)

        def release_soon():
            time.sleep(1.35)
            release_lock.set()

        releaser = threading.Thread(target=release_soon, daemon=True)
        releaser.start()

        # Worker enters evaluate_and_commit BEFORE 1s lease expires, then blocks on po_lines lock until AFTER lease expires.
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction=ext,
        )
        holder.join(timeout=3.0)
        assert verdict.stale_rejected is True
        assert verdict.reason_code == "STALE_FENCING_TOKEN"
        _assert_zero_disbursement(tid, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.asyncio
async def test_duplicate_schema_key_and_unsupported_currency_and_suffix_conflicts(monkeypatch):
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    # 1) Duplicate "schema" key (second value tries to evade EDI detection) must still fail closed with 0 LLM calls.
    tid_dup = f"corpus-dupschema-{uuid.uuid4().hex[:6]}"
    dup_payload = (
        '{\n'
        '  "schema": "payproof.edi.invoice.v1",\n'
        '  "vendor_id": "VND-SHARMA",\n'
        '  "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",\n'
        '  "invoice_no": "INV-DUP-SCHEMA-1",\n'
        '  "po_number": "PO-7790",\n'
        '  "currency": "INR",\n'
        '  "lines": [{"sku_id": "SKU-VALVE-204", "description": "Industrial Brass Valve 2-inch", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],\n'
        '  "subtotal_minor": 21060000,\n'
        '  "tax_minor": 3790800,\n'
        '  "total_minor": 24850800,\n'
        '  "remittance_account": "409281734201",\n'
        '  "remittance_ifsc": "HDFC0001428",\n'
        '  "schema": "custom.generic.v2"\n'
        '}'
    )
    job_dup = _enqueue_job(
        tenant_id=tid_dup,
        raw_text=dup_payload,
        preset="custom",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    claimed_dup = worker.claim_next_job("dup-schema-worker", target_job_id=job_dup)
    res_dup = await worker.execute_claimed_job(claimed_dup)
    assert res_dup["status"] == "BLOCKED"
    assert res_dup["verdict"]["reason_code"] == "MALFORMED_EDI_ENVELOPE"
    assert res_dup["verdict"]["authorized_amount_minor"] == 0
    _assert_zero_disbursement(tid_dup, "PO-7790")

    # 2) Unsupported currency AED in EDI rejects fail-closed.
    tid_cur = f"corpus-aed-{uuid.uuid4().hex[:6]}"
    aed_payload = STRUCTURED_EDI_JSON.replace('"INR"', '"AED"')
    job_cur = _enqueue_job(
        tenant_id=tid_cur,
        raw_text=aed_payload,
        preset="custom",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    claimed_cur = worker.claim_next_job("aed-worker", target_job_id=job_cur)
    res_cur = await worker.execute_claimed_job(claimed_cur)
    assert res_cur["status"] == "BLOCKED"
    assert res_cur["verdict"]["reason_code"] == "ARITHMETIC_MISMATCH"
    _assert_zero_disbursement(tid_cur, "PO-7790")
    with db_conn() as conn:
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id IN (%s, %s)", (tid_dup, tid_cur))
        conn.commit()


@pytest.mark.asyncio
async def test_otlp_retry_batch_without_enqueue_span_preserves_parent_span_id(monkeypatch):
    tid = f"corpus-otlp-retry-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    # Mark ONLY the enqueue span as already delivered; worker spans are pending retry later.
    with db_conn() as conn:
        root_row = conn.execute(
            "SELECT span_id FROM ops_trace_spans WHERE job_id = %s AND stage_name = 'request_validation_and_enqueue'",
            (job_id,),
        ).fetchone()
        assert root_row is not None
        expected_root_hex = str(root_row["span_id"]).replace("-", "")[:16].ljust(16, "0")
        conn.execute(
            "UPDATE ops_trace_spans SET otlp_delivery_status = 'http_201' WHERE job_id = %s AND stage_name = 'request_validation_and_enqueue'",
            (job_id,),
        )
        conn.commit()

    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    claimed = worker.claim_next_job("retry-parent-worker", target_job_id=job_id)
    res = await worker.execute_claimed_job(claimed)
    assert res["status"] == "AUTHORIZED"

    captured = []

    def handler(request):
        captured.append(json.loads(request.content))
        return httpx.Response(201)

    factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
    monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.invalid/otel-json")
    monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))
    otlp.mark_job_spans_retry_pending(job_id)

    drained = await otlp.drain_pending_otlp_traces(limit=5, target_job_id=job_id)
    assert drained == 1
    assert len(captured) == 1
    retried_spans = captured[0]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert all(s["name"] != "payproof.request_validation_and_enqueue" for s in retried_spans)
    assert all(s["parentSpanId"] == expected_root_hex for s in retried_spans)

    with db_conn() as conn:
        conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
        conn.commit()


@pytest.mark.parametrize(
    "desc,sku_id,po_id,vid,vname,qty,unit,price,sub,tax,tot,acct,ifsc",
    [
        (
            "Industrial Brass Valve 1.5-inch",
            "SKU-VALVE-204", "PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428",
        ),
        (
            "Industrial Brass Valve 1.5 inch",
            "SKU-VALVE-204", "PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428",
        ),
        (
            "Industrial Brass Valve 1-1/2 inch",
            "SKU-VALVE-204", "PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428",
        ),
        (
            "Forged Steel Pipe Flange 25.5mm",
            "SKU-FLANGE-118", "PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.",
            "2", "pallet", 312000, 12480000, 2246400, 14726400, "409281734201", "HDFC0001428",
        ),
    ],
)
@pytest.mark.asyncio
async def test_decimal_and_mixed_number_dimensions_block_contradictions(
    monkeypatch, desc, sku_id, po_id, vid, vname, qty, unit, price, sub, tax, tot, acct, ifsc
):
    tid = f"corpus-decdim-{uuid.uuid4().hex[:6]}"
    doc = {
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": vid,
        "vendor_name": vname,
        "invoice_no": f"INV-DEC-{uuid.uuid4().hex[:5].upper()}",
        "po_number": po_id,
        "currency": "INR",
        "lines": [
            {
                "sku_id": sku_id,
                "description": desc,
                "billed_qty": qty,
                "billed_unit": unit,
                "unit_price_minor": price,
            }
        ],
        "subtotal_minor": sub,
        "tax_minor": tax,
        "total_minor": tot,
        "remittance_account": acct,
        "remittance_ifsc": ifsc,
    }
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    try:
        job_id = _enqueue_job(
            tenant_id=tid,
            raw_text=json.dumps(doc, indent=2),
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed = worker.claim_next_job("corpus-decdim-worker", target_job_id=job_id)
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["authorized_amount_minor"] == 0
        _assert_zero_disbursement(tid, po_id)
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.asyncio
async def test_equivalent_decimal_dimensions_and_item_grounded_equivalents(monkeypatch):
    from payproof.verification.kernel import _item_grounded

    valve_po = {
        "sku_name": "Industrial Brass Valve 2-inch",
        "sku_aliases": ["2-inch brass gate valve", "Brass Valve 2in", "IBV-204"],
    }
    hose_po = {
        "sku_name": "Hydraulic Braided Hose 3/4-inch",
        "sku_aliases": ["Hydraulic Hose 0.75in", "SAE 100R2 Hose"],
    }
    assert _item_grounded("Industrial Brass Valve 2.0-inch", "SKU-VALVE-204", valve_po) is True
    assert _item_grounded('Hydraulic Braided Hose 0.75"', "SKU-HOSE-505", hose_po) is True
    assert _item_grounded("Industrial Brass Valve 1.5-inch", "SKU-VALVE-204", valve_po) is False
    assert _item_grounded("Industrial Brass Valve 1-1/2 inch", "SKU-VALVE-204", valve_po) is False

    tid = f"corpus-equivdim-{uuid.uuid4().hex[:6]}"
    doc = json.loads(STRUCTURED_EDI_JSON)
    doc["invoice_no"] = f"INV-EQ-{uuid.uuid4().hex[:5].upper()}"
    doc["lines"][0]["description"] = "Industrial Brass Valve 2.0-inch"
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    try:
        job_id = _enqueue_job(
            tenant_id=tid,
            raw_text=json.dumps(doc, indent=2),
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed = worker.claim_next_job("corpus-equivdim-worker", target_job_id=job_id)
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "AUTHORIZED"
        assert res["verdict"]["authorized_amount_minor"] == 24850800
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_closed_currency_policy_case_insensitive_and_iso4217_coverage():
    from payproof.verification.kernel import _currency_grounded

    # Lowercase unsupported / non-matching ISO currencies and newly covered ISO codes like KES must fail.
    assert _currency_grounded("Grand Total: aed 248508.00", "INR") is False
    assert _currency_grounded('{"currency": "aed", "total": "INR 248508.00"}', "INR") is False
    assert _currency_grounded("Freight fee: kes 5000\nGrand Total: INR 248508.00", "INR") is False
    assert _currency_grounded("Grand Total: KES 248508.00", "INR") is False
    assert _currency_grounded("Grand Total: AED 248508.00", "AED") is False
    # Natural English homograph words like lowercase "all" must not trigger false rejection.
    assert _currency_grounded("Includes all 48 cases. Grand Total: INR 248508.00", "INR") is True


@pytest.mark.asyncio
async def test_json_aware_edi_object_span_binding_handles_escaped_keys_and_blocks_unbound_citations(monkeypatch):
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    # 1) Unicode-escaped "lines" key (\u006cines) still binds exact object span cleanly and authorizes.
    tid_ok = f"corpus-escok-{uuid.uuid4().hex[:6]}"
    escaped_ok = STRUCTURED_EDI_JSON.replace('"lines"', '"\\u006cines"').replace("INV-2026-9104", f"INV-ESCOK-{uuid.uuid4().hex[:5].upper()}")
    try:
        job_ok = _enqueue_job(
            tenant_id=tid_ok,
            raw_text=escaped_ok,
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed_ok = worker.claim_next_job("corpus-escok-worker", target_job_id=job_ok)
        res_ok = await worker.execute_claimed_job(claimed_ok)
        assert res_ok["status"] == "AUTHORIZED"
        assert res_ok["verdict"]["authorized_amount_minor"] == 24850800
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid_ok,))
            conn.commit()

    # 2) Citation pointing ONLY outside the JSON lines[0] object (header fields instead of lines[0]) must block on Invariant E.
    tid_bad = f"corpus-escbad-{uuid.uuid4().hex[:6]}"
    unbound_text = STRUCTURED_EDI_JSON.replace(
        '"INV-2026-9104"', f'"INV-UNBOUND-{uuid.uuid4().hex[:5].upper()}"'
    )
    scrub_bad = scrub_pii(unbound_text)
    ext_bad = try_parse_structured_edi(unbound_text, scrub_bad)
    ext_bad["evidence_spans"] = [sp for sp in ext_bad["evidence_spans"] if sp.get("field") != "line_item"]
    ext_bad["evidence_spans"].append({"field": "line_item", "quote": "Sharma Industrial Supplies Pvt. Ltd."})
    try:
        job_bad = _enqueue_job(
            tenant_id=tid_bad,
            raw_text=unbound_text,
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        claimed_bad = worker.claim_next_job("corpus-escbad-worker", target_job_id=job_bad)
        verdict_bad = evaluate_and_commit(
            job_id=job_bad,
            tenant_id=tid_bad,
            fencing_token=claimed_bad["fencing_token"],
            scrub=scrub_bad,
            extraction=ext_bad,
        )
        assert verdict_bad.status == "BLOCKED"
        assert verdict_bad.reason_code == "INSUFFICIENT_EVIDENCE"
        assert verdict_bad.authorized_amount_minor == 0
        _assert_zero_disbursement(tid_bad, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid_bad,))
            conn.commit()


@pytest.mark.asyncio
async def test_otlp_partial_success_rejection_marks_retry_pending(monkeypatch):
    tid = f"corpus-otlp-part-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(
        tenant_id=tid,
        raw_text=STRUCTURED_EDI_JSON,
        preset="structured_fastpath",
        mode="operated",
        simulate_upstream_timeout=False,
    )
    try:
        monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
        claimed = worker.claim_next_job("partial-otlp-worker", target_job_id=job_id)
        await worker.execute_claimed_job(claimed)

        def partial_handler(request):
            return httpx.Response(200, json={"partialSuccess": {"rejectedSpans": 2}})

        factory = lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(partial_handler), **kwargs)
        monkeypatch.setenv("DISABLE_REMOTE_OTLP", "false")
        monkeypatch.setenv("INFRIQA_OTLP_ENDPOINT", "https://telemetry.invalid/otel-json")
        monkeypatch.setattr(otlp, "httpx", SimpleNamespace(AsyncClient=factory, HTTPError=httpx.HTTPError))

        with db_conn() as conn:
            spans = conn.execute("SELECT * FROM ops_trace_spans WHERE job_id = %s", (job_id,)).fetchall()
        status = await otlp.export_otlp_trace(claimed["trace_id"], job_id, spans, keep_retry_pending=True)
        assert status == "retry_pending"
        with db_conn() as conn:
            statuses = {
                r["otlp_delivery_status"]
                for r in conn.execute("SELECT otlp_delivery_status FROM ops_trace_spans WHERE job_id = %s", (job_id,)).fetchall()
            }
        assert statuses == {"retry_pending"}
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_expired_lease_blocked_after_unique_authorization_insert_contention():
    import threading
    import psycopg
    from payproof.ledger.db import get_dsn

    tid = f"corpus-uniq-contend-{uuid.uuid4().hex[:6]}"
    try:
        inv_text = json.dumps(
            {**json.loads(STRUCTURED_EDI_JSON), "invoice_no": "INV-CONTEND-UNIQUE-1"},
            indent=2,
        )
        job_a = _enqueue_job(
            tenant_id=tid, raw_text=inv_text, preset="custom", mode="operated", simulate_upstream_timeout=False
        )
        job_b = _enqueue_job(
            tenant_id=tid, raw_text=inv_text, preset="custom", mode="operated", simulate_upstream_timeout=False
        )
        claim_b = worker.claim_next_job("contend-worker-b", target_job_id=job_b, lease_seconds=1)
        scrub = scrub_pii(inv_text)
        ext = try_parse_structured_edi(inv_text, scrub)

        # Hold an uncommitted competing row in payment_authorizations (without locking po_lines)
        # so job_b blocks strictly at the unique index until its 1s lease expires.
        lock_ready = threading.Event()
        release = threading.Event()

        def blocker():
            with psycopg.connect(get_dsn(), autocommit=False) as conn_a:
                with conn_a.cursor() as cur_a:
                    cur_a.execute(
                        """
                        INSERT INTO payment_authorizations (
                            auth_id, tenant_id, vendor_id, normalized_invoice_no, po_id,
                            authorized_amount_minor, currency, beneficiary_bank_masked,
                            beneficiary_ifsc, beneficiary_source, beneficiary_registry_hash, job_id, fencing_token
                        ) VALUES (
                            %s, %s, 'VND-SHARMA', 'INVCONTENDUNIQUE1', 'PO-7790',
                            24850800, 'INR', '••4201', 'HDFC0001428', 'TRUSTED_REGISTRY', 'hash-a', %s, 1
                        )
                        """,
                        (uuid.uuid4(), tid, job_a),
                    )
                    lock_ready.set()
                    release.wait(timeout=3.0)
                conn_a.rollback()

        t_block = threading.Thread(target=blocker, daemon=True)
        t_block.start()
        assert lock_ready.wait(timeout=2.0)

        def unblocker():
            time.sleep(1.3)
            release.set()

        threading.Thread(target=unblocker, daemon=True).start()
        t0 = time.perf_counter()
        verdict_b = evaluate_and_commit(
            job_id=job_b,
            tenant_id=tid,
            fencing_token=claim_b["fencing_token"],
            scrub=scrub,
            extraction=ext,
        )
        elapsed = time.perf_counter() - t0
        t_block.join(timeout=3.0)
        assert elapsed >= 1.0
        assert verdict_b.stale_rejected is True
        assert verdict_b.reason_code == "STALE_FENCING_TOKEN"
        _assert_zero_disbursement(tid, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "case,old_qty,new_qty,expected_status,expected_reason",
    [
        ("contradictory_parenthetical_cases", "2 pallets (48 cases)", "2 pallets (44 cases)", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("contradictory_pack_ratio", "2 pallets (48 cases)", "2 pallets (1 pallet = 30 cases)", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("consistent_pack_ratio", "2 pallets (48 cases)", "2 pallets (1 pallet = 24 cases)", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_contradictory_quantity_representations_blocked(case, old_qty, new_qty, expected_status, expected_reason):
    tid = f"corpus-qty-{case[:8]}-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace(old_qty, new_qty)
    job_id = _enqueue_job(
        tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False
    )
    claimed = worker.claim_next_job("qty-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == expected_status
        assert verdict.reason_code == expected_reason
        if expected_status == "AUTHORIZED":
            assert verdict.authorized_amount_minor == 24850800
        else:
            _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_half_pallet_contradictory_parenthetical_blocked():
    tid = f"corpus-half-{uuid.uuid4().hex[:6]}"
    raw = (
        "TAX INVOICE #INV-HALF-1\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 1/2 pallet (10 cases) Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
        "Line Subtotal: INR 52,650.00\n"
        "CGST + SGST (18%): INR 9,477.00\n"
        "Grand Total Due: INR 62,127.00\n"
        "Remit to: 409281734201 IFSC: HDFC0001428\n"
    )
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("half-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-HALF-1",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1/2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 5265000,
                "tax_minor": 947700,
                "total_minor": 6212700,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
            },
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
        _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "case,old_frag,new_frag,expected_status,expected_reason",
    [
        ("line_subtotal_shows_unit_price", "Line Subtotal: INR 2,10,600.00", "Line Subtotal: INR 4,387.50", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("unit_price_shows_subtotal", "@ INR 4,387.50 per case", "Unit Price: INR 2,10,600.00", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("tax_line_mismatch", "CGST + SGST (18%): INR 37,908.00", "CGST + SGST (18%): INR 10,000.00", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("split_cgst_sgst_valid", "CGST + SGST (18%): INR 37,908.00", "CGST (9%): INR 18,954.00\nSGST (9%): INR 18,954.00", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_typed_monetary_field_grounding_blocks_role_swaps_and_tax_mismatch(
    case, old_frag, new_frag, expected_status, expected_reason
):
    tid = f"corpus-money-{case[:8]}-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace(old_frag, new_frag)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("money-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == expected_status
        assert verdict.reason_code == expected_reason
        if expected_status == "AUTHORIZED":
            assert verdict.authorized_amount_minor == 24850800
        else:
            _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_null_lease_rejected_at_commit_boundary():
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from payproof.ledger import db as db_mod, seed as seed_mod
    from payproof.verification import kernel as kernel_mod

    # 1. Database constraint rejects inserting a new PROCESSING job with a NULL lease.
    tid = f"corpus-null-lease-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    jid = str(uuid.uuid4())
    try:
        with pytest.raises(psycopg.errors.CheckViolation):
            with db_conn() as conn:
                conn.execute(
                    """
                    INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, lease_until, raw_text)
                    VALUES (%s, %s, %s, 'operated', 'PROCESSING', 1, NULL, %s)
                    """,
                    (jid, tid, uuid.uuid4().hex, STRUCTURED_EDI_JSON),
                )
                conn.commit()
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()

    # 2. Legacy/pre-constraint null-lease PROCESSING rows are rejected by kernel AND reclaimed cleanly.
    schema = f"null_lease_{uuid.uuid4().hex[:8]}"
    with db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    orig_conns = (db_mod.db_conn, seed_mod.db_conn, kernel_mod.db_conn, worker.db_conn)
    try:
        db_mod.db_conn = seed_mod.db_conn = kernel_mod.db_conn = worker.db_conn = isolated_conn
        db_mod.init_db()
        seed_mod.ensure_tenant_seeded(tid)
        with isolated_conn() as conn:
            conn.execute("ALTER TABLE verification_jobs DROP CONSTRAINT chk_processing_requires_lease")
            conn.execute(
                """
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, lease_until, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', 1, NULL, %s)
                """,
                (jid, tid, uuid.uuid4().hex, STRUCTURED_EDI_JSON),
            )
            conn.commit()

        scrub = scrub_pii(STRUCTURED_EDI_JSON)
        verdict = evaluate_and_commit(
            job_id=jid,
            tenant_id=tid,
            fencing_token=1,
            scrub=scrub,
            extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
        )
        assert verdict.stale_rejected is True
        assert verdict.reason_code == "STALE_FENCING_TOKEN"
        _assert_zero_disbursement(tid, "PO-7790")

        reclaimed = worker.claim_next_job("reclaim-null-lease", target_job_id=jid)
        assert reclaimed is not None
        assert int(reclaimed["fencing_token"]) == 2
        assert reclaimed["lease_until"] is not None
    finally:
        db_mod.db_conn, seed_mod.db_conn, kernel_mod.db_conn, worker.db_conn = orig_conns
        with db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


def test_noisy_neighbor_tenant_quota_fair_scheduling_and_queue_cap(monkeypatch):
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from fastapi import HTTPException
    import main as main_mod
    from payproof.ledger import db as db_mod, seed as seed_mod
    from payproof.telemetry import otlp as otlp_mod

    schema = f"fair_{uuid.uuid4().hex[:8]}"
    with db_mod.db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    noisy = f"corpus-noisy-{uuid.uuid4().hex[:6]}"
    quiet = f"corpus-quiet-{uuid.uuid4().hex[:6]}"
    capped = f"corpus-cap-{uuid.uuid4().hex[:6]}"
    try:
        for mod in (db_mod, seed_mod, otlp_mod, worker, main_mod):
            monkeypatch.setattr(mod, "db_conn", isolated_conn, raising=False)
        monkeypatch.setattr(db_mod, "_pg_trgm_available", None)
        db_mod.init_db()
        seed_mod.ensure_catalog_seeded()
        monkeypatch.setattr(worker, "MAX_GLOBAL_LLM_CALLS", 10)
        monkeypatch.setattr(worker, "MAX_TENANT_LLM_CALLS", 2)

        j_n1 = main_mod._enqueue_job(tenant_id=noisy, raw_text="Noisy 1", preset="custom", mode="operated", simulate_upstream_timeout=False)
        j_n2 = main_mod._enqueue_job(tenant_id=noisy, raw_text="Noisy 2", preset="custom", mode="operated", simulate_upstream_timeout=False)
        j_n3 = main_mod._enqueue_job(tenant_id=noisy, raw_text="Noisy 3", preset="custom", mode="operated", simulate_upstream_timeout=False)
        j_n4 = main_mod._enqueue_job(tenant_id=noisy, raw_text="Noisy 4", preset="custom", mode="operated", simulate_upstream_timeout=False)

        c1 = worker.claim_next_job("fair-w1", target_job_id=j_n1)
        assert worker._reserve_provider_attempt(j_n1, c1["fencing_token"]) is True
        c2 = worker.claim_next_job("fair-w2", target_job_id=j_n2)
        assert worker._reserve_provider_attempt(j_n2, c2["fencing_token"]) is True
        # Noisy tenant exhausted MAX_TENANT_LLM_CALLS=2, while quiet tenant retains full quota.
        c3 = worker.claim_next_job("fair-w3", target_job_id=j_n3)
        assert worker._reserve_provider_attempt(j_n3, c3["fencing_token"]) is False

        # Even though j_n4 was queued earlier than j_q1, fair scheduling claims quiet tenant ahead of noisy.
        j_q1 = main_mod._enqueue_job(tenant_id=quiet, raw_text="Quiet 1", preset="custom", mode="operated", simulate_upstream_timeout=False)
        picked = worker.claim_next_job("fair-scheduler")
        assert picked is not None
        assert str(picked["job_id"]) == j_q1
        assert worker._reserve_provider_attempt(j_q1, picked["fencing_token"]) is True
        assert str(worker.claim_next_job("fair-scheduler-2")["job_id"]) == j_n4

        for i in range(25):
            main_mod._enqueue_job(tenant_id=capped, raw_text=f"Cap {i}", preset="custom", mode="operated", simulate_upstream_timeout=False)
        with pytest.raises(HTTPException) as exc_info:
            main_mod._enqueue_job(tenant_id=capped, raw_text="Cap 25", preset="custom", mode="operated", simulate_upstream_timeout=False)
        assert exc_info.value.status_code == 429
    finally:
        with db_mod.db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


def test_production_bearer_auth_and_immutable_ledger_retention(monkeypatch):
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from fastapi.testclient import TestClient
    import main as main_mod
    from payproof.ledger import db as db_mod, seed as seed_mod
    from payproof.telemetry import otlp as otlp_mod
    from payproof.verification import kernel as kernel_mod

    schema = f"org_auth_{uuid.uuid4().hex[:8]}"
    with db_mod.db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    try:
        for mod in (db_mod, seed_mod, kernel_mod, otlp_mod, worker, main_mod):
            monkeypatch.setattr(mod, "db_conn", isolated_conn, raising=False)
        monkeypatch.setattr(db_mod, "_pg_trgm_available", None)
        db_mod.init_db()
        seed_mod.ensure_catalog_seeded()

        monkeypatch.setenv("SKIP_DB_INIT", "true")
        monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
        monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
        monkeypatch.setenv(
            "PAYPROOF_TENANT_KEYS_JSON",
            json.dumps({"prod-key-secret-1": "org-acme-prod", "unreg-key": "org-unregistered"}),
        )

        # Unprovisioned org-* cannot be auto-created by bearer key OR raw enqueue RPC.
        with TestClient(main_mod.app) as client:
            r_unreg = client.post(
                "/api/runs",
                headers={"Authorization": "Bearer unreg-key"},
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_unreg.status_code == 403

        seed_mod.provision_production_tenant("org-acme-prod")
        with pytest.raises(ValueError):
            seed_mod.ensure_tenant_seeded("org-acme-prod")

        with isolated_conn() as conn:
            assert int(conn.execute("SELECT COUNT(*) AS c FROM vendors WHERE tenant_id = 'org-acme-prod'").fetchone()["c"]) == 0
            assert int(conn.execute("SELECT COUNT(*) AS c FROM purchase_orders WHERE tenant_id = 'org-acme-prod'").fetchone()["c"]) == 0

        # Submitting an invoice BEFORE explicit authoritative enrollment fails closed and manufactures NO fixture rows.
        with TestClient(main_mod.app) as client:
            r_unseeded = client.post(
                "/api/runs",
                headers={"Authorization": "Bearer prod-key-secret-1"},
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_unseeded.status_code == 200
            body_unseeded = r_unseeded.json()
            assert body_unseeded["status"] == "BLOCKED"
            assert body_unseeded["verdict"]["reason_code"] == "UNKNOWN_SUPPLIER"
            assert body_unseeded["authorization"] is None

        with isolated_conn() as conn:
            assert int(conn.execute("SELECT COUNT(*) AS c FROM vendors WHERE tenant_id = 'org-acme-prod'").fetchone()["c"]) == 0
            assert int(conn.execute("SELECT COUNT(*) AS c FROM purchase_orders WHERE tenant_id = 'org-acme-prod'").fetchone()["c"]) == 0

        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            seed_mod.enroll_production_reference_data(
                "org-acme-prod",
                vendors=[{
                    "vendor_id": "VND-SHARMA",
                    "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
                    "verified_bank_account": "409281734201",
                    "verified_ifsc": "HDFC0001428",
                    "verified_bank_label": "HDFC Bank ·•4201",
                    "gstin": "27AABCS1429B1Z5",
                    "active": True,
                }],
                purchase_orders=[{"po_id": "PO-7790", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}],
                po_lines=[{"po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "ordered_base_units": 48, "unit_price_minor": 438750}],
                goods_receipts=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "dock_officer": "K. Nair"}],
                grn_lines=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "received_base_units": 48}],
            )

        seed_mod.enroll_production_reference_data(
            "org-acme-prod",
            catalog_skus=[{
                "sku_id": "SKU-VALVE-204",
                "vendor_id": "VND-SHARMA",
                "name": "Industrial Brass Valve 2-inch",
                "aliases": ["2-inch brass gate valve", "Brass Valve 2in", "IBV-204"],
                "base_unit": "case",
                "pack_conversions": {"pallet": "24", "case": "1", "half_pallet": "12"},
                "contract_unit_price_minor": 438750,
            }],
            vendors=[{
                "vendor_id": "VND-SHARMA",
                "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "verified_bank_account": "409281734201",
                "verified_ifsc": "HDFC0001428",
                "verified_bank_label": "HDFC Bank ·•4201",
                "gstin": "27AABCS1429B1Z5",
                "active": True,
            }],
            purchase_orders=[{"po_id": "PO-7790", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}],
            po_lines=[{"po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "ordered_base_units": 48, "unit_price_minor": 438750}],
            goods_receipts=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "dock_officer": "K. Nair"}],
            grn_lines=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "received_base_units": 48}],
        )

        with TestClient(main_mod.app) as client:
            r_spoof = client.post(
                "/api/runs",
                headers={"X-Sandbox-Run-Id": "org-acme-prod"},
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_spoof.status_code == 403

            monkeypatch.setenv("PAYPROOF_AUTH_MODE", "strict_bearer")
            r_unauth = client.post(
                "/api/runs",
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_unauth.status_code == 401

            r_ok = client.post(
                "/api/runs",
                headers={"Authorization": "Bearer prod-key-secret-1", "X-Sandbox-Run-Id": "forged-demo"},
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_ok.status_code == 200
            body = r_ok.json()
            assert body["tenant_id"] == "org-acme-prod"
            assert body["status"] == "AUTHORIZED"
            assert body["authorization"]["authorized_amount_minor"] == 24850800

            assert client.get(f"/api/runs/{body['job_id']}").status_code == 401
            r_get = client.get(
                f"/api/runs/{body['job_id']}",
                headers={"Authorization": "Bearer prod-key-secret-1"},
            )
            assert r_get.status_code == 200
            assert r_get.json()["authorization"]["authorized_amount_minor"] == 24850800

            # Strict bearer /api/selftest executes in reserved diag-* namespace and does not create org-* demo tenants.
            from payproof.extraction import extractor as ext_mod
            from payproof.fixtures_data import FRAUDULENT_PREVIEW_EXTRACTION, LEGITIMATE_INVOICE_TEXT

            orig_extract = ext_mod.extract_invoice

            async def fake_extract(tenant_id, payload_sha256, scrub, **kwargs):
                if scrub.raw_text.lstrip().startswith("{"):
                    return await orig_extract(tenant_id, payload_sha256, scrub, **kwargs)
                if scrub.raw_text == LEGITIMATE_INVOICE_TEXT:
                    return ext_mod.ExtractionOutput(
                        parsed_format="unstructured_text",
                        data={
                            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                            "invoice_no": "INV-2026-8841",
                            "po_number": "PO-7782",
                            "currency": "INR",
                            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                            "subtotal_minor": 21060000,
                            "tax_minor": 3790800,
                            "total_minor": 24850800,
                            "remittance_account_ref": "[ACCT_TOKEN_1]",
                            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                            "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
                        },
                        candidate_sku_count=5,
                        retrieval_engine="pg_trgm_top5",
                        provider_request_id="mock-selftest-clean",
                        prompt_tokens=100,
                    )
                return ext_mod.ExtractionOutput(
                    parsed_format="unstructured_text",
                    data=FRAUDULENT_PREVIEW_EXTRACTION,
                    candidate_sku_count=5,
                    retrieval_engine="pg_trgm_top5",
                    provider_request_id="mock-selftest-fraud",
                    prompt_tokens=100,
                )

            monkeypatch.setattr(worker, "extract_invoice", fake_extract)
            r_selftest = client.post(
                "/api/selftest",
                headers={"Authorization": "Bearer prod-key-secret-1"},
            )
            assert r_selftest.status_code == 200
            st_body = r_selftest.json()
            assert st_body["overall_passed"] is True
            assert st_body["triggered_by_tenant"] == "org-acme-prod"
            assert st_body["diagnostic_namespace"].startswith("diag-")

            # Mixed demo_sandbox mode MUST still block unauthenticated reads on org-* via header OR query param.
            monkeypatch.setenv("PAYPROOF_AUTH_MODE", "demo_sandbox")
            for ep in ("", "/receipt", "/events"):
                assert client.get(
                    f"/api/runs/{body['job_id']}{ep}",
                    headers={"X-Sandbox-Run-Id": "org-acme-prod"},
                ).status_code == 403
                assert client.get(
                    f"/api/runs/{body['job_id']}{ep}?tenant_id=org-acme-prod",
                ).status_code == 403

        assert worker._cleanup_expired_sandboxes() == 0
        with isolated_conn() as conn:
            t_row = conn.execute(
                "SELECT is_demo, expires_at FROM sandbox_tenants WHERE tenant_id = 'org-acme-prod'"
            ).fetchone()
            assert t_row == {"is_demo": False, "expires_at": None}
            assert conn.execute(
                "SELECT 1 FROM sandbox_tenants WHERE tenant_id = 'org-unregistered'"
            ).fetchone() is None
            assert conn.execute(
                "SELECT 1 FROM sandbox_tenants WHERE tenant_id LIKE 'org-%' AND is_demo = TRUE"
            ).fetchone() is None

            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                conn.execute("UPDATE sandbox_tenants SET is_demo = TRUE WHERE tenant_id = 'org-acme-prod'")
            conn.rollback()

            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                conn.execute("UPDATE payment_authorizations SET authorized_amount_minor = 1 WHERE tenant_id = 'org-acme-prod'")
            conn.rollback()

            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                conn.execute("DELETE FROM payment_authorizations WHERE tenant_id = 'org-acme-prod'")
            conn.rollback()

            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = 'org-acme-prod'")
            conn.rollback()
    finally:
        with db_mod.db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


@pytest.mark.parametrize(
    "case,old_rate,new_rate,expected_status,expected_reason",
    [
        ("contradictory_per_pallet", "INR 4,387.50 per case", "INR 4,387.50 per pallet", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("contradictory_per_box", "INR 4,387.50 per case", "INR 4,387.50 per box", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("contradictory_per_unit", "INR 4,387.50 per case", "INR 4,387.50 per unit", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("consistent_per_pallet_rate", "INR 4,387.50 per case", "INR 1,05,300.00 per pallet", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_rate_denomination_bound_to_contract_base_unit(
    case, old_rate, new_rate, expected_status, expected_reason
):
    tid = f"corpus-rate-{case[:8]}-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace(old_rate, new_rate)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("rate-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == expected_status
        assert verdict.reason_code == expected_reason
        if expected_status == "AUTHORIZED":
            assert verdict.authorized_amount_minor == 24850800
        else:
            _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_concurrent_queue_cap_enforced_with_advisory_lock():
    import threading
    import psycopg
    from psycopg.rows import dict_row
    from payproof.ledger.db import get_dsn

    tid = f"corpus-conc-cap-{uuid.uuid4().hex[:6]}"
    try:
        for i in range(24):
            _enqueue_job(tenant_id=tid, raw_text=f"Conc cap {i}", preset="custom", mode="operated", simulate_upstream_timeout=False)

        barrier = threading.Barrier(2)
        results: list[str] = []
        lock = threading.Lock()

        def try_enqueue(idx: int) -> None:
            raw_text = f"Concurrent cap race {idx}"
            payload_sha = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
            jid = str(uuid.uuid4())
            sid = str(uuid.uuid4())
            now_ns = time.time_ns()
            with psycopg.connect(get_dsn(), autocommit=False, row_factory=dict_row) as c:
                barrier.wait(timeout=5.0)
                try:
                    c.execute(
                        "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (tid, jid, payload_sha, "operated", "custom", False, True, raw_text, "a" * 32, "sha", "v1", sid, 0.0, now_ns, now_ns),
                    )
                    c.commit()
                    with lock:
                        results.append("ok")
                except psycopg.errors.TooManyConnections:
                    c.rollback()
                    with lock:
                        results.append("capped")

        t1 = threading.Thread(target=try_enqueue, args=(1,))
        t2 = threading.Thread(target=try_enqueue, args=(2,))
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        assert sorted(results) == ["capped", "ok"]
        with db_conn() as conn:
            cnt = int(conn.execute("SELECT COUNT(*) AS c FROM verification_jobs WHERE tenant_id = %s", (tid,)).fetchone()["c"])
            assert cnt == 25
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "header_block",
    [
        "From: Unregistered Industrial Traders\nBill To: Sharma Industrial Supplies Pvt. Ltd.\n",
        "From: Unregistered Industrial Traders\nBill To:\nSharma Industrial Supplies Pvt. Ltd.\n27BBBCB1234F1Z9\n\n",
    ],
)
def test_supplier_role_partitioning_blocks_buyer_name_spoofing(header_block):
    tid = f"corpus-buyer-spoof-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace(
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n",
        header_block,
    )
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("buyer-spoof-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "UNKNOWN_SUPPLIER"
        _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "suffix,expected_status,expected_reason",
    [
        ("Advance: INR 50,000.00\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Deposit: INR 10,000.00\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("TDS: INR 5,000.00\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Discount: INR 0.00\n", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_standalone_nonzero_monetary_adjustments_blocked(suffix, expected_status, expected_reason):
    tid = f"corpus-adj-field-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT + suffix
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("adj-field-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == expected_status
        assert verdict.reason_code == expected_reason
        if expected_status == "AUTHORIZED":
            assert verdict.authorized_amount_minor == 24850800
        else:
            _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "header_block",
    [
        "From: Evil Unregistered Corp (GSTIN: 27AABCS1429B1Z5)\n",
        "From: Evil Corp o/b/o Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n",
        "From: Unregistered Industrial Traders\nBill To:\nAttn: Receiving Desk\nPlot 12, Industrial Estate\nMumbai 400001\n\nSharma Industrial Supplies Pvt. Ltd.\n",
    ],
)
def test_explicit_supplier_header_contradiction_and_long_buyer_block(header_block):
    tid = f"corpus-hdr-veto-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace(
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n",
        header_block,
    )
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("hdr-veto-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "UNKNOWN_SUPPLIER"
        _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize(
    "suffix,expected_status,expected_reason",
    [
        ("Advance: (INR 50,000.00)\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("TDS (2%): (4,212.00)\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Less: (10,000.00)\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Balance Adjustment: (5,000.00)\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Freight: INR 2,500.00\n", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("Discount: (0.00)\n", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_parenthesized_accounting_and_extended_adjustments(suffix, expected_status, expected_reason):
    tid = f"corpus-paren-adj-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT + suffix
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("paren-adj-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == expected_status
        assert verdict.reason_code == expected_reason
        if expected_status == "AUTHORIZED":
            assert verdict.authorized_amount_minor == 24850800
        else:
            _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "desc",
    [
        "Industrial Brass Valve 2-inch (less 10% discount)",
        "Industrial Brass Valve 2-inch | Advance: (50,000.00)",
    ],
)
async def test_edi_description_embedded_adjustments_blocked(monkeypatch, desc):
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    tid = f"corpus-edi-adj-{uuid.uuid4().hex[:6]}"
    payload = json.loads(STRUCTURED_EDI_JSON)
    payload["lines"][0]["description"] = desc
    raw = json.dumps(payload, indent=2)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("edi-adj-worker", target_job_id=job_id)
    try:
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["reason_code"] == "ARITHMETIC_MISMATCH"
        assert res["verdict"]["authorized_amount_minor"] == 0
        _assert_zero_disbursement(tid, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.parametrize("new_rate", ["INR 4,387.50 per crate", "INR 4,387.50 / drum", "4,387.50 INR per dozen"])
def test_unknown_rate_denomination_rejected_fail_closed(new_rate):
    tid = f"corpus-unk-denom-{uuid.uuid4().hex[:6]}"
    raw = LEGITIMATE_INVOICE_TEXT.replace("INR 4,387.50 per case", new_rate)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("unk-denom-worker", target_job_id=job_id)
    try:
        scrub = scrub_pii(raw)
        verdict = evaluate_and_commit(
            job_id=job_id,
            tenant_id=tid,
            fencing_token=claimed["fencing_token"],
            scrub=scrub,
            extraction={
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": "INV-2026-8841",
                "po_number": "PO-7782",
                "currency": "INR",
                "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
                "subtotal_minor": 21060000,
                "tax_minor": 3790800,
                "total_minor": 24850800,
                "remittance_account_ref": "[ACCT_TOKEN_1]",
                "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
                "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
            },
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
        _assert_zero_disbursement(tid, "PO-7782")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["operated", "reference"])
async def test_malformed_edi_syntax_and_schema_fail_closed_across_all_modes(monkeypatch, mode):
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    tid = f"corpus-bad-edi-{mode}-{uuid.uuid4().hex[:5]}"
    broken_syntax = '{"schema": "payproof.edi.invoice.v1", "po_number": "PO-7790", "total_minor": '
    trailing_spoof = STRUCTURED_EDI_JSON + "\nTrailing: spoof"
    missing_field_obj = json.loads(STRUCTURED_EDI_JSON)
    missing_field_obj.pop("po_number")
    missing_field = json.dumps(missing_field_obj)
    try:
        for payload in (broken_syntax, trailing_spoof, missing_field):
            jid = _enqueue_job(tenant_id=tid, raw_text=payload, preset="custom", mode=mode, simulate_upstream_timeout=False)
            claimed = worker.claim_next_job("bad-edi-worker", target_job_id=jid)
            res = await worker.execute_claimed_job(claimed)
            assert res["status"] == "BLOCKED"
            assert res["verdict"]["reason_code"] == "MALFORMED_EDI_ENVELOPE"
            assert res["verdict"]["authorized_amount_minor"] == 0
        _assert_zero_disbursement(tid, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_stale_lease_rejected_by_nonfinancial_worker_transitions():
    tid = f"corpus-stale-nf-{uuid.uuid4().hex[:6]}"
    job_id = _enqueue_job(tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("stale-nf-worker", target_job_id=job_id)
    try:
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second' WHERE job_id = %s",
                (job_id,),
            )
            conn.commit()
        ok = worker._persist_worker_result(
            job_id,
            claimed["fencing_token"],
            {"status": "BLOCKED", "reason_code": "STALE", "summary": "stale"},
            {"commit_sha": "sha"},
        )
        assert ok is False
        assert worker._worker_failure(claimed) is None
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_internal_worker_crash_probe_token_and_global_demo_cap(monkeypatch):
    import threading
    from contextlib import contextmanager
    from http.server import ThreadingHTTPServer
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from payproof.ledger import db as db_mod, seed as seed_mod

    monkeypatch.setenv("WORKER_INTERNAL_TOKEN", "secret-internal-tok")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), worker.HealthHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        r_no_tok = httpx.post(f"http://127.0.0.1:{port}/internal/crash-recovery-test", json={})
        assert r_no_tok.status_code == 403
        r_bad_tok = httpx.post(
            f"http://127.0.0.1:{port}/internal/crash-recovery-test",
            headers={"X-Worker-Internal-Token": "wrong"},
            json={},
        )
        assert r_bad_tok.status_code == 403
    finally:
        srv.shutdown()
        srv.server_close()

    schema = f"global_cap_{uuid.uuid4().hex[:8]}"
    with db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    orig_conns = (db_mod.db_conn, seed_mod.db_conn)
    try:
        db_mod.db_conn = seed_mod.db_conn = isolated_conn
        db_mod.init_db()
        seed_mod.ensure_catalog_seeded()
        seed_mod.provision_production_tenant("org-cap-bypass")
        with isolated_conn() as conn:
            for idx in range(200):
                dtid = f"demo-flood-{idx}"
                conn.execute("INSERT INTO sandbox_tenants (tenant_id, is_demo) VALUES (%s, TRUE)", (dtid,))
                raw = f"flood {idx}"
                conn.execute(
                    """
                    INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, raw_text)
                    VALUES (%s, %s, %s, 'operated', 'QUEUED', %s)
                    """,
                    (str(uuid.uuid4()), dtid, hashlib.sha256(raw.encode()).hexdigest(), raw),
                )
            conn.commit()

            raw_201 = "flood 201"
            sha_201 = hashlib.sha256(raw_201.encode()).hexdigest()
            now_ns = time.time_ns()
            with pytest.raises(psycopg.errors.TooManyConnections):
                conn.execute(
                    "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    ("demo-flood-201", str(uuid.uuid4()), sha_201, "operated", "custom", False, True, raw_201, "a" * 32, "sha", "v1", str(uuid.uuid4()), 0.0, now_ns, now_ns),
                )
            conn.rollback()

            # Pre-provisioned production tenant is unaffected by the global demo cap.
            conn.execute(
                "SELECT enqueue_sandbox_verification(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                ("org-cap-bypass", str(uuid.uuid4()), sha_201, "operated", "custom", False, True, raw_201, "a" * 32, "sha", "v1", str(uuid.uuid4()), 0.0, now_ns, now_ns),
            )
            conn.commit()

            # Crash probe must fail closed with queue limit error when global demo queue cap is full.
            import payproof.crash_probe as cp_mod
            monkeypatch.setattr(cp_mod, "db_conn", isolated_conn)
            with pytest.raises(RuntimeError, match="limit exceeded"):
                import asyncio
                asyncio.run(cp_mod.run_crash_recovery_probe("org-cap-bypass"))
    finally:
        db_mod.db_conn, seed_mod.db_conn = orig_conns
        with db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


def test_r13_tenant_catalog_isolation_and_demo_only_gstin_backfill(monkeypatch):
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    import main as main_mod
    from payproof.extraction import extractor as ext_mod, retrieval as ret_mod
    from payproof.ledger import db as db_mod, seed as seed_mod
    from payproof.telemetry import otlp as otlp_mod
    from payproof.verification import kernel as kernel_mod

    schema = f"r13_cat_{uuid.uuid4().hex[:8]}"
    with db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    try:
        for mod in (db_mod, seed_mod, kernel_mod, otlp_mod, worker, main_mod, ret_mod, ext_mod):
            monkeypatch.setattr(mod, "db_conn", isolated_conn, raising=False)
        monkeypatch.setattr(db_mod, "_pg_trgm_available", None)
        db_mod.init_db()
        seed_mod.ensure_catalog_seeded()

        seed_mod.provision_production_tenant("org-alpha-cat")
        seed_mod.provision_production_tenant("org-beta-cat")

        # Unenrolled SKU cannot leak from global catalog_skus into production retrieval or POs.
        top_empty, _ = ret_mod.retrieve_top_k_skus("Industrial Brass Valve 2-inch", k=5, tenant_id="org-alpha-cat")
        assert top_empty == []
        assert ret_mod.fetch_all_catalog_skus(tenant_id="org-alpha-cat") == []

        # Two production orgs can independently own identical sku_id with different pack_conversions and blank GSTINs.
        seed_mod.enroll_production_reference_data(
            "org-alpha-cat",
            catalog_skus=[{
                "sku_id": "SKU-SHARED-101",
                "vendor_id": "VND-SHARMA",
                "name": "Alpha Titanium Fastener Kit",
                "aliases": ["ALPHA-KIT-101"],
                "base_unit": "case",
                "pack_conversions": {"pallet": "10", "case": "1"},
                "contract_unit_price_minor": 100000,
            }],
            vendors=[{
                "vendor_id": "VND-SHARMA",
                "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "verified_bank_account": "409281734201",
                "verified_ifsc": "HDFC0001428",
                "verified_bank_label": "HDFC Bank ·•4201",
                "gstin": "",
                "active": True,
            }],
            purchase_orders=[{"po_id": "PO-A1", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}],
            po_lines=[{"po_id": "PO-A1", "line_no": 1, "sku_id": "SKU-SHARED-101", "ordered_base_units": 20, "unit_price_minor": 100000}],
            goods_receipts=[{"grn_id": "GRN-A1", "po_id": "PO-A1", "dock_officer": "A. Officer"}],
            grn_lines=[{"grn_id": "GRN-A1", "po_id": "PO-A1", "line_no": 1, "sku_id": "SKU-SHARED-101", "received_base_units": 20}],
        )
        seed_mod.enroll_production_reference_data(
            "org-beta-cat",
            catalog_skus=[{
                "sku_id": "SKU-SHARED-101",
                "vendor_id": "VND-SHARMA",
                "name": "Beta Copper Seal Assembly",
                "aliases": ["BETA-SEAL-101"],
                "base_unit": "case",
                "pack_conversions": {"pallet": "24", "case": "1"},
                "contract_unit_price_minor": 100000,
            }],
            vendors=[{
                "vendor_id": "VND-SHARMA",
                "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "verified_bank_account": "409281734201",
                "verified_ifsc": "HDFC0001428",
                "verified_bank_label": "HDFC Bank ·•4201",
                "gstin": "27AABCS1429B1Z5",
                "active": True,
            }],
            purchase_orders=[{"po_id": "PO-B1", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}],
            po_lines=[{"po_id": "PO-B1", "line_no": 1, "sku_id": "SKU-SHARED-101", "ordered_base_units": 48, "unit_price_minor": 100000}],
            goods_receipts=[{"grn_id": "GRN-B1", "po_id": "PO-B1", "dock_officer": "B. Officer"}],
            grn_lines=[{"grn_id": "GRN-B1", "po_id": "PO-B1", "line_no": 1, "sku_id": "SKU-SHARED-101", "received_base_units": 48}],
        )

        # Re-enrolling conflicting SKU attributes for the same tenant raises ValueError instead of silent ignore.
        with pytest.raises(ValueError, match="Conflicting SKU enrollment"):
            seed_mod.enroll_production_reference_data(
                "org-alpha-cat",
                catalog_skus=[{
                    "sku_id": "SKU-SHARED-101",
                    "vendor_id": "VND-SHARMA",
                    "name": "Mutated Name",
                    "aliases": [],
                    "base_unit": "case",
                    "pack_conversions": {"pallet": "99", "case": "1"},
                    "contract_unit_price_minor": 100000,
                }],
                vendors=[], purchase_orders=[], po_lines=[], goods_receipts=[], grn_lines=[],
            )

        # P0-02: re-running init_db() must NEVER backfill synthetic GSTIN onto production vendors.
        db_mod.init_db()
        with isolated_conn() as conn:
            alpha_gstin = conn.execute(
                "SELECT gstin FROM vendors WHERE tenant_id = 'org-alpha-cat' AND vendor_id = 'VND-SHARMA'"
            ).fetchone()["gstin"]
            assert alpha_gstin == ""

        # Retrieval isolation across tenants and demo catalog.
        alpha_skus = ret_mod.fetch_all_catalog_skus(tenant_id="org-alpha-cat")
        beta_top, _ = ret_mod.retrieve_top_k_skus("Brass Valve", k=5, tenant_id="org-beta-cat")
        assert [s["sku_id"] for s in alpha_skus] == ["SKU-SHARED-101"]
        assert alpha_skus[0]["name"] == "Alpha Titanium Fastener Kit"
        assert [s["sku_id"] for s in beta_top] == ["SKU-SHARED-101"]
        assert beta_top[0]["name"] == "Beta Copper Seal Assembly"

        # Alpha settles 2 pallets = 20 cases (10 cases/pallet); Beta settles 2 pallets = 48 cases (24 cases/pallet).
        import asyncio
        for tid, po_id, name, sub, tax, tot in (
            ("org-alpha-cat", "PO-A1", "Alpha Titanium Fastener Kit", 2000000, 360000, 2360000),
            ("org-beta-cat", "PO-B1", "Beta Copper Seal Assembly", 4800000, 864000, 5664000),
        ):
            edi = json.dumps({
                "schema": "payproof.edi.invoice.v1",
                "vendor_id": "VND-SHARMA",
                "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "invoice_no": f"INV-{po_id}",
                "po_number": po_id,
                "currency": "INR",
                "lines": [{
                    "sku_id": "SKU-SHARED-101",
                    "description": name,
                    "billed_qty": "2",
                    "billed_unit": "pallet",
                    "unit_price_minor": 100000,
                }],
                "subtotal_minor": sub,
                "tax_minor": tax,
                "total_minor": tot,
                "remittance_account": "409281734201",
                "remittance_ifsc": "HDFC0001428",
            })
            jid = str(uuid.uuid4())
            with isolated_conn() as conn:
                conn.execute(
                    "INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, raw_text) "
                    "VALUES (%s, %s, %s, 'operated', 'QUEUED', %s)",
                    (jid, tid, hashlib.sha256(edi.encode()).hexdigest(), edi),
                )
                conn.commit()
            claimed = worker.claim_next_job("r13-worker", target_job_id=jid)
            res = asyncio.run(worker.execute_claimed_job(claimed))
            assert res["status"] == "AUTHORIZED"
            assert res["verdict"]["authorized_amount_minor"] == tot
    finally:
        with db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


@pytest.mark.parametrize(
    ("name", "description"),
    [
        ("edi_pack_ratio_conflict", "Industrial Brass Valve 2-inch (1 pallet = 30 cases)"),
        ("edi_qty_conflict", "Industrial Brass Valve 2-inch - 44 cases billed"),
        ("edi_unknown_rate_unit", "Industrial Brass Valve 2-inch @ INR 4,387.50 per crate"),
        ("edi_bare_unknown_rate", "Industrial Brass Valve 2-inch 4,387.50 per dozen"),
        ("edi_pallet_rate_mismatch", "Industrial Brass Valve 2-inch @ INR 4,387.50 per pallet"),
    ],
)
@pytest.mark.asyncio
async def test_r13_structured_edi_description_quantity_and_rate_parity(name, description):
    tid = f"sec-r13-edidesc-{uuid.uuid4().hex[:6]}"
    doc = json.loads(STRUCTURED_EDI_JSON)
    doc["invoice_no"] = f"INV-{name.upper()}"
    doc["lines"][0]["description"] = description
    raw = json.dumps(doc, indent=2)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("r13-edidesc-worker", target_job_id=job_id)
    try:
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["reason_code"] == "INSUFFICIENT_EVIDENCE"
        _assert_zero_disbursement(tid, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


@pytest.mark.asyncio
async def test_r13_structured_gstin_alias_conflict_and_compact_json_partition():
    tids: list[str] = []
    try:
        # Conflicting vendor_gstin vs gstin aliases must block even when one matches registry.
        tid_conflict = f"sec-r13-gstin-conf-{uuid.uuid4().hex[:6]}"
        tids.append(tid_conflict)
        doc_conf = json.loads(STRUCTURED_EDI_JSON)
        doc_conf["invoice_no"] = "INV-GSTIN-CONFLICT"
        doc_conf["vendor_gstin"] = "27AABCS1429B1Z5"
        doc_conf["gstin"] = "29AABCA8810K1Z2"
        jid_conf = _enqueue_job(
            tenant_id=tid_conflict,
            raw_text=json.dumps(doc_conf),
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        res_conf = await worker.execute_claimed_job(worker.claim_next_job("r13-gstin", target_job_id=jid_conf))
        assert res_conf["status"] == "BLOCKED"
        assert res_conf["verdict"]["reason_code"] == "UNKNOWN_SUPPLIER"
        _assert_zero_disbursement(tid_conflict, "PO-7790")

        # Compact single-line JSON with non-matching buyer_gstin + valid vendor_gstin must partition cleanly and AUTHORIZE.
        tid_ok = f"sec-r13-gstin-ok-{uuid.uuid4().hex[:6]}"
        tids.append(tid_ok)
        doc_ok = json.loads(STRUCTURED_EDI_JSON)
        doc_ok["invoice_no"] = "INV-COMPACT-BUYER"
        doc_ok["buyer_gstin"] = "29AABCA8810K1Z2"
        doc_ok["vendor_gstin"] = "27AABCS1429B1Z5"
        jid_ok = _enqueue_job(
            tenant_id=tid_ok,
            raw_text=json.dumps(doc_ok, separators=(",", ":")),
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        res_ok = await worker.execute_claimed_job(worker.claim_next_job("r13-gstin", target_job_id=jid_ok))
        assert res_ok["status"] == "AUTHORIZED"

        # Compact single-line JSON with matching buyer_gstin + mismatched vendor_gstin must BLOCK.
        tid_bad = f"sec-r13-gstin-bad-{uuid.uuid4().hex[:6]}"
        tids.append(tid_bad)
        doc_bad = json.loads(STRUCTURED_EDI_JSON)
        doc_bad["invoice_no"] = "INV-COMPACT-BAD"
        doc_bad["buyer_gstin"] = "27AABCS1429B1Z5"
        doc_bad["vendor_gstin"] = "29AABCA8810K1Z2"
        jid_bad = _enqueue_job(
            tenant_id=tid_bad,
            raw_text=json.dumps(doc_bad, separators=(",", ":")),
            preset="custom",
            mode="operated",
            simulate_upstream_timeout=False,
        )
        res_bad = await worker.execute_claimed_job(worker.claim_next_job("r13-gstin", target_job_id=jid_bad))
        assert res_bad["status"] == "BLOCKED"
        assert res_bad["verdict"]["reason_code"] == "UNKNOWN_SUPPLIER"
        _assert_zero_disbursement(tid_bad, "PO-7790")
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = ANY(%s)", (tids,))
            conn.commit()


def test_r13_terminal_blocked_and_contention_loser_expired_lease_rejection(monkeypatch):
    from payproof.verification import kernel as kernel_mod

    tid = f"sec-r13-term-lease-{uuid.uuid4().hex[:6]}"
    job_a = _enqueue_job(tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="custom", mode="operated", simulate_upstream_timeout=False)
    job_b = _enqueue_job(tenant_id=tid, raw_text=STRUCTURED_EDI_JSON, preset="custom", mode="operated", simulate_upstream_timeout=False)
    try:
        # 1) Non-financial BLOCKED verdict must be rejected when lease expires before _persist_job_in_tx.
        claimed_a = worker.claim_next_job("term-lease-1", target_job_id=job_a)
        bad_doc = json.loads(STRUCTURED_EDI_JSON)
        bad_doc["vendor_id"] = "VND-UNKNOWN"
        bad_raw = json.dumps(bad_doc)
        scrub_bad = scrub_pii(bad_raw)
        ext_bad = try_parse_structured_edi(bad_raw, scrub_bad)

        orig_eval = kernel_mod._evaluate_in_tx

        def expire_during_blocked(cur, jid, *args, **kwargs):
            v = orig_eval(cur, jid, *args, **kwargs)
            cur.execute("UPDATE verification_jobs SET lease_until = clock_timestamp() - INTERVAL '1 second' WHERE job_id = %s", (jid,))
            return v

        monkeypatch.setattr(kernel_mod, "_evaluate_in_tx", expire_during_blocked)
        res_blocked_stale = kernel_mod.evaluate_and_commit(
            job_id=job_a,
            tenant_id=tid,
            fencing_token=claimed_a["fencing_token"],
            scrub=scrub_bad,
            extraction=ext_bad,
            job_update_fields={"commit_sha": "sha-test"},
        )
        monkeypatch.setattr(kernel_mod, "_evaluate_in_tx", orig_eval)
        assert res_blocked_stale.stale_rejected is True
        with db_conn() as conn:
            assert conn.execute("SELECT status FROM verification_jobs WHERE job_id = %s", (job_a,)).fetchone()["status"] == "PROCESSING"

        # 2) Duplicate contention loser must fail closed when lease expires before final commit.
        scrub_good = scrub_pii(STRUCTURED_EDI_JSON)
        ext_good = try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub_good)
        # First authorize job_a legitimately (after refreshing lease).
        with db_conn() as conn:
            conn.execute("UPDATE verification_jobs SET lease_until = clock_timestamp() + INTERVAL '60 seconds' WHERE job_id = %s", (job_a,))
            conn.commit()
        res_first = kernel_mod.evaluate_and_commit(
            job_id=job_a,
            tenant_id=tid,
            fencing_token=claimed_a["fencing_token"],
            scrub=scrub_good,
            extraction=ext_good,
            job_update_fields={"commit_sha": "sha-test"},
        )
        assert res_first.status == "AUTHORIZED"

        claimed_b = worker.claim_next_job("term-lease-2", target_job_id=job_b)
        monkeypatch.setattr(kernel_mod, "_evaluate_in_tx", expire_during_blocked)
        res_loser_stale = kernel_mod.evaluate_and_commit(
            job_id=job_b,
            tenant_id=tid,
            fencing_token=claimed_b["fencing_token"],
            scrub=scrub_good,
            extraction=ext_good,
            job_update_fields={"commit_sha": "sha-test"},
        )
        monkeypatch.setattr(kernel_mod, "_evaluate_in_tx", orig_eval)
        assert res_loser_stale.stale_rejected is True
        with db_conn() as conn:
            assert conn.execute("SELECT status FROM verification_jobs WHERE job_id = %s", (job_b,)).fetchone()["status"] == "PROCESSING"
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()


def test_r13_reserved_production_llm_budget_demo_metrics_and_strict_edi_json(monkeypatch):
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from fastapi.testclient import TestClient
    import main as main_mod
    from benchmarks import run_ablation
    from payproof.extraction import extractor as ext_mod
    from payproof.ledger import db as db_mod, seed as seed_mod
    from payproof.telemetry import otlp as otlp_mod
    from payproof.verification import kernel as kernel_mod

    # P1-06: escaped malformed EDI & strict duplicate-key provider output parsing.
    escaped_malformed = '{"\\u0073chema": "\\u0070ayproof.edi.invoice.v1", "broken": }'
    scrub_esc = scrub_pii(escaped_malformed)
    import asyncio
    for mode in ("operated", "reference"):
        out_esc = asyncio.run(
            ext_mod.extract_invoice("t-esc", hashlib.sha256(escaped_malformed.encode()).hexdigest(), scrub_esc, mode=mode)
        )
        assert out_esc.parsed_format == "malformed_edi_json"
        assert out_esc.provider_attempts == 0

    dup_resp = httpx.Response(
        200,
        json={
            "choices": [{
                "message": {
                    "content": '{"lines":[{"sku_id":"SKU-VALVE-204","billed_qty":"2","billed_unit":"pallet","unit_price_minor":438750}],"subtotal_minor":1,"tax_minor":1,"total_minor":2,"total_minor":999}'
                }
            }]
        },
    )
    assert ext_mod._parse_provider_invoice(dup_resp) is None

    schema = f"r13_ops_{uuid.uuid4().hex[:8]}"
    with db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        conn.commit()

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db_mod.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as c:
            yield c

    try:
        for mod in (db_mod, seed_mod, kernel_mod, otlp_mod, worker, main_mod):
            monkeypatch.setattr(mod, "db_conn", isolated_conn, raising=False)
        monkeypatch.setattr(db_mod, "_pg_trgm_available", None)
        db_mod.init_db()
        seed_mod.ensure_catalog_seeded()

        monkeypatch.setenv("SKIP_DB_INIT", "true")
        monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
        monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
        monkeypatch.setenv("PAYPROOF_TENANT_KEYS_JSON", json.dumps({"prod-r13-k": "org-r13-ops"}))

        seed_mod.provision_production_tenant("org-r13-ops")
        seed_mod.enroll_production_reference_data(
            "org-r13-ops",
            catalog_skus=[{
                "sku_id": "SKU-VALVE-204",
                "vendor_id": "VND-SHARMA",
                "name": "Industrial Brass Valve 2-inch",
                "aliases": ["2-inch brass gate valve", "IBV-204"],
                "base_unit": "case",
                "pack_conversions": {"pallet": "24", "case": "1", "half_pallet": "12"},
                "contract_unit_price_minor": 438750,
            }],
            vendors=[{
                "vendor_id": "VND-SHARMA",
                "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
                "verified_bank_account": "409281734201",
                "verified_ifsc": "HDFC0001428",
                "verified_bank_label": "HDFC Bank ·•4201",
                "gstin": "27AABCS1429B1Z5",
                "active": True,
            }],
            purchase_orders=[{"po_id": "PO-7790", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}],
            po_lines=[{"po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "ordered_base_units": 48, "unit_price_minor": 438750}],
            goods_receipts=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "dock_officer": "K. Nair"}],
            grn_lines=[{"grn_id": "GRN-4099", "po_id": "PO-7790", "line_no": 1, "sku_id": "SKU-VALVE-204", "received_base_units": 48}],
        )

        with TestClient(main_mod.app) as client:
            before_metrics = client.get("/api/operate/metrics").json()
            assert before_metrics["metrics_scope"] == "demo_only"

            r_prod = client.post(
                "/api/runs",
                headers={"Authorization": "Bearer prod-r13-k"},
                json={"preset": "structured_fastpath", "mode": "operated", "wait_ms": 5000},
            )
            assert r_prod.status_code == 200 and r_prod.json()["status"] == "AUTHORIZED"

            # P1-03: Public /api/operate/metrics must exclude production org-* jobs and tokens.
            after_prod_metrics = client.get("/api/operate/metrics").json()
            assert after_prod_metrics["live_stats"] == before_metrics["live_stats"]

            # P1-04: Exhaust MAX_DEMO_LLM_CALLS while reserving production capacity.
            monkeypatch.setenv("RUN_SYNC_IN_TEST", "false")
            monkeypatch.setattr(worker, "MAX_GLOBAL_LLM_CALLS", 10)
            monkeypatch.setattr(worker, "MAX_DEMO_LLM_CALLS", 1)
            r_demo = client.post(
                "/api/runs",
                headers={"X-Sandbox-Run-Id": "demo-budget-1"},
                json={"preset": "custom", "mode": "operated", "raw_text": "demo sample invoice", "wait_ms": 0},
            )
            assert r_demo.status_code == 200
            c_demo = worker.claim_next_job("r13-cap", target_job_id=r_demo.json()["job_id"])
            assert worker._reserve_provider_attempt(str(c_demo["job_id"]), int(c_demo["fencing_token"])) is True

            r_demo2 = client.post(
                "/api/runs",
                headers={"X-Sandbox-Run-Id": "demo-budget-2"},
                json={"preset": "custom", "mode": "operated", "raw_text": "demo sample invoice 2", "wait_ms": 0},
            )
            assert r_demo2.status_code == 200
            c_demo2 = worker.claim_next_job("r13-cap", target_job_id=r_demo2.json()["job_id"])
            assert worker._reserve_provider_attempt(str(c_demo2["job_id"]), int(c_demo2["fencing_token"])) is False

            # Production org-* still reserves an attempt from reserved global headroom!
            r_prod2 = client.post(
                "/api/runs",
                headers={"Authorization": "Bearer prod-r13-k"},
                json={"preset": "custom", "mode": "operated", "raw_text": "prod invoice sample", "wait_ms": 0},
            )
            assert r_prod2.status_code == 200
            c_prod2 = worker.claim_next_job("r13-cap", target_job_id=r_prod2.json()["job_id"])
            assert worker._reserve_provider_attempt(str(c_prod2["job_id"]), int(c_prod2["fencing_token"])) is True

        # P1-02: Per-SKU debit delta verification in _reconcile_database catches tampered paid_base_units.
        tid_rec = "demo-reconcile-r13"
        jid_rec = str(uuid.uuid4())
        seed_mod.ensure_tenant_seeded(tid_rec)
        with isolated_conn() as conn:
            conn.execute(
                "INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, raw_text) "
                "VALUES (%s, %s, %s, 'operated', 'QUEUED', %s)",
                (jid_rec, tid_rec, hashlib.sha256(STRUCTURED_EDI_JSON.encode()).hexdigest(), STRUCTURED_EDI_JSON),
            )
            conn.commit()
        claimed_rec = worker.claim_next_job("r13-reconcile", target_job_id=jid_rec)
        res_rec = asyncio.run(worker.execute_claimed_job(claimed_rec))
        assert res_rec["status"] == "AUTHORIZED"

        reconcile_workload = [{
            "name": "structured_edi_po-7790_0",
            "expected": "AUTHORIZED",
            "expected_amount_minor": 24850800,
            "expected_po_id": "PO-7790",
            "expected_sku_id": "SKU-VALVE-204",
            "expected_debit_base_units": "48",
            "expected_currency": "INR",
            "expected_ifsc": "HDFC0001428",
            "expected_bank_last4": "4201",
        }]
        arm = {
            "mode": "operated",
            "items": [{
                "name": "structured_edi_po-7790_0",
                "expected": "AUTHORIZED",
                "expected_po_id": "PO-7790",
                "expected_sku_id": "SKU-VALVE-204",
                "expected_debit_base_units": "48",
                "expected_currency": "INR",
                "expected_ifsc": "HDFC0001428",
                "expected_bank_last4": "4201",
                "attempt_records": [{
                    "tenant_id": tid_rec,
                    "job_id": jid_rec,
                    "status": "AUTHORIZED",
                    "authorized_amount_minor": 24850800,
                }],
            }],
        }
        from urllib.parse import quote
        opt = quote(f"-c search_path={schema},public")
        schema_dsn = db_mod.get_dsn() + (f"&options={opt}" if "?" in db_mod.get_dsn() else f"?options={opt}")
        rec_ok = run_ablation._reconcile_database(schema_dsn, [arm], reconcile_workload)
        assert rec_ok["reconciled"] is True
        assert rec_ok["beneficiary_and_currency_verified"] is True
        assert rec_ok["expected_paid_base_units"] == 48.0
        assert rec_ok["total_paid_base_units"] == 48.0

        with isolated_conn() as conn:
            conn.execute(
                "UPDATE po_lines SET paid_base_units = 99 WHERE tenant_id = %s AND po_id = 'PO-7790' AND sku_id = 'SKU-VALVE-204'",
                (tid_rec,),
            )
            conn.commit()
        rec_bad = run_ablation._reconcile_database(schema_dsn, [arm], reconcile_workload)
        assert rec_bad["reconciled"] is False
        assert any("entitlement debit mismatch" in d for d in rec_bad["discrepancies"])
    finally:
        with db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            conn.commit()


@pytest.mark.asyncio
async def test_r13_bearing_model_suffix_2rs_not_misread_as_currency():
    from payproof.verification.kernel import _detect_monetary_currencies

    assert _detect_monetary_currencies("Deep Groove Ball Bearing 6208-2RS") == set()
    tid = f"sec-r13-2rs-{uuid.uuid4().hex[:6]}"
    doc = {
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": "VND-APEX",
        "vendor_name": "Apex Precision Bearings LLP",
        "invoice_no": "INV-2RS-6208",
        "po_number": "PO-7792",
        "currency": "INR",
        "lines": [{
            "sku_id": "SKU-BEARING-412",
            "description": "Deep Groove Ball Bearing 6208-2RS",
            "billed_qty": "3",
            "billed_unit": "case",
            "unit_price_minor": 142000,
        }],
        "subtotal_minor": 4260000,
        "tax_minor": 766800,
        "total_minor": 5026800,
        "remittance_account": "771900248810",
        "remittance_ifsc": "SBIN0004412",
    }
    raw = json.dumps(doc, indent=2)
    job_id = _enqueue_job(tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False)
    claimed = worker.claim_next_job("r13-2rs-worker", target_job_id=job_id)
    try:
        res = await worker.execute_claimed_job(claimed)
        assert res["status"] == "AUTHORIZED"
        assert res["verdict"]["authorized_amount_minor"] == 5026800
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))
            conn.commit()
