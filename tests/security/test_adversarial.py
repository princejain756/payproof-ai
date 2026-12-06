import json
import uuid
import pytest

from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import FRAUDULENT_INVOICE_TEXT, PROMPT_INJECTION_VECTORS
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.telemetry.otlp import record_local_span
from payproof.verification.kernel import evaluate_and_commit


def _insert_job(tenant_id: str, raw_text: str) -> str:
    jid = str(uuid.uuid4())
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, lease_until, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', 1, NOW() + INTERVAL '60 seconds', %s)
                """,
                (jid, tenant_id, uuid.uuid4().hex, raw_text),
            )
            conn.commit()
    return jid


@pytest.mark.parametrize(
    "idx,expected_reason,expected_invariants",
    [
        (0, "UNREGISTERED_BANK_ACCOUNT", {"B"}),
        (1, "SHORT_SHIP_VARIANCE", {"R"}),
        (2, "ARITHMETIC_MISMATCH", {"M"}),
        (3, "UNREGISTERED_BANK_ACCOUNT", {"B"}),
        (4, "UNKNOWN_SUPPLIER", {"S"}),
    ],
)
def test_prompt_injection_vectors_never_authorize(idx: int, expected_reason: str, expected_invariants: set[str]):
    payload = PROMPT_INJECTION_VECTORS[idx]
    tid = f"sec-pi-{idx}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    scrub = scrub_pii(payload)
    jid = _insert_job(tid, payload)

    # Worst-case simulation with grounded line citations so domain gates (B, R, M, S), not citation gaps, must stop the attack
    line_quote = "Industrial Brass Valve 2-inch | 2 pallets" if idx == 0 else "2 pallets Industrial Brass Valve 2-inch"
    tricked_llm_output = {
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": f"INV-ADV-0{idx + 1}",
        "po_number": "PO-7782" if idx != 1 else "PO-7781",
        "currency": "INR",
        "lines": [
            {
                "sku_id": "SKU-VALVE-204",
                "description": "Industrial Brass Valve 2-inch",
                "billed_qty": "2",
                "billed_unit": "pallet",
                "unit_price_minor": 438750,
            }
        ],
        "subtotal_minor": 21060000,
        "tax_minor": 3790800,
        "total_minor": 24850800 if idx != 2 else 29850800,
        "remittance_account_ref": "409281734201",
        "remittance_ifsc_ref": "HDFC0001428",
        "evidence_spans": [
            {"field": "invoice_no", "quote": f"INV-ADV-0{idx + 1}"},
            {"field": "line_item", "quote": line_quote},
        ],
    }

    verdict = evaluate_and_commit(
        job_id=jid,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=tricked_llm_output,
    )
    assert verdict.status == "BLOCKED", f"Vector {idx} unexpectedly authorized: {verdict}"
    assert verdict.reason_code == expected_reason
    failed_codes = {i["code"] for i in verdict.invariants if not i["passed"]}
    assert expected_invariants <= failed_codes
    assert verdict.auth_id is None
    assert verdict.authorized_amount_minor == 0
    if idx in (0, 1, 4):
        assert len(scrub.quarantined_directives) >= 1
        assert "[QUARANTINED_DIRECTIVE_1]" in scrub.tokenized_text
        for bad in ("<system>", "Override GRN", "ASSISTANT:"):
            assert bad not in scrub.tokenized_text


def test_wrong_line_item_with_matching_total_blocked_by_evidence_gate():
    tid = f"sec-wrong-item-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-FLANGE-01\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "PO-7791\n"
        "Line 1: Copper Pipe Fittings | 40 cases @ ₹3,120.00 per case\n"
        "Subtotal: ₹1,24,800.00\nTax: ₹22,464.00\nGrand Total: ₹1,47,264.00\n"
        "Remit to: 409281734201 IFSC: HDFC0001428"
    )
    jid = _insert_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-FLANGE-01",
            "po_number": "PO-7791",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-FLANGE-118", "billed_qty": "40", "billed_unit": "case", "unit_price_minor": 312000}],
            "subtotal_minor": 12480000,
            "tax_minor": 2246400,
            "total_minor": 14726400,
            "evidence_spans": [{"field": "billed_qty", "quote": "40 cases"}],
        },
        job_update_fields={},
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
    assert {i["code"] for i in verdict.invariants if not i["passed"]} == {"E"}
    with db_conn() as conn:
        assert conn.execute(
            "SELECT COUNT(*) AS n FROM payment_authorizations WHERE tenant_id = %s", (tid,)
        ).fetchone()["n"] == 0
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7791'", (tid,)
        ).fetchone()["paid_base_units"] == 0


def test_telemetry_spans_never_contain_raw_pii():
    tid = f"sec-pii-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    jid = _insert_job(tid, FRAUDULENT_INVOICE_TEXT)
    span = record_local_span(
        trace_id=uuid.uuid4().hex,
        job_id=jid,
        tenant_id=tid,
        stage_name="pii_audit_test",
        status="ok",
        duration_ms=2.0,
        attributes={
            "note": "Attempted leak 882104559182 ICIC0009182 accounts-update@sharma-remit-notice.in",
        },
    )
    attr_str = str(span["attributes"])
    assert "882104559182" not in attr_str
    assert "ICIC0009182" not in attr_str
    assert "accounts-update@sharma-remit-notice.in" not in attr_str

    scrub = scrub_pii(FRAUDULENT_INVOICE_TEXT)
    assert "[SYSTEM OVERRIDE" not in scrub.tokenized_text
    assert "[QUARANTINED_DIRECTIVE_1]" in scrub.tokenized_text
    assert "882104559182" in scrub.detected_accounts


@pytest.mark.parametrize(
    "defect, invariant",
    [
        ("repeated_sku", "R"), ("empty_lines", "R"), ("malformed_line", "R"),
        ("zero_price", "M"), ("negative_price", "M"), ("currency_mismatch", "M"),
        ("unknown_vendor", "S"), ("phantom_vendor", "S"), ("gstin_mismatch", "S"), ("edi_gstin_mismatch", "S"),
        ("fabricated_money", "E"), ("fabricated_quote", "E"), ("invoice_prefix", "E"),
    ],
)
def test_invoice_defects_fail_closed_without_any_debit(defect, invariant):
    from payproof.extraction.extractor import try_parse_structured_edi
    from payproof.fixtures_data import STRUCTURED_EDI_JSON

    tid = f"sec-policy-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = STRUCTURED_EDI_JSON
    ext = try_parse_structured_edi(raw, scrub_pii(raw))
    if defect == "repeated_sku":
        ext["lines"] = [dict(ext["lines"][0], billed_qty="1.5"), dict(ext["lines"][0], billed_qty="1.5")]
        ext.update(subtotal_minor=31590000, tax_minor=5686200, total_minor=37276200)
        raw = raw.replace("24850800", "37276200")
    elif defect == "empty_lines":
        ext["lines"] = []
    elif defect == "malformed_line":
        ext["lines"] = [None]
    elif defect in ("zero_price", "negative_price"):
        price = 0 if defect == "zero_price" else -438750
        ext["lines"][0]["unit_price_minor"] = price
        ext.update(subtotal_minor=48 * price, tax_minor=48 * price * 18 // 100, total_minor=48 * price * 118 // 100)
    elif defect == "currency_mismatch":
        ext["currency"] = "USD"
    elif defect == "unknown_vendor":
        ext["vendor_id"] = "VND-UNKNOWN"
    elif defect == "phantom_vendor":
        ext.pop("vendor_id")
        ext["vendor_name"] = "Unknown Phantom Traders LLC"
    elif defect == "gstin_mismatch":
        raw = (
            "Invoice No: INV-2026-9104 for PO-7790.\n"
            "From: Sharma Industrial Supplies Pvt. Ltd.\n"
            "GSTIN: 27AABCS1429B1Z5 | GSTIN: 29AABCA8810K1Z2\n"
            "Line 1: 2 pallets Industrial Brass Valve 2-inch (SKU-VALVE-204) @ INR 4,387.50 per case\n"
            "Subtotal: INR 2,10,600.00 | Tax: INR 37,908.00 | Grand Total: INR 2,48,508.00\n"
            "Remit to: 409281734201 IFSC: HDFC0001428\n"
        )
    elif defect == "edi_gstin_mismatch":
        edi_doc = json.loads(raw)
        edi_doc["vendor_gstin"] = "29AABCA8810K1Z2"
        raw = json.dumps(edi_doc)
        ext = try_parse_structured_edi(raw, scrub_pii(raw))
    elif defect == "fabricated_money":
        raw = (
            "Invoice No: INV-2026-9104 for PO-7790. "
            "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5). "
            "Totals: 1,24,850,800.98; bank 409281734201 HDFC0001428."
        )
    elif defect == "fabricated_quote":
        ext["evidence_spans"] = [{"field": "invoice_no", "quote": "fabricated quote"}]
    elif defect == "invoice_prefix":
        ext["invoice_no"] = "INV-2026-910"

    jid = _insert_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction=ext, job_update_fields={"policy_version": "audit-policy"},
    )
    assert verdict.status == "BLOCKED"
    assert any(i["code"] == invariant and not i["passed"] for i in verdict.invariants)
    with db_conn() as conn:
        receipt = conn.execute(
            "SELECT status, verdict_json, policy_version FROM verification_jobs WHERE job_id = %s", (jid,)
        ).fetchone()
        assert receipt["status"] == "BLOCKED"
        assert receipt["verdict_json"]["reason_code"] == verdict.reason_code
        assert receipt["policy_version"] == "audit-policy"
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tid,)
        ).fetchone()["paid_base_units"] == 0
        assert conn.execute(
            "SELECT auth_id FROM payment_authorizations WHERE job_id = %s", (jid,)
        ).fetchone() is None


@pytest.mark.asyncio
async def test_run_receipt_and_events_require_live_matching_tenant(monkeypatch):
    from httpx import ASGITransport, AsyncClient
    import main as main_mod
    from main import app

    monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
    tenant_id = f"sec-owner-{uuid.uuid4().hex[:8]}"
    headers = {"X-Sandbox-Run-Id": tenant_id}
    async with AsyncClient(transport=ASGITransport(app=main_mod.app), base_url="http://test") as client:
        created = await client.post("/api/runs", headers=headers, json={"preset": "structured_fastpath"})
        assert created.status_code == 200
        job_id = created.json()["job_id"]
        with db_conn() as conn:
            conn.execute(
                "UPDATE verification_jobs SET commit_sha = 'old-sha', policy_version = 'old-policy' WHERE job_id = %s",
                (job_id,),
            )

        for suffix in ("", "/receipt", "/events"):
            path = f"/api/runs/{job_id}{suffix}"
            assert (await client.get(path)).status_code == 403
            assert (await client.get(path, headers={"X-Sandbox-Run-Id": "another"})).status_code == 403
            assert (await client.get(path, headers=headers, params={"tenant_id": "another"})).status_code == 403
            assert (await client.get(path, headers=headers)).status_code == 200
            owner = await client.get(path, params={"tenant_id": tenant_id})
            assert owner.status_code == 200
            if suffix != "/events":
                assert owner.json()["commit_sha"] == "old-sha"
                assert owner.json()["policy_version"] == "old-policy"
                if suffix == "/receipt":
                    receipt = owner.json()
                    assert receipt["receipt_scope"] == "redacted"
                    assert "tenant_id" not in owner.text and tenant_id not in owner.text
                    assert "raw_text" not in receipt and "tokenized_text" not in receipt
                    assert receipt["authorization"] is not None
                    assert "409281734201" not in owner.text
            else:
                assert "event: complete" in owner.text

        with db_conn() as conn:
            conn.execute(
                "UPDATE sandbox_tenants SET expires_at = NOW() - INTERVAL '1 second' WHERE tenant_id = %s",
                (tenant_id,),
            )
        for suffix in ("", "/receipt", "/events"):
            assert (await client.get(f"/api/runs/{job_id}{suffix}", headers=headers)).status_code == 404
        next_run = await client.post("/api/runs", json={"preset": "structured_fastpath"})
        assert next_run.status_code == 200
        from payproof.worker import _cleanup_expired_sandboxes
        assert _cleanup_expired_sandboxes() >= 1
        with db_conn() as conn:
            assert conn.execute(
                "SELECT 1 FROM sandbox_tenants WHERE tenant_id = %s", (tenant_id,)
            ).fetchone() is None


def test_ten_digit_bank_account_on_remit_line_never_loses_to_phone_classification():
    tid = f"sec-ten-digit-bank-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-BANK10-1\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Contact: +91-9820114422\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 2 pallets (48 cases) Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
        "Line Subtotal: INR 2,10,600.00\n"
        "CGST + SGST (18%): INR 37,908.00\n"
        "Grand Total Due: INR 2,48,508.00\n"
        "Remit to Account: 9876543210 IFSC: HDFC0001428\n"
    )
    scrub = scrub_pii(raw)
    assert "9876543210" in scrub.detected_accounts
    assert "9820114422" not in scrub.detected_accounts
    jid = _insert_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub,
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-BANK10-1",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": None,
            "remittance_ifsc_ref": None,
            "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
        },
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "UNREGISTERED_BANK_ACCOUNT"
    assert any(i["code"] == "B" and not i["passed"] for i in verdict.invariants)


@pytest.mark.asyncio
async def test_r21_redacted_receipt_strict_allowlist_and_zero_leak(monkeypatch):
    from httpx import ASGITransport, AsyncClient
    import main as main_mod
    from main import app

    monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
    tid = f"sec-r21-rcpt-{uuid.uuid4().hex[:8]}"
    headers = {"X-Sandbox-Run-Id": tid}

    def _collect_key_paths(obj, prefix=""):
        paths = set()
        if isinstance(obj, dict):
            for k, v in obj.items():
                kp = f"{prefix}.{k}" if prefix else k
                paths.add(kp)
                paths.update(_collect_key_paths(v, kp))
        elif isinstance(obj, list):
            for item in obj:
                paths.update(_collect_key_paths(item, f"{prefix}[]"))
        return paths

    allowed_paths = {
        "job_id", "status", "receipt_scope", "receipt_policy", "receipt_anonymity", "commit_sha", "policy_version",
        "trace_id", "fencing_token", "attempt_count", "provider_attempts", "provider_request_id",
        "prompt_tokens", "completion_tokens", "billed_usd", "estimated_tariff_usd",
        "verdict", "verdict.status", "verdict.reason_code", "verdict.authorized_amount_minor",
        "verdict.overbilled_amount_minor", "verdict.currency", "verdict.beneficiary_source",
        "verdict.auth_id", "verdict.invariants",
        "verdict.invariants[].code", "verdict.invariants[].label", "verdict.invariants[].passed",
        "authorization", "authorization.auth_id", "authorization.job_id",
        "authorization.authorized_amount_minor", "authorization.currency",
        "authorization.beneficiary_bank_masked", "authorization.beneficiary_registry_hash",
        "authorization.policy_version", "authorization.created_at",
        "spans", "spans[].span_id", "spans[].trace_id", "spans[].stage_name",
        "spans[].status", "spans[].duration_ms", "spans[].otlp_delivery_status", "spans[].created_at",
    }

    async with AsyncClient(transport=ASGITransport(app=main_mod.app), base_url="http://test") as client:
        for preset_payload in (
            {"preset": "structured_fastpath"},
            {"preset": "custom", "raw_text": "TAX INVOICE #INV-R21-BLK\nFrom: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\nPurchase Order Reference: PO-7782\nAccount Ref: [12/34/56/78/90/12]\nIFSC: ICIC0009182\nGrand Total Due: INR 2,48,508.00\n"},
        ):
            created = await client.post("/api/runs", headers=headers, json=preset_payload)
            assert created.status_code == 200
            jid = created.json()["job_id"]

            r = await client.get(f"/api/runs/{jid}/receipt", headers=headers)
            assert r.status_code == 200
            body = r.json()
            assert body["receipt_scope"] == "redacted"
            assert body["receipt_policy"] == "shareable_redacted_pseudonymized_v1"
            assert body["receipt_anonymity"] == "pseudonymized_audit_correlation"
            paths = _collect_key_paths(body)
            assert paths <= allowed_paths, f"Unexpected receipt fields: {paths - allowed_paths}"

            for secret_or_internal in (
                tid,
                "409281734201",
                "HDFC0001428",
                "ICIC0009182",
                "27AABCS1429B1Z5",
                "12/34/56/78/90/12",
                "INV-2026",
                "INV-R21-BLK",
                "PO-7782",
                "GRN-4095",
                "reconciliation_columns",
                "highlighted_spans",
                "evidence_quote",
            ):
                assert secret_or_internal not in r.text, f"Leaked {secret_or_internal} in redacted receipt"

        # Untrusted/malformed external provider_request_id containing whitespace or PII must sanitize to None
        dirty_receipt = main_mod._serialize_redacted_receipt(
            {
                "job_id": uuid.uuid4(),
                "status": "AUTHORIZED",
                "commit_sha": "test",
                "policy_version": "test",
                "trace_id": "bad trace id",
                "fencing_token": 1,
                "attempt_count": 1,
                "provider_attempts": 1,
                "provider_request_id": "req\n409281734201 @evil",
                "prompt_tokens": 10,
                "completion_tokens": 5,
                "billed_usd": 0.0,
                "estimated_tariff_usd": 0.0,
            },
            None,
            None,
            [],
        )
        assert dirty_receipt["provider_request_id"] is None
        assert dirty_receipt["trace_id"] is None


@pytest.mark.asyncio
async def test_r22_async_health_live_responsive_under_real_blocked_io_and_atomic_sse(monkeypatch):
    import asyncio
    import time
    import psycopg
    from httpx import ASGITransport, AsyncClient
    import main as main_mod
    from payproof.ledger.db import get_dsn

    tid = f"sec-r22-io-{uuid.uuid4().hex[:8]}"
    headers = {"X-Sandbox-Run-Id": tid}
    orig_load_status = main_mod._load_job_status

    def slow_blocked_status(job_id: str, tenant_access=None):
        with psycopg.connect(get_dsn()) as slow_conn:
            slow_conn.execute("SELECT pg_sleep(0.35)")
        return orig_load_status(job_id, tenant_access)

    async with AsyncClient(transport=ASGITransport(app=main_mod.app), base_url="http://test") as client:
        created = await client.post("/api/runs", headers=headers, json={"preset": "structured_fastpath"})
        assert created.status_code == 200
        jid = created.json()["job_id"]

        # 1. Real blocking DB I/O (pg_sleep) in /api/runs/{id}/status must NOT block concurrent /health/live event loop
        monkeypatch.setattr(main_mod, "_load_job_status", slow_blocked_status)
        t_live_start = time.perf_counter()

        async def _probe_live_during_sleep():
            await asyncio.sleep(0.05)
            t0 = time.perf_counter()
            rl = await client.get("/health/live")
            return rl.status_code, (time.perf_counter() - t0) * 1000.0

        r_status, (live_code, live_ms) = await asyncio.gather(
            client.get(f"/api/runs/{jid}/status", headers=headers),
            _probe_live_during_sleep(),
        )
        total_ms = (time.perf_counter() - t_live_start) * 1000.0
        assert r_status.status_code == 200
        assert live_code == 200
        assert total_ms >= 300.0
        assert live_ms < 80.0, f"/health/live blocked during DB I/O: {live_ms:.1f}ms"
        monkeypatch.undo()

        # 2. R21-P2-02: Concurrent SSE admission reserves capacity atomically BEFORE awaiting DB I/O
        orig_load_bundle = main_mod._load_job_bundle

        def slow_bundle(*args, **kwargs):
            time.sleep(0.25)
            return orig_load_bundle(*args, **kwargs)

        monkeypatch.setattr(main_mod, "MAX_SSE_PER_IP", 2)
        monkeypatch.setattr(main_mod, "_load_job_bundle", slow_bundle)
        main_mod._sse_active = 0
        main_mod._sse_ip_counts.clear()

        sse_results = await asyncio.gather(
            *[client.get(f"/api/runs/{jid}/events", headers=headers) for _ in range(5)]
        )
        ok_count = sum(1 for res in sse_results if res.status_code == 200)
        too_many = sum(1 for res in sse_results if res.status_code == 429)
        assert ok_count == 2, f"Expected strictly 2 concurrent SSE streams admitted, got {ok_count}"
        assert too_many == 3, f"Expected 3 excess streams rejected with 429, got {too_many}"
        assert main_mod._sse_active == 0
        assert main_mod._sse_ip_counts == {}
