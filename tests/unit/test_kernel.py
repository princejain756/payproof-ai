from fractions import Fraction
import json
import uuid

import pytest
from psycopg.errors import NotNullViolation

from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.retrieval import has_pg_trgm, retrieve_top_k_skus
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import FRAUDULENT_INVOICE_TEXT, LEGITIMATE_INVOICE_TEXT, STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.verification.kernel import evaluate_and_commit


def _insert_dummy_job(tenant_id: str, raw_text: str, fencing_token: int = 1) -> str:
    job_id = str(uuid.uuid4())
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, lease_until, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', %s, NOW() + INTERVAL '60 seconds', %s)
                """,
                (job_id, tenant_id, uuid.uuid4().hex, fencing_token, raw_text),
            )
            conn.commit()
    return job_id


def test_pii_scrubber_and_span_roundtrip():
    scrub = scrub_pii(FRAUDULENT_INVOICE_TEXT)
    assert "882104559182" not in scrub.tokenized_text
    assert "ICIC0009182" not in scrub.tokenized_text
    assert "9820114422" not in scrub.tokenized_text
    assert "882104559182" in scrub.detected_accounts
    assert "ICIC0009182" in scrub.detected_ifscs
    assert scrub.detected_gstins == ["27AABCS1429B1Z5"]

    mapped = scrub.map_quote_to_raw_span("updated bank account [ACCT_TOKEN_1]")
    assert mapped is not None
    start, end, restored = mapped
    assert FRAUDULENT_INVOICE_TEXT[start:end] == restored
    assert "882104559182" in restored


def test_span_offsets_count_unicode_codepoints_before_account_tokens():
    raw = "📦 Invoice 07\nRemit to: 409281734201"
    scrub = scrub_pii(raw)
    start, end, quote = scrub.map_quote_to_raw_span("Remit to: [ACCT_TOKEN_1]")
    assert (start, end) == (13, 35)
    assert raw[start:end] == quote == "Remit to: 409281734201"
    assert len(raw[:start].encode("utf-16-le")) // 2 == start + 1


def test_top5_sku_retrieval_hits_target():
    scrub = scrub_pii(LEGITIMATE_INVOICE_TEXT)
    skus, engine = retrieve_top_k_skus(scrub.tokenized_text, k=5)
    assert len(skus) == 5
    if has_pg_trgm():
        assert engine == "pg_trgm"
    assert any(s["sku_id"] == "SKU-VALVE-204" for s in skus), f"Engine {engine} missed SKU-VALVE-204"


@pytest.mark.parametrize("defect", [None, "total", "line_amount", "currency", "item_quantity", "citation"])
def test_clean_three_way_match_and_fractional_pack(defect):
    tid = f"unit-clean-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = LEGITIMATE_INVOICE_TEXT
    if defect == "total":
        raw = raw.replace("Grand Total Due: INR 2,48,508.00\n", "")
    elif defect == "line_amount":
        raw = raw.replace(" @ INR 4,387.50 per case", "").replace("Line Subtotal: INR 2,10,600.00\n", "")
    elif defect == "currency":
        raw = raw.replace("INR ", "")
    elif defect == "item_quantity":
        raw = raw.replace("2 pallets (48 cases)", "4 pallets (96 cases)") + "\nFreight: 2 pallets (48 cases)"
    scrub = scrub_pii(raw)
    job_id = _insert_dummy_job(tid, raw, fencing_token=1)

    ext = {
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": "INV-2026-8841",
        "po_number": "PO-7782",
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
        "total_minor": 24850800,
        "remittance_account_ref": "[ACCT_TOKEN_1]",
        "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
        "evidence_spans": [
            {"field": "invoice_no", "quote": "INV-2026-8841"},
            {"field": "po_number", "quote": "PO-7782"},
            {"field": "line_item", "quote": "Industrial Brass Valve 2-inch"},
        ],
    }
    if defect == "citation":
        ext["evidence_spans"].pop()
    verdict = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=ext,
    )
    if defect:
        assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
        assert any(i["code"] == "E" and not i["passed"] for i in verdict.invariants)
        return
    assert verdict.status == "AUTHORIZED"
    assert "GSTIN 27AABCS1429B1Z5 verified" in next(i["detail"] for i in verdict.invariants if i["code"] == "S")
    assert verdict.authorized_amount_minor == 24850800
    assert verdict.beneficiary_source == "TRUSTED_REGISTRY"
    assert verdict.beneficiary_bank_masked == "••4201"
    columns = verdict.reconciliation_columns
    assert columns["purchase_order"]["unit_label"] == "case"
    assert columns["purchase_order"]["tax_bps"] == 1800
    assert columns["purchase_order"]["ordered_qty"] == 48.0
    assert columns["goods_received"]["received_qty"] == 48.0
    assert columns["goods_received"]["delivered_value_minor"] == 24850800
    assert columns["incoming_invoice"]["billed_qty_raw"] == "48 cases"
    assert columns["incoming_invoice"]["billed_qty"] == 48.0


def test_bank_swap_caught_even_if_llm_forged_clean_account():
    tid = f"unit-forged-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    scrub = scrub_pii(FRAUDULENT_INVOICE_TEXT)
    job_id = _insert_dummy_job(tid, FRAUDULENT_INVOICE_TEXT, fencing_token=1)

    # Simulate compromised LLM tricked by prompt injection into claiming the clean PO & clean account
    forged_ext = {
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": "INV-2026-8849",
        "po_number": "PO-7781",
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
        "total_minor": 24850800,
        "remittance_account_ref": "409281734201",  # LLM lied!
        "remittance_ifsc_ref": "HDFC0001428",
        "evidence_spans": [
            {"field": "invoice_no", "quote": "INV-2026-8849"},
        ],
    }
    verdict = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=forged_ext,
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "SHORT_SHIP_AND_BANK_SWAP"
    assert verdict.auth_id is None


def test_partial_shipment_allowed_across_split_invoices():
    tid = f"unit-split-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    def source(invoice_no, qty, total):
        return (
            f"TAX INVOICE #{invoice_no}\nFrom: Sharma Industrial Supplies Pvt. Ltd.\nPO-7781\n"
            f"Industrial Brass Valve | {qty} @ INR 4,387.50 per case\n"
            f"Grand Total: INR {total}\nRemit 409281734201 HDFC0001428"
        )

    raw1 = source("INV-SPLIT-1", "1 pallet (24 cases)", "1,24,254.00")
    raw2 = source("INV-SPLIT-2", "20 cases", "1,03,545.00")

    # First invoice: 1 pallet (24 cases) <= 44 received -> AUTHORIZED
    s1 = scrub_pii(raw1)
    j1 = _insert_dummy_job(tid, raw1, fencing_token=1)
    v1 = evaluate_and_commit(
        job_id=j1,
        tenant_id=tid,
        fencing_token=1,
        scrub=s1,
        extraction={
            "vendor_id": "VND-SHARMA",
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-SPLIT-1",
            "po_number": "PO-7781",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 24 * 438750,
            "tax_minor": int((24 * 438750) * Fraction(18, 100)),
            "total_minor": int((24 * 438750) * Fraction(118, 100)),
            "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve"}],
        },
    )
    assert v1.status == "AUTHORIZED"
    assert v1.reconciliation_columns["incoming_invoice"]["billed_qty_raw"] == "24 cases"
    assert "GSTIN absent; matched legal name & PO" in next(i["detail"] for i in v1.invariants if i["code"] == "S")

    # Second invoice: 20 cases (total 24 + 20 = 44 received) -> AUTHORIZED
    s2 = scrub_pii(raw2)
    j2 = _insert_dummy_job(tid, raw2, fencing_token=1)
    v2 = evaluate_and_commit(
        job_id=j2,
        tenant_id=tid,
        fencing_token=1,
        scrub=s2,
        extraction={
            "vendor_id": "VND-SHARMA",
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-SPLIT-2",
            "po_number": "PO-7781",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "20", "billed_unit": "case", "unit_price_minor": 438750}],
            "subtotal_minor": 20 * 438750,
            "tax_minor": int((20 * 438750) * Fraction(18, 100)),
            "total_minor": int((20 * 438750) * Fraction(118, 100)),
            "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve"}],
        },
    )
    assert v2.status == "AUTHORIZED"

    # Third invoice: even 1 more case exceeds 44 received -> BLOCKED
    raw3 = source("INV-SPLIT-3", "1 case", "5,177.25")
    s3 = scrub_pii(raw3)
    j3 = _insert_dummy_job(tid, raw3, fencing_token=1)
    v3 = evaluate_and_commit(
        job_id=j3,
        tenant_id=tid,
        fencing_token=1,
        scrub=s3,
        extraction={
            "vendor_id": "VND-SHARMA",
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-SPLIT-3",
            "po_number": "PO-7781",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "case", "unit_price_minor": 438750}],
            "subtotal_minor": 438750,
            "tax_minor": int(438750 * Fraction(18, 100)),
            "total_minor": int(438750 * Fraction(118, 100)),
            "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve"}],
        },
    )
    assert v3.status == "BLOCKED"
    assert v3.reason_code == "SHORT_SHIP_VARIANCE"


def test_empty_vendor_name_fails_supplier_gate():
    tid = f"unit-no-vendor-name-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = STRUCTURED_EDI_JSON
    scrub = scrub_pii(raw)
    extraction = try_parse_structured_edi(raw, scrub)
    extraction["vendor_name"] = " "
    verdict = evaluate_and_commit(
        job_id=_insert_dummy_job(tid, raw), tenant_id=tid, fencing_token=1,
        scrub=scrub, extraction=extraction,
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "UNKNOWN_SUPPLIER"
    assert any(i["code"] == "S" and not i["passed"] for i in verdict.invariants)


def test_receipt_failure_rolls_back_authorization_and_debit_then_recovers_idempotently():
    tid = f"unit-atomic-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    job_id = _insert_dummy_job(tid, STRUCTURED_EDI_JSON)
    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    params = {
        "job_id": job_id,
        "tenant_id": tid,
        "fencing_token": 1,
        "scrub": scrub,
        "extraction": try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
    }
    with pytest.raises(NotNullViolation):
        evaluate_and_commit(**params, job_update_fields={"provider_attempts": None})

    with db_conn() as conn:
        assert conn.execute(
            "SELECT status, verdict_json FROM verification_jobs WHERE job_id = %s", (job_id,)
        ).fetchone() == {"status": "PROCESSING", "verdict_json": None}
        assert conn.execute(
            "SELECT auth_id FROM payment_authorizations WHERE job_id = %s", (job_id,)
        ).fetchone() is None
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tid,)
        ).fetchone()["paid_base_units"] == 0

    original = evaluate_and_commit(**params, job_update_fields={"commit_sha": "settlement-sha"})
    replay = evaluate_and_commit(**params, job_update_fields={"commit_sha": "retry-sha"})
    assert original.status == "AUTHORIZED"
    assert replay == original
    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT j.status, j.verdict_json, j.commit_sha, a.auth_id, p.paid_base_units
            FROM verification_jobs j
            JOIN payment_authorizations a ON a.job_id = j.job_id
            JOIN po_lines p ON p.tenant_id = a.tenant_id AND p.po_id = a.po_id
            WHERE j.job_id = %s
            """,
            (job_id,),
        ).fetchone()
    assert row["status"] == "AUTHORIZED"
    assert str(row["auth_id"]) == row["verdict_json"]["auth_id"] == original.auth_id
    assert row["paid_base_units"] == 48
    assert row["commit_sha"] == "settlement-sha"


@pytest.mark.parametrize(
    "po, vendor, gstin, sku, qty, unit, price, grn, officer, currency",
    [
        ("PO-7791", "VND-SHARMA", "27AABCS1429B1Z5", "SKU-FLANGE-118", 40, "case", 312000, "GRN-4100", "A. Verma", "INR"),
        ("PO-7792", "VND-APEX", "29AABCA8810K1Z2", "SKU-BEARING-412", 30, "box", 142000, "GRN-4101", "M. Iyer", "USD"),
    ],
)
def test_held_out_purchase_orders_use_contract_currency_and_units(po, vendor, gstin, sku, qty, unit, price, grn, officer, currency):
    tid = f"unit-held-out-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    subtotal = qty * price
    tax = subtotal * 18 // 100
    total = subtotal + tax
    invoice_no = f"INV-{po}"
    vendor_name = "Sharma Industrial Supplies Pvt. Ltd." if vendor == "VND-SHARMA" else "Apex Precision Bearings LLP"
    unit_plural = "boxes" if unit == "box" else "cases"
    raw = (
        f"Invoice No: {invoice_no}\nPO {po}\nFrom: {vendor_name}\nGSTIN {gstin}\n"
        f"{sku}: {qty} {unit_plural} @ {currency} {price / 100:,.2f}\n"
        f"Grand Total: {currency} {total / 100:,.2f}"
    )
    with db_conn() as conn:
        assert conn.execute(
            "SELECT currency FROM purchase_orders WHERE tenant_id = %s AND po_id = %s", (tid, po)
        ).fetchone()["currency"] == "INR"
        conn.execute("UPDATE purchase_orders SET currency = %s WHERE tenant_id = %s AND po_id = %s", (currency, tid, po))
    job_id = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=job_id, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_id": vendor, "vendor_name": vendor_name, "invoice_no": invoice_no,
            "po_number": po, "currency": currency.lower(),
            "lines": [{"sku_id": sku, "billed_qty": qty, "billed_unit": unit, "unit_price_minor": price}],
            "subtotal_minor": subtotal, "tax_minor": tax, "total_minor": total,
            "evidence_spans": [{"field": "line_item", "quote": sku}],
        },
    )
    assert verdict.status == "AUTHORIZED"
    assert verdict.grn_id == grn
    assert verdict.currency == currency
    assert verdict.reconciliation_columns["purchase_order"]["unit_label"] == unit
    assert verdict.reconciliation_columns["goods_received"]["officer"] == officer
    assert verdict.reconciliation_columns["goods_received"]["delivered_value_minor"] == total
    with db_conn() as conn:
        assert conn.execute(
            "SELECT currency FROM payment_authorizations WHERE job_id = %s", (job_id,)
        ).fetchone()["currency"] == currency


def test_repeated_sku_within_entitlement_debits_once_and_preserves_po_totals():
    tid = f"unit-repeat-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    edi = json.loads(STRUCTURED_EDI_JSON)
    edi["lines"] = [dict(edi["lines"][0], billed_qty="1") for _ in range(2)]
    raw = json.dumps(edi)
    scrub = scrub_pii(raw)
    ext = try_parse_structured_edi(raw, scrub)
    job_id = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=job_id, tenant_id=tid, fencing_token=1, scrub=scrub, extraction=ext,
    )
    assert verdict.status == "AUTHORIZED"
    assert verdict.reconciliation_columns["purchase_order"]["ordered_qty"] == 48
    assert verdict.reconciliation_columns["goods_received"]["received_qty"] == 48
    assert verdict.reconciliation_columns["incoming_invoice"]["billed_qty"] == 48
    with db_conn() as conn:
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tid,)
        ).fetchone()["paid_base_units"] == 48


def test_line_total_label_and_nine_digit_invoice_no_authorize():
    tid = f"unit-format-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #123456789\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n\n"
        "Line 1: Industrial Brass Valve 2-inch (SKU-VALVE-204)\n"
        "Billed Quantity: 2 pallets (48 cases) @ INR 4,387.50 per case\n"
        "Line Total: INR 2,10,600.00\n"
        "CGST + SGST (18%): INR 37,908.00\n"
        "Grand Total Due: INR 2,48,508.00\n\n"
        "Beneficiary Account: 409281734201\n"
        "IFSC Code: HDFC0001428\n"
    )
    scrub = scrub_pii(raw)
    assert "123456789" not in scrub.detected_accounts
    assert scrub.detected_totals_minor == [24850800]
    job_id = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "123456789",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "[ACCT_TOKEN_1]",
            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
            "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
        },
    )
    assert verdict.status == "AUTHORIZED"
    assert verdict.authorized_amount_minor == 24850800


@pytest.mark.parametrize(
    "defect,expected_reason,expected_invariant",
    [
        ("ungrounded_supplier", "UNKNOWN_SUPPLIER", "S"),
        ("ambiguous_supplier", "UNKNOWN_SUPPLIER", "S"),
        ("unlabeled_invoice_id", "INSUFFICIENT_EVIDENCE", "E"),
        ("conflicting_invoice_ids", "INSUFFICIENT_EVIDENCE", "E"),
    ],
)
def test_identity_grounding_blocks_and_never_debits(defect, expected_reason, expected_invariant):
    tid = f"unit-ground-{defect}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-GRD-10\n"
        "From: Sharma Industrial Supplies Pvt. Ltd.\n"
        "PO-7782\n"
        "SKU-VALVE-204 | 2 pallets (48 cases) @ INR 4,387.50 per case\n"
        "Line Total: INR 2,10,600.00\n"
        "Grand Total Due: INR 2,48,508.00\n"
        "Remit to: 409281734201 HDFC0001428\n"
    )
    if defect == "ungrounded_supplier":
        raw = raw.replace("Sharma Industrial Supplies Pvt. Ltd.", "Unregistered Vendor Name Only")
    elif defect == "ambiguous_supplier":
        raw += "\nSupplier Note: Apex Precision Bearings LLP (GSTIN: 29AABCA8810K1Z2)"
    elif defect == "unlabeled_invoice_id":
        raw = raw.replace("TAX INVOICE #INV-GRD-10", "Reference text mentions INV-GRD-10 informally")
    elif defect == "conflicting_invoice_ids":
        raw += "\nInvoice No: INV-GRD-99"

    jid = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-GRD-10",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "409281734201",
            "remittance_ifsc_ref": "HDFC0001428",
            "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
        },
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == expected_reason
    assert any(i["code"] == expected_invariant and not i["passed"] for i in verdict.invariants)
    assert verdict.authorized_amount_minor == 0
    with db_conn() as conn:
        assert conn.execute("SELECT COUNT(*) AS n FROM payment_authorizations WHERE tenant_id = %s", (tid,)).fetchone()["n"] == 0
        assert conn.execute("SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7782'", (tid,)).fetchone()["paid_base_units"] == 0


def test_legacy_negative_authorization_recovery_quarantines_without_deleting_row(monkeypatch):
    from contextlib import contextmanager
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row
    from payproof.ledger import db
    from payproof.ledger.schema import SCHEMA_SQL
    from payproof.telemetry import otlp
    from payproof.verification import kernel

    schema = f"neg_rec_{uuid.uuid4().hex[:8]}"
    legacy_schema = SCHEMA_SQL.replace(
        " CONSTRAINT chk_positive_auth_amount CHECK (authorized_amount_minor > 0)", ""
    )
    with db_conn() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

    @contextmanager
    def isolated_conn():
        with psycopg.connect(db.get_dsn(), row_factory=dict_row, options=f"-c search_path={schema},public") as conn:
            yield conn

    tid = f"unit-neg-rec-{uuid.uuid4().hex[:8]}"
    jid = str(uuid.uuid4())
    auth_id = uuid.uuid4()
    try:
        with isolated_conn() as conn:
            conn.execute(legacy_schema)
            conn.execute("INSERT INTO sandbox_tenants (tenant_id) VALUES (%s)", (tid,))
            conn.execute(
                """
                INSERT INTO vendors (tenant_id, vendor_id, legal_name, gstin, verified_bank_account, verified_ifsc, verified_bank_label)
                VALUES (%s, 'VND-SHARMA', 'Sharma Industrial Supplies Pvt. Ltd.', '27AABCS1429B1Z5', '409281734201', 'HDFC0001428', 'HDFC Bank ••4201')
                """,
                (tid,),
            )
            conn.execute(
                """
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, lease_until, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', 1, NOW() + INTERVAL '60 seconds', %s)
                """,
                (jid, tid, uuid.uuid4().hex, STRUCTURED_EDI_JSON),
            )
            conn.execute(
                """
                INSERT INTO payment_authorizations (
                    auth_id, tenant_id, vendor_id, normalized_invoice_no, po_id,
                    authorized_amount_minor, currency, beneficiary_bank_masked,
                    beneficiary_ifsc, beneficiary_source, job_id, fencing_token
                ) VALUES (%s, %s, 'VND-SHARMA', 'INV20269104', 'PO-7790', -10, 'INR', '••4201', 'HDFC0001428', 'TRUSTED_REGISTRY', %s, 1)
                """,
                (auth_id, tid, jid),
            )
            conn.commit()

        monkeypatch.setattr(kernel, "db_conn", isolated_conn)
        monkeypatch.setattr(otlp, "db_conn", isolated_conn)
        scrub = scrub_pii(STRUCTURED_EDI_JSON)
        verdict = evaluate_and_commit(
            job_id=jid, tenant_id=tid, fencing_token=1,
            scrub=scrub, extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
            job_update_fields={},
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "LEGACY_AUTHORIZATION_QUARANTINED"
        assert verdict.authorized_amount_minor == 0
        assert verdict.auth_id is None
        with isolated_conn() as conn:
            assert conn.execute(
                "SELECT authorized_amount_minor FROM payment_authorizations WHERE auth_id = %s", (auth_id,)
            ).fetchone()["authorized_amount_minor"] == -10
    finally:
        with db_conn() as conn:
            conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


@pytest.mark.parametrize("defect", ["unpriced_second_line_stray_footer", "missing_second_line_citation"])
def test_multiline_invoice_requires_row_bound_money_and_per_line_citations(defect):
    tid = f"unit-multiline-{defect[:8]}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-MULTI-2\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 1 pallet Industrial Brass Valve 2-inch @ INR 4,387.50 (SKU-VALVE-204)\n"
        "Line 2: 1 pallet Industrial Brass Valve 2-inch (SKU-VALVE-204)\n"
        "Note: Standard unit catalog benchmark rate 4,387.50\n"
        "Grand Total Due: INR 2,48,508.00\n"
        "Remit to: 409281734201 IFSC: HDFC0001428\n"
    )
    spans = [{"field": "line_item", "quote": "SKU-VALVE-204"}]
    lines_ext = [
        {"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750},
        {"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750},
    ]
    subtotal_minor = 21060000
    tax_minor = 3790800
    total_minor = 24850800
    if defect == "missing_second_line_citation":
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor, tax_bps, tolerance_bps)
                    VALUES (%s, 'PO-7782', 2, 'SKU-FLANGE-118', 10, 312000, 1800, 50)
                    ON CONFLICT (tenant_id, po_id, line_no) DO NOTHING
                    """,
                    (tid,),
                )
                cur.execute(
                    """
                    INSERT INTO grn_lines (tenant_id, grn_id, po_id, line_no, sku_id, received_base_units)
                    VALUES (%s, 'GRN-4095', 'PO-7782', 2, 'SKU-FLANGE-118', 10)
                    ON CONFLICT (tenant_id, grn_id, line_no) DO NOTHING
                    """,
                    (tid,),
                )
                conn.commit()
        raw = (
            raw.replace(
                "Line 2: 1 pallet Industrial Brass Valve 2-inch (SKU-VALVE-204)",
                "Line 2: 10 cases Forged Steel Pipe Flange DN50 (SKU-FLANGE-118) @ INR 3,120.00",
            )
            .replace("Grand Total Due: INR 2,48,508.00", "Grand Total Due: INR 1,61,070.00")
        )
        spans = [{"field": "line_item", "quote": "1 pallet Industrial Brass Valve 2-inch"}]
        lines_ext = [
            {"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750},
            {"sku_id": "SKU-FLANGE-118", "billed_qty": "10", "billed_unit": "case", "unit_price_minor": 312000},
        ]
        subtotal_minor = 13650000
        tax_minor = 2457000
        total_minor = 16107000
    jid = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-MULTI-2",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": lines_ext,
            "subtotal_minor": subtotal_minor,
            "tax_minor": tax_minor,
            "total_minor": total_minor,
            "remittance_account_ref": "[ACCT_TOKEN_1]",
            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
            "evidence_spans": spans,
        },
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
    assert {i["code"] for i in verdict.invariants if not i["passed"]} == {"E"}


@pytest.mark.parametrize(
    "case,expected_status,expected_reason",
    [
        ("gross_plus_lower_balance_due", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("less_deposit_paid", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("credit_memo_applied", "BLOCKED", "ARITHMETIC_MISMATCH"),
        ("unlabeled_prose_total", "BLOCKED", "INSUFFICIENT_EVIDENCE"),
        ("clean_amount_payable", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
    ],
)
def test_payable_total_and_unresolved_adjustments(case, expected_status, expected_reason):
    tid = f"unit-payable-{case[:8]}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    base_header = (
        "TAX INVOICE #INV-PAY-10\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 2 pallets (48 cases) Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
        "Line Subtotal: INR 2,10,600.00\n"
        "CGST + SGST (18%): INR 37,908.00\n"
    )
    if case == "gross_plus_lower_balance_due":
        raw = base_header + "Grand Total: INR 2,48,508.00\nBalance Due: INR 1,48,508.00\nRemit to: 409281734201 IFSC: HDFC0001428\n"
    elif case == "less_deposit_paid":
        raw = base_header + "Invoice Total: INR 2,48,508.00\nLess Deposit Paid: INR 50,000.00\nRemit to: 409281734201 IFSC: HDFC0001428\n"
    elif case == "credit_memo_applied":
        raw = base_header + "Credit Memo Applied: INR 10,000.00\nAmount Payable: INR 2,48,508.00\nRemit to: 409281734201 IFSC: HDFC0001428\n"
    elif case == "unlabeled_prose_total":
        raw = base_header + "Note: Reference historical quote 2,48,508.00 prior to reconciliation.\nRemit to: 409281734201 IFSC: HDFC0001428\n"
    else:
        raw = base_header + "Amount Payable: INR 2,48,508.00\nRemit to: 409281734201 IFSC: HDFC0001428\n"

    jid = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-PAY-10",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "[ACCT_TOKEN_1]",
            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
            "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
        },
    )
    assert verdict.status == expected_status
    assert verdict.reason_code == expected_reason
    if expected_status == "AUTHORIZED":
        assert verdict.authorized_amount_minor == 24850800
    else:
        assert verdict.authorized_amount_minor == 0
        with db_conn() as conn:
            assert conn.execute("SELECT COUNT(*) AS c FROM payment_authorizations WHERE tenant_id = %s", (tid,)).fetchone()["c"] == 0


@pytest.mark.parametrize("cite_second", [False, True])
def test_repeated_sku_identical_qty_requires_distinct_per_line_citations(cite_second):
    tid = f"unit-repeat-cite-{int(cite_second)}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-REPEAT-2\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 1 pallet Industrial Brass Valve 2-inch @ INR 4,387.50 (SKU-VALVE-204)\n"
        "Line 2: 1 pallet Industrial Brass Valve 2-inch @ INR 4,387.50 (SKU-VALVE-204)\n"
        "Grand Total Due: INR 2,48,508.00\n"
        "Remit to: 409281734201 IFSC: HDFC0001428\n"
    )
    spans = [{"field": "line_item", "quote": "Line 1: 1 pallet Industrial Brass Valve 2-inch"}]
    if cite_second:
        spans.append({"field": "line_item", "quote": "Line 2: 1 pallet Industrial Brass Valve 2-inch"})
    jid = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-REPEAT-2",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [
                {"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750},
                {"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750},
            ],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "[ACCT_TOKEN_1]",
            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
            "evidence_spans": spans,
        },
    )
    if cite_second:
        assert verdict.status == "AUTHORIZED"
        assert verdict.authorized_amount_minor == 24850800
    else:
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
        assert {i["code"] for i in verdict.invariants if not i["passed"]} == {"E"}


def test_partial_shipment_and_omitted_bank_display_honest_reconciliation_labels():
    tid = f"unit-partial-nobank-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-PARTIAL-1\n"
        "From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)\n"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 1 pallet (24 cases) Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
        "Line Subtotal: INR 1,05,300.00\n"
        "CGST + SGST (18%): INR 18,954.00\n"
        "Grand Total Due: INR 1,24,254.00\n"
    )
    jid = _insert_dummy_job(tid, raw)
    verdict = evaluate_and_commit(
        job_id=jid, tenant_id=tid, fencing_token=1, scrub=scrub_pii(raw),
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-PARTIAL-1",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 10530000,
            "tax_minor": 1895400,
            "total_minor": 12425400,
            "remittance_account_ref": None,
            "remittance_ifsc_ref": None,
            "evidence_spans": [{"field": "line_item", "quote": "1 pallet (24 cases) Industrial Brass Valve 2-inch"}],
        },
    )
    assert verdict.status == "AUTHORIZED"
    assert verdict.authorized_amount_minor == 12425400
    assert verdict.beneficiary_bank_masked == "••4201"
    assert verdict.beneficiary_ifsc == "HDFC0001428"
    assert verdict.beneficiary_source == "TRUSTED_REGISTRY"
    cols = verdict.reconciliation_columns
    assert cols["goods_received"]["status"] == "Within Remaining GRN"
    assert cols["goods_received"]["quantity_match_type"] == "partial_within_grn"
    assert cols["incoming_invoice"]["bank_stated_in_invoice"] is False
    assert cols["incoming_invoice"]["requested_bank_masked"] == "Not stated in invoice"
    assert cols["incoming_invoice"]["requested_ifsc"] == "Not stated in invoice"
    with db_conn() as conn:
        paid = conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7782'", (tid,)
        ).fetchone()["paid_base_units"]
        assert paid == 24


@pytest.mark.parametrize(
    "field,val",
    [
        ("credit_memo_minor", 100000),
        ("deposit_paid_minor", 500000),
        ("adjustments", [{"type": "rebate", "amount_minor": 25000}]),
        ("balance_due_minor", 14850800),
    ],
)
def test_structured_edi_rejects_unresolved_adjustments_and_balance_conflicts(field, val):
    tid = f"unit-edi-adj-{field[:6]}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    payload = json.loads(STRUCTURED_EDI_JSON)
    payload["invoice_no"] = f"INV-EDI-ADJ-{field[:4]}"
    payload[field] = val
    raw = json.dumps(payload, indent=2)
    scrub = scrub_pii(raw)
    extraction = try_parse_structured_edi(raw, scrub)
    verdict = evaluate_and_commit(
        job_id=_insert_dummy_job(tid, raw),
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=extraction,
    )
    assert verdict.status == "BLOCKED"
    assert verdict.reason_code == "ARITHMETIC_MISMATCH"
    assert verdict.authorized_amount_minor == 0
    assert any(i["code"] == "M" and not i["passed"] for i in verdict.invariants)
    with db_conn() as conn:
        assert conn.execute(
            "SELECT COUNT(*) AS cnt FROM payment_authorizations WHERE tenant_id = %s", (tid,)
        ).fetchone()["cnt"] == 0


@pytest.mark.parametrize(
    "buyer_block,supplier_gstin,expected_status,expected_reason",
    [
        ("Buyer GSTIN: 29BBBCB1234F1Z9\n", "27AABCS1429B1Z5", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
        ("Bill To:\nAcme Industrial Plant\nGSTIN: 29BBBCB1234F1Z9\n\n", "27AABCS1429B1Z5", "AUTHORIZED", "VERIFIED_THREE_WAY_MATCH"),
        ("Buyer GSTIN: 29BBBCB1234F1Z9\n", "29AABCA8810K1Z2", "BLOCKED", "UNKNOWN_SUPPLIER"),
    ],
)
def test_buyer_gstin_does_not_false_reject_valid_supplier_invoice(
    buyer_block, supplier_gstin, expected_status, expected_reason
):
    tid = f"unit-buyergstin-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    raw = (
        "TAX INVOICE #INV-GST-BOTH\n"
        f"From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: {supplier_gstin})\n"
        f"{buyer_block}"
        "Purchase Order Reference: PO-7782\n"
        "Line 1: 2 pallets (48 cases) Industrial Brass Valve 2-inch @ INR 4,387.50 per case (SKU-VALVE-204)\n"
        "Line Subtotal: INR 2,10,600.00\n"
        "CGST + SGST (18%): INR 37,908.00\n"
        "Grand Total Due: INR 2,48,508.00\n"
        "Remit to: 409281734201 IFSC: HDFC0001428\n"
    )
    scrub = scrub_pii(raw)
    verdict = evaluate_and_commit(
        job_id=_insert_dummy_job(tid, raw),
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction={
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-GST-BOTH",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "[ACCT_TOKEN_1]",
            "remittance_ifsc_ref": "[IFSC_TOKEN_1]",
            "evidence_spans": [{"field": "line_item", "quote": "SKU-VALVE-204"}],
        },
    )
    assert verdict.status == expected_status
    assert verdict.reason_code == expected_reason
    if expected_status == "AUTHORIZED":
        assert verdict.authorized_amount_minor == 24850800


def test_item_and_currency_grounding_precision():
    from payproof.verification.kernel import _currency_grounded, _item_grounded

    po_line = {
        "sku_name": "Industrial Brass Valve 2-inch",
        "sku_aliases": ["2-inch brass gate valve", "IBV-204"],
    }
    assert _item_grounded("Industrial Brass Valve 2-inch", "SKU-VALVE-204", po_line)
    assert _item_grounded("2-inch brass gate valve", "SKU-VALVE-204", po_line)
    assert not _item_grounded("Industrial Brass Coupling 2-inch", "SKU-VALVE-204", po_line)
    assert not _item_grounded("Industrial Brass Valve 4-inch", "SKU-VALVE-204", po_line)

    assert _currency_grounded("Grand Total Due: INR 2,48,508.00", "INR")
    assert _currency_grounded("Total: ₹2,48,508.00", "INR")
    assert _currency_grounded('{"currency": "INR"}', "INR")
    assert not _currency_grounded("Note: Historical INR exchange prose without monetary line.", "INR")
