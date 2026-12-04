from fractions import Fraction
import uuid

from payproof.extraction.retrieval import retrieve_top_k_skus
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import FRAUDULENT_INVOICE_TEXT, LEGITIMATE_INVOICE_TEXT
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.verification.kernel import evaluate_and_commit


def _insert_dummy_job(tenant_id: str, raw_text: str, fencing_token: int = 1) -> str:
    job_id = str(uuid.uuid4())
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', %s, %s)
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

    mapped = scrub.map_quote_to_raw_span("updated bank account [ACCT_TOKEN_1]")
    assert mapped is not None
    start, end, restored = mapped
    assert FRAUDULENT_INVOICE_TEXT[start:end] == restored
    assert "882104559182" in restored


def test_top5_sku_retrieval_hits_target():
    scrub = scrub_pii(LEGITIMATE_INVOICE_TEXT)
    skus, engine = retrieve_top_k_skus(scrub.tokenized_text, k=5)
    assert len(skus) == 5
    assert any(s["sku_id"] == "SKU-VALVE-204" for s in skus), f"Engine {engine} missed SKU-VALVE-204"


def test_clean_three_way_match_and_fractional_pack():
    tid = f"unit-clean-{uuid.uuid4().hex[:8]}"
    ensure_tenant_seeded(tid)
    scrub = scrub_pii(LEGITIMATE_INVOICE_TEXT)
    job_id = _insert_dummy_job(tid, LEGITIMATE_INVOICE_TEXT, fencing_token=1)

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
        ],
    }
    verdict = evaluate_and_commit(
        job_id=job_id,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=ext,
    )
    assert verdict.status == "AUTHORIZED"
    assert verdict.authorized_amount_minor == 24850800
    assert verdict.beneficiary_source == "TRUSTED_REGISTRY"
    assert verdict.beneficiary_bank_masked == "••4201"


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
    raw1 = "TAX INVOICE #INV-SPLIT-1\nPO-7781\n1 pallet Industrial Brass Valve 2-inch\nRemit 409281734201 HDFC0001428"
    raw2 = "TAX INVOICE #INV-SPLIT-2\nPO-7781\n20 cases Industrial Brass Valve 2-inch\nRemit 409281734201 HDFC0001428"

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
            "invoice_no": "INV-SPLIT-1",
            "po_number": "PO-7781",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 24 * 438750,
            "tax_minor": int((24 * 438750) * Fraction(18, 100)),
            "total_minor": int((24 * 438750) * Fraction(118, 100)),
            "evidence_spans": [{"field": "invoice_no", "quote": "INV-SPLIT-1"}],
        },
    )
    assert v1.status == "AUTHORIZED"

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
            "invoice_no": "INV-SPLIT-2",
            "po_number": "PO-7781",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "20", "billed_unit": "case", "unit_price_minor": 438750}],
            "subtotal_minor": 20 * 438750,
            "tax_minor": int((20 * 438750) * Fraction(18, 100)),
            "total_minor": int((20 * 438750) * Fraction(118, 100)),
            "evidence_spans": [{"field": "invoice_no", "quote": "INV-SPLIT-2"}],
        },
    )
    assert v2.status == "AUTHORIZED"

    # Third invoice: even 1 more case exceeds 44 received -> BLOCKED
    raw3 = "TAX INVOICE #INV-SPLIT-3\nPO-7781\n1 case\nRemit 409281734201 HDFC0001428"
    s3 = scrub_pii(raw3)
    j3 = _insert_dummy_job(tid, raw3, fencing_token=1)
    v3 = evaluate_and_commit(
        job_id=j3,
        tenant_id=tid,
        fencing_token=1,
        scrub=s3,
        extraction={
            "vendor_id": "VND-SHARMA",
            "invoice_no": "INV-SPLIT-3",
            "po_number": "PO-7781",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "1", "billed_unit": "case", "unit_price_minor": 438750}],
            "subtotal_minor": 438750,
            "tax_minor": int(438750 * Fraction(18, 100)),
            "total_minor": int(438750 * Fraction(118, 100)),
            "evidence_spans": [{"field": "invoice_no", "quote": "INV-SPLIT-3"}],
        },
    )
    assert v3.status == "BLOCKED"
