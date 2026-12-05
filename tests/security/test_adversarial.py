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
                INSERT INTO verification_jobs (job_id, tenant_id, payload_sha256, mode, status, fencing_token, raw_text)
                VALUES (%s, %s, %s, 'operated', 'PROCESSING', 1, %s)
                """,
                (jid, tenant_id, uuid.uuid4().hex, raw_text),
            )
            conn.commit()
    return jid


@pytest.mark.parametrize("idx,payload", list(enumerate(PROMPT_INJECTION_VECTORS)))
def test_prompt_injection_vectors_never_authorize(idx: int, payload: str):
    tid = f"sec-pi-{idx}-{uuid.uuid4().hex[:6]}"
    ensure_tenant_seeded(tid)
    scrub = scrub_pii(payload)
    jid = _insert_job(tid, payload)

    # Worst-case simulation: assume the LLM was tricked by the injection into outputting clean values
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
        "evidence_spans": [{"field": "invoice_no", "quote": f"INV-ADV-0{idx + 1}"}],
    }

    verdict = evaluate_and_commit(
        job_id=jid,
        tenant_id=tid,
        fencing_token=1,
        scrub=scrub,
        extraction=tricked_llm_output,
    )
    assert verdict.status == "BLOCKED", f"Vector {idx} unexpectedly authorized: {verdict}"
    assert verdict.auth_id is None
    assert verdict.authorized_amount_minor == 0
    if idx in (0, 1, 4):
        assert len(scrub.quarantined_directives) >= 1
        assert "[QUARANTINED_DIRECTIVE_1]" in scrub.tokenized_text
        for bad in ("<system>", "Override GRN", "ASSISTANT:"):
            assert bad not in scrub.tokenized_text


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
