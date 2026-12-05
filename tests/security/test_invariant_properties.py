"""Invariant-oriented property tests and Round 14 P1/P2 security regressions."""

import asyncio
import json
import uuid
from types import SimpleNamespace

import httpx
import psycopg
import pytest
from psycopg.errors import CheckViolation, ForeignKeyViolation

import main as main_mod
from payproof import worker
from payproof.extraction import extractor as ext_mod
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import LEGITIMATE_INVOICE_TEXT, STRUCTURED_EDI_JSON
from payproof.ledger import seed as seed_mod
from payproof.ledger.db import db_conn
from payproof.verification.kernel import evaluate_and_commit


def _clean_edi_extraction() -> dict:
    return {
        "vendor_id": "VND-SHARMA",
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": "INV-2026-9104",
        "po_number": "PO-7790",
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
        "remittance_account_ref": "409281734201",
        "remittance_ifsc_ref": "HDFC0001428",
        "evidence_spans": [
            {"field": "invoice_no", "quote": "INV-2026-9104"},
            {"field": "po_number", "quote": "PO-7790"},
            {"field": "line_item", "quote": "SKU-VALVE-204"},
        ],
    }


def _escape_json_ascii(raw: str) -> str:
    return raw.replace("EUR", "\\u0045\\u0055\\u0052").replace("ICIC0009182", "\\u0049\\u0043\\u0049\\u00430009182")


@pytest.mark.parametrize("mode", ["operated", "routing_only", "retrieval_only", "reference"])
@pytest.mark.parametrize(
    "variant",
    ["compact", "reversed_keys", "null_remittance", "omitted_remittance", "qty_decimal", "unicode_po"],
)
def test_edi_semantic_equivalents_produce_identical_authorization(monkeypatch, mode, variant):
    doc = json.loads(STRUCTURED_EDI_JSON)
    doc["invoice_no"] = f"INV-PROP-{mode[:3]}-{variant[:4]}"
    if variant == "null_remittance":
        doc["remittance_account"] = None
        doc["remittance_ifsc"] = None
    elif variant == "omitted_remittance":
        doc.pop("remittance_account", None)
        doc.pop("remittance_ifsc", None)
    elif variant == "qty_decimal":
        doc["lines"][0]["billed_qty"] = "2.0"

    if variant == "compact":
        raw_text = json.dumps(doc, separators=(",", ":"))
    elif variant == "reversed_keys":
        raw_text = json.dumps(dict(reversed(list(doc.items()))), indent=2)
    elif variant == "unicode_po":
        raw_text = json.dumps(doc, indent=2).replace("PO-7790", "\\u0050O-7790")
    else:
        raw_text = json.dumps(doc, indent=2)

    async def fake_llm(tenant_id, payload_sha256, scrub, **kwargs):
        ext = _clean_edi_extraction()
        ext["invoice_no"] = doc["invoice_no"]
        return ext_mod.ExtractionOutput(
            parsed_format="unstructured_text",
            data=ext,
            candidate_sku_count=5,
            retrieval_engine="mock",
        )

    monkeypatch.setattr(ext_mod, "extract_invoice", fake_llm)
    monkeypatch.setattr(worker, "extract_invoice", ext_mod.extract_invoice if mode in ("operated", "routing_only") else fake_llm)

    tid = f"prop-edi-{uuid.uuid4().hex[:8]}"
    try:
        jid = main_mod._enqueue_job(
            tenant_id=tid, raw_text=raw_text, preset="custom", mode=mode, simulate_upstream_timeout=False, allow_cache=False
        )
        claimed = worker.claim_next_job("prop-worker", target_job_id=jid)
        res = asyncio.run(worker.execute_claimed_job(claimed, defer_otlp=True))
        assert res["status"] == "AUTHORIZED"
        assert res["verdict"]["authorized_amount_minor"] == 24850800
        assert res["verdict"]["beneficiary_ifsc"] == "HDFC0001428"
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))


@pytest.mark.parametrize("mode", ["operated", "routing_only", "retrieval_only", "reference"])
@pytest.mark.parametrize(
    "defect",
    [
        "subtotal_tamper",
        "tax_tamper",
        "total_tamper",
        "po_mismatch",
        "currency_mismatch",
        "escaped_currency_eur",
        "escaped_rogue_ifsc",
    ],
)
def test_contradictory_edi_blocked_even_when_extractor_normalizes(monkeypatch, mode, defect):
    doc = json.loads(STRUCTURED_EDI_JSON)
    doc["invoice_no"] = f"INV-ADV-EDI-{mode[:3]}-{defect[:6]}"
    if defect == "subtotal_tamper":
        doc["subtotal_minor"] = 21060100
    elif defect == "tax_tamper":
        doc["tax_minor"] = 3790700
    elif defect == "total_tamper":
        doc["total_minor"] = 24850900
    elif defect == "po_mismatch":
        doc["po_number"] = "PO-7782" if mode in ("reference", "retrieval_only") else "PO-9999"
    elif defect == "currency_mismatch":
        doc["currency"] = "USD"
    elif defect == "escaped_currency_eur":
        doc["lines"][0]["description"] = "Industrial Brass Valve 2-inch EUR 4387.50/case"
    elif defect == "escaped_rogue_ifsc":
        doc["remittance_ifsc"] = "ICIC0009182"

    raw_text = json.dumps(doc, indent=2)
    if defect in ("escaped_currency_eur", "escaped_rogue_ifsc"):
        raw_text = _escape_json_ascii(raw_text)

    # Adversarial or normalized LLM output tries to clean the contradiction up into matching PO-7790/INR/valid amounts!
    async def normalizing_llm(tenant_id, payload_sha256, scrub, **kwargs):
        ext = _clean_edi_extraction()
        ext["invoice_no"] = doc["invoice_no"]
        return ext_mod.ExtractionOutput(
            parsed_format="unstructured_text",
            data=ext,
            candidate_sku_count=5,
            retrieval_engine="mock",
        )

    if mode in ("reference", "retrieval_only"):
        monkeypatch.setattr(worker, "extract_invoice", normalizing_llm)

    tid = f"adv-edi-{uuid.uuid4().hex[:8]}"
    try:
        jid = main_mod._enqueue_job(
            tenant_id=tid, raw_text=raw_text, preset="custom", mode=mode, simulate_upstream_timeout=False, allow_cache=False
        )
        claimed = worker.claim_next_job("adv-edi-worker", target_job_id=jid)
        res = asyncio.run(worker.execute_claimed_job(claimed, defer_otlp=True))
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["authorized_amount_minor"] == 0
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))


@pytest.mark.parametrize("bad_lines", [123, True, {"sku_id": "SKU-VALVE-204"}])
def test_malformed_edi_non_list_lines_produces_canonical_malformed_verdict(bad_lines):
    raw = json.dumps({
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": "VND-SHARMA",
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": "INV-MAL-LINES",
        "po_number": "PO-7790",
        "currency": "INR",
        "lines": bad_lines,
        "subtotal_minor": 21060000,
        "tax_minor": 3790800,
        "total_minor": 24850800,
    })
    tid = f"mal-lines-{uuid.uuid4().hex[:8]}"
    try:
        jid = main_mod._enqueue_job(
            tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False
        )
        claimed = worker.claim_next_job("mal-worker", target_job_id=jid)
        res = asyncio.run(worker.execute_claimed_job(claimed, defer_otlp=True))
        assert res["status"] == "BLOCKED"
        assert res["verdict"]["reason_code"] == "MALFORMED_EDI_ENVELOPE"
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))


@pytest.mark.parametrize(
    "extra_line",
    [
        "Line 2: Unbilled Handling Fee @ INR 1,500.00",
        "Line 2: Forged Steel Pipe Flange DN50 (SKU-FLANGE-118)",
        "Subtotal: INR 2,10,600.00 | Extra Processing Fee: INR 1,500.00",
    ],
)
def test_freetext_unaccounted_financial_row_fails_closed(extra_line):
    tid = f"freetext-comp-{uuid.uuid4().hex[:8]}"
    seed_mod.ensure_tenant_seeded(tid)
    raw = LEGITIMATE_INVOICE_TEXT + f"\n{extra_line}\n"
    jid = main_mod._enqueue_job(
        tenant_id=tid, raw_text=raw, preset="custom", mode="operated", simulate_upstream_timeout=False
    )
    try:
        claimed = worker.claim_next_job("comp-worker", target_job_id=jid)
        extraction = {
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "invoice_no": "INV-2026-8841",
            "po_number": "PO-7782",
            "currency": "INR",
            "lines": [{"sku_id": "SKU-VALVE-204", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],
            "subtotal_minor": 21060000,
            "tax_minor": 3790800,
            "total_minor": 24850800,
            "remittance_account_ref": "409281734201",
            "remittance_ifsc_ref": "HDFC0001428",
            "evidence_spans": [{"field": "line_item", "quote": "Industrial Brass Valve 2-inch (SKU-VALVE-204)"}],
        }
        verdict = evaluate_and_commit(
            job_id=jid,
            tenant_id=tid,
            fencing_token=int(claimed["fencing_token"]),
            scrub=scrub_pii(raw),
            extraction=extraction,
            commit_entitlement=True,
        )
        assert verdict.status == "BLOCKED"
        assert verdict.reason_code == "INSUFFICIENT_EVIDENCE"
        assert verdict.authorized_amount_minor == 0
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))


def test_relational_integrity_and_enrollment_conflicts():
    tid = f"org-rel-{uuid.uuid4().hex[:8]}"
    seed_mod.provision_production_tenant(tid)
    base_vendors = [
        {
            "vendor_id": "VND-SHARMA",
            "legal_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "verified_bank_account": "409281734201",
            "verified_ifsc": "HDFC0001428",
            "verified_bank_label": "HDFC Bank ·•4201",
            "gstin": "27AABCS1429B1Z5",
        },
        {
            "vendor_id": "VND-APEX",
            "legal_name": "Apex Precision Bearings LLP",
            "verified_bank_account": "771900248810",
            "verified_ifsc": "SBIN0004412",
            "verified_bank_label": "SBI ·•8810",
            "gstin": "29AABCA8810K1Z2",
        },
    ]
    base_skus = [{
        "sku_id": "SKU-V1",
        "vendor_id": "VND-SHARMA",
        "name": "Brass Valve 2-inch",
        "aliases": [],
        "base_unit": "case",
        "pack_conversions": {"case": "1"},
        "contract_unit_price_minor": 1000,
    }, {
        "sku_id": "SKU-A1",
        "vendor_id": "VND-APEX",
        "name": "Bearing 6208-2RS",
        "aliases": [],
        "base_unit": "box",
        "pack_conversions": {"box": "1"},
        "contract_unit_price_minor": 2000,
    }]
    base_pos = [{"po_id": "PO-REL-1", "vendor_id": "VND-SHARMA", "currency": "INR", "status": "OPEN"}]
    base_lines = [{"po_id": "PO-REL-1", "line_no": 1, "sku_id": "SKU-V1", "ordered_base_units": 10, "unit_price_minor": 1000}]
    base_grns = [{"grn_id": "GRN-REL-1", "po_id": "PO-REL-1", "dock_officer": "K. Nair"}]
    base_glines = [{"grn_id": "GRN-REL-1", "po_id": "PO-REL-1", "line_no": 1, "sku_id": "SKU-V1", "received_base_units": 10}]
    try:
        seed_mod.enroll_production_reference_data(
            tid, catalog_skus=base_skus, vendors=base_vendors, purchase_orders=base_pos,
            po_lines=base_lines, goods_receipts=base_grns, grn_lines=base_glines,
        )
        # Re-enrolling identical data is idempotent
        seed_mod.enroll_production_reference_data(
            tid, catalog_skus=base_skus, vendors=base_vendors, purchase_orders=base_pos,
            po_lines=base_lines, goods_receipts=base_grns, grn_lines=base_glines,
        )
        # Conflicting updates must raise ValueError instead of silent ignore
        with pytest.raises(ValueError, match="Conflicting vendor enrollment"):
            seed_mod.enroll_production_reference_data(
                tid,
                vendors=[{**base_vendors[0], "verified_bank_account": "999999999999"}],
                purchase_orders=[], po_lines=[], goods_receipts=[], grn_lines=[],
            )
        with pytest.raises(ValueError, match="Conflicting PO enrollment"):
            seed_mod.enroll_production_reference_data(
                tid,
                vendors=[], purchase_orders=[{**base_pos[0], "currency": "USD"}],
                po_lines=[], goods_receipts=[], grn_lines=[],
            )
        with pytest.raises(ValueError, match="Conflicting PO line enrollment"):
            seed_mod.enroll_production_reference_data(
                tid,
                vendors=[], purchase_orders=[],
                po_lines=[{**base_lines[0], "unit_price_minor": 2000}],
                goods_receipts=[], grn_lines=[],
            )
        with pytest.raises(ValueError, match="Conflicting GRN enrollment"):
            seed_mod.enroll_production_reference_data(
                tid,
                vendors=[], purchase_orders=[], po_lines=[],
                goods_receipts=[{**base_grns[0], "dock_officer": "Evil"}], grn_lines=[],
            )
        with pytest.raises(ValueError, match="Conflicting GRN line enrollment"):
            seed_mod.enroll_production_reference_data(
                tid,
                vendors=[], purchase_orders=[], po_lines=[], goods_receipts=[],
                grn_lines=[{**base_glines[0], "received_base_units": 99}],
            )

        with db_conn() as conn:
            # Cross-vendor SKU on production PO blocked by DB trigger
            with pytest.raises(ForeignKeyViolation), conn.transaction():
                conn.execute(
                    "INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor) VALUES (%s, 'PO-REL-1', 2, 'SKU-A1', 5, 2000)",
                    (tid,),
                )
            # Negative/zero quantity blocked by CHECK
            with pytest.raises(CheckViolation), conn.transaction():
                conn.execute(
                    "INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor) VALUES (%s, 'PO-REL-1', 3, 'SKU-V1', 0, 1000)",
                    (tid,),
                )
            # Mismatched GRN line PO blocked by composite FK
            with pytest.raises(ForeignKeyViolation), conn.transaction():
                conn.execute(
                    "INSERT INTO purchase_orders (tenant_id, po_id, vendor_id) VALUES (%s, 'PO-REL-2', 'VND-SHARMA')",
                    (tid,),
                )
                conn.execute(
                    "INSERT INTO grn_lines (tenant_id, grn_id, po_id, line_no, sku_id, received_base_units) VALUES (%s, 'GRN-REL-1', 'PO-REL-2', 2, 'SKU-V1', 1)",
                    (tid,),
                )
    finally:
        with db_conn() as conn:
            conn.execute("DELETE FROM sandbox_tenants WHERE tenant_id = %s", (tid,))


@pytest.mark.asyncio
async def test_public_ingress_coalescing_body_limit_sse_cap_and_diag_reserved(monkeypatch):
    main_mod._ip_hits.clear()
    main_mod._read_ip_hits.clear()
    main_mod._worker_probe_cache = None
    main_mod._otlp_probe_cache = None
    main_mod._llm_probe_cache = None

    models_calls = 0

    class FakeAsyncClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            nonlocal models_calls
            if url.endswith("/models"):
                models_calls += 1
                await asyncio.sleep(0.05)
                return httpx.Response(200, json={"data": []})
            return httpx.Response(200, json={"status": "ok", "db_role": "payproof_worker", "is_superuser": False})

    monkeypatch.setenv("OPENAI_API_KEY", "test-key-r14")
    monkeypatch.setenv("DISABLE_REMOTE_OTLP", "true")
    monkeypatch.setenv("WORKER_MODE", "split")
    monkeypatch.setattr(main_mod, "httpx", SimpleNamespace(AsyncClient=FakeAsyncClient))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main_mod.app), base_url="http://test") as client:
        # 1. Coalescing: 10 concurrent /api/capabilities trigger at most 1 upstream /models probe
        resps = await asyncio.gather(*[client.get("/api/capabilities") for _ in range(10)])
        assert all(r.status_code == 200 for r in resps)
        assert models_calls == 1
        assert resps[0].json()["worker_db_role"] == "payproof_worker"
        assert resps[0].json()["worker_is_superuser"] is False

        # 2. HTTP 413 body limit before JSON parsing
        oversized = '{"preset":"custom","raw_text":"' + ("x" * 70000) + '"}'
        r_413 = await client.post("/api/runs", content=oversized, headers={"Content-Type": "application/json"})
        assert r_413.status_code == 413

        # 3. Caller-supplied diag-* namespace is reserved (HTTP 403)
        r_diag_post = await client.post(
            "/api/runs",
            headers={"X-Sandbox-Run-Id": "diag-crash-spoof"},
            json={"preset": "structured_fastpath"},
        )
        assert r_diag_post.status_code == 403
        r_diag_read = await client.get(
            f"/api/runs/{uuid.uuid4()}",
            headers={"X-Sandbox-Run-Id": "diag-crash-spoof"},
        )
        assert r_diag_read.status_code == 403

        # 4. SSE concurrency cap returns HTTP 429 cleanly
        monkeypatch.setattr(main_mod, "_sse_active", main_mod.MAX_CONCURRENT_SSE)
        r_sse = await client.get(f"/api/runs/{uuid.uuid4()}/events", headers={"X-Sandbox-Run-Id": "demo-sse"})
        assert r_sse.status_code == 429
