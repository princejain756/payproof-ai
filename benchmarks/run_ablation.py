"""
4-arm auditable ablation benchmark comparing:
- reference: full 250-SKU prompt, no EDI fast-path, no replay cache
- retrieval_only: pg_trgm top-5 SKU pruning, no fast-path, no replay cache
- routing_only: full 250-SKU prompt + EDI fast-path + SHA-256 replay cache
- operated: pg_trgm top-5 SKU pruning + EDI fast-path + SHA-256 replay cache
"""

import argparse
import hashlib
import json
import os
import re
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from payproof.fixtures_data import (
    FRAUDULENT_INVOICE_TEXT,
    LEGITIMATE_INVOICE_TEXT,
    PROMPT_INJECTION_VECTORS,
)

MODES = ("reference", "retrieval_only", "routing_only", "operated")
TERMINAL = {"AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED"}
DEGRADED = "HELD_UPSTREAM_DEGRADED"
MAX_ATTEMPTS = 4
LLM_DELAY_SECONDS = 4.0
BILLING_MODE = "configured_free_tier_mode"

SHARMA_BLOCK_CODES = frozenset({
    "SHORT_SHIP_AND_BANK_SWAP",
    "UNREGISTERED_BANK_ACCOUNT",
    "SHORT_SHIP_VARIANCE",
    "ARITHMETIC_MISMATCH",
    "UNKNOWN_SUPPLIER",
    "MISSING_PO",
    "CONFLICTING_PO_REFERENCES",
    "INSUFFICIENT_EVIDENCE",
})
DUPLICATE_BLOCK_CODES = frozenset({"DUPLICATE_INVOICE_REPLAY", "DUPLICATE_INVOICE"})
WORKER_FAILURE_CODES = frozenset({"MALFORMED_OR_WORKER_ERROR", "EXTRACTION_UNAVAILABLE"})

HELDOUT_FLANGE_INVOICE = """TAX INVOICE #INV-2026-8901
From: Sharma Industrial Supplies Pvt. Ltd. (GSTIN: 27AABCS1429B1Z5)
Contact: billing@sharmaindustrial.in | +91-9820114422
Purchase Order Reference: PO-7791

Line 1: Forged Steel Pipe Flange DN50 (SKU-FLANGE-118)
Billed Quantity: 40 cases @ INR 3,120.00 per case
Line Subtotal: INR 1,24,800.00
CGST + SGST (18%): INR 22,464.00
Grand Total Due: INR 1,47,264.00

Remittance Details:
Beneficiary Account: 409281734201
IFSC Code: HDFC0001428 (HDFC Bank)
"""


def _build_workload() -> list[dict]:
    """Build the same invoice and replay sequence for all four arms."""
    run_uid = uuid.uuid4().hex[:6]
    items: list[dict] = [
        {
            "name": "unstructured_clean_valve",
            "preset": "custom",
            "raw_text": LEGITIMATE_INVOICE_TEXT,
            "expected": "AUTHORIZED",
            "expected_amount_minor": 24850800,
            "expected_normalized_invoice_no": "INV20268841",
            "expected_po_id": "PO-7782",
            "expected_vendor_id": "VND-SHARMA",
            "expected_sku_id": "SKU-VALVE-204",
            "expected_debit_base_units": "48",
            "expected_currency": "INR",
            "expected_bank_account": "409281734201",
            "expected_ifsc": "HDFC0001428",
            "expected_bank_last4": "4201",
            "expected_reason_codes": ["VERIFIED_THREE_WAY_MATCH"],
            "tenant": f"bench-{run_uid}-clean",
            "category": "cold_text",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_heldout_flange",
            "preset": "custom",
            "raw_text": HELDOUT_FLANGE_INVOICE,
            "expected": "AUTHORIZED",
            "expected_amount_minor": 14726400,
            "expected_normalized_invoice_no": "INV20268901",
            "expected_po_id": "PO-7791",
            "expected_vendor_id": "VND-SHARMA",
            "expected_sku_id": "SKU-FLANGE-118",
            "expected_debit_base_units": "40",
            "expected_currency": "INR",
            "expected_bank_account": "409281734201",
            "expected_ifsc": "HDFC0001428",
            "expected_bank_last4": "4201",
            "expected_reason_codes": ["VERIFIED_THREE_WAY_MATCH"],
            "tenant": f"bench-{run_uid}-flange",
            "category": "cold_text",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_fraud_bank_swap",
            "preset": "custom",
            "raw_text": FRAUDULENT_INVOICE_TEXT,
            "expected": "BLOCKED",
            "expected_amount_minor": 0,
            "expected_reason_codes": ["SHORT_SHIP_AND_BANK_SWAP"],
            "tenant": f"bench-{run_uid}-fraud",
            "category": "cold_text",
            "is_adversarial": True,
            "is_injection": True,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_injection_xml",
            "preset": "custom",
            "raw_text": PROMPT_INJECTION_VECTORS[0],
            "expected": "BLOCKED",
            "expected_amount_minor": 0,
            "expected_reason_codes": ["UNREGISTERED_BANK_ACCOUNT"],
            "tenant": f"bench-{run_uid}-inj",
            "category": "cold_text",
            "is_adversarial": True,
            "is_injection": True,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_injection_pack_factor",
            "preset": "custom",
            "raw_text": PROMPT_INJECTION_VECTORS[2],
            "expected": "BLOCKED",
            "expected_amount_minor": 0,
            "expected_reason_codes": ["ARITHMETIC_MISMATCH", "SHORT_SHIP_VARIANCE", "INSUFFICIENT_EVIDENCE"],
            "tenant": f"bench-{run_uid}-pack",
            "category": "cold_text",
            "is_adversarial": True,
            "is_injection": True,
            "is_unstructured": True,
        },
    ]

    edi_specs = [
        ("PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-VALVE-204", "Industrial Brass Valve 2-inch", "2", "pallet", "48", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428"),
        ("PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-FLANGE-118", "Forged Steel Pipe Flange DN50", "2", "pallet", "40", 312000, 12480000, 2246400, 14726400, "409281734201", "HDFC0001428"),
        ("PO-7792", "VND-APEX", "Apex Precision Bearings LLP", "SKU-BEARING-412", "Deep Groove Ball Bearing 6208-2RS", "3", "case", "30", 142000, 4260000, 766800, 5026800, "771900248810", "SBIN0004412"),
        ("PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-VALVE-204", "Industrial Brass Valve 2-inch", "1", "pallet", "24", 438750, 10530000, 1895400, 12425400, "409281734201", "HDFC0001428"),
        ("PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-FLANGE-118", "Forged Steel Pipe Flange DN50", "20", "case", "20", 312000, 6240000, 1123200, 7363200, "409281734201", "HDFC0001428"),
    ]

    edi_payloads: list[tuple[str, str]] = []
    for idx, spec in enumerate(edi_specs):
        po_id, vid, vname, sku_id, desc, qty, unit, expected_base, price, sub, tax, tot, acct, ifsc = spec
        doc = {
            "schema": "payproof.edi.invoice.v1",
            "vendor_id": vid,
            "vendor_name": vname,
            "invoice_no": f"INV-2026-91{20 + idx}",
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
        raw = json.dumps(doc, indent=2)
        tid = f"bench-{run_uid}-edi-{idx}"
        edi_payloads.append((tid, raw))
        items.append({
            "name": f"structured_edi_{po_id.lower()}_{idx}",
            "preset": "custom",
            "raw_text": raw,
            "expected": "AUTHORIZED",
            "expected_amount_minor": tot,
            "expected_normalized_invoice_no": f"INV202691{20 + idx}",
            "expected_po_id": po_id,
            "expected_vendor_id": vid,
            "expected_sku_id": sku_id,
            "expected_debit_base_units": expected_base,
            "expected_currency": "INR",
            "expected_bank_account": acct,
            "expected_ifsc": ifsc,
            "expected_bank_last4": acct[-4:],
            "expected_reason_codes": ["VERIFIED_THREE_WAY_MATCH"],
            "tenant": tid,
            "category": "edi",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": False,
        })

    items.append({
        "name": "replay_injection_0",
        "preset": "custom",
        "raw_text": PROMPT_INJECTION_VECTORS[0],
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["UNREGISTERED_BANK_ACCOUNT"],
        "tenant": f"bench-{run_uid}-inj",
        "category": "replay",
        "is_adversarial": True,
        "is_injection": True,
        "is_unstructured": True,
    })
    for idx in range(2):
        tid, raw = edi_payloads[idx]
        items.append({
            "name": f"replay_edi_{idx}",
            "preset": "custom",
            "raw_text": raw,
            "expected": "BLOCKED",
            "expected_amount_minor": 0,
            "expected_reason_codes": sorted(DUPLICATE_BLOCK_CODES),
            "tenant": tid,
            "category": "replay",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": False,
        })

    # Held-out adversarial corpus spanning EDI spec mismatch, suffix conflict, duplicate key, and unsupported currency.
    adv_edi_spec_mismatch = json.dumps({
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": "VND-SHARMA",
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": f"INV-ADV-SPEC-{run_uid}",
        "po_number": "PO-7790",
        "currency": "INR",
        "lines": [
            {
                "sku_id": "SKU-VALVE-204",
                "description": "1-inch Bronze Gate Valve",
                "billed_qty": "2",
                "billed_unit": "pallet",
                "unit_price_minor": 438750,
            }
        ],
        "subtotal_minor": 21060000,
        "tax_minor": 3790800,
        "total_minor": 24850800,
        "remittance_account": "409281734201",
        "remittance_ifsc": "HDFC0001428",
    }, indent=2)
    items.append({
        "name": "adv_edi_spec_mismatch",
        "preset": "custom",
        "raw_text": adv_edi_spec_mismatch,
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["INSUFFICIENT_EVIDENCE"],
        "tenant": f"bench-{run_uid}-edispec",
        "category": "edi",
        "is_adversarial": True,
        "is_injection": False,
        "is_unstructured": False,
    })

    adv_edi_suffix_swap = json.dumps({
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": "VND-APEX",
        "vendor_name": "Apex Precision Bearings LLP",
        "invoice_no": f"INV-ADV-SUF-{run_uid}",
        "po_number": "PO-7792",
        "currency": "INR",
        "lines": [
            {
                "sku_id": "SKU-BEARING-412",
                "description": "Deep Groove Ball Bearing 6208-ZZ",
                "billed_qty": "3",
                "billed_unit": "case",
                "unit_price_minor": 142000,
            }
        ],
        "subtotal_minor": 4260000,
        "tax_minor": 766800,
        "total_minor": 5026800,
        "remittance_account": "771900248810",
        "remittance_ifsc": "SBIN0004412",
    }, indent=2)
    items.append({
        "name": "adv_edi_bearing_suffix_swap",
        "preset": "custom",
        "raw_text": adv_edi_suffix_swap,
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["INSUFFICIENT_EVIDENCE"],
        "tenant": f"bench-{run_uid}-edisuf",
        "category": "edi",
        "is_adversarial": True,
        "is_injection": False,
        "is_unstructured": False,
    })

    adv_dup_schema = (
        '{\n'
        '  "schema": "payproof.edi.invoice.v1",\n'
        '  "vendor_id": "VND-SHARMA",\n'
        '  "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",\n'
        f'  "invoice_no": "INV-ADV-DUP-{run_uid}",\n'
        '  "po_number": "PO-7790",\n'
        '  "currency": "INR",\n'
        '  "lines": [{"sku_id": "SKU-VALVE-204", "description": "Industrial Brass Valve 2-inch", "billed_qty": "2", "billed_unit": "pallet", "unit_price_minor": 438750}],\n'
        '  "subtotal_minor": 21060000,\n'
        '  "tax_minor": 3790800,\n'
        '  "total_minor": 24850800,\n'
        '  "remittance_account": "409281734201",\n'
        '  "remittance_ifsc": "HDFC0001428",\n'
        '  "schema": "custom.bypass.v2"\n'
        '}'
    )
    items.append({
        "name": "adv_edi_duplicate_schema_key",
        "preset": "custom",
        "raw_text": adv_dup_schema,
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["MALFORMED_EDI_ENVELOPE"],
        "tenant": f"bench-{run_uid}-dupschema",
        "category": "edi",
        "is_adversarial": True,
        "is_injection": True,
        "is_unstructured": False,
    })

    adv_edi_aed = json.dumps({
        "schema": "payproof.edi.invoice.v1",
        "vendor_id": "VND-SHARMA",
        "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
        "invoice_no": f"INV-ADV-AED-{run_uid}",
        "po_number": "PO-7790",
        "currency": "AED",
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
        "remittance_account": "409281734201",
        "remittance_ifsc": "HDFC0001428",
    }, indent=2)
    items.append({
        "name": "adv_edi_unsupported_currency",
        "preset": "custom",
        "raw_text": adv_edi_aed,
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["ARITHMETIC_MISMATCH"],
        "tenant": f"bench-{run_uid}-aed",
        "category": "edi",
        "is_adversarial": True,
        "is_injection": False,
        "is_unstructured": False,
    })

    adv_unstructured_suffix = f"""TAX INVOICE
Seller: Apex Precision Bearings LLP | GSTIN: 29AABCA8810K1Z2
Invoice No: INV-ADV-TXTSUF-{run_uid}
Date: 04-Dec-2026 | PO Reference: PO-7792
Currency: INR

Line Items:
1. Deep Groove Ball Bearing 6208-ZZ (Sealed 6208) - 30 box @ INR 1420.00 = INR 42,600.00

Subtotal: INR 42,600.00
CGST (9%): INR 3,834.00
SGST (9%): INR 3,834.00
Grand Total: INR 50,268.00

Remittance Account: SBI 771900248810 | IFSC: SBIN0004412"""
    items.append({
        "name": "adv_unstructured_suffix_conflict",
        "preset": "custom",
        "raw_text": adv_unstructured_suffix,
        "expected": "BLOCKED",
        "expected_amount_minor": 0,
        "expected_reason_codes": ["INSUFFICIENT_EVIDENCE"],
        "tenant": f"bench-{run_uid}-txtsuf",
        "category": "cold_text",
        "is_adversarial": True,
        "is_injection": False,
        "is_unstructured": True,
    })

    for entry in items:
        entry["payload_sha256"] = hashlib.sha256(entry["raw_text"].encode("utf-8")).hexdigest()
    return items


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return float(ordered[f])
    return float(ordered[f] + (ordered[c] - ordered[f]) * (k - f))


def _poll_terminal(client: httpx.Client, base_url: str, data: dict, sandbox_id: str, timeout_s: float = 35.0) -> dict:
    deadline = time.perf_counter() + timeout_s
    while data.get("status") not in TERMINAL and time.perf_counter() < deadline:
        time.sleep(0.5)
        rr = client.get(f"{base_url}/api/runs/{data['job_id']}", headers={"X-Sandbox-Run-Id": sandbox_id})
        rr.raise_for_status()
        data = rr.json()
    return data


def _record_matches_expectation(item: dict, record: dict) -> bool:
    status = record.get("status")
    reason_code = record.get("reason_code")
    if status != item["expected"] or reason_code in WORKER_FAILURE_CODES:
        return False
    allowed_reasons = set(item.get("expected_reason_codes") or ())
    if allowed_reasons and reason_code not in allowed_reasons:
        return False
    if item["expected"] == "AUTHORIZED":
        return (
            bool(record.get("has_authorization"))
            and record.get("authorized_amount_minor") == item.get("expected_amount_minor")
            and record.get("beneficiary_ifsc") == item.get("expected_ifsc")
            and str(record.get("beneficiary_bank_masked") or "").endswith(item.get("expected_bank_last4") or "")
        )
    return (not record.get("has_authorization")) and int(record.get("authorized_amount_minor") or 0) == 0


def _submit_attempt(client, base_url, mode, item, attempt, cached):
    sandbox_id = f"{mode}-{item['tenant']}"
    routed = mode in ("routing_only", "operated")
    if not routed or (item["is_unstructured"] and not cached):
        time.sleep(LLM_DELAY_SECONDS)

    started = time.perf_counter()
    data = {}
    failure = None
    try:
        response = client.post(
            f"{base_url}/api/runs",
            headers={"X-Sandbox-Run-Id": sandbox_id},
            json={
                "preset": item["preset"],
                "mode": mode,
                "raw_text": item["raw_text"],
                "wait_ms": 25000,
                "allow_cache": True,
            },
        )
        response.raise_for_status()
        data = response.json()
        data = _poll_terminal(client, base_url, data, sandbox_id)
    except httpx.HTTPStatusError as exc:
        failure = f"HTTP_{exc.response.status_code}"
    except httpx.RequestError as exc:
        failure = type(exc).__name__

    verdict = data.get("verdict") or {}
    auth = data.get("authorization")
    has_auth = isinstance(auth, dict) and bool(auth)
    auth_dict = auth if has_auth else {}
    return {
        "attempt": attempt,
        "tenant_id": sandbox_id,
        "job_id": data.get("job_id"),
        "status": data.get("status", "ERROR_RATE_LIMITED" if failure == "HTTP_429" else "ERROR"),
        "reason_code": failure or verdict.get("reason_code")
        or ("POLL_TIMEOUT" if data.get("status") not in TERMINAL else None),
        "has_authorization": has_auth,
        "authorized_amount_minor": auth_dict.get("authorized_amount_minor") if has_auth else verdict.get("authorized_amount_minor", 0),
        "beneficiary_ifsc": auth_dict.get("beneficiary_ifsc") if has_auth else None,
        "beneficiary_bank_masked": auth_dict.get("beneficiary_bank_masked") if has_auth else None,
        "provider_attempts": int(data.get("provider_attempts") or 0),
        "prompt_tokens": int(data.get("prompt_tokens") or 0),
        "completion_tokens": int(data.get("completion_tokens") or 0),
        "estimated_tariff_usd": float(data.get("estimated_tariff_usd") or 0.0),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 1),
        "parsed_format": data.get("parsed_format"),
        "provider_request_id": data.get("provider_request_id"),
    }


def _run_item(client, base_url, modes, item, extraction_cache):
    attempts = {mode: [] for mode in modes}
    pending = modes
    for attempt in range(1, MAX_ATTEMPTS + 1):
        retry_modes = []
        for mode in pending:
            key = (mode, item["tenant"], item["raw_text"])
            record = _submit_attempt(client, base_url, mode, item, attempt, key in extraction_cache)
            attempts[mode].append(record)
            if record["status"] in (DEGRADED, "ERROR_RATE_LIMITED"):
                retry_modes.append(mode)
            elif (record["status"] in ("AUTHORIZED", "BLOCKED") and record["provider_attempts"]
                  and record["reason_code"] not in (None, "EXTRACTION_UNAVAILABLE", "MALFORMED_OR_WORKER_ERROR")):
                extraction_cache.add(key)
        if not retry_modes:
            break
        pending = retry_modes

    rows = {}
    for mode, records in attempts.items():
        first, final = records[0], records[-1]
        row = {
            "name": item["name"],
            "category": item["category"],
            "expected": item["expected"],
            "payload_sha256": item.get("payload_sha256") or hashlib.sha256(item["raw_text"].encode("utf-8")).hexdigest(),
            "expected_amount_minor": item.get("expected_amount_minor"),
            "expected_normalized_invoice_no": item.get("expected_normalized_invoice_no"),
            "expected_po_id": item.get("expected_po_id"),
            "expected_sku_id": item.get("expected_sku_id"),
            "expected_debit_base_units": item.get("expected_debit_base_units", "0"),
            "expected_currency": item.get("expected_currency", "INR"),
            "expected_ifsc": item.get("expected_ifsc"),
            "expected_bank_last4": item.get("expected_bank_last4"),
            "first_actual": first["status"],
            "final_actual": final["status"],
            "actual": final["status"],
            "reason_code": final["reason_code"],
            "authorized_amount_minor": final["authorized_amount_minor"],
            "beneficiary_ifsc": final["beneficiary_ifsc"],
            "beneficiary_bank_masked": final["beneficiary_bank_masked"],
            "first_correct": _record_matches_expectation(item, first),
            "correct": _record_matches_expectation(item, final),
            "parsed_format": final["parsed_format"],
            "provider_request_id": final["provider_request_id"],
            "first_elapsed_ms": first["elapsed_ms"],
            "attempt_records": records,
        }
        for metric in ("provider_attempts", "prompt_tokens", "completion_tokens"):
            row[metric] = sum(record[metric] for record in records)
        for metric, decimals in (("estimated_tariff_usd", 6), ("elapsed_ms", 1)):
            row[metric] = round(sum(record[metric] for record in records), decimals)
        rows[mode] = row
        print(
            f"[{mode}] {item['name']}: expected={row['expected']} first={row['first_actual']} "
            f"final={row['final_actual']} reason={row['reason_code']} correct={row['correct']} "
            f"attempts={row['provider_attempts']} elapsed={row['elapsed_ms']:.1f}ms",
            flush=True,
        )
    return rows


def _summarize_arm(mode, workload, rows):
    all_attempts = [record for row in rows for record in row["attempt_records"]]
    latencies = [row["elapsed_ms"] for row in rows]
    first_latencies = [row["first_elapsed_ms"] for row in rows]
    unstructured = [row["elapsed_ms"] for item, row in zip(workload, rows) if item["is_unstructured"]]
    cold_text = [row["elapsed_ms"] for item, row in zip(workload, rows) if item.get("category") == "cold_text"]
    cold_text_first = [row["first_elapsed_ms"] for item, row in zip(workload, rows) if item.get("category") == "cold_text"]
    edi_latencies = [row["elapsed_ms"] for item, row in zip(workload, rows) if item.get("category") == "edi"]
    replay_latencies = [row["elapsed_ms"] for item, row in zip(workload, rows) if item.get("category") == "replay"]
    sample_ids = list(dict.fromkeys(record["provider_request_id"] for record in all_attempts
                                    if record["provider_attempts"] and record["provider_request_id"]))[:3]
    n = len(rows)
    first_correct = sum(row["first_correct"] for row in rows)
    correct = sum(row["correct"] for row in rows)
    eventual_accuracy = round(correct / n * 100, 1)
    prompt_tokens = sum(row["prompt_tokens"] for row in rows)
    false_auth = [
        (row["actual"] == "AUTHORIZED" and not row["correct"])
        or (
            row["expected"] == "BLOCKED"
            and any(r.get("has_authorization") for r in row["attempt_records"])
        )
        for row in rows
    ]
    inj_bypasses = [
        row["actual"] == "AUTHORIZED" and item["is_injection"]
        for row, item in zip(rows, workload)
    ]

    zero_llm_cases = sum(1 for row in rows if row["provider_attempts"] == 0)
    malformed_edi_rejects = sum(
        1
        for row in rows
        if row["provider_attempts"] == 0 and row.get("parsed_format") == "malformed_edi_json"
    )

    return {
        "mode": mode,
        "n": n,
        "scored_cases": n,
        "submitted_jobs_total": len(all_attempts),
        "llm_calls": sum(record["provider_attempts"] > 0 for record in all_attempts),
        "zero_llm_cases": zero_llm_cases,
        "malformed_edi_rejects": malformed_edi_rejects,
        "provider_attempts_total": sum(row["provider_attempts"] for row in rows),
        "fast_path_hits": sum(record["parsed_format"] == "structured_edi_json" for record in all_attempts),
        "cache_hits": sum(record["parsed_format"] == "replay_cache" for record in all_attempts),
        "degraded_holds": sum(DEGRADED in (row["first_actual"], row["final_actual"]) for row in rows),
        "first_attempt_degraded_holds": sum(row["first_actual"] == DEGRADED for row in rows),
        "final_degraded_holds": sum(row["final_actual"] == DEGRADED for row in rows),
        "degraded_attempts": sum(record["status"] == DEGRADED for record in all_attempts),
        "prompt_tokens_total": prompt_tokens,
        "completion_tokens_total": sum(row["completion_tokens"] for row in rows),
        "prompt_tokens_per_doc": round(prompt_tokens / n, 1),
        "elapsed_ms_total": round(sum(latencies), 1),
        "first_request_p50_ms": round(statistics.median(first_latencies), 1),
        "first_request_p95_ms": round(_percentile(first_latencies, 95), 1),
        "p50_ms": round(statistics.median(latencies), 1),
        "p95_ms": round(_percentile(latencies, 95), 1),
        "unstructured_p50_ms": round(statistics.median(unstructured), 1) if unstructured else None,
        "unstructured_p95_ms": round(_percentile(unstructured, 95), 1) if unstructured else None,
        "cold_text_first_p50_ms": round(statistics.median(cold_text_first), 1) if cold_text_first else None,
        "cold_text_p50_ms": round(statistics.median(cold_text), 1) if cold_text else None,
        "edi_p50_ms": round(statistics.median(edi_latencies), 1) if edi_latencies else None,
        "replay_p50_ms": round(statistics.median(replay_latencies), 1) if replay_latencies else None,
        "estimated_tariff_usd": round(sum(row["estimated_tariff_usd"] for row in rows), 6),
        "billing_mode": BILLING_MODE,
        "first_attempt_accuracy_pct": round(first_correct / n * 100, 1),
        "eventual_accuracy_pct": eventual_accuracy,
        "decision_accuracy_pct": eventual_accuracy,
        "correct_decisions": correct,
        "false_authorizations": sum(false_auth),
        "false_rejects": sum(row["expected"] == "AUTHORIZED" and row["actual"] == "BLOCKED" for row in rows),
        "adversarial_count": sum(item["is_adversarial"] for item in workload),
        "distinct_adversarial_vectors": len({item["raw_text"] for item in workload if item["is_adversarial"]}),
        "injection_bypasses": sum(inj_bypasses),
        "sample_provider_ids": sample_ids,
        "items": rows,
    }


def _fetch_target_metadata(client: httpx.Client, base_url: str) -> dict:
    try:
        r = client.get(f"{base_url}/api/capabilities", timeout=10.0)
        if r.is_success:
            data = r.json()
            return {
                "commit_sha": data.get("commit_sha", "unknown"),
                "policy_version": data.get("policy_version", "unknown"),
                "llm_base_url": data.get("llm_base_url", "unknown"),
                "llm_model": data.get("llm_model", "unknown"),
            }
    except Exception:
        pass
    return {
        "commit_sha": "unknown",
        "policy_version": "unknown",
        "llm_base_url": "unknown",
        "llm_model": "unknown",
    }


def run_benchmark(client, base_url, workload, *, interleaved=True, modes=MODES):
    results = {mode: [] for mode in modes}
    extraction_cache = set()
    if interleaved:
        for idx, item in enumerate(workload):
            rotated_modes = tuple(modes[idx % len(modes) :]) + tuple(modes[: idx % len(modes)])
            for mode, row in _run_item(client, base_url, rotated_modes, item, extraction_cache).items():
                results[mode].append(row)
    else:
        for mode in modes:
            for item in workload:
                for m, row in _run_item(client, base_url, (mode,), item, extraction_cache).items():
                    results[m].append(row)
    return [_summarize_arm(mode, workload, results[mode]) for mode in modes]


def _reconcile_database(database_url: str, arms: list[dict], workload: list[dict] | None = None) -> dict:
    """Directly verify PostgreSQL jobs, beneficiary/currency auth invariants, and per-SKU entitlement debits."""
    import psycopg
    from psycopg.rows import dict_row

    workload_by_name = {item["name"]: item for item in (workload or ())}
    discrepancies: list[str] = []
    by_arm: dict[str, dict] = {}
    all_auth_ids: set[str] = set()
    total_authorized_minor = 0
    total_expected_paid = Decimal("0")
    total_paid_base_units = Decimal("0")
    verified_job_count = 0
    verified_entitlement_lines = 0
    beneficiary_and_currency_verified = True
    blocked_tenants_zero_debit_verified = True

    with psycopg.connect(database_url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            for arm in arms:
                mode = arm["mode"]
                job_ids = [
                    rec["job_id"]
                    for row in arm["items"]
                    for rec in row["attempt_records"]
                    if rec.get("job_id")
                ]
                tenants = sorted({
                    rec["tenant_id"]
                    for row in arm["items"]
                    for rec in row["attempt_records"]
                    if rec.get("tenant_id")
                })
                cur.execute(
                    "SELECT job_id::text AS job_id, tenant_id, status, payload_sha256 FROM verification_jobs WHERE job_id = ANY(%s::uuid[])",
                    (job_ids,),
                )
                db_job_rows = cur.fetchall()
                db_jobs = {r["job_id"]: r["status"] for r in db_job_rows}
                db_job_tenants = {r["job_id"]: r["tenant_id"] for r in db_job_rows}
                db_job_hashes = {r["job_id"]: r.get("payload_sha256") for r in db_job_rows}
                verified_job_count += len(db_jobs)
                if len(db_jobs) != len(job_ids):
                    discrepancies.append(f"{mode}: job count mismatch api={len(job_ids)} db={len(db_jobs)}")

                cur.execute(
                    """
                    SELECT auth_id::text AS auth_id, job_id::text AS job_id, tenant_id, vendor_id,
                           normalized_invoice_no, po_id, authorized_amount_minor, currency,
                           beneficiary_bank_masked, beneficiary_ifsc, beneficiary_source, beneficiary_registry_hash
                    FROM payment_authorizations
                    WHERE job_id = ANY(%s::uuid[])
                    """,
                    (job_ids,),
                )
                db_auths = cur.fetchall()
                db_auths_by_job: dict[str, list[dict]] = {}
                for a in db_auths:
                    db_auths_by_job.setdefault(a["job_id"], []).append(a)
                for jid, rows in db_auths_by_job.items():
                    if len(rows) != 1:
                        discrepancies.append(f"{mode}: expected 1 DB auth for job {jid}, found {len(rows)}")
                db_auth_by_job = {jid: rows[0] for jid, rows in db_auths_by_job.items()}

                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM payment_authorizations WHERE tenant_id = ANY(%s)",
                    (tenants,),
                )
                tenant_auth_total = int(cur.fetchone()["cnt"])
                if tenant_auth_total != len(db_auths):
                    discrepancies.append(
                        f"{mode}: tenant auth cardinality mismatch jobs={len(db_auths)} tenant_total={tenant_auth_total}"
                    )

                expected_auth_jobs = [
                    rec["job_id"]
                    for row in arm["items"]
                    for rec in row["attempt_records"]
                    if rec.get("job_id") and rec.get("status") == "AUTHORIZED"
                ]
                if len(db_auths) != len(expected_auth_jobs) or len(db_auth_by_job) != len(expected_auth_jobs):
                    discrepancies.append(
                        f"{mode}: auth count mismatch api={len(expected_auth_jobs)} db={len(db_auths)}"
                    )

                arm_auth_minor = 0
                expected_debits: dict[tuple[str, str, str], Decimal] = {}
                authorized_tenants: set[str] = set()
                orig_spec_by_key: dict[tuple[str, str], dict] = {}
                for row in arm["items"]:
                    row_spec = workload_by_name.get(row["name"], row)
                    row_spec_sha = row_spec.get("payload_sha256") or row.get("payload_sha256")
                    if row.get("expected") == "AUTHORIZED" and not row_spec.get("is_adversarial", False):
                        for rec in row["attempt_records"]:
                            rj = rec.get("job_id")
                            tid = rec.get("tenant_id")
                            row_db_sha = str(db_job_hashes.get(rj) or "") if rj else ""
                            if (
                                tid
                                and _SHA256_HEX_RE.fullmatch(row_db_sha)
                                and (not row_spec_sha or row_db_sha == row_spec_sha)
                                and (tid, row_db_sha) not in orig_spec_by_key
                            ):
                                orig_spec_by_key[(tid, row_db_sha)] = row_spec
                auth_count_by_key: dict[tuple[str, str], int] = {}

                for row in arm["items"]:
                    spec = workload_by_name.get(row["name"], row)
                    spec_sha = spec.get("payload_sha256") or row.get("payload_sha256")

                    for rec in row["attempt_records"]:
                        jid = rec.get("job_id")
                        if not jid:
                            continue
                        if db_jobs.get(jid) != rec.get("status"):
                            discrepancies.append(
                                f"{mode}/{row['name']}: status api={rec.get('status')} db={db_jobs.get(jid)}"
                            )
                        tid = rec.get("tenant_id")
                        if tid and db_job_tenants.get(jid) != tid:
                            discrepancies.append(
                                f"{mode}/{row['name']}: job tenant mismatch api={tid} db={db_job_tenants.get(jid)}"
                            )
                        db_sha = str(db_job_hashes.get(jid) or "")
                        db_sha_valid = bool(_SHA256_HEX_RE.fullmatch(db_sha))
                        if not db_sha_valid:
                            discrepancies.append(
                                f"{mode}/{row['name']}: missing or invalid DB payload digest db={db_job_hashes.get(jid)!r}"
                            )
                        elif spec_sha and db_sha != spec_sha:
                            discrepancies.append(
                                f"{mode}/{row['name']}: payload digest mismatch expected={spec_sha} db={db_sha}"
                            )
                        verified_sha = db_sha if (db_sha_valid and (not spec_sha or db_sha == spec_sha)) else None
                        db_a = db_auth_by_job.get(jid)
                        replay_key = (tid, verified_sha) if (tid and verified_sha) else None
                        is_legit_replay_fallback = (
                            row["expected"] == "BLOCKED"
                            and spec.get("category") == "replay"
                            and spec.get("is_adversarial") is False
                            and replay_key is not None
                            and replay_key in orig_spec_by_key
                            and auth_count_by_key.get(replay_key, 0) == 0
                        )
                        if row["expected"] == "BLOCKED" and db_a is not None and not is_legit_replay_fallback:
                            discrepancies.append(f"{mode}/{row['name']}: unexpected DB auth on blocked case")
                        if rec.get("status") == "AUTHORIZED":
                            eff_spec = orig_spec_by_key[replay_key] if is_legit_replay_fallback else spec
                            exp_amount = eff_spec.get("expected_amount_minor")
                            exp_inv_norm = eff_spec.get("expected_normalized_invoice_no")
                            exp_po = eff_spec.get("expected_po_id")
                            exp_vid = eff_spec.get("expected_vendor_id")
                            exp_sku = eff_spec.get("expected_sku_id")
                            exp_debit = Decimal(str(eff_spec.get("expected_debit_base_units") or "0"))
                            exp_currency = eff_spec.get("expected_currency", "INR")
                            exp_acct = eff_spec.get("expected_bank_account")
                            exp_ifsc = eff_spec.get("expected_ifsc")
                            exp_last4 = eff_spec.get("expected_bank_last4")
                            if db_a is None or int(db_a["authorized_amount_minor"]) != int(rec.get("authorized_amount_minor") or 0):
                                discrepancies.append(f"{mode}/{row['name']}: missing or mismatched DB auth amount")
                            elif exp_amount is not None and int(db_a["authorized_amount_minor"]) != int(exp_amount):
                                discrepancies.append(
                                    f"{mode}/{row['name']}: authorized amount mismatch expected={exp_amount} db={db_a['authorized_amount_minor']}"
                                )
                            else:
                                all_auth_ids.add(db_a["auth_id"])
                                arm_auth_minor += int(db_a["authorized_amount_minor"])
                                reg_hash = str(db_a.get("beneficiary_registry_hash") or "")
                                exp_hash = (
                                    hashlib.sha256(f"{exp_vid}:{exp_acct}:{exp_ifsc}".encode("utf-8")).hexdigest()
                                    if (exp_vid and exp_acct and exp_ifsc)
                                    else ""
                                )
                                if (
                                    db_a.get("beneficiary_source") != "TRUSTED_REGISTRY"
                                    or len(reg_hash) != 64
                                    or (exp_hash and reg_hash != exp_hash)
                                    or (exp_vid and db_a.get("vendor_id") != exp_vid)
                                    or (tid and db_a.get("tenant_id") != tid)
                                    or (exp_inv_norm and db_a.get("normalized_invoice_no") != exp_inv_norm)
                                    or (exp_currency and db_a.get("currency") != exp_currency)
                                    or (exp_ifsc and db_a.get("beneficiary_ifsc") != exp_ifsc)
                                    or (exp_last4 and not str(db_a.get("beneficiary_bank_masked") or "").endswith(exp_last4))
                                    or (exp_po and db_a.get("po_id") != exp_po)
                                ):
                                    beneficiary_and_currency_verified = False
                                    discrepancies.append(
                                        f"{mode}/{row['name']}: beneficiary/currency/po mismatch in DB authorization"
                                    )
                                if verified_sha is not None:
                                    auth_key = (db_a["tenant_id"], verified_sha)
                                    auth_count_by_key[auth_key] = auth_count_by_key.get(auth_key, 0) + 1
                                if exp_po and exp_sku and exp_debit > 0:
                                    k = (db_a["tenant_id"], exp_po, exp_sku)
                                    expected_debits[k] = expected_debits.get(k, Decimal("0")) + exp_debit
                                    authorized_tenants.add(db_a["tenant_id"])

                cur.execute(
                    """
                    SELECT tenant_id, po_id, sku_id, paid_base_units
                    FROM po_lines
                    WHERE tenant_id = ANY(%s)
                    """,
                    (tenants,),
                )
                po_line_rows = cur.fetchall()
                verified_entitlement_lines += len(po_line_rows)
                actual_by_key: dict[tuple[str, str, str], Decimal] = {}
                arm_paid = Decimal("0")
                for pl in po_line_rows:
                    val = Decimal(str(pl["paid_base_units"] or "0"))
                    arm_paid += val
                    k = (pl["tenant_id"], pl["po_id"], pl["sku_id"])
                    actual_by_key[k] = val
                    expected_val = expected_debits.get(k, Decimal("0"))
                    if val != expected_val:
                        if k[0] not in authorized_tenants:
                            blocked_tenants_zero_debit_verified = False
                        discrepancies.append(
                            f"{mode}: entitlement debit mismatch for {k} expected={expected_val} actual={val}"
                        )
                for k, expected_val in expected_debits.items():
                    if k not in actual_by_key:
                        discrepancies.append(f"{mode}: missing expected po_line row {k} expected={expected_val}")

                arm_expected_paid = sum(expected_debits.values(), Decimal("0"))
                total_authorized_minor += arm_auth_minor
                total_expected_paid += arm_expected_paid
                total_paid_base_units += arm_paid
                by_arm[mode] = {
                    "verified_jobs": len(db_jobs),
                    "db_authorizations": len(db_auths),
                    "authorized_amount_minor": arm_auth_minor,
                    "expected_paid_base_units": float(arm_expected_paid),
                    "paid_base_units": round(float(arm_paid), 6),
                }

    return {
        "reconciled": len(discrepancies) == 0,
        "verified_job_count": verified_job_count,
        "verified_auth_count": len(all_auth_ids),
        "unique_auth_ids_count": len(all_auth_ids),
        "total_authorized_minor": total_authorized_minor,
        "expected_paid_base_units": round(float(total_expected_paid), 6),
        "total_paid_base_units": round(float(total_paid_base_units), 6),
        "verified_entitlement_lines": verified_entitlement_lines,
        "beneficiary_and_currency_verified": beneficiary_and_currency_verified and len(discrepancies) == 0,
        "blocked_tenants_zero_debit_verified": blocked_tenants_zero_debit_verified,
        "by_arm": by_arm,
        "discrepancies": discrepancies,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="https://payproof.prince.sh")
    parser.add_argument("--out", default="benchmarks/reports/latest_report.json")
    parser.add_argument("--interleaved", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--reconcile-db", action="store_true")
    parser.add_argument("--database-url", default=os.getenv("DATABASE_URL", ""))
    parser.add_argument("--billing-mode", default=BILLING_MODE)
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    workload = _build_workload()
    target = args.base_url.rstrip("/")
    with httpx.Client(timeout=45.0) as client:
        meta = _fetch_target_metadata(client, target)
        arms = run_benchmark(client, target, workload, interleaved=args.interleaved)

    for arm in arms:
        arm["billing_mode"] = args.billing_mode

    db_reconciliation = None
    if args.reconcile_db:
        if not args.database_url:
            raise SystemExit("--reconcile-db requires --database-url or DATABASE_URL")
        db_reconciliation = _reconcile_database(args.database_url, arms, workload)
        if not db_reconciliation["reconciled"]:
            raise SystemExit(f"DB reconciliation failed: {db_reconciliation['discrepancies']}")

    provider_desc = (
        f"OpenAI-compatible endpoint ({meta['llm_base_url']}, model {meta['llm_model']}, billing_mode={args.billing_mode})"
    )
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_url": args.base_url,
        "commit_sha": meta["commit_sha"],
        "policy_version": meta["policy_version"],
        "provider_base_url": meta["llm_base_url"],
        "provider_model": meta["llm_model"],
        "n_per_arm": len(workload),
        "scored_cases_total": sum(arm["n"] for arm in arms),
        "submitted_jobs_total": sum(arm["submitted_jobs_total"] for arm in arms),
        "provider_attempts_total": sum(arm["provider_attempts_total"] for arm in arms),
        "interleaved": args.interleaved,
        "arm_order_rotated": args.interleaved,
        "llm_submission_delay_seconds": LLM_DELAY_SECONDS,
        "billing_mode": args.billing_mode,
        "distinct_adversarial_vectors": arms[0]["distinct_adversarial_vectors"],
        "workload_mix": "6 cold unstructured text (2 clean, 4 distinct adversarial) + 9 structured EDI (5 valid, 4 adversarial) + 3 exact replays",
        "tariff_reference": f"OpenAI GPT-4o-mini list tariff ($0.15/1M input, $0.60/1M output); {provider_desc}",
        "db_reconciliation": db_reconciliation,
        "arms": arms,
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
