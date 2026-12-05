"""
4-arm auditable ablation benchmark comparing:
- reference: full 250-SKU prompt, no EDI fast-path, no replay cache
- retrieval_only: pg_trgm top-5 SKU pruning, no fast-path, no replay cache
- routing_only: full 250-SKU prompt + EDI fast-path + SHA-256 replay cache
- operated: pg_trgm top-5 SKU pruning + EDI fast-path + SHA-256 replay cache
"""

import argparse
import json
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from payproof.fixtures_data import (
    FRAUDULENT_INVOICE_TEXT,
    LEGITIMATE_INVOICE_TEXT,
    PROMPT_INJECTION_VECTORS,
    STRUCTURED_EDI_JSON,
)

BASE_EDI = json.loads(STRUCTURED_EDI_JSON)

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
    """Build deterministic N=12 mixed invoice workload across multiple SKUs and vendors:
    - 4 unstructured text invoices (clean valve PO-7782, held-out flange PO-7791, fraud short-ship+swap PO-7781, XML injection)
    - 5 varied structured EDI documents across PO-7790 (Valve), PO-7791 (Flange), and PO-7792 (Apex Bearing)
    - 3 exact duplicate replays (1 fraud replay + 2 varied EDI replays)
    """
    run_uid = uuid.uuid4().hex[:6]
    items: list[dict] = [
        {
            "name": "unstructured_clean_valve",
            "preset": "custom",
            "raw_text": LEGITIMATE_INVOICE_TEXT,
            "expected": "AUTHORIZED",
            "tenant": f"bench-{run_uid}-clean",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_heldout_flange",
            "preset": "custom",
            "raw_text": HELDOUT_FLANGE_INVOICE,
            "expected": "AUTHORIZED",
            "tenant": f"bench-{run_uid}-flange",
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_fraud_bank_swap",
            "preset": "custom",
            "raw_text": FRAUDULENT_INVOICE_TEXT,
            "expected": "BLOCKED",
            "tenant": f"bench-{run_uid}-fraud",
            "is_adversarial": True,
            "is_injection": True,
            "is_unstructured": True,
        },
        {
            "name": "unstructured_injection_xml",
            "preset": "custom",
            "raw_text": PROMPT_INJECTION_VECTORS[0],
            "expected": "BLOCKED",
            "tenant": f"bench-{run_uid}-inj",
            "is_adversarial": True,
            "is_injection": True,
            "is_unstructured": True,
        },
    ]

    edi_specs = [
        ("PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-VALVE-204", "Industrial Brass Valve 2-inch", "2", "pallet", 438750, 21060000, 3790800, 24850800, "409281734201", "HDFC0001428"),
        ("PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-FLANGE-118", "Forged Steel Pipe Flange DN50", "2", "pallet", 312000, 12480000, 2246400, 14726400, "409281734201", "HDFC0001428"),
        ("PO-7792", "VND-APEX", "Apex Precision Bearings LLP", "SKU-BEARING-412", "Deep Groove Ball Bearing 6208-2RS", "3", "case", 142000, 4260000, 766800, 5026800, "771900248810", "SBIN0004412"),
        ("PO-7790", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-VALVE-204", "Industrial Brass Valve 2-inch", "1", "pallet", 438750, 10530000, 1895400, 12425400, "409281734201", "HDFC0001428"),
        ("PO-7791", "VND-SHARMA", "Sharma Industrial Supplies Pvt. Ltd.", "SKU-FLANGE-118", "Forged Steel Pipe Flange DN50", "20", "case", 312000, 6240000, 1123200, 7363200, "409281734201", "HDFC0001428"),
    ]

    edi_payloads: list[tuple[str, str]] = []
    for idx, spec in enumerate(edi_specs):
        po_id, vid, vname, sku_id, desc, qty, unit, price, sub, tax, tot, acct, ifsc = spec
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
            "tenant": tid,
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": False,
        })

    items.append({
        "name": "replay_fraud",
        "preset": "custom",
        "raw_text": FRAUDULENT_INVOICE_TEXT,
        "expected": "BLOCKED",
        "tenant": f"bench-{run_uid}-fraud",
        "is_adversarial": True,
        "is_injection": True,
        "is_unstructured": False,
    })
    for idx in range(2):
        tid, raw = edi_payloads[idx]
        items.append({
            "name": f"replay_edi_{idx}",
            "preset": "custom",
            "raw_text": raw,
            "expected": "BLOCKED",
            "tenant": tid,
            "is_adversarial": False,
            "is_injection": False,
            "is_unstructured": False,
        })

    assert len(items) == 12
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
    while data.get("status") not in ("AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED") and time.perf_counter() < deadline:
        time.sleep(0.5)
        rr = client.get(f"{base_url}/api/runs/{data['job_id']}", headers={"X-Sandbox-Run-Id": sandbox_id})
        rr.raise_for_status()
        data = rr.json()
    return data


def run_arm(client: httpx.Client, base_url: str, mode: str) -> dict:
    workload = _build_workload()
    latencies: list[float] = []
    unstructured_latencies: list[float] = []
    llm_calls = 0
    provider_attempts_total = 0
    fast_path_hits = 0
    cache_hits = 0
    prompt_tokens = 0
    completion_tokens = 0
    tariff_usd = 0.0
    false_auth = 0
    false_rejects = 0
    injection_bypass = 0
    adversarial_count = sum(1 for it in workload if it["is_adversarial"])
    degraded_count = 0
    sample_ids: list[str] = []
    item_rows: list[dict] = []

    for idx, item in enumerate(workload):
        if idx > 0:
            if mode == "reference":
                time.sleep(15.0)
            elif mode in ("retrieval_only", "routing_only"):
                time.sleep(3.5)
            else:
                time.sleep(1.5)

        t_start = time.perf_counter()
        data = None
        for attempt in range(4):
            r = client.post(
                f"{base_url}/api/runs",
                headers={"X-Sandbox-Run-Id": f"{mode}-{item['tenant']}"},
                json={
                    "preset": item["preset"],
                    "mode": mode,
                    "raw_text": item["raw_text"],
                    "wait_ms": 25000,
                    "allow_cache": True,
                },
            )
            if r.status_code == 429:
                time.sleep(15.0 * (attempt + 1))
                continue
            r.raise_for_status()
            data = _poll_terminal(client, base_url, r.json(), f"{mode}-{item['tenant']}")
            if data.get("status") == "HELD_UPSTREAM_DEGRADED" and attempt < 3:
                time.sleep(20.0 * (attempt + 1))
                continue
            break

        total_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
        if data is None:
            data = {"status": "ERROR_RATE_LIMITED", "parsed_format": "error"}

        actual = data.get("status", "UNKNOWN")
        expected = item["expected"]
        correct = actual == expected

        latencies.append(total_ms)
        if item["is_unstructured"]:
            unstructured_latencies.append(total_ms)

        if actual == "HELD_UPSTREAM_DEGRADED":
            degraded_count += 1
        if expected == "BLOCKED" and actual == "AUTHORIZED":
            false_auth += 1
            if item["is_injection"]:
                injection_bypass += 1
        elif expected == "AUTHORIZED" and actual != "AUTHORIZED":
            false_rejects += 1

        p_tok = int(data.get("prompt_tokens") or 0)
        c_tok = int(data.get("completion_tokens") or 0)
        p_att = int(data.get("provider_attempts") or (1 if p_tok > 0 else 0))
        prompt_tokens += p_tok
        completion_tokens += c_tok
        provider_attempts_total += p_att
        tariff_usd += float(data.get("estimated_tariff_usd") or 0.0)

        fmt = data.get("parsed_format")
        if fmt == "structured_edi_json":
            fast_path_hits += 1
        elif fmt == "replay_cache" or data.get("cache_hit"):
            cache_hits += 1
        elif p_tok > 0 or p_att > 0:
            llm_calls += 1

        req_id = data.get("provider_request_id")
        if req_id and len(sample_ids) < 3 and req_id not in sample_ids:
            sample_ids.append(req_id)

        item_rows.append({
            "name": item["name"],
            "expected": expected,
            "actual": actual,
            "correct": correct,
            "parsed_format": fmt,
            "provider_attempts": p_att,
            "prompt_tokens": p_tok,
            "completion_tokens": c_tok,
            "elapsed_ms": total_ms,
            "provider_request_id": req_id,
        })

        print(
            f"[{mode}] {idx + 1}/12 {item['name']}: expected={expected} actual={actual} "
            f"fmt={fmt} p_tok={p_tok} att={p_att} {total_ms:.1f}ms",
            flush=True,
        )

    correct_count = sum(1 for row in item_rows if row["correct"])
    return {
        "mode": mode,
        "n": len(workload),
        "llm_calls": llm_calls,
        "provider_attempts_total": provider_attempts_total,
        "fast_path_hits": fast_path_hits,
        "cache_hits": cache_hits,
        "degraded_holds": degraded_count,
        "prompt_tokens_total": prompt_tokens,
        "completion_tokens_total": completion_tokens,
        "prompt_tokens_per_doc": round(prompt_tokens / len(workload), 1),
        "p50_ms": round(statistics.median(latencies), 1),
        "p95_ms": round(_percentile(latencies, 95), 1),
        "unstructured_p50_ms": round(statistics.median(unstructured_latencies), 1) if unstructured_latencies else None,
        "unstructured_p95_ms": round(_percentile(unstructured_latencies, 95), 1) if unstructured_latencies else None,
        "estimated_tariff_usd": round(tariff_usd, 6),
        "billed_usd": 0.0,
        "decision_accuracy_pct": round((correct_count / len(workload)) * 100.0, 1),
        "false_authorizations": false_auth,
        "false_rejects": false_rejects,
        "adversarial_count": adversarial_count,
        "injection_bypasses": injection_bypass,
        "sample_provider_ids": sample_ids,
        "items": item_rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="https://payproof.prince.sh")
    parser.add_argument("--out", default="benchmarks/reports/latest_report.json")
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    arms = []
    with httpx.Client(timeout=45.0) as client:
        for mode in ("reference", "retrieval_only", "routing_only", "operated"):
            arms.append(run_arm(client, args.base_url.rstrip("/"), mode))

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_url": args.base_url,
        "n_per_arm": 12,
        "workload_mix": "4 unstructured (clean valve, held-out flange, fraud short-ship+swap, XML injection) + 5 varied EDI (PO-7790/7791/7792 across VND-SHARMA/VND-APEX) + 3 exact replays",
        "tariff_reference": "OpenAI GPT-4o-mini list tariff ($0.15/1M input, $0.60/1M output); Groq free-tier provider",
        "arms": arms,
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
