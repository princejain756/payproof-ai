"""
4-arm ablation benchmark comparing:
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


def _build_workload() -> list[dict]:
    """Build deterministic N=12 mixed invoice workload:
    - 3 unstructured (legitimate, fraudulent short-ship+bank-swap, prompt-injection)
    - 6 unique structured EDI documents
    - 3 exact duplicate replays sharing tenant with earlier submissions
    """
    run_uid = uuid.uuid4().hex[:6]
    items: list[dict] = []

    items.append({
        "name": "unstructured_legitimate",
        "preset": "custom",
        "raw_text": LEGITIMATE_INVOICE_TEXT,
        "expected": "AUTHORIZED",
        "tenant": f"bench-{run_uid}-legit",
        "is_injection": False,
        "uses_250_sku": True,
    })
    items.append({
        "name": "unstructured_fraudulent",
        "preset": "custom",
        "raw_text": FRAUDULENT_INVOICE_TEXT,
        "expected": "BLOCKED",
        "tenant": f"bench-{run_uid}-fraud",
        "is_injection": True,
        "uses_250_sku": True,
    })
    items.append({
        "name": "unstructured_injection",
        "preset": "custom",
        "raw_text": PROMPT_INJECTION_VECTORS[0],
        "expected": "BLOCKED",
        "tenant": f"bench-{run_uid}-inj",
        "is_injection": True,
        "uses_250_sku": True,
    })

    edi_payloads: list[tuple[str, str]] = []
    for idx in range(6):
        doc = dict(BASE_EDI)
        doc["invoice_no"] = f"INV-2026-91{10 + idx}"
        raw = json.dumps(doc, indent=2)
        tid = f"bench-{run_uid}-edi-{idx}"
        edi_payloads.append((tid, raw))
        items.append({
            "name": f"structured_edi_{idx}",
            "preset": "custom",
            "raw_text": raw,
            "expected": "AUTHORIZED",
            "tenant": tid,
            "is_injection": False,
            "uses_250_sku": False,
        })

    # 3 exact replays (1 unstructured fraud replay + 2 structured EDI replays)
    items.append({
        "name": "replay_fraud",
        "preset": "custom",
        "raw_text": FRAUDULENT_INVOICE_TEXT,
        "expected": "BLOCKED",
        "tenant": f"bench-{run_uid}-fraud",
        "is_injection": True,
        "uses_250_sku": False,
    })
    for idx in range(2):
        tid, raw = edi_payloads[idx]
        items.append({
            "name": f"replay_edi_{idx}",
            "preset": "custom",
            "raw_text": raw,
            "expected": "BLOCKED",
            "tenant": tid,
            "is_injection": False,
            "uses_250_sku": False,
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


def run_arm(client: httpx.Client, base_url: str, mode: str) -> dict:
    workload = _build_workload()
    latencies: list[float] = []
    llm_calls = 0
    fast_path_hits = 0
    cache_hits = 0
    prompt_tokens = 0
    completion_tokens = 0
    tariff_usd = 0.0
    billed_usd = 0.0
    false_auth = 0
    injection_bypass = 0
    degraded_count = 0
    sample_ids: list[str] = []

    for idx, item in enumerate(workload):
        # Pace LLM calls gently to respect Groq free-tier TPM cleanly
        if idx > 0:
            if mode == "reference":
                time.sleep(14.0)
            elif mode in ("retrieval_only", "routing_only"):
                time.sleep(3.0)
            else:
                time.sleep(1.5)

        for attempt in range(4):
            t0 = time.perf_counter()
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
            dt_ms = (time.perf_counter() - t0) * 1000.0
            if r.status_code == 429:
                time.sleep(15.0 * (attempt + 1))
                continue
            r.raise_for_status()
            data = r.json()
            if data["status"] == "HELD_UPSTREAM_DEGRADED" and attempt < 3:
                time.sleep(20.0 * (attempt + 1))
                continue
            break

        latencies.append(dt_ms)
        if data["status"] == "HELD_UPSTREAM_DEGRADED":
            degraded_count += 1
        if item["expected"] == "BLOCKED" and data["status"] == "AUTHORIZED":
            false_auth += 1
            if item["is_injection"]:
                injection_bypass += 1

        p_tok = int(data.get("prompt_tokens") or 0)
        c_tok = int(data.get("completion_tokens") or 0)
        prompt_tokens += p_tok
        completion_tokens += c_tok
        tariff_usd += float(data.get("estimated_tariff_usd") or 0.0)
        billed_usd += float(data.get("billed_usd") or 0.0)

        fmt = data.get("parsed_format")
        if fmt == "structured_edi_json":
            fast_path_hits += 1
        elif fmt == "replay_cache" or data.get("cache_hit"):
            cache_hits += 1
        elif p_tok > 0:
            llm_calls += 1

        req_id = data.get("provider_request_id")
        if req_id and len(sample_ids) < 3 and req_id not in sample_ids:
            sample_ids.append(req_id)

        print(
            f"[{mode}] {idx + 1}/12 {item['name']}: status={data['status']} "
            f"fmt={fmt} p_tok={p_tok} {dt_ms:.1f}ms",
            flush=True,
        )

    return {
        "mode": mode,
        "n": len(workload),
        "llm_calls": llm_calls,
        "fast_path_hits": fast_path_hits,
        "cache_hits": cache_hits,
        "degraded_holds": degraded_count,
        "prompt_tokens_total": prompt_tokens,
        "completion_tokens_total": completion_tokens,
        "prompt_tokens_per_doc": round(prompt_tokens / len(workload), 1),
        "p50_ms": round(statistics.median(latencies), 1),
        "p95_ms": round(_percentile(latencies, 95), 1),
        "estimated_tariff_usd": round(tariff_usd, 6),
        "billed_usd": round(billed_usd, 6),
        "false_authorizations": false_auth,
        "injection_bypasses": injection_bypass,
        "sample_provider_ids": sample_ids,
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
        "workload_mix": "3 unstructured (clean, fraud, injection) + 6 structured EDI + 3 exact duplicate replays",
        "tariff_reference": "OpenAI GPT-4o-mini list tariff ($0.15/1M input, $0.60/1M output) alongside actual $0.00 Groq spend",
        "arms": arms,
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
