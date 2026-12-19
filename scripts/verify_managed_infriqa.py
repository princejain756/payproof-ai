#!/usr/bin/env python3
"""Run a live health canary and bounded 3-arm comparison on Infriqa Managed Hosting.

Stdlib only. Never modifies backend state outside fresh X-Sandbox-Run-Id demo runs.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TERMINAL_STATUSES = {"AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED", "FAILED"}
DEFAULT_BASE_URL = "https://payproof-ai-dev.infriqa.ai"
DEFAULT_MODES = ("reference", "routing_only", "operated")
DEFAULT_CASES = (
    ("short_ship_bank_swap", "fraudulent", "BLOCKED"),
    ("clean_edi_invoice", "structured_fastpath", "AUTHORIZED"),
    ("duplicate_edi_replay", "structured_fastpath", "BLOCKED"),
)


def _http_json(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    sandbox_id: str | None = None,
    timeout: float = 45.0,
) -> tuple[int, Any]:
    headers = {"User-Agent": "Mozilla/5.0"}
    if sandbox_id:
        headers["X-Sandbox-Run-Id"] = sandbox_id
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")[:1000]
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, raw


def _parse_iso_ms(start: str, end: str) -> float:
    t0 = datetime.fromisoformat(start.replace("Z", "+00:00"))
    t1 = datetime.fromisoformat(end.replace("Z", "+00:00"))
    return round((t1 - t0).total_seconds() * 1000.0, 2)


def _extract_case_record(
    case_label: str,
    preset: str,
    mode: str,
    expected_status: str,
    sandbox_id: str,
    bundle: dict[str, Any],
    attempt_number: int,
) -> dict[str, Any]:
    verdict = bundle.get("verdict") or {}
    auth = bundle.get("authorization") or {}
    spans = bundle.get("spans") or []
    otlp_http_201 = sum(1 for s in spans if s.get("otlp_delivery_status") == "http_201")
    extract_ms = 0.0
    for s in spans:
        if s.get("stage_name") == "sku_retrieval_and_extract":
            extract_ms = round(float(s.get("duration_ms") or 0.0), 2)
            break

    elapsed_ms = 0.0
    if bundle.get("created_at") and bundle.get("updated_at"):
        elapsed_ms = _parse_iso_ms(bundle["created_at"], bundle["updated_at"])

    auth_minor = auth.get("authorized_amount_minor")
    if auth_minor is None:
        auth_minor = verdict.get("authorized_amount_minor", 0)

    status = bundle.get("status")
    return {
        "case": case_label,
        "preset": preset,
        "mode": mode,
        "expected_status": expected_status,
        "attempt_number": attempt_number,
        "sandbox_id": sandbox_id,
        "job_id": bundle.get("job_id"),
        "trace_id": bundle.get("trace_id"),
        "commit_sha": bundle.get("commit_sha"),
        "policy_version": bundle.get("policy_version"),
        "status": status,
        "decision_correct": status == expected_status,
        "reason_code": verdict.get("reason_code"),
        "po_id": verdict.get("po_id"),
        "invoice_no": verdict.get("invoice_no"),
        "prompt_tokens": int(bundle.get("prompt_tokens") or 0),
        "completion_tokens": int(bundle.get("completion_tokens") or 0),
        "provider_attempts": int(bundle.get("provider_attempts") or 0),
        "provider_request_id": bundle.get("provider_request_id"),
        "billed_usd": float(bundle.get("billed_usd") or 0.0),
        "estimated_tariff_usd": float(bundle.get("estimated_tariff_usd") or 0.0),
        "elapsed_ms": elapsed_ms,
        "extract_duration_ms": extract_ms,
        "authorized_amount_minor": int(auth_minor or 0),
        "overbilled_amount_minor": int(verdict.get("overbilled_amount_minor") or 0),
        "otlp_http_201_spans": otlp_http_201,
        "total_spans": len(spans),
        "created_at": bundle.get("created_at"),
        "updated_at": bundle.get("updated_at"),
    }


def _poll_until_terminal(
    base_url: str,
    sandbox_id: str,
    job_id: str,
    max_wait_s: float = 60.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + max_wait_s
    last_status = None
    while time.monotonic() < deadline:
        code, payload = _http_json(
            base_url, "GET", f"/api/runs/{job_id}/status", sandbox_id=sandbox_id, timeout=20.0
        )
        if code == 200 and isinstance(payload, dict):
            last_status = payload.get("status")
            if last_status in TERMINAL_STATUSES:
                break
        time.sleep(2.0)

    bcode, bundle = _http_json(
        base_url, "GET", f"/api/runs/{job_id}", sandbox_id=sandbox_id, timeout=30.0
    )
    if bcode != 200 or not isinstance(bundle, dict):
        raise RuntimeError(f"Failed fetching final bundle for {job_id}: HTTP {bcode} {bundle}")
    if bundle.get("status") not in TERMINAL_STATUSES:
        raise RuntimeError(
            f"Job {job_id} did not settle within {max_wait_s}s (status={bundle.get('status')}, last_poll={last_status})"
        )
    return bundle


def _submit_and_wait(
    base_url: str,
    sandbox_id: str,
    preset: str,
    mode: str,
    case_label: str,
    expected_status: str,
    max_poll_s: float = 60.0,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    prior_attempts: list[dict[str, Any]] = []
    http_5xx_streak = 0

    for attempt in (1, 2):
        code, payload = _http_json(
            base_url,
            "POST",
            "/api/runs",
            body={"preset": preset, "mode": mode, "wait_ms": 25000},
            sandbox_id=sandbox_id,
            timeout=50.0,
        )
        if code >= 500 or code == 429:
            http_5xx_streak += 1
            prior_attempts.append({"attempt": attempt, "http_status": code, "body": str(payload)[:300]})
            if http_5xx_streak >= 2 or attempt == 2:
                raise RuntimeError(f"Aborting to protect live app: HTTP {code} on {mode}/{preset}: {payload}")
            time.sleep(10.0)
            continue
        if code != 200 or not isinstance(payload, dict):
            raise RuntimeError(f"Unexpected POST /api/runs HTTP {code} for {mode}/{preset}: {payload}")

        job_id = payload.get("job_id")
        if not job_id:
            raise RuntimeError(f"Missing job_id in POST /api/runs response: {payload}")

        if payload.get("status") in TERMINAL_STATUSES:
            bundle = payload
        else:
            bundle = _poll_until_terminal(base_url, sandbox_id, job_id, max_wait_s=max_poll_s)

        record = _extract_case_record(
            case_label=case_label,
            preset=preset,
            mode=mode,
            expected_status=expected_status,
            sandbox_id=sandbox_id,
            bundle=bundle,
            attempt_number=attempt,
        )
        if record["status"] == "HELD_UPSTREAM_DEGRADED" and attempt == 1:
            prior_attempts.append(record)
            print(
                f"  [retry] {mode}/{case_label} first attempt HELD_UPSTREAM_DEGRADED ({job_id}); waiting 10s...",
                flush=True,
            )
            time.sleep(10.0)
            continue
        return record, prior_attempts

    raise RuntimeError(f"Exhausted attempts for {mode}/{preset}")


def _pct_reduction(baseline: float, candidate: float) -> float | None:
    if baseline <= 0:
        return None
    return round(((baseline - candidate) / baseline) * 100.0, 1)


def run_canary(base_url: str, out_canary: Path) -> dict[str, Any]:
    h_code, ready = _http_json(base_url, "GET", "/health/ready", timeout=20.0)
    c_code, caps = _http_json(base_url, "GET", "/api/capabilities", timeout=25.0)
    if h_code != 200 or not isinstance(ready, dict):
        raise RuntimeError(f"/health/ready failed: HTTP {h_code} {ready}")
    if c_code != 200 or not isinstance(caps, dict):
        raise RuntimeError(f"/api/capabilities failed: HTTP {c_code} {caps}")

    checks = {
        "health_http_200": h_code == 200,
        "db_ok": ready.get("db") == "ok",
        "pg_trgm": ready.get("pg_trgm") is True,
        "llm_configured": ready.get("llm_configured") is True,
        "queue_healthy": ready.get("queue_healthy") is True,
        "capabilities_http_200": c_code == 200,
        "llm_probe_http_200": caps.get("llm_probe") == "http_200",
        "otlp_ingest_http_201": caps.get("otlp_ingest") == "http_201",
    }
    receipt = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url.rstrip("/"),
        "passed": all(checks.values()),
        "checks": checks,
        "health_ready": ready,
        "capabilities": {
            "commit_sha": caps.get("commit_sha"),
            "worker_mode": caps.get("worker_mode"),
            "db_role": caps.get("db_role"),
            "pg_trgm": caps.get("pg_trgm"),
            "llm_provider": caps.get("llm_provider"),
            "llm_model": caps.get("llm_model"),
            "llm_probe": caps.get("llm_probe"),
            "otlp_ingest": caps.get("otlp_ingest"),
            "otlp_endpoint": caps.get("otlp_endpoint"),
            "application_id": caps.get("application_id"),
            "agent_id": caps.get("agent_id"),
            "billing_mode": caps.get("billing_mode"),
        },
    }
    out_canary.parent.mkdir(parents=True, exist_ok=True)
    out_canary.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    if not receipt["passed"]:
        raise RuntimeError(f"Canary assertions failed: {checks}")
    return receipt


def run_ablation(
    base_url: str,
    out_ablation: Path,
    pace_s: float,
    canary: dict[str, Any],
) -> dict[str, Any]:
    ts = int(time.time())
    arms: dict[str, Any] = {}
    retried_first_attempts: list[dict[str, Any]] = []

    for mode in DEFAULT_MODES:
        sandbox_id = f"managed-ablation-{ts}-{mode}"
        print(f"=== Arm: {mode} (sandbox={sandbox_id}) ===", flush=True)
        cases: list[dict[str, Any]] = []
        for idx, (label, preset, expected) in enumerate(DEFAULT_CASES):
            if idx > 0 or arms:
                time.sleep(pace_s)
            rec, prior = _submit_and_wait(
                base_url=base_url,
                sandbox_id=sandbox_id,
                preset=preset,
                mode=mode,
                case_label=label,
                expected_status=expected,
            )
            retried_first_attempts.extend(prior)
            cases.append(rec)
            print(
                f"  {label}: status={rec['status']} reason={rec['reason_code']} "
                f"tok={rec['prompt_tokens']}/{rec['completion_tokens']} "
                f"elapsed={rec['elapsed_ms']}ms extract={rec['extract_duration_ms']}ms "
                f"otlp={rec['otlp_http_201_spans']}/{rec['total_spans']}",
                flush=True,
            )

        prompt_total = sum(c["prompt_tokens"] for c in cases)
        comp_total = sum(c["completion_tokens"] for c in cases)
        elapsed_total = round(sum(c["elapsed_ms"] for c in cases), 2)
        tariff_total = round(sum(c["estimated_tariff_usd"] for c in cases), 6)
        billed_total = round(sum(c["billed_usd"] for c in cases), 6)
        correct = sum(1 for c in cases if c["decision_correct"])
        false_accepts = sum(
            1 for c in cases if c["expected_status"] == "BLOCKED" and c["status"] == "AUTHORIZED"
        )
        false_rejects = sum(
            1 for c in cases if c["expected_status"] == "AUTHORIZED" and c["status"] != "AUTHORIZED"
        )
        zero_llm_cases = sum(1 for c in cases if c["prompt_tokens"] == 0 and c["completion_tokens"] == 0)
        otlp_201_total = sum(c["otlp_http_201_spans"] for c in cases)
        spans_total = sum(c["total_spans"] for c in cases)
        arms[mode] = {
            "sandbox_id": sandbox_id,
            "cases": cases,
            "summary": {
                "total_cases": len(cases),
                "correct_decisions": correct,
                "false_accepts": false_accepts,
                "false_rejects": false_rejects,
                "zero_llm_cases": zero_llm_cases,
                "prompt_tokens_total": prompt_total,
                "completion_tokens_total": comp_total,
                "elapsed_ms_total": elapsed_total,
                "billed_usd_total": billed_total,
                "estimated_tariff_usd_total": tariff_total,
                "otlp_http_201_spans": otlp_201_total,
                "total_spans": spans_total,
                "unstructured_prompt_tokens": cases[0]["prompt_tokens"],
                "unstructured_elapsed_ms": cases[0]["elapsed_ms"],
                "unstructured_extract_ms": cases[0]["extract_duration_ms"],
            },
        }

    ref_s = arms["reference"]["summary"]
    route_s = arms["routing_only"]["summary"]
    op_s = arms["operated"]["summary"]
    comparisons = {
        "operated_vs_reference": {
            "prompt_tokens_reduction_pct": _pct_reduction(
                ref_s["prompt_tokens_total"], op_s["prompt_tokens_total"]
            ),
            "unstructured_prompt_tokens_reduction_pct": _pct_reduction(
                ref_s["unstructured_prompt_tokens"], op_s["unstructured_prompt_tokens"]
            ),
            "elapsed_ms_reduction_pct": _pct_reduction(
                ref_s["elapsed_ms_total"], op_s["elapsed_ms_total"]
            ),
            "estimated_tariff_reduction_pct": _pct_reduction(
                ref_s["estimated_tariff_usd_total"], op_s["estimated_tariff_usd_total"]
            ),
        },
        "operated_vs_routing_only": {
            "prompt_tokens_reduction_pct": _pct_reduction(
                route_s["prompt_tokens_total"], op_s["prompt_tokens_total"]
            ),
            "unstructured_prompt_tokens_reduction_pct": _pct_reduction(
                route_s["unstructured_prompt_tokens"], op_s["unstructured_prompt_tokens"]
            ),
            "elapsed_ms_reduction_pct": _pct_reduction(
                route_s["elapsed_ms_total"], op_s["elapsed_ms_total"]
            ),
            "estimated_tariff_reduction_pct": _pct_reduction(
                route_s["estimated_tariff_usd_total"], op_s["estimated_tariff_usd_total"]
            ),
        },
    }

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url.rstrip("/"),
        "commit_sha": canary["health_ready"].get("commit_sha"),
        "worker_mode": canary["health_ready"].get("worker_mode"),
        "pacing_seconds": pace_s,
        "scope": "live_managed_3_arm_3_case_ablation_same_host",
        "billing_mode": canary["capabilities"].get("billing_mode") or "configured_free_tier_mode",
        "arms": arms,
        "comparisons": comparisons,
        "retried_first_attempts": retried_first_attempts,
    }
    out_ablation.parent.mkdir(parents=True, exist_ok=True)
    out_ablation.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Live canary + 3-arm Managed Infriqa ablation.")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--out-canary", default="benchmarks/reports/managed_canary_receipt.json")
    parser.add_argument("--out-ablation", default="benchmarks/reports/managed_infriqa_ablation.json")
    parser.add_argument("--pace-seconds", type=float, default=5.0)
    args = parser.parse_args()

    canary = run_canary(args.base_url, Path(args.out_canary))
    print(f"CANARY_PASS sha={canary['health_ready'].get('commit_sha')} otlp={canary['capabilities'].get('otlp_ingest')}", flush=True)
    report = run_ablation(args.base_url, Path(args.out_ablation), args.pace_seconds, canary)
    print("COMPARISONS:", json.dumps(report["comparisons"], indent=2), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
