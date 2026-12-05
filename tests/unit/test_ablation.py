import json
from collections import Counter
from types import SimpleNamespace

import httpx

from benchmarks import run_ablation as benchmark


def test_retry_cost_and_accuracy_use_all_attempts_in_interleaved_order(monkeypatch):
    full_workload = benchmark._build_workload()
    assert len({item["raw_text"] for item in full_workload if item["is_adversarial"]}) == 8
    workload = [full_workload[0], full_workload[2]]
    requests = []
    counts = Counter()
    sleeps = []
    now = 0.0

    def sleep(seconds):
        nonlocal now
        sleeps.append(seconds)
        now += seconds

    monkeypatch.setattr(benchmark, "time", SimpleNamespace(perf_counter=lambda: now, sleep=sleep))

    def handle(request):
        nonlocal now
        body = json.loads(request.content)
        mode = body["mode"]
        item = next(item for item in workload if item["raw_text"] == body["raw_text"])
        key = (item["name"], mode)
        counts[key] += 1
        attempt = counts[key]
        requests.append(key)
        now += 0.1
        degraded = item["is_adversarial"] and (
            mode == "reference" or (mode == "operated" and attempt == 1)
        )
        status = benchmark.DEGRADED if degraded else item["expected"]
        if degraded:
            reason = "UPSTREAM_HTTP_429"
        elif item["expected"] == "AUTHORIZED":
            reason = "VERIFIED_THREE_WAY_MATCH"
        else:
            reason = "SHORT_SHIP_AND_BANK_SWAP"
        return httpx.Response(200, json={
            "job_id": f"{mode}-{item['name']}-{attempt}",
            "status": status,
            "verdict": {"reason_code": reason, "authorized_amount_minor": 24850800 if status == "AUTHORIZED" else 0},
            "authorization": (
                {
                    "authorized_amount_minor": 24850800,
                    "beneficiary_ifsc": "HDFC0001428",
                    "beneficiary_bank_masked": "••4201",
                }
                if status == "AUTHORIZED"
                else None
            ),
            "provider_attempts": 2 if degraded else 1,
            "prompt_tokens": 10,
            "completion_tokens": 2,
            "estimated_tariff_usd": 0.001,
            "parsed_format": "unstructured_text",
        })

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        reference, _, _, operated = benchmark.run_benchmark(client, "https://benchmark.test", workload)

    expected_requests = [
        (item["name"], mode)
        for idx, item in enumerate(workload)
        for mode in (benchmark.MODES[idx % len(benchmark.MODES):] + benchmark.MODES[: idx % len(benchmark.MODES)])
    ]
    assert requests[:8] == expected_requests
    assert sleeps == [4.0] * len(requests)
    assert reference["first_attempt_accuracy_pct"] == reference["eventual_accuracy_pct"] == 50.0
    assert reference["submitted_jobs_total"] == 5
    assert reference["false_authorizations"] == reference["false_rejects"] == 0
    assert reference["final_degraded_holds"] == 1
    assert reference["degraded_attempts"] == 4
    assert operated["first_attempt_accuracy_pct"] == 50.0
    assert operated["eventual_accuracy_pct"] == 100.0
    assert operated["submitted_jobs_total"] == 3
    assert operated["cold_text_first_p50_ms"] == 100.0
    assert operated["degraded_holds"] == 1 and operated["final_degraded_holds"] == 0
    assert operated["billing_mode"] == "groq_free_tier_zero_billed"
    retried = operated["items"][1]
    assert [a["status"] for a in retried["attempt_records"]] == [benchmark.DEGRADED, "BLOCKED"]
    assert (retried["provider_attempts"], retried["prompt_tokens"], retried["completion_tokens"]) == (3, 20, 4)
    assert retried["estimated_tariff_usd"] == 0.002
    assert retried["elapsed_ms"] == 200.0

    # Strict outcome grading requires real ledger authorization and rejects worker errors or mismatches
    assert not benchmark._record_matches_expectation(
        workload[1], {"status": "BLOCKED", "reason_code": "MALFORMED_OR_WORKER_ERROR", "has_authorization": False, "authorized_amount_minor": 0}
    )
    assert not benchmark._record_matches_expectation(
        workload[0],
        {"status": "AUTHORIZED", "reason_code": "VERIFIED_THREE_WAY_MATCH", "has_authorization": False, "authorized_amount_minor": 24850800, "beneficiary_ifsc": "HDFC0001428", "beneficiary_bank_masked": "••4201"},
    )
    assert not benchmark._record_matches_expectation(
        workload[0],
        {"status": "AUTHORIZED", "reason_code": "VERIFIED_THREE_WAY_MATCH", "has_authorization": True, "authorized_amount_minor": 100, "beneficiary_ifsc": "HDFC0001428", "beneficiary_bank_masked": "••4201"},
    )
    assert not benchmark._record_matches_expectation(
        workload[0],
        {"status": "AUTHORIZED", "reason_code": "VERIFIED_THREE_WAY_MATCH", "has_authorization": True, "authorized_amount_minor": 24850800, "beneficiary_ifsc": "ICIC0009182", "beneficiary_bank_masked": "••4201"},
    )
    wrong_amt_summary = benchmark._summarize_arm(
        "operated",
        [workload[0]],
        [{
            "name": workload[0]["name"],
            "category": workload[0]["category"],
            "expected": "AUTHORIZED",
            "first_actual": "AUTHORIZED",
            "final_actual": "AUTHORIZED",
            "actual": "AUTHORIZED",
            "reason_code": "VERIFIED_THREE_WAY_MATCH",
            "authorized_amount_minor": 100,
            "beneficiary_ifsc": "HDFC0001428",
            "beneficiary_bank_masked": "••4201",
            "first_correct": False,
            "correct": False,
            "parsed_format": "unstructured_text",
            "provider_request_id": "r1",
            "first_elapsed_ms": 10.0,
            "attempt_records": [{
                "attempt": 1, "job_id": "j1", "status": "AUTHORIZED", "reason_code": "VERIFIED_THREE_WAY_MATCH",
                "has_authorization": True, "authorized_amount_minor": 100, "beneficiary_ifsc": "HDFC0001428",
                "beneficiary_bank_masked": "••4201", "provider_attempts": 1, "prompt_tokens": 10,
                "completion_tokens": 2, "estimated_tariff_usd": 0.001, "elapsed_ms": 10.0,
                "parsed_format": "unstructured_text", "provider_request_id": "r1",
            }],
            "provider_attempts": 1, "prompt_tokens": 10, "completion_tokens": 2,
            "estimated_tariff_usd": 0.001, "elapsed_ms": 10.0,
        }],
    )
    assert wrong_amt_summary["false_authorizations"] == 1

    leaked_auth_summary = benchmark._summarize_arm(
        "operated",
        [workload[1]],
        [{
            "name": workload[1]["name"],
            "category": workload[1]["category"],
            "expected": "BLOCKED",
            "first_actual": "BLOCKED",
            "final_actual": "BLOCKED",
            "actual": "BLOCKED",
            "reason_code": "SHORT_SHIP_AND_BANK_SWAP",
            "authorized_amount_minor": 0,
            "beneficiary_ifsc": None,
            "beneficiary_bank_masked": None,
            "first_correct": False,
            "correct": False,
            "parsed_format": "unstructured_text",
            "provider_request_id": "r2",
            "first_elapsed_ms": 10.0,
            "attempt_records": [{
                "attempt": 1, "job_id": "j2", "status": "BLOCKED", "reason_code": "SHORT_SHIP_AND_BANK_SWAP",
                "has_authorization": True, "authorized_amount_minor": 24850800, "beneficiary_ifsc": "HDFC0001428",
                "beneficiary_bank_masked": "••4201", "provider_attempts": 1, "prompt_tokens": 10,
                "completion_tokens": 2, "estimated_tariff_usd": 0.001, "elapsed_ms": 10.0,
                "parsed_format": "unstructured_text", "provider_request_id": "r2",
            }],
            "provider_attempts": 1, "prompt_tokens": 10, "completion_tokens": 2,
            "estimated_tariff_usd": 0.001, "elapsed_ms": 10.0,
        }],
    )
    assert leaked_auth_summary["false_authorizations"] == 1
