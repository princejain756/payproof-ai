import json
from collections import Counter
from types import SimpleNamespace

import httpx

from benchmarks import run_ablation as benchmark


def test_retry_cost_and_accuracy_use_all_attempts_in_interleaved_order(monkeypatch):
    full_workload = benchmark._build_workload()
    assert len({item["raw_text"] for item in full_workload if item["is_adversarial"]}) == 3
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
        return httpx.Response(200, json={
            "job_id": f"{mode}-{item['name']}-{attempt}",
            "status": benchmark.DEGRADED if degraded else item["expected"],
            "verdict": {"reason_code": "UPSTREAM_HTTP_429" if degraded else "TEST_VERDICT"},
            "provider_attempts": 2 if degraded else 1,
            "prompt_tokens": 10,
            "completion_tokens": 2,
            "estimated_tariff_usd": 0.001,
            "parsed_format": "unstructured_text",
        })

    with httpx.Client(transport=httpx.MockTransport(handle)) as client:
        reference, _, _, operated = benchmark.run_benchmark(client, "https://benchmark.test", workload)

    assert requests[:8] == [(item["name"], mode) for item in workload for mode in benchmark.MODES]
    assert sleeps == [4.0] * len(requests)
    assert reference["first_attempt_accuracy_pct"] == reference["eventual_accuracy_pct"] == 50.0
    assert reference["false_authorizations"] == reference["false_rejects"] == 0
    assert reference["final_degraded_holds"] == 1
    assert reference["degraded_attempts"] == 4
    assert operated["first_attempt_accuracy_pct"] == 50.0
    assert operated["eventual_accuracy_pct"] == 100.0
    assert operated["degraded_holds"] == 1 and operated["final_degraded_holds"] == 0
    assert operated["billing_mode"] == "groq_free_tier_zero_billed"
    retried = operated["items"][1]
    assert [a["status"] for a in retried["attempt_records"]] == [benchmark.DEGRADED, "BLOCKED"]
    assert (retried["provider_attempts"], retried["prompt_tokens"], retried["completion_tokens"]) == (3, 20, 4)
    assert retried["estimated_tariff_usd"] == 0.002
    assert retried["elapsed_ms"] == 200.0
