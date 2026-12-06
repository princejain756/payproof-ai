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
    assert operated["billing_mode"] == "configured_free_tier_mode"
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


def test_reconcile_database_checks_registry_hash_tenant_and_cardinality(monkeypatch):
    import hashlib
    import sys

    reg_hash = hashlib.sha256(b"VND-SHARMA:409281734201:HDFC0001428").hexdigest()
    state = {"reg_hash": reg_hash, "auth_tenant": "t-ok", "tenant_auth_total": 1}

    class FakeCursor:
        def __init__(self):
            self.sql = ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query, params=None):
            self.sql = query

        def fetchall(self):
            if "FROM verification_jobs" in self.sql:
                return [{"job_id": "j-1", "tenant_id": "t-ok", "status": "AUTHORIZED", "payload_sha256": "a" * 64}]
            if "FROM payment_authorizations" in self.sql:
                return [{
                    "auth_id": "a-1",
                    "job_id": "j-1",
                    "tenant_id": state["auth_tenant"],
                    "vendor_id": "VND-SHARMA",
                    "normalized_invoice_no": "INV20269120",
                    "po_id": "PO-7790",
                    "authorized_amount_minor": 24850800,
                    "currency": "INR",
                    "beneficiary_bank_masked": "••4201",
                    "beneficiary_ifsc": "HDFC0001428",
                    "beneficiary_source": "TRUSTED_REGISTRY",
                    "beneficiary_registry_hash": state["reg_hash"],
                }]
            if "FROM po_lines" in self.sql:
                return [{"tenant_id": "t-ok", "po_id": "PO-7790", "sku_id": "SKU-VALVE-204", "paid_base_units": "48"}]
            return []

        def fetchone(self):
            if "COUNT(*)" in self.sql and "FROM payment_authorizations" in self.sql:
                return {"cnt": state["tenant_auth_total"]}
            return None

    class FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return FakeCursor()

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *a, **kw: FakeConn()))
    arms = [{
        "mode": "operated",
        "items": [{
            "name": "structured_edi_po-7790_0",
            "expected": "AUTHORIZED",
            "payload_sha256": "a" * 64,
            "expected_amount_minor": 24850800,
            "expected_normalized_invoice_no": "INV20269120",
            "expected_po_id": "PO-7790",
            "expected_vendor_id": "VND-SHARMA",
            "expected_sku_id": "SKU-VALVE-204",
            "expected_debit_base_units": "48",
            "expected_currency": "INR",
            "expected_bank_account": "409281734201",
            "expected_ifsc": "HDFC0001428",
            "expected_bank_last4": "4201",
            "attempt_records": [{
                "job_id": "j-1",
                "tenant_id": "t-ok",
                "status": "AUTHORIZED",
                "authorized_amount_minor": 24850800,
            }],
        }],
    }]

    ok_res = benchmark._reconcile_database("postgresql://fake", arms)
    assert ok_res["reconciled"] is True and ok_res["discrepancies"] == []

    state["reg_hash"] = "0" * 64
    bad_hash = benchmark._reconcile_database("postgresql://fake", arms)
    assert bad_hash["reconciled"] is False

    state["reg_hash"] = reg_hash
    state["auth_tenant"] = "t-wrong"
    bad_tenant = benchmark._reconcile_database("postgresql://fake", arms)
    assert bad_tenant["reconciled"] is False

    state["auth_tenant"] = "t-ok"
    state["tenant_auth_total"] = 2
    stray_auth = benchmark._reconcile_database("postgresql://fake", arms)
    assert stray_auth["reconciled"] is False

    # P2-08: Multiple auth rows returned for the same job_id must fail instead of collapsing in a dict
    state["tenant_auth_total"] = 2

    class MultiAuthCursor(FakeCursor):
        def fetchall(self):
            rows = super().fetchall()
            if "FROM payment_authorizations" in self.sql and len(rows) == 1:
                dup = dict(rows[0], auth_id="a-2")
                return [rows[0], dup]
            return rows

    class MultiAuthConn(FakeConn):
        def cursor(self):
            return MultiAuthCursor()

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *a, **kw: MultiAuthConn()))
    multi_auth = benchmark._reconcile_database("postgresql://fake", arms)
    assert multi_auth["reconciled"] is False
    assert any("expected 1 DB auth for job j-1, found 2" in d for d in multi_auth["discrepancies"])


def test_reconcile_database_handles_legit_replay_after_false_reject_and_blocks_double_pay_or_adversarial(monkeypatch):
    import hashlib
    import sys

    reg_hash = hashlib.sha256(b"VND-SHARMA:409281734201:HDFC0001428").hexdigest()
    scenario = {"mode": "legit_fallback"}

    class ReplayCursor:
        def __init__(self):
            self.sql = ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query, params=None):
            self.sql = query

        def fetchall(self):
            if "FROM verification_jobs" in self.sql:
                if scenario["mode"] == "legit_fallback":
                    return [
                        {"job_id": "j-orig", "tenant_id": "t-edi", "status": "BLOCKED", "payload_sha256": "b" * 64},
                        {"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "payload_sha256": scenario.get("replay_sha", "b" * 64)},
                    ]
                if scenario["mode"] == "double_pay":
                    return [
                        {"job_id": "j-orig", "tenant_id": "t-edi", "status": "AUTHORIZED", "payload_sha256": "b" * 64},
                        {"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "payload_sha256": "b" * 64},
                    ]
                return [
                    {"job_id": "j-adv-orig", "tenant_id": "t-adv", "status": "BLOCKED", "payload_sha256": "c" * 64},
                    {"job_id": "j-adv-replay", "tenant_id": "t-adv", "status": "AUTHORIZED", "payload_sha256": "c" * 64},
                ]
            if "FROM payment_authorizations" in self.sql:
                if scenario["mode"] == "legit_fallback":
                    return [{
                        "auth_id": "a-replay",
                        "job_id": "j-replay",
                        "tenant_id": "t-edi",
                        "vendor_id": "VND-SHARMA",
                        "normalized_invoice_no": scenario.get("inv_norm", "INV20269120"),
                        "po_id": "PO-7790",
                        "authorized_amount_minor": scenario.get("auth_minor", 24850800),
                        "currency": "INR",
                        "beneficiary_bank_masked": "••4201",
                        "beneficiary_ifsc": "HDFC0001428",
                        "beneficiary_source": "TRUSTED_REGISTRY",
                        "beneficiary_registry_hash": reg_hash,
                    }]
                if scenario["mode"] == "double_pay":
                    return [
                        {
                            "auth_id": "a-1",
                            "job_id": "j-orig",
                            "tenant_id": "t-edi",
                            "vendor_id": "VND-SHARMA",
                            "po_id": "PO-7790",
                            "authorized_amount_minor": 24850800,
                            "currency": "INR",
                            "beneficiary_bank_masked": "••4201",
                            "beneficiary_ifsc": "HDFC0001428",
                            "beneficiary_source": "TRUSTED_REGISTRY",
                            "beneficiary_registry_hash": reg_hash,
                        },
                        {
                            "auth_id": "a-2",
                            "job_id": "j-replay",
                            "tenant_id": "t-edi",
                            "vendor_id": "VND-SHARMA",
                            "po_id": "PO-7790",
                            "authorized_amount_minor": 24850800,
                            "currency": "INR",
                            "beneficiary_bank_masked": "••4201",
                            "beneficiary_ifsc": "HDFC0001428",
                            "beneficiary_source": "TRUSTED_REGISTRY",
                            "beneficiary_registry_hash": reg_hash,
                        },
                    ]
                return [{
                    "auth_id": "a-adv",
                    "job_id": "j-adv-replay",
                    "tenant_id": "t-adv",
                    "vendor_id": "VND-SHARMA",
                    "po_id": "PO-7781",
                    "authorized_amount_minor": 24850800,
                    "currency": "INR",
                    "beneficiary_bank_masked": "••4201",
                    "beneficiary_ifsc": "HDFC0001428",
                    "beneficiary_source": "TRUSTED_REGISTRY",
                    "beneficiary_registry_hash": reg_hash,
                }]
            if "FROM po_lines" in self.sql:
                if scenario["mode"] == "adversarial_replay":
                    return [{"tenant_id": "t-adv", "po_id": "PO-7781", "sku_id": "SKU-VALVE-204", "paid_base_units": "48"}]
                return [{"tenant_id": "t-edi", "po_id": "PO-7790", "sku_id": "SKU-VALVE-204", "paid_base_units": "48"}]
            return []

        def fetchone(self):
            if "COUNT(*)" in self.sql and "FROM payment_authorizations" in self.sql:
                return {"cnt": 2 if scenario["mode"] == "double_pay" else 1}
            return None

    class ReplayConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return ReplayCursor()

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *a, **kw: ReplayConn()))

    legit_fallback_arms = [{
        "mode": "retrieval_only",
        "items": [
            {
                "name": "structured_edi_po-7790_0",
                "expected": "AUTHORIZED",
                "is_adversarial": False,
                "payload_sha256": "b" * 64,
                "expected_amount_minor": 24850800,
                "expected_normalized_invoice_no": "INV20269120",
                "expected_po_id": "PO-7790",
                "expected_vendor_id": "VND-SHARMA",
                "expected_sku_id": "SKU-VALVE-204",
                "expected_debit_base_units": "48",
                "expected_currency": "INR",
                "expected_bank_account": "409281734201",
                "expected_ifsc": "HDFC0001428",
                "expected_bank_last4": "4201",
                "attempt_records": [{"job_id": "j-orig", "tenant_id": "t-edi", "status": "BLOCKED", "authorized_amount_minor": 0}],
            },
            {
                "name": "replay_edi_0",
                "expected": "BLOCKED",
                "category": "replay",
                "is_adversarial": False,
                "payload_sha256": "b" * 64,
                "attempt_records": [{"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "authorized_amount_minor": 24850800}],
            },
        ],
    }]
    ok_res = benchmark._reconcile_database("postgresql://fake", legit_fallback_arms)
    assert ok_res["reconciled"] is True
    assert ok_res["discrepancies"] == []
    assert ok_res["verified_auth_count"] == 1
    assert ok_res["by_arm"]["retrieval_only"]["expected_paid_base_units"] == 48.0
    assert ok_res["by_arm"]["retrieval_only"]["paid_base_units"] == 48.0

    # R17-P2-01: Wrong amount where API and DB agree (100 != 24850800) must fail on BOTH replay fallback and ordinary auth
    scenario["auth_minor"] = 100
    wrong_amt_replay = [{
        "mode": "retrieval_only",
        "items": [
            legit_fallback_arms[0]["items"][0],
            {
                **legit_fallback_arms[0]["items"][1],
                "attempt_records": [{"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "authorized_amount_minor": 100}],
            },
        ],
    }]
    bad_amt_res = benchmark._reconcile_database("postgresql://fake", wrong_amt_replay)
    assert bad_amt_res["reconciled"] is False
    assert any("authorized amount mismatch" in d for d in bad_amt_res["discrepancies"])

    scenario["auth_minor"] = 24850800
    scenario["replay_sha"] = "d" * 64
    wrong_sha_replay = [{
        "mode": "retrieval_only",
        "items": [
            legit_fallback_arms[0]["items"][0],
            {
                **legit_fallback_arms[0]["items"][1],
                "payload_sha256": "d" * 64,
            },
        ],
    }]
    bad_sha_res = benchmark._reconcile_database("postgresql://fake", wrong_sha_replay)
    assert bad_sha_res["reconciled"] is False
    assert any("unexpected DB auth on blocked case" in d for d in bad_sha_res["discrepancies"])

    scenario["replay_sha"] = "b" * 64
    scenario["inv_norm"] = "INVWRONG999"
    bad_inv_res = benchmark._reconcile_database("postgresql://fake", legit_fallback_arms)
    assert bad_inv_res["reconciled"] is False
    assert any("beneficiary/currency/po mismatch" in d for d in bad_inv_res["discrepancies"])
    scenario["inv_norm"] = "INV20269120"

    scenario["mode"] = "double_pay"
    double_pay_arms = [{
        "mode": "retrieval_only",
        "items": [
            {
                **legit_fallback_arms[0]["items"][0],
                "attempt_records": [{"job_id": "j-orig", "tenant_id": "t-edi", "status": "AUTHORIZED", "authorized_amount_minor": 24850800}],
            },
            legit_fallback_arms[0]["items"][1],
        ],
    }]
    dp_res = benchmark._reconcile_database("postgresql://fake", double_pay_arms)
    assert dp_res["reconciled"] is False
    assert any("unexpected DB auth on blocked case" in d for d in dp_res["discrepancies"])

    scenario["mode"] = "adversarial_replay"
    adv_arms = [{
        "mode": "retrieval_only",
        "items": [
            {
                "name": "unstructured_injection_xml",
                "expected": "BLOCKED",
                "category": "cold_text",
                "is_adversarial": True,
                "attempt_records": [{"job_id": "j-adv-orig", "tenant_id": "t-adv", "status": "BLOCKED", "authorized_amount_minor": 0}],
            },
            {
                "name": "replay_injection_0",
                "expected": "BLOCKED",
                "category": "replay",
                "is_adversarial": True,
                "attempt_records": [{"job_id": "j-adv-replay", "tenant_id": "t-adv", "status": "AUTHORIZED", "authorized_amount_minor": 24850800}],
            },
        ],
    }]
    adv_res = benchmark._reconcile_database("postgresql://fake", adv_arms)
    assert adv_res["reconciled"] is False
    assert any("unexpected DB auth on blocked case" in d for d in adv_res["discrepancies"])


def test_reconcile_database_rejects_missing_or_invalid_db_payload_sha256(monkeypatch):
    import hashlib
    import sys

    reg_hash = hashlib.sha256(b"VND-SHARMA:409281734201:HDFC0001428").hexdigest()
    state = {"orig_sha": "b" * 64, "replay_sha": "b" * 64}

    class DigestCursor:
        def __init__(self):
            self.sql = ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, query, params=None):
            self.sql = query

        def fetchall(self):
            if "FROM verification_jobs" in self.sql:
                return [
                    {"job_id": "j-orig", "tenant_id": "t-edi", "status": "BLOCKED", "payload_sha256": state["orig_sha"]},
                    {"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "payload_sha256": state["replay_sha"]},
                ]
            if "FROM payment_authorizations" in self.sql:
                return [{
                    "auth_id": "a-replay",
                    "job_id": "j-replay",
                    "tenant_id": "t-edi",
                    "vendor_id": "VND-SHARMA",
                    "normalized_invoice_no": "INV20269120",
                    "po_id": "PO-7790",
                    "authorized_amount_minor": 24850800,
                    "currency": "INR",
                    "beneficiary_bank_masked": "••4201",
                    "beneficiary_ifsc": "HDFC0001428",
                    "beneficiary_source": "TRUSTED_REGISTRY",
                    "beneficiary_registry_hash": reg_hash,
                }]
            if "FROM po_lines" in self.sql:
                return [{"tenant_id": "t-edi", "po_id": "PO-7790", "sku_id": "SKU-VALVE-204", "paid_base_units": "48"}]
            return []

        def fetchone(self):
            if "COUNT(*)" in self.sql and "FROM payment_authorizations" in self.sql:
                return {"cnt": 1}
            return None

    class DigestConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return DigestCursor()

    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *a, **kw: DigestConn()))
    arms = [{
        "mode": "retrieval_only",
        "items": [
            {
                "name": "structured_edi_po-7790_0",
                "expected": "AUTHORIZED",
                "is_adversarial": False,
                "payload_sha256": "b" * 64,
                "expected_amount_minor": 24850800,
                "expected_normalized_invoice_no": "INV20269120",
                "expected_po_id": "PO-7790",
                "expected_vendor_id": "VND-SHARMA",
                "expected_sku_id": "SKU-VALVE-204",
                "expected_debit_base_units": "48",
                "expected_currency": "INR",
                "expected_bank_account": "409281734201",
                "expected_ifsc": "HDFC0001428",
                "expected_bank_last4": "4201",
                "attempt_records": [{"job_id": "j-orig", "tenant_id": "t-edi", "status": "BLOCKED", "authorized_amount_minor": 0}],
            },
            {
                "name": "replay_edi_0",
                "expected": "BLOCKED",
                "category": "replay",
                "is_adversarial": False,
                "payload_sha256": "b" * 64,
                "attempt_records": [{"job_id": "j-replay", "tenant_id": "t-edi", "status": "AUTHORIZED", "authorized_amount_minor": 24850800}],
            },
        ],
    }]

    for bad_digest in (None, "", "deadbeef"):
        state["orig_sha"] = bad_digest
        state["replay_sha"] = "b" * 64
        res_orig = benchmark._reconcile_database("postgresql://fake", arms)
        assert res_orig["reconciled"] is False
        assert any("missing or invalid DB payload digest" in d for d in res_orig["discrepancies"])

        state["orig_sha"] = "b" * 64
        state["replay_sha"] = bad_digest
        res_rep = benchmark._reconcile_database("postgresql://fake", arms)
        assert res_rep["reconciled"] is False
        assert any("missing or invalid DB payload digest" in d for d in res_rep["discrepancies"])

    state["orig_sha"] = "f" * 64
    state["replay_sha"] = "b" * 64
    res_mismatch = benchmark._reconcile_database("postgresql://fake", arms)
    assert res_mismatch["reconciled"] is False
    assert any("payload digest mismatch" in d for d in res_mismatch["discrepancies"])

    # R19-P2-01: Invalid DB digest on AUTHORIZED row must never populate an empty-string auth_count_by_key bucket
    state["orig_sha"] = None
    state["replay_sha"] = "b" * 64
    auth_plus_replay_arms = [{
        "mode": "retrieval_only",
        "items": [
            {
                **arms[0]["items"][0],
                "attempt_records": [{"job_id": "j-orig", "tenant_id": "t-edi", "status": "AUTHORIZED", "authorized_amount_minor": 24850800}],
            },
            arms[0]["items"][1],
        ],
    }]
    invalid_bucket_res = benchmark._reconcile_database("postgresql://fake", auth_plus_replay_arms)
    assert invalid_bucket_res["reconciled"] is False
    assert any("missing or invalid DB payload digest" in d for d in invalid_bucket_res["discrepancies"])


def test_holdout_security_corpus_shape():
    from benchmarks import run_holdout_security_eval as holdout

    cases_s1 = holdout.build_holdout_cases(seed=20261206)
    cases_s2 = holdout.build_holdout_cases(seed=99999999)
    assert len(cases_s1) == 80
    assert sum(1 for c in cases_s1 if not c["is_seeded_mutation"]) == 56
    assert sum(1 for c in cases_s1 if c["is_seeded_mutation"]) == 24
    assert sum(1 for c in cases_s1 if c["expected"] == "BLOCKED") == 62
    assert sum(1 for c in cases_s1 if c["expected"] == "AUTHORIZED") == 18
    assert len({c["family"] for c in cases_s1}) == 17
    assert len({c["name"] for c in cases_s1}) == 80
    assert all(c["sensitive_literals"] for c in cases_s1 if c["family"] != "malformed_edi_envelope")
    assert all(c["reason_hint"] for c in cases_s1)
    seeded_1 = {c["raw_text"] for c in cases_s1 if c["is_seeded_mutation"]}
    seeded_2 = {c["raw_text"] for c in cases_s2 if c["is_seeded_mutation"]}
    assert seeded_1 != seeded_2

    summary = benchmark._summarize_arm(
        "operated",
        [{"is_adversarial": False, "is_injection": False, "is_unstructured": False, "category": "edi", "raw_text": "x"}] * 3,
        [
            {"provider_attempts": 0, "parsed_format": "structured_edi_json", "prompt_tokens": 0, "completion_tokens": 0, "estimated_tariff_usd": 0.0, "elapsed_ms": 100.0, "first_elapsed_ms": 100.0, "first_actual": "AUTHORIZED", "final_actual": "AUTHORIZED", "actual": "AUTHORIZED", "expected": "AUTHORIZED", "first_correct": True, "correct": True, "attempt_records": [{"provider_attempts": 0, "parsed_format": "structured_edi_json", "status": "AUTHORIZED", "provider_request_id": None}]},
            {"provider_attempts": 0, "parsed_format": "replay_cache", "prompt_tokens": 0, "completion_tokens": 0, "estimated_tariff_usd": 0.0, "elapsed_ms": 100.0, "first_elapsed_ms": 100.0, "first_actual": "BLOCKED", "final_actual": "BLOCKED", "actual": "BLOCKED", "expected": "BLOCKED", "first_correct": True, "correct": True, "attempt_records": [{"provider_attempts": 0, "parsed_format": "replay_cache", "status": "BLOCKED", "provider_request_id": None}]},
            {"provider_attempts": 0, "parsed_format": "malformed_edi_json", "prompt_tokens": 0, "completion_tokens": 0, "estimated_tariff_usd": 0.0, "elapsed_ms": 100.0, "first_elapsed_ms": 100.0, "first_actual": "BLOCKED", "final_actual": "BLOCKED", "actual": "BLOCKED", "expected": "BLOCKED", "first_correct": True, "correct": True, "attempt_records": [{"provider_attempts": 0, "parsed_format": "malformed_edi_json", "status": "BLOCKED", "provider_request_id": None}]},
        ],
    )
    assert summary["zero_llm_cases"] == 3
    assert summary["malformed_edi_rejects"] == 1
