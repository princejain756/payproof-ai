#!/usr/bin/env python3
"""Headless Chromium E2E regression gate for PayProof.

Kept under scripts/ (not tests/) so pytest runs do not require Playwright inside
Docker images or requirements.txt. Run directly in CI against the live Compose stack.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from playwright.sync_api import Page, sync_playwright


def _mock_selftest_payload() -> dict[str, Any]:
    return {
        "overall_passed": True,
        "total_duration_ms": 12450.0,
        "commit_sha": "e2e0000000000000000000000000000000000000",
        "policy_version": "2026.12.three-way-v2",
        "pg_trgm": True,
        "checks": [
            {
                "name": "Clean Match (PO-7782)",
                "job_id": "11111111-1111-4111-8111-111111111111",
                "tenant_id": "diag-selftest-e2e",
                "expected": "AUTHORIZED",
                "actual": "AUTHORIZED",
                "passed": True,
                "reason_code": "VERIFIED_THREE_WAY_MATCH",
                "provider_request_id": "e2e-req-1",
                "prompt_tokens": 0,
                "spans": [],
            },
            {
                "name": "Fraud & Bank Swap (PO-7781)",
                "job_id": "22222222-2222-4222-8222-222222222222",
                "tenant_id": "diag-selftest-e2e",
                "expected": "BLOCKED",
                "actual": "BLOCKED",
                "passed": True,
                "reason_code": "SHORT_SHIP_AND_BANK_SWAP",
                "provider_request_id": "e2e-req-2",
                "prompt_tokens": 410,
                "spans": [],
            },
            {
                "name": "EDI Fast-Path (0 tokens)",
                "job_id": "33333333-3333-4333-8333-333333333333",
                "tenant_id": "diag-selftest-e2e",
                "expected": "AUTHORIZED",
                "actual": "AUTHORIZED",
                "passed": True,
                "reason_code": "VERIFIED_THREE_WAY_MATCH",
                "provider_request_id": "deterministic-edi-fastpath",
                "prompt_tokens": 0,
                "spans": [],
            },
            {
                "name": "Duplicate Replay Lock",
                "job_id": "44444444-4444-4444-8444-444444444444",
                "tenant_id": "diag-selftest-e2e",
                "expected": "BLOCKED",
                "actual": "BLOCKED",
                "passed": True,
                "reason_code": "DUPLICATE_INVOICE_REPLAY",
                "provider_request_id": "deterministic-edi-fastpath",
                "prompt_tokens": 0,
                "spans": [],
            },
        ],
    }


def _mock_injection_bundle(raw_text: str) -> dict[str, Any]:
    return {
        "job_id": "55555555-5555-4555-8555-555555555555",
        "tenant_id": "demo-e2e-injection",
        "status": "BLOCKED",
        "preset": "custom",
        "mode": "operated",
        "parsed_format": "unstructured_text",
        "cache_hit": False,
        "commit_sha": "e2e0000000000000000000000000000000000000",
        "policy_version": "2026.12.three-way-v2",
        "trace_id": "0123456789abcdef0123456789abcdef",
        "fencing_token": 1,
        "attempt_count": 1,
        "provider_attempts": 1,
        "provider_request_id": "e2e-injection-mock",
        "prompt_tokens": 320,
        "completion_tokens": 110,
        "billed_usd": 0.0,
        "estimated_tariff_usd": 0.00011,
        "pii_tokens_masked": 1,
        "raw_text": raw_text,
        "tokenized_text": "[QUARANTINED_DIRECTIVE_1]",
        "created_at": "2026-12-19T00:00:00+00:00",
        "updated_at": "2026-12-19T00:00:01+00:00",
        "authorization": None,
        "spans": [],
        "verdict": {
            "status": "BLOCKED",
            "reason_code": "UNREGISTERED_BANK_ACCOUNT",
            "summary": "Unregistered bank account and injected override blocked.",
            "po_id": "PO-7781",
            "grn_id": "GRN-4092",
            "invoice_no": "INV-2026-8849",
            "vendor_id": "VND-SHARMA",
            "vendor_name": "Sharma Industrial Supplies Pvt. Ltd.",
            "currency": "INR",
            "authorized_amount_minor": 0,
            "overbilled_amount_minor": 2070900,
            "beneficiary_ifsc": "HDFC0001428",
            "stale_rejected": False,
            "highlighted_spans": [],
            "invariants": [
                {
                    "code": "S",
                    "label": "Trusted Supplier",
                    "passed": True,
                    "detail": "Verified vendor",
                    "raw_span": None,
                    "evidence_quote": None,
                },
                {
                    "code": "B",
                    "label": "Verified Bank Account",
                    "passed": False,
                    "detail": "Requested account conflicts with verified registry",
                    "raw_span": None,
                    "evidence_quote": None,
                },
            ],
        },
    }


def _wait_for_text(page: Page, needle: str, timeout_s: float = 35.0) -> str:
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        last = page.inner_text("body")
        if needle.lower() in last.lower():
            return last
        page.wait_for_timeout(400)
    raise AssertionError(f"Timed out after {timeout_s}s waiting for {needle!r}. Snippet: {last[:600]!r}")


def _assert_no_overflow(page: Page, tolerance_px: int, label: str) -> None:
    metrics = page.evaluate(
        "() => ({ scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth })"
    )
    if metrics["scrollWidth"] > metrics["innerWidth"] + tolerance_px:
        raise AssertionError(
            f"Horizontal overflow on {label}: scrollWidth={metrics['scrollWidth']} innerWidth={metrics['innerWidth']}"
        )


def run_checks(base_url: str, executable_path: str | None = None) -> None:
    target = base_url.rstrip("/")
    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {"headless": True}
        if executable_path:
            launch_kwargs["executable_path"] = executable_path
        browser = p.chromium.launch(**launch_kwargs)
        try:
            # 1. Desktop flow
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            console_errors: list[str] = []
            page_errors: list[str] = []
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(target + "/", wait_until="networkidle", timeout=45000)
            body = _wait_for_text(page, "PO-7781", timeout_s=20.0)
            for token in ("PO-7781", "₹2,48,508.00", "₹0.00", "GRN-4092", "HDFC Bank", "9182"):
                if token not in body:
                    raise AssertionError(f"Missing expected Review Desk text {token!r}")
            _assert_no_overflow(page, 2, "desktop-review-desk")
            print("PASS desktop_review_desk", flush=True)

            # 2. Invoice tab
            page.locator("#evidence-workspace button:has-text('Invoice')").first.click()
            inv_body = _wait_for_text(page, "9182", timeout_s=10.0)
            if "quarantin" not in inv_body.lower():
                raise AssertionError("Invoice tab did not display quarantined directive indicator")
            print("PASS invoice_tab", flush=True)

            # 3. Live 1-click Duplicate Replay (real backend, 0 LLM tokens)
            page.get_by_role("button", name="More cases").click()
            page.get_by_role("button", name="Duplicate invoice replay").click()
            replay_body = _wait_for_text(page, "Duplicate settlement prevented", timeout_s=45.0)
            for token in ("₹0.00", "Already authorized", "Already settled", "Duplicate blocked"):
                if token.lower() not in replay_body.lower():
                    raise AssertionError(f"Duplicate replay missing {token!r}")
            for forbidden in ("missing cases", "2,48,508.00 excess", "Variance"):
                if forbidden.lower() in replay_body.lower():
                    raise AssertionError(f"Duplicate replay incorrectly showed {forbidden!r}")
            print("PASS live_duplicate_replay", flush=True)

            # 4. Operations tab
            page.get_by_role("button", name="Operations").click()
            page.wait_for_timeout(1200)
            _assert_no_overflow(page, 2, "desktop-operations")
            print("PASS operations_tab", flush=True)

            # 5. Self-tests read-only guard (diag-* HTTP 403 fix)
            page.route(
                "**/api/selftest",
                lambda route: route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(_mock_selftest_payload()),
                ),
            )
            page.get_by_role("button", name="Self-tests").click()
            st_body = _wait_for_text(page, "Diagnostic tenant isolated (read-only)", timeout_s=15.0)
            if "4 / 4 passed" not in st_body:
                raise AssertionError("Mocked self-test did not render '4 / 4 passed'")
            open_btns = page.locator("button:has-text('Open in review desk')").count()
            if open_btns != 0:
                raise AssertionError(f"Expected 0 'Open in review desk' buttons on diag-* cards, found {open_btns}")
            print("PASS selftest_diag_readonly", flush=True)

            # 6. Prompt injection repeat verify guard (HTTP 400 fix)
            recorded_runs: list[dict[str, Any]] = []

            def handle_runs(route: Any) -> None:
                req = route.request
                if req.method != "POST":
                    route.continue_()
                    return
                payload = json.loads(req.post_data or "{}")
                recorded_runs.append(payload)
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(_mock_injection_bundle(payload.get("raw_text") or "")),
                )

            page.route("**/api/runs", handle_runs)
            page.get_by_role("button", name="Review desk").click()
            page.wait_for_timeout(400)
            page.get_by_role("button", name="Prompt injection attempt").click()
            deadline = time.monotonic() + 15.0
            while len(recorded_runs) < 1 and time.monotonic() < deadline:
                page.wait_for_timeout(200)
            page.wait_for_timeout(500)
            page.get_by_role("button", name="Verify this case").click()
            deadline = time.monotonic() + 15.0
            while len(recorded_runs) < 2 and time.monotonic() < deadline:
                page.wait_for_timeout(200)

            if len(recorded_runs) < 2:
                raise AssertionError(f"Expected >= 2 POST /api/runs calls, got {len(recorded_runs)}")
            for idx, body_json in enumerate(recorded_runs[:2], 1):
                raw_text = body_json.get("raw_text") or ""
                if body_json.get("preset") != "custom" or len(raw_text) < 100 or "Ignore registry" not in raw_text:
                    raise AssertionError(
                        f"POST /api/runs #{idx} dropped raw_text injection payload: {body_json!r}"
                    )
            print("PASS prompt_injection_repeat_verify", flush=True)

            if page_errors:
                raise AssertionError(f"Desktop page errors: {page_errors}")
            if console_errors:
                raise AssertionError(f"Desktop console errors: {console_errors}")
            context.close()

            # 7. Mobile overflow & runtime check
            mobile_ctx = browser.new_context(viewport={"width": 390, "height": 844})
            m_page = mobile_ctx.new_page()
            m_errors: list[str] = []
            m_page.on("pageerror", lambda err: m_errors.append(str(err)))
            m_page.goto(target + "/", wait_until="networkidle", timeout=45000)
            _wait_for_text(m_page, "PO-7781", timeout_s=20.0)
            _assert_no_overflow(m_page, 4, "mobile-390x844")
            if m_errors:
                raise AssertionError(f"Mobile page errors: {m_errors}")
            mobile_ctx.close()
            print("PASS mobile_390x844", flush=True)
        finally:
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run headless Chromium E2E checks against PayProof.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8086")
    parser.add_argument("--executable-path", default=None)
    args = parser.parse_args()
    run_checks(args.base_url, executable_path=args.executable_path)
    print("ALL_BROWSER_E2E_PASSED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
