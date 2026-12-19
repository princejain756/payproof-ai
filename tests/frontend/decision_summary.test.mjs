import assert from "node:assert/strict";
import test from "node:test";
import {
  canInspectSelfTestRun,
  getBlockedSummaryDetails,
  resolveVerifyRequest,
} from "../../apps/web/src/lib/decisionSummary.ts";

test("duplicate replay reports zero newly authorized and never invents missing cases", () => {
  const details = getBlockedSummaryDetails(
    {
      reason_code: "DUPLICATE_INVOICE_REPLAY",
      overbilled_amount_minor: 24850800,
      currency: "INR",
      invariants: [
        { code: "U", label: "Entitlement", passed: false, detail: "Duplicate invoice replay blocked" },
      ],
      reconciliation_columns: {
        goods_received: {
          grn_id: "GRN-4095",
          officer: "R. Deshmukh",
          received_display: "48 cases",
          received_qty: 48,
          shortfall_cases: 0,
          status: "Matched",
        },
      },
    },
    0,
    0
  );

  assert.equal(details.isDuplicateReplay, true);
  assert.equal(details.excessLabel, "Duplicate settlement prevented");
  assert.equal(details.authorizedLabel, "₹0.00 newly authorized");
  assert.match(details.extraBlockerLine ?? "", /48 cases received, 0 remaining/);
  assert.doesNotMatch(details.excessLabel ?? "", /missing/i);
  assert.doesNotMatch(details.extraBlockerLine ?? "", /missing/i);
});

test("short shipment reports exact shortfall count", () => {
  const details = getBlockedSummaryDetails(
    {
      reason_code: "SHORT_SHIP_AND_BANK_SWAP",
      overbilled_amount_minor: 2070900,
      currency: "INR",
      invariants: [],
      reconciliation_columns: {},
    },
    4,
    0
  );

  assert.equal(details.isDuplicateReplay, false);
  assert.match(details.excessLabel ?? "", /4 missing cases/);
  assert.equal(details.authorizedLabel, "₹0.00 authorized");
  assert.equal(details.extraBlockerLine, null);
});

test("non-shortfall, non-duplicate block hides missing-cases claim", () => {
  const details = getBlockedSummaryDetails(
    {
      reason_code: "UNREGISTERED_BANK_ACCOUNT",
      overbilled_amount_minor: 24850800,
      currency: "INR",
      invariants: [],
      reconciliation_columns: {},
    },
    0,
    0
  );

  assert.equal(details.isDuplicateReplay, false);
  assert.equal(details.excessLabel, null);
  assert.equal(details.authorizedLabel, "₹0.00 authorized");
});

test("resolveVerifyRequest preserves injection payload and routes duplicate replay demo", () => {
  const inj = resolveVerifyRequest({
    activePreset: "custom",
    activeTriad: "injection",
    customMode: false,
    customText: "edited",
    defaultInjectionInvoice: "INJECTION_TEXT",
  });
  assert.deepEqual(inj, {
    mode: "single",
    preset: "custom",
    rawText: "INJECTION_TEXT",
    triad: "injection",
  });

  const replay = resolveVerifyRequest({
    activePreset: "structured_fastpath",
    activeTriad: "duplicate_replay",
    customMode: false,
    customText: "",
    defaultInjectionInvoice: "INJECTION_TEXT",
  });
  assert.deepEqual(replay, { mode: "duplicate_replay" });
});

test("canInspectSelfTestRun disables drill-down for isolated diag-* tenants", () => {
  assert.equal(canInspectSelfTestRun("diag-selftest-123"), false);
  assert.equal(canInspectSelfTestRun("diag-abc"), false);
  assert.equal(canInspectSelfTestRun(""), false);
  assert.equal(canInspectSelfTestRun("demo-sandbox-123"), true);
});
