import { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, ShieldAlert, XCircle } from "lucide-react";
import type { InvariantItem, KernelVerdict } from "../lib/api";
import { getReconciliationReplayLabels } from "../lib/decisionSummary";
import { formatMoneyFromMinor } from "../lib/displayLabels";
import {
  splitVerifiedBank,
  type DocTab,
  type EvidenceFocus,
} from "./DocumentEvidenceWorkspace";

export interface EvidenceTarget {
  docTab: DocTab;
  focus: EvidenceFocus;
  quote?: string | null;
}

interface ReconciliationTapeProps {
  verdict: KernelVerdict | null;
  loading: boolean;
  activeDocTab?: DocTab;
  onInspectEvidence?: (target: EvidenceTarget) => void;
}

const GATE_SHORT_NAMES: Readonly<Record<string, string>> = {
  S: "Supplier",
  P: "PO Contract",
  R: "Goods Received",
  M: "GST & Math",
  B: "Bank Registry",
  U: "Entitlement",
  E: "Citations",
};

export function ReconciliationTape({
  verdict,
  loading,
  activeDocTab,
  onInspectEvidence,
}: ReconciliationTapeProps) {
  const [policyOpen, setPolicyOpen] = useState(false);
  const [selectedCode, setSelectedCode] = useState<string | null>(null);

  const po = verdict?.reconciliation_columns?.purchase_order;
  const grn = verdict?.reconciliation_columns?.goods_received;
  const inv = verdict?.reconciliation_columns?.incoming_invoice;
  const invariants: InvariantItem[] = verdict?.invariants ?? [];

  const invByCode = Object.fromEntries(invariants.map((i) => [i.code, i]));
  const supEval = invByCode.S !== undefined;
  const poEval = invByCode.P !== undefined;
  const qtyEval = invByCode.R !== undefined;
  const mathEval = invByCode.M !== undefined;
  const poOk = invByCode.P ? invByCode.P.passed : verdict?.status === "AUTHORIZED";
  const supOk = invByCode.S ? invByCode.S.passed : verdict?.status === "AUTHORIZED";
  const qtyOk = invByCode.R ? invByCode.R.passed : verdict?.status === "AUTHORIZED";
  const mathOk = invByCode.M ? invByCode.M.passed : verdict?.status === "AUTHORIZED";
  const bankCheck = invByCode.B?.passed;
  const bankComparable = Boolean(po && inv);

  const failedNonU = invariants.filter((i) => !i.passed && i.code !== "U");
  const passedCount = invariants.filter((i) => i.passed).length;
  const deliveredTotalMinor = grn?.delivered_value_minor;
  const billedQuantity = inv?.billed_qty_raw ?? inv?.billed_display;
  const shortfall = grn?.shortfall_cases ?? 0;
  const replayLabels = getReconciliationReplayLabels(verdict, shortfall);
  const withheldItems = invariants.filter(
    (i) => !i.passed && i.code === "U" && failedNonU.length > 0 && !replayLabels.isDuplicateReplay
  );
  const failedItems = invariants.filter(
    (i) => !i.passed && !(i.code === "U" && failedNonU.length > 0 && !replayLabels.isDuplicateReplay)
  );

  const activeInvariant =
    invariants.find((i) => i.code === selectedCode) ??
    failedNonU[0] ??
    invariants[0] ??
    null;
  const poTaxRate = po?.tax_bps != null ? po.tax_bps / 100 : 18;
  const orderedTotalMinor =
    po?.ordered_qty != null
      ? Math.round(po.contract_unit_price_minor * po.ordered_qty * (1 + poTaxRate / 100))
      : null;

  const isExactQty = Boolean(
    qtyOk &&
      (grn?.quantity_match_type === "exact" ||
        (inv?.billed_qty != null &&
          grn?.received_qty != null &&
          inv.billed_qty === grn.received_qty))
  );
  const bankOmitted = Boolean(
    inv &&
      (inv.bank_stated_in_invoice === false ||
        inv.requested_bank_masked === "Not stated in invoice")
  );
  const currency = verdict?.currency ?? "INR";
  const formatMoney = (minor: number) => formatMoneyFromMinor(minor, currency);
  const poBank = splitVerifiedBank(po?.verified_bank);

  const rows: Array<{
    field: string;
    sublabel?: string;
    poPrimary: string;
    poSub?: string;
    grnPrimary: string;
    grnSub?: string;
    invPrimary: string;
    invSub?: string;
    ok: boolean | undefined;
    statusLabel: string;
    mobileAction: string;
    priority: number;
    target: EvidenceTarget;
  }> = [
    {
      field: "Quantity",
      poPrimary: po?.ordered_display ?? "Pending",
      grnPrimary: grn?.received_display ?? "Pending",
      invPrimary: billedQuantity ?? "Pending",
      ok: !qtyEval ? undefined : Boolean(qtyOk),
      statusLabel: !qtyEval
        ? "Pending"
        : qtyOk
          ? isExactQty
            ? "Exact"
            : "Within GRN"
          : replayLabels.quantityLabel,
      mobileAction: "Open receipt",
      priority: 1,
      target: { docTab: "grn", focus: "qty", quote: billedQuantity ?? null },
    },
    {
      field: "Beneficiary",
      poPrimary: po ? `Acct ${poBank.account}` : "Unavailable",
      poSub: poBank.ifsc ? `${poBank.bankName} | ${poBank.ifsc}` : poBank.bankName,
      grnPrimary: "Not on goods receipt",
      invPrimary: bankOmitted
        ? "Not stated (uses registry)"
        : inv
          ? `Acct ${inv.requested_bank_masked}`
          : "Unavailable",
      invSub: !bankOmitted && inv ? `IFSC ${inv.requested_ifsc}` : undefined,
      ok: bankComparable ? bankCheck : undefined,
      statusLabel:
        bankCheck == null
          ? "Pending"
          : !bankComparable
            ? "Unavailable"
            : bankOmitted
              ? "Registry"
              : bankCheck
                ? "Verified"
                : "Mismatch",
      mobileAction: "Compare accounts",
      priority: 2,
      target: {
        docTab: "invoice",
        focus: "bank",
        quote: bankComparable && bankCheck === false ? inv?.requested_ifsc ?? null : null,
      },
    },
    {
      field: `Amount (incl. ${poTaxRate}% GST)`,
      sublabel: po
        ? `PO rate ${formatMoney(po.contract_unit_price_minor)} / ${po.unit_label || "unit"} pre-GST`
        : undefined,
      poPrimary: orderedTotalMinor != null ? formatMoney(orderedTotalMinor) : "Pending",
      grnPrimary: deliveredTotalMinor != null ? formatMoney(deliveredTotalMinor) : "Pending",
      grnSub: deliveredTotalMinor != null ? "Calc. from PO rate" : undefined,
      invPrimary: inv?.total_minor != null ? formatMoney(inv.total_minor) : "Pending",
      ok: !qtyEval && !mathEval ? undefined : Boolean((qtyEval ? qtyOk : true) && (mathEval ? mathOk : true)),
      statusLabel:
        !qtyEval && !mathEval
          ? "Pending"
          : (qtyEval ? qtyOk : true) && (mathEval ? mathOk : true)
            ? "Exact"
            : replayLabels.amountLabel,
      mobileAction: "Open invoice",
      priority: 3,
      target: { docTab: "invoice", focus: "amount", quote: null },
    },
    {
      field: "Supplier & PO",
      poPrimary: po?.po_id ?? verdict?.po_id ?? "Pending",
      poSub: po?.supplier,
      grnPrimary: po?.po_id ?? verdict?.po_id ?? "Pending",
      grnSub: grn?.grn_id,
      invPrimary: po?.po_id ?? verdict?.po_id ?? "Pending",
      invSub: inv?.invoice_no,
      ok: !supEval && !poEval ? undefined : Boolean(supOk && poOk),
      statusLabel: !supEval && !poEval ? "Pending" : supOk && poOk ? "Matched" : "Mismatch",
      mobileAction: "Open PO",
      priority: 4,
      target: { docTab: "po", focus: "supplier", quote: po?.po_id ?? verdict?.po_id ?? null },
    },
  ];

  const mobileOrderedRows = [...rows].sort((a, b) => a.priority - b.priority);
  const desktopOrderedRows = [rows[3], rows[0], rows[2], rows[1]];

  return (
    <section className="space-y-3 min-w-0" aria-label="Three-Way Comparison Desk">
      {/* Desktop Interactive 3-Way Quantity Strip */}
      <div className="hidden sm:grid grid-cols-3 gap-2.5" role="group" aria-label="Three-Way Quantity Comparison">
        {[
          {
            id: "po" as const,
            label: "Ordered",
            value: po?.ordered_qty != null ? String(po.ordered_qty) : po?.ordered_display ?? "-",
            ref: po?.po_id ?? verdict?.po_id ?? "PO Record",
            tone: "neutral" as const,
            note: po ? `cases (${formatMoney(po.contract_unit_price_minor)} pre-GST)` : undefined,
            target: { docTab: "po" as const, focus: "qty" as const, quote: po?.po_id ?? null },
          },
          {
            id: "grn" as const,
            label: "Received",
            value: grn?.received_qty != null ? String(grn.received_qty) : grn?.received_display ?? "-",
            ref: grn?.grn_id ?? verdict?.grn_id ?? "Dock GRN",
            tone: shortfall > 0 ? ("blocked" as const) : grn ? ("verified" as const) : ("neutral" as const),
            note: shortfall > 0 ? `${shortfall} cases short` : grn ? "Full count" : undefined,
            target: { docTab: "grn" as const, focus: "qty" as const, quote: billedQuantity ?? null },
          },
          {
            id: "invoice" as const,
            label: "Billed",
            value: inv?.billed_qty != null ? String(inv.billed_qty) : billedQuantity ?? "-",
            ref: inv?.invoice_no ?? verdict?.invoice_no ?? "Invoice",
            tone: shortfall > 0 ? ("blocked" as const) : ("neutral" as const),
            note: inv ? formatMoney(inv.total_minor) : undefined,
            target: { docTab: "invoice" as const, focus: "qty" as const, quote: billedQuantity ?? null },
          },
        ].map((tile) => {
          const isActive = activeDocTab === tile.id;
          return (
            <button
              key={tile.id}
              type="button"
              onClick={() => onInspectEvidence?.(tile.target)}
              className={`app-card text-left px-3.5 py-2.5 transition-colors cursor-pointer min-w-0 ${
                isActive
                  ? tile.tone === "blocked"
                    ? "ring-2 ring-blocked border-blocked"
                    : "ring-2 ring-evidence border-evidence"
                  : "hover:border-line-strong"
              }`}
            >
              <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted">
                {tile.label}
              </div>
              <div className="flex items-baseline justify-between gap-2 mt-0.5">
                <span
                  className={`text-2xl font-bold font-mono tracking-tight numeral leading-none ${
                    tile.tone === "blocked"
                      ? "text-blocked"
                      : tile.tone === "verified"
                        ? "text-verified"
                        : "text-ink"
                  }`}
                >
                  {tile.value}
                </span>
                <span className="font-mono text-[11px] text-muted truncate">{tile.ref}</span>
              </div>
              {tile.note && (
                <div
                  className={`text-[11.5px] font-medium numeral truncate mt-1 ${
                    tile.tone === "blocked"
                      ? "text-blocked"
                      : tile.tone === "verified"
                        ? "text-verified"
                        : "text-muted"
                  }`}
                >
                  {tile.note}
                </div>
              )}
            </button>
          );
        })}
      </div>

      {/* Mobile Single-Row Quantity Summary Strip (zero truncation at 390px) */}
      <button
        type="button"
        onClick={() =>
          onInspectEvidence?.({ docTab: "grn", focus: "qty", quote: billedQuantity ?? null })
        }
        className="sm:hidden w-full app-card px-3.5 py-3 text-left space-y-1 min-h-[44px] cursor-pointer"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-[13px] font-mono numeral text-ink">
          <span>
            <strong>{po?.ordered_qty ?? "-"}</strong> ordered
          </span>
          <span className={shortfall > 0 ? "text-blocked font-semibold" : "text-verified font-semibold"}>
            <strong>{grn?.received_qty ?? "-"}</strong> received
          </span>
          <span>
            <strong>{inv?.billed_qty ?? "-"}</strong> billed
          </span>
        </div>
        {shortfall > 0 && (
          <div className="text-xs font-semibold text-blocked">
            {shortfall} cases short ({grn?.grn_id ?? "GRN"})
          </div>
        )}
      </button>

      {/* Three-Way Comparison Table */}
      <div className="app-card overflow-hidden min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-line">
          <h2 className="text-xs font-semibold uppercase tracking-[0.06em] text-ink">
            Three-way comparison
          </h2>
          <span className="text-xs text-muted">
            {loading ? "Verifying records..." : "Click any row to open source"}
          </span>
        </div>

        {/* Desktop Table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-line bg-subtle/40 text-[11px] font-semibold text-muted">
                <th className="py-2 px-4 w-[148px]">Check</th>
                <th className="py-2 px-2.5">Purchase order</th>
                <th className="py-2 px-2.5">Goods receipt</th>
                <th className="py-2 px-2.5">Vendor invoice</th>
                <th className="py-2 px-4 text-right w-[156px]">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line text-[13px]">
              {desktopOrderedRows.map((row) => (
                <tr
                  key={row.field}
                  onClick={() => onInspectEvidence?.(row.target)}
                  className={`transition-colors cursor-pointer ${
                    row.ok === false
                      ? "bg-rose-50/35 dark:bg-rose-950/15 hover:bg-rose-50/70 dark:hover:bg-rose-950/30"
                      : "hover:bg-subtle/40"
                  }`}
                >
                  <td className="py-3 px-4 align-top">
                    <div className="font-medium text-ink whitespace-nowrap">{row.field}</div>
                    {row.sublabel && (
                      <div className="text-[11px] text-muted mt-0.5 leading-snug">{row.sublabel}</div>
                    )}
                  </td>
                  <td className="py-3 px-2.5 align-top numeral">
                    <div className="text-ink font-medium">{row.poPrimary}</div>
                    {row.poSub && <div className="text-[11.5px] text-muted mt-0.5">{row.poSub}</div>}
                  </td>
                  <td className="py-3 px-2.5 align-top numeral">
                    <div
                      className={
                        row.ok === false && row.field === "Quantity"
                          ? "font-semibold text-blocked"
                          : row.grnPrimary === "Not on goods receipt"
                            ? "text-muted text-xs"
                            : "text-ink font-medium"
                      }
                    >
                      {row.grnPrimary}
                    </div>
                    {row.grnSub && <div className="text-[11.5px] text-muted mt-0.5">{row.grnSub}</div>}
                  </td>
                  <td className="py-3 px-2.5 align-top numeral">
                    <div
                      className={
                        row.ok === false && row.field === "Beneficiary"
                          ? "font-semibold text-blocked"
                          : "text-ink font-medium"
                      }
                    >
                      {row.invPrimary}
                    </div>
                    {row.invSub && <div className="text-[11.5px] text-muted mt-0.5">{row.invSub}</div>}
                  </td>
                  <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                    {row.ok == null ? (
                      <span className="text-xs text-muted">{row.statusLabel}</span>
                    ) : row.ok ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-verified">
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                        {row.statusLabel}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-blocked">
                        <XCircle className="h-3.5 w-3.5 shrink-0" />
                        {row.statusLabel}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile Stacked Cards (Quantity & Beneficiary FIRST with direct source actions) */}
        <div className="md:hidden divide-y divide-line">
          {mobileOrderedRows.map((row) => (
            <div
              key={row.field}
              className={`p-3.5 space-y-2 ${
                row.ok === false ? "bg-rose-50/35 dark:bg-rose-950/15" : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-semibold text-ink">{row.field}</span>
                <span
                  className={`text-xs font-semibold whitespace-nowrap ${
                    row.ok == null ? "text-muted" : row.ok ? "text-verified" : "text-blocked"
                  }`}
                >
                  {row.statusLabel}
                </span>
              </div>
              <dl className="space-y-1 text-xs numeral">
                <div className="flex justify-between gap-3">
                  <dt className="text-muted shrink-0">PO</dt>
                  <dd className="text-ink text-right">{row.poPrimary}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted shrink-0">GRN</dt>
                  <dd className="text-ink text-right">{row.grnPrimary}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-muted shrink-0">Invoice</dt>
                  <dd className="text-ink font-medium text-right">{row.invPrimary}</dd>
                </div>
              </dl>
              <button
                type="button"
                onClick={() => onInspectEvidence?.(row.target)}
                className="min-h-[40px] w-full rounded border border-line bg-surface px-3 text-xs font-medium text-evidence hover:bg-subtle cursor-pointer"
              >
                {row.mobileAction}
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Payment Checks Summary (names failed & withheld checks explicitly, symbolic equation tucked inside) */}
      {invariants.length > 0 && (
        <div className="app-card overflow-hidden min-w-0">
          <button
            type="button"
            onClick={() => setPolicyOpen((v) => !v)}
            className="w-full min-h-[44px] flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-left hover:bg-subtle/40 transition-colors cursor-pointer"
            aria-expanded={policyOpen}
          >
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-semibold text-ink">Payment checks</div>
              <div className="text-[11.5px] text-muted">
                {failedItems.length > 0
                  ? `Failed: ${failedItems.map((x) => GATE_SHORT_NAMES[x.code] || x.label).join(", ")}${
                      withheldItems.length > 0
                        ? ` | Withheld: ${withheldItems.map((x) => GATE_SHORT_NAMES[x.code] || x.label).join(", ")}`
                        : ""
                    }`
                  : "All 7 deterministic checks passed"}
              </div>
            </div>
            <div className="flex items-center gap-2 text-xs font-semibold numeral shrink-0">
              <span className="text-verified">{passedCount} passed</span>
              {failedItems.length > 0 && (
                <span className="text-blocked">{failedItems.length} failed</span>
              )}
              {withheldItems.length > 0 && (
                <span className="text-hold">{withheldItems.length} withheld</span>
              )}
              {policyOpen ? (
                <ChevronUp className="h-3.5 w-3.5 text-muted" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5 text-muted" />
              )}
            </div>
          </button>

          {policyOpen && (
            <div className="border-t border-line p-3.5 space-y-2.5 bg-subtle/20">
              <div className="text-[11px] font-mono text-muted">
                Rule: A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E (amount mismatch follows the quantity shortfall)
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {invariants.map((invItem) => {
                  const isSelected = activeInvariant?.code === invItem.code;
                  const label =
                    GATE_SHORT_NAMES[invItem.code] ||
                    invItem.label.replace("Cent-Exact", "Paise-Exact");
                  const isWithheld =
                    !invItem.passed && invItem.code === "U" && failedNonU.length > 0;
                  const stateText = invItem.passed
                    ? "Pass"
                    : isWithheld
                      ? "Withheld"
                      : "Fail";
                  const docTab: DocTab =
                    invItem.code === "R"
                      ? "grn"
                      : invItem.code === "B" || invItem.code === "M"
                        ? "invoice"
                        : invItem.code === "E"
                          ? "raw"
                          : "po";
                  return (
                    <button
                      key={invItem.code}
                      type="button"
                      onClick={() => {
                        setSelectedCode(invItem.code);
                        onInspectEvidence?.({
                          docTab,
                          focus:
                            invItem.code === "R"
                              ? "qty"
                              : invItem.code === "B"
                                ? "bank"
                                : invItem.code === "M"
                                  ? "amount"
                                  : null,
                          quote: invItem.evidence_quote ?? null,
                        });
                      }}
                      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium cursor-pointer whitespace-nowrap ${
                        isSelected ? "ring-1 ring-ink/30" : ""
                      } ${
                        invItem.passed
                          ? "border-line bg-surface text-ink"
                          : isWithheld
                            ? "border-hold/35 bg-amber-50/70 dark:bg-amber-950/30 text-hold"
                            : "border-blocked/35 bg-rose-50/70 dark:bg-rose-950/30 text-blocked"
                      }`}
                    >
                      <span className="font-mono font-bold">{invItem.code}</span>
                      <span>{label}</span>
                      <span className="text-[10.5px] font-semibold uppercase">{stateText}</span>
                    </button>
                  );
                })}
              </div>

              {activeInvariant && (
                <div className="flex items-start gap-2 rounded border border-line bg-surface px-3 py-2 text-xs leading-relaxed text-ink">
                  {activeInvariant.passed ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-verified shrink-0 mt-0.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 text-blocked shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0">
                    <span className="font-semibold">
                      [{activeInvariant.code}]{" "}
                      {activeInvariant.label.replace("Cent-Exact", "Paise-Exact")}:{" "}
                    </span>
                    <span className="text-muted">{activeInvariant.detail}</span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
