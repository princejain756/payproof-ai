import { useState } from "react";
import { CheckCircle2, Lock, ShieldAlert, XCircle } from "lucide-react";
import type { InvariantItem, KernelVerdict } from "../lib/api";
import { formatMoneyFromMinor } from "../lib/displayLabels";

interface ReconciliationTapeProps {
  verdict: KernelVerdict | null;
  loading: boolean;
  onSelectQuote?: (quote: string | null) => void;
}

const GATE_SHORT_NAMES: Readonly<Record<string, string>> = {
  S: "Supplier",
  P: "PO Contract",
  R: "Goods Received",
  M: "Paise Math",
  B: "Bank Registry",
  U: "Entitlement",
  E: "Citations",
};

export function ReconciliationTape({
  verdict,
  loading,
  onSelectQuote,
}: ReconciliationTapeProps) {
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

  const failedInvariants = invariants.filter((i) => !i.passed);
  const activeInvariant =
    invariants.find((i) => i.code === selectedCode) ??
    failedInvariants[0] ??
    invariants[0] ??
    null;

  const deliveredTotalMinor = grn?.delivered_value_minor;
  const billedQuantity = inv?.billed_qty_raw ?? inv?.billed_display;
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

  const rows = [
    {
      field: "Supplier & Ref",
      poVal: po ? `${po.po_id} · ${po.supplier}` : verdict?.po_id ?? "Pending PO",
      grnVal: grn ? `${grn.grn_id} · Dock: ${grn.officer}` : verdict?.grn_id ?? "Pending GRN",
      invVal: inv ? [inv.invoice_no, po?.sku].filter(Boolean).join(" · ") : verdict?.invoice_no ?? "Pending",
      ok: !supEval && !poEval ? undefined : Boolean(supOk && poOk),
      statusLabel:
        !supEval && !poEval
          ? "Not evaluated"
          : supOk && poOk
            ? "Matched"
            : "PO Mismatch",
      quote: po?.po_id ?? verdict?.po_id ?? null,
    },
    {
      field: "Quantity & Pack",
      poVal: po?.ordered_display ?? "Pending count",
      grnVal: grn
        ? `${grn.received_display} received${(grn.shortfall_cases ?? 0) > 0 ? ` (-${grn.shortfall_cases} missing)` : ""}`
        : "Pending count",
      invVal: billedQuantity ? `${billedQuantity} billed` : "Pending count",
      ok: !qtyEval ? undefined : Boolean(qtyOk),
      statusLabel: !qtyEval
        ? "Not evaluated"
        : qtyOk
          ? isExactQty
            ? "Exact Match"
            : "Within Remaining GRN"
          : grn?.status ?? "Variance",
      quote: grn && (grn.shortfall_cases ?? 0) > 0 ? billedQuantity ?? null : null,
    },
    {
      field: po?.tax_bps != null ? `Rate & Total (${po.tax_bps / 100}% tax)` : "Rate & Total",
      poVal: po
        ? [formatMoney(po.contract_unit_price_minor), po.unit_label].filter(Boolean).join(" / ")
        : "Pending rate",
      grnVal:
        deliveredTotalMinor != null
          ? `Delivered value ${formatMoney(deliveredTotalMinor)}`
          : "Pending total",
      invVal:
        inv?.total_minor != null
          ? `Billed ${formatMoney(inv.total_minor)}`
          : "Pending total",
      ok: !qtyEval && !mathEval ? undefined : Boolean((qtyEval ? qtyOk : true) && (mathEval ? mathOk : true)),
      statusLabel:
        !qtyEval && !mathEval
          ? "Not evaluated"
          : (qtyEval ? qtyOk : true) && (mathEval ? mathOk : true)
            ? "Paise-Exact"
            : verdict?.overbilled_amount_minor
              ? `+${formatMoney(verdict.overbilled_amount_minor)}`
              : "Mismatch",
      quote: null,
    },
    {
      field: "Beneficiary Bank",
      poVal: po?.verified_bank ?? "Unavailable",
      grnVal: po && bankCheck != null ? "Locked to PO vendor registry" : "Unavailable",
      invVal: bankOmitted
        ? "Not stated in invoice (uses PO registry)"
        : inv
          ? `${inv.requested_bank_masked} (${inv.requested_ifsc})`
          : "Unavailable",
      ok: bankComparable ? bankCheck : undefined,
      statusLabel:
        bankCheck == null
          ? "Not evaluated"
          : !bankComparable
            ? "Unavailable"
            : bankOmitted
              ? "Registry Fallback"
              : bankCheck
                ? "Matches Registry"
                : "Account Swap",
      quote: bankComparable && bankCheck === false ? inv?.requested_ifsc ?? null : null,
    },
  ];

  return (
    <section className="space-y-2.5 min-w-0" aria-label="Three-Way Reconciliation Matrix">
      {/* Three-Way Reconciliation Matrix */}
      <div className="app-card overflow-hidden min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 border-b border-line bg-subtle/45">
          <div className="flex items-center gap-2 min-w-0">
            <span className="inline-flex h-5 w-5 items-center justify-center rounded-md bg-emerald-500/12 text-emerald-700 dark:text-emerald-300">
              <Lock className="h-3.5 w-3.5" />
            </span>
            <h2 className="text-xs font-semibold uppercase tracking-[0.07em] text-ink">
              Three-Way Reconciliation Matrix
            </h2>
          </div>
          <span className="text-xs text-muted">
            {loading ? "Verifying records..." : "Click any flagged row to locate source span"}
          </span>
        </div>

        {/* Desktop Matrix */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-line-strong/60 text-[11px] font-semibold uppercase tracking-wider text-muted bg-subtle/25">
                <th className="py-2.5 px-4 w-[160px]">Field</th>
                <th className="py-2.5 px-3">1. Contract Ledger</th>
                <th className="py-2.5 px-3">2. Goods Receipt</th>
                <th className="py-2.5 px-3">3. Vendor Claim</th>
                <th className="py-2.5 px-4 text-right w-[148px]">Kernel Check</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line text-[13px]">
              {rows.map((row) => (
                <tr
                  key={row.field}
                  onClick={() => row.quote && onSelectQuote?.(row.quote)}
                  className={`transition-colors ${
                    row.ok === false
                      ? "bg-rose-50/55 dark:bg-rose-950/20 hover:bg-rose-50/85 dark:hover:bg-rose-950/30"
                      : "hover:bg-subtle/35"
                  } ${row.quote ? "cursor-pointer" : ""}`}
                >
                  <td className="py-1.5 px-4 font-medium text-muted whitespace-nowrap">
                    {row.field}
                  </td>
                  <td className="py-1.5 px-3 text-ink numeral">{row.poVal}</td>
                  <td
                    className={`py-1.5 px-3 numeral ${
                      row.ok === false && row.field.startsWith("Quantity")
                        ? "font-semibold text-rose-700 dark:text-rose-300"
                        : "text-ink"
                    }`}
                  >
                    {row.grnVal}
                  </td>
                  <td
                    className={`py-1.5 px-3 numeral ${
                      row.ok === false && row.field.startsWith("Beneficiary")
                        ? "font-semibold text-rose-700 dark:text-rose-300"
                        : "text-ink font-medium"
                    }`}
                  >
                    {row.invVal}
                  </td>
                  <td className="py-1.5 px-4 text-right whitespace-nowrap">
                    {row.ok == null ? (
                      <span className="text-xs text-muted">{row.statusLabel}</span>
                    ) : row.ok ? (
                      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-700/20 bg-emerald-50 dark:bg-emerald-950/60 px-2 py-0.5 text-xs font-semibold text-emerald-800 dark:text-emerald-200">
                        <CheckCircle2 className="h-3 w-3 shrink-0" />
                        {row.statusLabel}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-md border border-rose-700/25 bg-rose-50 dark:bg-rose-950/70 px-2 py-0.5 text-xs font-semibold text-rose-800 dark:text-rose-200">
                        <XCircle className="h-3 w-3 shrink-0" />
                        {row.statusLabel}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile Stacked Cards (failed checks prioritized first on 390px) */}
        <div className="md:hidden divide-y divide-line">
          {[...rows]
            .sort((a, b) => Number(a.ok !== false) - Number(b.ok !== false))
            .map((row) => (
            <div
              key={row.field}
              onClick={() => row.quote && onSelectQuote?.(row.quote)}
              className={`p-3.5 space-y-2 ${
                row.ok === false ? "bg-rose-50/50 dark:bg-rose-950/20" : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">{row.field}</span>
                <span
                  className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${
                    row.ok == null
                      ? "border-line text-muted"
                      : row.ok
                      ? "border-emerald-700/20 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200"
                      : "border-rose-700/25 bg-rose-50 text-rose-800 dark:bg-rose-950/70 dark:text-rose-200"
                  }`}
                >
                  {row.statusLabel}
                </span>
              </div>
              <dl className="space-y-1 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">Contract</dt>
                  <dd className="text-ink font-medium text-right numeral break-words min-w-0">
                    {row.poVal}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">Dock GRN</dt>
                  <dd className="text-ink font-medium text-right numeral break-words min-w-0">
                    {row.grnVal}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">Claim</dt>
                  <dd className="text-ink font-semibold text-right numeral break-words min-w-0">
                    {row.invVal}
                  </dd>
                </div>
              </dl>
            </div>
          ))}
        </div>
      </div>

      {/* 7-Gate Deterministic Kernel Control Rail */}
      {invariants.length > 0 && (
        <div className="app-card p-2.5 space-y-1.5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-[0.07em] text-muted">
              Settlement Invariants (A = S ∧ P ∧ R ∧ M ∧ B ∧ U ∧ E)
            </span>
            <span className="font-mono text-[11px] text-muted numeral">
              {invariants.filter((i) => i.passed).length} / {invariants.length} Passed
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {invariants.map((invItem) => {
              const isSelected = activeInvariant?.code === invItem.code;
              const label =
                GATE_SHORT_NAMES[invItem.code] ||
                invItem.label.replace("Cent-Exact", "Paise-Exact");
              const stateText = invItem.passed
                ? "Pass"
                : invItem.code === "U" && failedInvariants.some((x) => x.code !== "U")
                  ? "Withheld"
                  : "Fail";
              return (
                <button
                  key={invItem.code}
                  type="button"
                  onClick={() => {
                    setSelectedCode(invItem.code);
                    onSelectQuote?.(invItem.evidence_quote ?? null);
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    invItem.passed
                      ? isSelected
                        ? "border-emerald-700 bg-emerald-50 text-emerald-950 dark:bg-emerald-950/60 dark:text-emerald-100 ring-1 ring-emerald-700/20"
                        : "border-line bg-subtle/60 text-ink hover:border-emerald-700"
                      : isSelected
                        ? "border-rose-700 bg-rose-50 text-rose-950 dark:bg-rose-950/70 dark:text-rose-100 ring-1 ring-rose-700/25"
                        : "border-rose-300 dark:border-rose-800 bg-rose-50/70 dark:bg-rose-950/40 text-rose-900 dark:text-rose-200 hover:border-rose-700"
                  }`}
                >
                  <span className="font-mono font-bold text-[11px] opacity-75">
                    {invItem.code}
                  </span>
                  <span>{label}</span>
                  <span
                    className={`text-[10px] font-semibold uppercase tracking-wide ${
                      invItem.passed
                        ? "text-emerald-700 dark:text-emerald-300"
                        : "text-rose-700 dark:text-rose-300"
                    }`}
                  >
                    {stateText}
                  </span>
                </button>
              );
            })}
          </div>

          {activeInvariant && (
            <div
              className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs leading-relaxed ${
                activeInvariant.passed
                  ? "border-line bg-subtle/45 text-ink"
                  : "border-rose-700/25 bg-rose-50/70 dark:bg-rose-950/35 text-rose-950 dark:text-rose-100"
              }`}
            >
              {activeInvariant.passed ? (
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-300 shrink-0 mt-0.5" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5 text-rose-700 dark:text-rose-300 shrink-0 mt-0.5" />
              )}
              <div className="min-w-0">
                <span className="font-semibold">
                  [{activeInvariant.code}] {activeInvariant.label.replace("Cent-Exact", "Paise-Exact")}:{" "}
                </span>
                <span>{activeInvariant.detail}</span>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
