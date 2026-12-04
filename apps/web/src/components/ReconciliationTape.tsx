import { useState } from "react";
import type { InvariantItem, KernelVerdict } from "../lib/api";
import { formatINRFromMinor } from "../lib/displayLabels";

interface ReconciliationTapeProps {
  verdict: KernelVerdict | null;
  loading: boolean;
  onSelectQuote?: (quote: string | null) => void;
}

export function ReconciliationTape({ verdict, loading, onSelectQuote }: ReconciliationTapeProps) {
  const [selectedCode, setSelectedCode] = useState<string | null>(null);

  const po = verdict?.reconciliation_columns?.purchase_order;
  const grn = verdict?.reconciliation_columns?.goods_received;
  const inv = verdict?.reconciliation_columns?.incoming_invoice;
  const invariants: InvariantItem[] = verdict?.invariants ?? [];

  const invByCode = Object.fromEntries(invariants.map((i) => [i.code, i]));
  const poOk = invByCode.P ? invByCode.P.passed : verdict?.status === "AUTHORIZED";
  const supOk = invByCode.S ? invByCode.S.passed : verdict?.status === "AUTHORIZED";
  const qtyOk = invByCode.R ? invByCode.R.passed : verdict?.status === "AUTHORIZED";
  const mathOk = invByCode.M ? invByCode.M.passed : verdict?.status === "AUTHORIZED";
  const bankOk = invByCode.B ? invByCode.B.passed : Boolean(inv?.bank_matches_registry);

  const failedInvariants = invariants.filter((i) => !i.passed);
  const activeInvariant =
    invariants.find((i) => i.code === selectedCode) ??
    failedInvariants[0] ??
    invariants[0] ??
    null;

  const expectedTotalMinor =
    po?.contract_unit_price_minor != null && grn
      ? Math.round(
          (po.contract_unit_price_minor *
            (Number(String(po.ordered_display || "48").match(/\d+/)?.[0] ?? 48) - (grn.shortfall_cases || 0))) *
            1.18
        )
      : null;

  const rows = [
    {
      field: "Supplier & Ref",
      poVal: po ? `${po.po_id} · ${po.supplier}` : verdict?.po_id ?? "Pending PO",
      grnVal: grn ? `${grn.grn_id} · Dock: ${grn.officer}` : verdict?.grn_id ?? "Pending GRN",
      invVal: inv ? `${inv.invoice_no} · ${po?.sku ?? "Brass Valve 2-in"}` : verdict?.invoice_no ?? "Pending",
      ok: Boolean(supOk && poOk),
      statusLabel: supOk && poOk ? "Matched" : "PO Mismatch",
      quote: po?.po_id ?? verdict?.po_id ?? null,
    },
    {
      field: "Quantity & Pack",
      poVal: po ? `${po.ordered_display} (2 pallets × 24)` : "48 cases (2 pallets × 24)",
      grnVal: grn
        ? `${grn.received_display} received${grn.shortfall_cases > 0 ? ` (-${grn.shortfall_cases} missing)` : ""}`
        : "Pending count",
      invVal: inv ? `2 pallets (${inv.billed_display} billed)` : "Pending count",
      ok: Boolean(qtyOk),
      statusLabel: qtyOk ? "Exact Match" : grn?.status ?? "Variance",
      quote: grn && grn.shortfall_cases > 0 ? "48 cases" : null,
    },
    {
      field: "Rate & Total (18% GST)",
      poVal: po
        ? `${formatINRFromMinor(po.contract_unit_price_minor, { decimals: 2 })} / case`
        : "₹4,387.50 / case",
      grnVal:
        expectedTotalMinor != null
          ? `Delivered value ${formatINRFromMinor(expectedTotalMinor, { decimals: 2 })}`
          : "Pending total",
      invVal:
        inv?.total_minor != null
          ? `Billed ${formatINRFromMinor(inv.total_minor, { decimals: 2 })}`
          : "₹0.00",
      ok: Boolean(qtyOk && mathOk),
      statusLabel:
        qtyOk && mathOk
          ? "Paise-Exact"
          : verdict?.overbilled_amount_minor
            ? `+${formatINRFromMinor(verdict.overbilled_amount_minor, { decimals: 2 })}`
            : "Mismatch",
      quote: null,
    },
    {
      field: "Beneficiary Bank",
      poVal: po?.verified_bank ?? "HDFC ••4201 (HDFC0001428)",
      grnVal: "Locked to PO vendor registry",
      invVal: inv ? `${inv.requested_bank_masked} (${inv.requested_ifsc})` : "Pending",
      ok: Boolean(bankOk),
      statusLabel: bankOk ? "Matches Registry" : "Account Swap",
      quote: !bankOk && inv ? inv.requested_ifsc : null,
    },
  ];

  return (
    <section className="space-y-3 min-w-0" aria-label="Three-Way Reconciliation Matrix">
      <div className="app-card overflow-hidden min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-line bg-subtle/40">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-ink">
            Three-Way Reconciliation
          </h2>
          <span className="text-xs text-muted">
            {loading
              ? "Verifying documents..."
              : "Row-level check across Purchase Order, Dock Receipt, and Invoice"}
          </span>
        </div>

        {/* Desktop aligned table */}
        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-line-strong/60 text-xs font-semibold text-muted bg-subtle/25">
                <th className="py-2.5 px-4 w-[180px]">Field</th>
                <th className="py-2.5 px-3">1. Purchase Order</th>
                <th className="py-2.5 px-3">2. Goods Received</th>
                <th className="py-2.5 px-3">3. Incoming Invoice</th>
                <th className="py-2.5 px-4 text-right w-[155px]">Check</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line text-sm">
              {rows.map((row) => (
                <tr
                  key={row.field}
                  onClick={() => row.quote && onSelectQuote?.(row.quote)}
                  className={`transition-colors ${
                    !row.ok ? "bg-red-50/50 dark:bg-red-950/20" : "hover:bg-subtle/30"
                  } ${row.quote ? "cursor-pointer" : ""}`}
                >
                  <td className="py-2.5 px-4 font-medium text-muted text-[13px] whitespace-nowrap">
                    {row.field}
                  </td>
                  <td className="py-2.5 px-3 text-ink numeral">{row.poVal}</td>
                  <td
                    className={`py-2.5 px-3 numeral ${
                      !row.ok && row.field.startsWith("Quantity")
                        ? "font-semibold text-red-800 dark:text-red-300"
                        : "text-ink"
                    }`}
                  >
                    {row.grnVal}
                  </td>
                  <td
                    className={`py-2.5 px-3 numeral ${
                      !row.ok && row.field.startsWith("Beneficiary")
                        ? "font-semibold text-red-800 dark:text-red-300"
                        : "text-ink font-medium"
                    }`}
                  >
                    {row.invVal}
                  </td>
                  <td className="py-2.5 px-4 text-right whitespace-nowrap">
                    {row.ok ? (
                      <span className="inline-block rounded border border-emerald-800/20 bg-emerald-50 dark:bg-emerald-950/60 px-2 py-0.5 text-xs font-semibold text-emerald-900 dark:text-emerald-200">
                        {row.statusLabel}
                      </span>
                    ) : (
                      <span className="inline-block rounded border border-red-800/25 bg-red-50 dark:bg-red-950/70 px-2 py-0.5 text-xs font-semibold text-red-900 dark:text-red-200">
                        {row.statusLabel}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile stacked comparison by field (fits 390px cleanly) */}
        <div className="md:hidden divide-y divide-line">
          {rows.map((row) => (
            <div key={row.field} className={`p-3 space-y-1.5 ${!row.ok ? "bg-red-50/50 dark:bg-red-950/20" : ""}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">{row.field}</span>
                <span
                  className={`rounded border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap ${
                    row.ok
                      ? "border-emerald-800/20 bg-emerald-50 text-emerald-900 dark:bg-emerald-950/60 dark:text-emerald-200"
                      : "border-red-800/25 bg-red-50 text-red-900 dark:bg-red-950/70 dark:text-red-200"
                  }`}
                >
                  {row.statusLabel}
                </span>
              </div>
              <dl className="space-y-1 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">PO</dt>
                  <dd className="text-ink font-medium text-right numeral break-words min-w-0">{row.poVal}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">GRN</dt>
                  <dd className="text-ink font-medium text-right numeral break-words min-w-0">{row.grnVal}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-muted shrink-0">Invoice</dt>
                  <dd className="text-ink font-semibold text-right numeral break-words min-w-0">{row.invVal}</dd>
                </div>
              </dl>
            </div>
          ))}
        </div>
      </div>

      {/* Compact Single-Line 7-Invariant Controls Strip */}
      {invariants.length > 0 && (
        <div className="app-card px-4 py-2.5 space-y-2 min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-muted mr-1">
              Controls
            </span>
            {invariants.map((invItem) => {
              const isSelected = activeInvariant?.code === invItem.code;
              const shortNames: Record<string, string> = {
                S: "Supplier",
                P: "PO Contract",
                R: "Goods Received",
                M: "Invoice Math",
                B: "Bank Registry",
                U: "Entitlement",
                E: "Citations",
              };
              const label = shortNames[invItem.code] || invItem.label.replace("Cent-Exact", "Paise-Exact");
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
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    invItem.passed
                      ? isSelected
                        ? "border-emerald-800 bg-emerald-50 text-emerald-950 dark:bg-emerald-950/60 dark:text-emerald-200"
                        : "border-line bg-subtle/60 text-ink hover:border-emerald-800"
                      : isSelected
                        ? "border-red-800 bg-red-50 text-red-950 dark:bg-red-950/70 dark:text-red-200"
                        : "border-red-400 dark:border-red-800 bg-red-50/70 dark:bg-red-950/40 text-red-950 dark:text-red-200 hover:border-red-800"
                  }`}
                >
                  <span>{label}</span>
                  <span className="text-[11px] font-semibold uppercase opacity-85">{stateText}</span>
                </button>
              );
            })}
          </div>

          {activeInvariant && (
            <div
              className={`rounded-md border px-3 py-1.5 text-xs leading-snug ${
                activeInvariant.passed
                  ? "border-line bg-subtle/40 text-ink"
                  : "border-red-700/25 bg-red-50/60 dark:bg-red-950/30 text-red-950 dark:text-red-200"
              }`}
            >
              <span className="font-semibold">{activeInvariant.label.replace("Cent-Exact", "Paise-Exact")}: </span>
              <span>{activeInvariant.detail}</span>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
