import { useState } from "react";
import {
  Camera,
  ChevronDown,
  ChevronUp,
  Download,
  FileCheck2,
  FileSpreadsheet,
  FileText,
  ScanText,
  ShieldAlert,
} from "lucide-react";
import dockPhotoUrl from "../assets/dock-bay2-photo.jpg";
import paperTextureUrl from "../assets/paper-slip-texture.jpg";
import { getRunReceipt, type VerificationRunBundle } from "../lib/api";
import { formatMoneyFromMinor } from "../lib/displayLabels";
import { SourceEvidenceInspector } from "./SourceEvidenceInspector";

export type DocTab = "grn" | "invoice" | "po" | "raw";
export type EvidenceFocus = "qty" | "bank" | "amount" | "injection" | "supplier" | null;

interface DocumentEvidenceWorkspaceProps {
  run: VerificationRunBundle | null;
  activeDocTab: DocTab;
  onDocTabChange: (tab: DocTab) => void;
  focusedEvidence: EvidenceFocus;
  focusedQuote: string | null;
  customMode: boolean;
  customText: string;
  onCustomTextChange: (text: string) => void;
  onSubmitCustom: () => void;
  loading: boolean;
}

function extractGstin(rawText: string): string | null {
  const m = rawText.match(/\bGSTIN[:\s]+([0-9A-Z]{15})\b/i);
  return m ? m[1] : null;
}

function extractInvoiceSubtotalTax(rawText: string, currency: string): {
  subtotal: string | null;
  tax: string | null;
  total: string | null;
  contact: string | null;
} {
  const sub = rawText.match(/Subtotal[:\s]+((?:INR|USD|EUR|GBP|₹|\$|€|£)\s?[0-9,]+(?:\.\d{1,2})?)/i);
  const tax = rawText.match(/(?:CGST\s*\+\s*SGST|GST|Tax)[^:\n]*:\s*((?:INR|USD|EUR|GBP|₹|\$|€|£)\s?[0-9,]+(?:\.\d{1,2})?)/i);
  const tot = rawText.match(/(?:Grand Total|Total Due|Invoice Total)[^:\n]*:\s*((?:INR|USD|EUR|GBP|₹|\$|€|£)\s?[0-9,]+(?:\.\d{1,2})?)/i);
  const contact = rawText.match(/Contact:\s*([^\n]+)/i);
  const clean = (v?: string) => (v ? v.replace(/^INR\s*/i, currency === "INR" ? "₹" : "INR ") : null);
  return {
    subtotal: clean(sub?.[1]),
    tax: clean(tax?.[1]),
    total: clean(tot?.[1]),
    contact: contact?.[1]?.trim() ?? null,
  };
}

function maskBankDisplay(txt: string, reveal: boolean): string {
  if (reveal) return txt;
  return txt.replace(/\b(\d{5,14})(\d{4})\b/g, (_m, _head, tail) => `••••••${tail}`);
}

export function splitVerifiedBank(bankStr?: string | null): { bankName: string; account: string; ifsc: string | null } {
  if (!bankStr) return { bankName: "Not loaded", account: "Unavailable", ifsc: null };
  const ifscMatch = bankStr.match(/\(([A-Z]{4}0[A-Z0-9]{6})\)/);
  const acctMatch = bankStr.match(/(••\d{4}|\d{4,18})/);
  const bankName = bankStr
    .replace(/\([^)]*\)/g, "")
    .replace(/[•·*\u2022\u00b7]+\d{4}/g, "")
    .replace(/\s{2,}/g, " ")
    .trim();
  return {
    bankName: bankName || "Registered Bank",
    account: acctMatch ? (acctMatch[1].startsWith("••") ? acctMatch[1] : `••${acctMatch[1].slice(-4)}`) : bankStr,
    ifsc: ifscMatch ? ifscMatch[1] : null,
  };
}

export function DocumentEvidenceWorkspace({
  run,
  activeDocTab,
  onDocTabChange,
  focusedEvidence,
  focusedQuote,
  customMode,
  customText,
  onCustomTextChange,
  onSubmitCustom,
  loading,
}: DocumentEvidenceWorkspaceProps) {
  const [revealDigits, setRevealDigits] = useState(false);
  const [showDockPhoto, setShowDockPhoto] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [receiptError, setReceiptError] = useState<string | null>(null);

  const verdict = run?.verdict ?? null;
  const currency = verdict?.currency ?? "INR";
  const po = verdict?.reconciliation_columns?.purchase_order;
  const grn = verdict?.reconciliation_columns?.goods_received;
  const inv = verdict?.reconciliation_columns?.incoming_invoice;
  const spans = verdict?.highlighted_spans ?? [];
  const quarantineSpans = spans.filter((s) => s.severity === "quarantine");
  const isAuthorized = run?.status === "AUTHORIZED";
  const shortfall = grn?.shortfall_cases ?? 0;
  const rawText = run?.raw_text ?? "";
  const gstin = extractGstin(rawText);
  const parsedLines = extractInvoiceSubtotalTax(rawText, currency);
  const fmt = (minor: number) => formatMoneyFromMinor(minor, currency);

  const hasBankMismatch = Boolean(po && inv && inv.bank_stated_in_invoice !== false && !inv.bank_matches_registry);
  const isSample = run?.parsed_format === "fixture_preview";
  const reconstructionLabel = isSample ? "Reconstructed from sample data" : "Reconstructed from run data";

  const expectedTaxDeltaMinor =
    po && grn?.delivered_value_minor != null && inv?.total_minor != null
      ? Math.max(0, inv.total_minor - grn.delivered_value_minor)
      : 0;
  const poTaxRate = po?.tax_bps != null ? po.tax_bps / 100 : 18;
  const billedSubtotalMinor =
    inv?.total_minor != null ? Math.round(inv.total_minor / (1 + poTaxRate / 100)) : null;
  const billedTaxMinor =
    inv?.total_minor != null && billedSubtotalMinor != null ? inv.total_minor - billedSubtotalMinor : null;

  const poBank = splitVerifiedBank(po?.verified_bank);
  const invAcct = inv ? maskBankDisplay(inv.requested_bank_masked, revealDigits) : "Unavailable";

  async function handleDownloadReceipt() {
    if (!run) return;
    setDownloading(true);
    setReceiptError(null);
    try {
      const receipt = await getRunReceipt(run.job_id, run.tenant_id);
      const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `payproof-decision-${receipt.job_id.slice(0, 8)}.json`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setReceiptError(err instanceof Error ? err.message : "Decision JSON download failed");
    } finally {
      setDownloading(false);
    }
  }

  const tabs: Array<{ id: DocTab; label: string; ariaLabel: string; dot?: "blocked" | "hold"; icon: typeof FileText }> = [
    {
      id: "grn",
      label: "Receipt",
      ariaLabel: shortfall > 0 ? `Goods receipt, ${shortfall} short` : "Goods receipt",
      dot: shortfall > 0 ? "blocked" : undefined,
      icon: FileCheck2,
    },
    {
      id: "invoice",
      label: "Invoice",
      ariaLabel: hasBankMismatch ? "Tax invoice, bank mismatch" : "Tax invoice",
      dot: hasBankMismatch ? "blocked" : quarantineSpans.length > 0 ? "hold" : undefined,
      icon: FileText,
    },
    {
      id: "po",
      label: "Purchase order",
      ariaLabel: "Purchase order record",
      icon: FileSpreadsheet,
    },
    {
      id: "raw",
      label: "OCR diff",
      ariaLabel: "Raw OCR and scrubbed diff",
      icon: ScanText,
    },
  ];

  const officerParts = (grn?.officer ?? "Receiving Desk").split(" (");
  const officerName = officerParts[0];
  const bayLabel = officerParts[1]?.replace(")", "") || "Receiving Bay";

  return (
    <section
      id="evidence-workspace"
      className="space-y-2.5 min-w-0"
      aria-label="Source Document Evidence Workspace"
    >
      <div className="app-card p-3 space-y-3 min-w-0">
        {/* Single-Row Document Tab Bar */}
        <div className="flex items-center justify-between gap-2 pb-2 border-b border-line">
          <div
            className="flex flex-1 items-center gap-0.5 overflow-x-auto rounded-md bg-subtle p-0.5 border border-line"
            role="tablist"
            aria-label="Source Document Tabs"
          >
            {tabs.map((t) => {
              const Icon = t.icon;
              const active = activeDocTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-label={t.ariaLabel}
                  onClick={() => onDocTabChange(t.id)}
                  className={`inline-flex flex-1 min-h-[34px] items-center justify-center gap-1.5 rounded px-2 py-1 text-[12px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    active ? "bg-surface text-ink shadow-xs" : "text-muted hover:text-ink"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0 hidden sm:inline" />
                  <span>{t.label}</span>
                  {t.dot && (
                    <span
                      className={`h-1.5 w-1.5 rounded-full shrink-0 ${
                        t.dot === "blocked" ? "bg-blocked" : "bg-hold"
                      }`}
                      aria-hidden="true"
                    />
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {receiptError && (
          <p role="alert" className="text-xs text-blocked">
            {receiptError}
          </p>
        )}

        {/* TAB 1: GOODS RECEIPT NOTE */}
        {activeDocTab === "grn" && (
          <div className="space-y-3">
            <div className="doc-sheet p-4 space-y-3.5">
              <img src={paperTextureUrl} alt="" aria-hidden="true" className="doc-sheet-paper-bg" />
              <div className="relative z-10 space-y-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-line-strong">
                  <div>
                    <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted">
                      Goods received note
                    </div>
                    <div className="font-mono text-lg font-semibold text-ink numeral">
                      {grn?.grn_id ?? verdict?.grn_id ?? "Pending GRN"}
                    </div>
                  </div>
                  <div className="text-right">
                    <span className="inline-block rounded border border-line bg-surface/90 px-2 py-0.5 text-[11px] font-medium text-muted">
                      {reconstructionLabel}
                    </span>
                    <div className="text-xs text-muted mt-1">{bayLabel}</div>
                  </div>
                </div>

                {grn && po ? (
                  <>
                    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-[13px]">
                      <div>
                        <dt className="text-[11px] text-muted">Purchase order</dt>
                        <dd className="font-mono font-medium text-ink numeral">{po.po_id}</dd>
                      </div>
                      <div>
                        <dt className="text-[11px] text-muted">Receiving officer</dt>
                        <dd className="font-medium text-ink">{officerName}</dd>
                      </div>
                      <div className="col-span-2">
                        <dt className="text-[11px] text-muted">Supplier</dt>
                        <dd className="font-medium text-ink">{po.supplier}</dd>
                      </div>
                    </dl>

                    <div
                      className={`rounded border bg-surface/85 overflow-hidden ${
                        focusedEvidence === "qty" && shortfall > 0
                          ? "border-blocked/60"
                          : focusedEvidence === "qty"
                            ? "border-evidence/60"
                            : "border-line-strong"
                      }`}
                    >
                      <table className="w-full text-left border-collapse text-[13px]">
                        <thead>
                          <tr className="border-b border-line bg-subtle/60 text-[11px] font-semibold text-muted">
                            <th className="py-2 px-3">Item</th>
                            <th className="py-2 px-2 text-right">Expected</th>
                            <th className="py-2 px-2 text-right">Received</th>
                            <th className="py-2 px-3 text-right">Variance</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr className="numeral">
                            <td className="py-2.5 px-3 font-medium text-ink">
                              {po.sku}
                            </td>
                            <td className="py-2.5 px-2 text-right text-muted">
                              {po.ordered_qty ?? po.ordered_display}
                            </td>
                            <td
                              className={`py-2.5 px-2 text-right font-semibold ${
                                shortfall > 0 ? "text-blocked" : "text-verified"
                              }`}
                            >
                              {grn.received_qty ?? grn.received_display}
                            </td>
                            <td
                              className={`py-2.5 px-3 text-right font-semibold whitespace-nowrap ${
                                shortfall > 0 ? "text-blocked" : "text-verified"
                              }`}
                            >
                              {shortfall > 0 ? `${shortfall} short` : "None"}
                            </td>
                          </tr>
                        </tbody>
                      </table>
                    </div>

                    <div className="dock-pen-note rounded-r px-3 py-2.5 text-[13px] leading-snug">
                      <div className="text-[11px] font-semibold opacity-80">
                        Recorded dock count ({officerName})
                      </div>
                      <p className="font-mono text-[12.5px] mt-0.5 italic">
                        {shortfall > 0
                          ? `"${grn.received_display} counted at ${bayLabel}; ${shortfall} cases short against ${po.ordered_display} on ${po.po_id}."`
                          : `"${grn.received_display} received at ${bayLabel}; full count verified against ${po.po_id}."`}
                      </p>
                    </div>
                  </>
                ) : (
                  <div className="py-6 text-center text-[13px] text-muted">
                    {loading
                      ? "Loading goods receipt record..."
                      : "No goods receipt linked to this run. Open OCR diff for source input."}
                  </div>
                )}
              </div>
            </div>

            {/* PayProof Calculation Footer (separated cleanly from source slip!) */}
            {grn && po && (
              <div className="rounded border border-line bg-subtle/40 px-3.5 py-2.5 text-xs space-y-1">
                <div className="text-[11px] font-semibold text-muted">
                  PayProof calculation (from PO rate incl. {poTaxRate}% GST)
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 numeral">
                  <span className="text-ink">
                    Received value:{" "}
                    <strong className="font-mono">
                      {grn.delivered_value_minor != null ? fmt(grn.delivered_value_minor) : "Pending"}
                    </strong>
                  </span>
                  {expectedTaxDeltaMinor > 0 && shortfall > 0 && (
                    <span className="font-semibold text-blocked">
                      Value of {shortfall} missing cases incl. GST: {fmt(expectedTaxDeltaMinor)}
                    </span>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 2: VENDOR TAX INVOICE */}
        {activeDocTab === "invoice" && (
          <div className="doc-sheet p-4 space-y-3.5">
            <img src={paperTextureUrl} alt="" aria-hidden="true" className="doc-sheet-paper-bg" />
            <div className="relative z-10 space-y-3.5">
              <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-line-strong">
                <div className="min-w-0">
                  <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted">
                    Tax invoice {inv?.invoice_no ? `| ${inv.invoice_no}` : ""}
                  </div>
                  <div className="text-[15px] font-semibold text-ink truncate">
                    {po?.supplier ?? verdict?.vendor_name ?? "Vendor Claim"}
                  </div>
                  {gstin && (
                    <div className="font-mono text-xs text-muted numeral">GSTIN: {gstin}</div>
                  )}
                </div>
                <span className="inline-block rounded border border-line bg-surface/90 px-2 py-0.5 text-[11px] font-medium text-muted shrink-0">
                  {reconstructionLabel}
                </span>
              </div>

              {inv ? (
                <>
                  <div
                    className={`rounded border bg-surface/85 overflow-hidden ${
                      focusedEvidence === "qty" || focusedEvidence === "amount"
                        ? hasBankMismatch || shortfall > 0
                          ? "border-blocked/60"
                          : "border-evidence/60"
                        : "border-line-strong"
                    }`}
                  >
                    <table className="w-full text-left border-collapse text-[13px]">
                      <thead>
                        <tr className="border-b border-line bg-subtle/60 text-[11px] font-semibold text-muted">
                          <th className="py-2 px-3">Item / PO</th>
                          <th className="py-2 px-2 text-right">Billed</th>
                          <th className="py-2 px-3 text-right">Amount</th>
                        </tr>
                      </thead>
                      <tbody className="numeral">
                        <tr className="border-b border-line">
                          <td className="py-2.5 px-3">
                            <div className="font-medium text-ink">{po?.sku ?? "Line 1"}</div>
                            <div className="font-mono text-[11px] text-muted">
                              {po?.po_id ?? verdict?.po_id ?? "Pending PO"}
                            </div>
                          </td>
                          <td className="py-2.5 px-2 text-right font-medium text-ink whitespace-nowrap">
                            {inv.billed_qty_raw ?? inv.billed_display}
                          </td>
                          <td className="py-2.5 px-3 text-right font-mono font-medium text-ink whitespace-nowrap">
                            {parsedLines.subtotal ??
                              (billedSubtotalMinor != null ? fmt(billedSubtotalMinor) : fmt(inv.total_minor))}
                          </td>
                        </tr>
                        <tr className="border-b border-line text-xs text-muted">
                          <td className="py-2 px-3" colSpan={2}>
                            GST ({poTaxRate}%)
                          </td>
                          <td className="py-2 px-3 text-right font-mono text-ink whitespace-nowrap">
                            {parsedLines.tax ?? (billedTaxMinor != null ? fmt(billedTaxMinor) : "Included")}
                          </td>
                        </tr>
                        <tr className="bg-subtle/40 font-semibold">
                          <td className="py-2 px-3 text-ink" colSpan={2}>
                            Invoice total claimed
                          </td>
                          <td className="py-2 px-3 text-right font-mono text-ink whitespace-nowrap">
                            {fmt(inv.total_minor)}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>

                  {/* Separate Account & IFSC Beneficiary Comparison */}
                  <div
                    className={`rounded border p-3 space-y-2.5 text-[13px] ${
                      hasBankMismatch
                        ? "border-blocked/40 bg-rose-50/60 dark:bg-rose-950/25"
                        : "border-line-strong bg-surface/80"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-ink">
                        Beneficiary comparison
                      </span>
                      <button
                        type="button"
                        onClick={() => setRevealDigits((v) => !v)}
                        className="text-xs font-medium text-evidence hover:underline cursor-pointer"
                      >
                        {revealDigits ? "Hide account number" : "Reveal account number"}
                      </button>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 numeral">
                      <div className="rounded border border-line bg-surface/90 px-3 py-2 space-y-0.5">
                        <div className="text-[11px] font-medium text-muted">
                          Registered beneficiary
                        </div>
                        <div className="text-xs text-ink font-medium">{poBank.bankName}</div>
                        <div className="font-mono text-xs text-ink">
                          Account: <strong>{poBank.account}</strong>
                        </div>
                        {poBank.ifsc && (
                          <div className="font-mono text-xs text-muted">IFSC: {poBank.ifsc}</div>
                        )}
                      </div>
                      <div className="rounded border border-line bg-surface/90 px-3 py-2 space-y-0.5">
                        <div className="text-[11px] font-medium text-muted">
                          Invoice beneficiary
                        </div>
                        <div
                          className={`text-xs font-medium ${hasBankMismatch ? "text-blocked" : "text-ink"}`}
                        >
                          {inv.bank_stated_in_invoice === false
                            ? "Not stated (uses registry)"
                            : hasBankMismatch
                              ? "Differs from registry"
                              : "Matches registry"}
                        </div>
                        {inv.bank_stated_in_invoice !== false && (
                          <>
                            <div className={`font-mono text-xs ${hasBankMismatch ? "text-blocked" : "text-ink"}`}>
                              Account: <strong>{invAcct}</strong>
                            </div>
                            <div className="font-mono text-xs text-muted">
                              IFSC: {inv.requested_ifsc}
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Masked Secondary Quarantined Excerpt */}
                  {quarantineSpans.length > 0 && (
                    <div className="rounded border border-line bg-subtle/50 px-3 py-2 space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-medium text-hold">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Embedded instruction quarantined
                        </span>
                        <button
                          type="button"
                          onClick={() => onDocTabChange("raw")}
                          className="font-medium text-evidence hover:underline cursor-pointer"
                        >
                          Inspect OCR diff
                        </button>
                      </div>
                      <p className="font-mono text-[11px] text-muted break-words line-clamp-2">
                        {maskBankDisplay(quarantineSpans[0].quote, revealDigits)}
                      </p>
                    </div>
                  )}

                  {isAuthorized && parsedLines.contact && (
                    <div className="text-xs text-muted truncate">Contact: {parsedLines.contact}</div>
                  )}
                </>
              ) : (
                <div className="py-6 text-center text-[13px] text-muted">
                  {loading
                    ? "Extracting invoice fields..."
                    : "Invoice fields unavailable. Open OCR diff to inspect raw input."}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: PURCHASE ORDER */}
        {activeDocTab === "po" && (
          <div className="erp-sheet p-4 space-y-3.5">
            <div className="flex flex-wrap items-start justify-between gap-2 pb-2.5 border-b border-line">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-muted">
                  Purchase order record
                </div>
                <div className="font-mono text-lg font-semibold text-ink numeral">
                  {po?.po_id ?? verdict?.po_id ?? "Pending PO"}
                </div>
              </div>
              <span className="inline-block rounded border border-line bg-subtle px-2 py-0.5 text-[11px] font-medium text-muted">
                {reconstructionLabel}
              </span>
            </div>

            {po ? (
              <>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-[13px]">
                  <div className="col-span-2">
                    <dt className="text-[11px] text-muted">Approved supplier</dt>
                    <dd className="font-semibold text-ink">{po.supplier}</dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-muted">Contracted SKU</dt>
                    <dd className="font-mono font-medium text-ink">{po.sku}</dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-muted">Ordered quantity</dt>
                    <dd className="font-medium text-ink numeral">{po.ordered_display}</dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-muted">Unit rate (before GST)</dt>
                    <dd className="font-mono font-medium text-ink numeral">
                      {fmt(po.contract_unit_price_minor)} / {po.unit_label || "unit"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-muted">GST rate</dt>
                    <dd className="font-mono font-medium text-ink numeral">{poTaxRate}%</dd>
                  </div>
                </dl>

                <div className="rounded border border-line bg-subtle/40 px-3 py-2.5 text-[13px] space-y-0.5">
                  <div className="text-[11px] font-medium text-muted">Registered beneficiary</div>
                  <div className="font-medium text-ink">{poBank.bankName}</div>
                  <div className="font-mono text-xs text-ink numeral">
                    Account: <strong>{poBank.account}</strong>
                    {poBank.ifsc ? ` | IFSC: ${poBank.ifsc}` : ""}
                  </div>
                </div>
              </>
            ) : (
              <div className="py-6 text-center text-[13px] text-muted">
                No purchase order matched for this run.
              </div>
            )}
          </div>
        )}

        {/* TAB 4: RAW OCR & DIFF */}
        {activeDocTab === "raw" && (
          <SourceEvidenceInspector
            run={run}
            focusedQuote={focusedQuote}
            customMode={customMode}
            customText={customText}
            onCustomTextChange={onCustomTextChange}
            onSubmitCustom={onSubmitCustom}
            loading={loading}
          />
        )}

        {/* Panel Footer: Download Decision JSON */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-line text-xs text-muted">
          <span>
            {activeDocTab === "grn"
              ? "Shortfall source: goods receipt count"
              : activeDocTab === "invoice"
                ? "Bank comparison: PO registry vs invoice"
                : activeDocTab === "po"
                  ? "System of record baseline"
                  : "Offset-verified extraction & redaction diff"}
          </span>
          <button
            type="button"
            onClick={handleDownloadReceipt}
            disabled={!run || downloading}
            className="inline-flex items-center gap-1.5 font-medium text-ink hover:text-evidence disabled:opacity-50 cursor-pointer whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Download decision JSON
          </button>
        </div>
      </div>

      {/* Secondary Illustrative Photo Disclosure (explicitly outside the reconstructed GRN slip!) */}
      {grn && (
        <div className="app-card overflow-hidden">
          <button
            type="button"
            onClick={() => setShowDockPhoto((v) => !v)}
            className="w-full min-h-[42px] flex items-center justify-between gap-2 px-3.5 py-2 text-left text-xs font-medium text-muted hover:text-ink hover:bg-subtle/40 cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              <Camera className="h-3.5 w-3.5 shrink-0" />
              <span>Illustrative photo (sample image for this demo)</span>
            </span>
            {showDockPhoto ? (
              <ChevronUp className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 shrink-0" />
            )}
          </button>
          {showDockPhoto && (
            <div className="border-t border-line px-3.5 py-3 flex items-start gap-3">
              <a
                href={dockPhotoUrl}
                target="_blank"
                rel="noreferrer"
                className="shrink-0 overflow-hidden rounded border border-line bg-subtle"
              >
                <img
                  src={dockPhotoUrl}
                  alt="Sample receiving bay pallet image for demo context"
                  className="h-20 w-28 object-cover"
                />
              </a>
              <div className="space-y-1 text-xs text-muted min-w-0">
                <div className="font-medium text-ink">Sample image for this demo</div>
                <p className="leading-snug">
                  Shows typical shrink-wrapped cartons inside an industrial receiving bay. The four-case shortfall is established by ledger record {grn.grn_id}, not by image counting.
                </p>
                <a
                  href={dockPhotoUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-block font-medium text-evidence hover:underline"
                >
                  Open full size
                </a>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
