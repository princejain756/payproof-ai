import { useMemo, useState } from "react";
import { Download, Eye, Lock, Play, ShieldAlert } from "lucide-react";
import type { HighlightedSpan, VerificationRunBundle } from "../lib/api";
import {
  formatUSD,
  labelFor,
  PARSED_FORMAT_LABELS,
  SPAN_FIELD_LABELS,
} from "../lib/displayLabels";

interface SourceEvidenceInspectorProps {
  run: VerificationRunBundle | null;
  focusedQuote: string | null;
  customMode: boolean;
  customText: string;
  onCustomTextChange: (text: string) => void;
  onSubmitCustom: () => void;
  loading: boolean;
}

interface Segment {
  text: string;
  span?: HighlightedSpan;
}

function buildHighlightedSegments(rawText: string, spans: HighlightedSpan[]): Segment[] {
  if (!rawText) return [];
  const valid = spans
    .filter((s) => Number.isInteger(s.start) && Number.isInteger(s.end) && s.start >= 0 && s.end <= rawText.length && s.end > s.start)
    .sort((a, b) => a.start - b.start || (a.severity === "quarantine" ? -1 : 1));

  const clean: HighlightedSpan[] = [];
  let cursor = 0;
  for (const sp of valid) {
    if (sp.start >= cursor) {
      clean.push(sp);
      cursor = sp.end;
    }
  }

  const out: Segment[] = [];
  let idx = 0;
  for (const sp of clean) {
    if (sp.start > idx) {
      out.push({ text: rawText.slice(idx, sp.start) });
    }
    out.push({ text: rawText.slice(sp.start, sp.end), span: sp });
    idx = sp.end;
  }
  if (idx < rawText.length) {
    out.push({ text: rawText.slice(idx) });
  }
  return out;
}

export function SourceEvidenceInspector({
  run,
  focusedQuote,
  customMode,
  customText,
  onCustomTextChange,
  onSubmitCustom,
  loading,
}: SourceEvidenceInspectorProps) {
  const [tab, setTab] = useState<"source" | "tokenized">("source");
  const [revealAccounts, setRevealAccounts] = useState(false);

  const maskRawDigits = (txt: string) =>
    revealAccounts ? txt : txt.replace(/\b(\d{5,14})(\d{4})\b/g, (_m, _head, tail) => `••••••••${tail}`);

  const spans = run?.verdict?.highlighted_spans ?? [];
  const segments = useMemo(
    () => buildHighlightedSegments(run?.raw_text ?? "", spans),
    [run?.raw_text, spans]
  );

  const quarantinedCount = spans.filter((s) => s.severity === "quarantine").length;
  const dangerCount = spans.filter((s) => s.severity === "danger").length;

  function handleDownloadReceipt() {
    if (!run) return;
    const receiptPayload = {
      job_id: run.job_id,
      tenant_id: run.tenant_id,
      status: run.status,
      commit_sha: run.commit_sha,
      policy_version: run.policy_version,
      fencing_token: run.fencing_token,
      provider_request_id: run.provider_request_id,
      prompt_tokens: run.prompt_tokens,
      completion_tokens: run.completion_tokens,
      billed_usd: run.billed_usd,
      estimated_tariff_usd: run.estimated_tariff_usd,
      verdict: run.verdict,
      authorization: run.authorization,
      spans: run.spans,
    };
    const blob = new Blob([JSON.stringify(receiptPayload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `payproof-receipt-${run.job_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="app-card p-4 space-y-3" aria-label="Source Document and Evidence Inspector">
      {/* Fixed Toolbar Row: Tabs stay locked left, Receipt stays locked right */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-line">
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex rounded-lg bg-subtle p-0.5 border border-line">
            <button
              type="button"
              onClick={() => setTab("source")}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                tab === "source" ? "bg-surface text-ink shadow-xs" : "text-muted hover:text-ink"
              }`}
            >
              <Eye className="h-3.5 w-3.5" />
              Source Document &amp; Highlights
            </button>
            <button
              type="button"
              onClick={() => setTab("tokenized")}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                tab === "tokenized" ? "bg-surface text-ink shadow-xs" : "text-muted hover:text-ink"
              }`}
            >
              <Lock className="h-3.5 w-3.5" />
              PII-Scrubbed LLM Input
            </button>
          </div>

          {quarantinedCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-md border border-amber-700/30 bg-amber-50 dark:bg-amber-950/60 px-2.5 py-1 text-xs font-semibold text-amber-900 dark:text-amber-200">
              <ShieldAlert className="h-3.5 w-3.5" />
              {quarantinedCount} Prompt Injection Quarantined
            </span>
          )}
          {dangerCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-md border border-red-700/25 bg-red-50 dark:bg-red-950/60 px-2.5 py-1 text-xs font-semibold text-red-800 dark:text-red-200">
              Unverified Bank Flagged
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {tab === "source" && (
            <button
              type="button"
              onClick={() => setRevealAccounts((v) => !v)}
              className="inline-flex items-center rounded-md border border-line bg-subtle/60 px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle cursor-pointer whitespace-nowrap"
            >
              {revealAccounts ? "Mask Account Digits" : "Reveal Account Digits"}
            </button>
          )}
          <button
            type="button"
            onClick={handleDownloadReceipt}
            disabled={!run}
            className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-surface px-3 py-1.5 text-xs font-medium text-ink hover:bg-subtle disabled:opacity-50 cursor-pointer whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            JSON Receipt
          </button>
        </div>
      </div>

      {/* Deterministic Telemetry & Token Metadata Row (stable height, zero toolbar wrapping) */}
      {run && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted bg-subtle/40 rounded-lg px-3 py-2 border border-line">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span>
              Extractor Route:{" "}
              <strong className="text-ink">
                {labelFor(PARSED_FORMAT_LABELS, run.parsed_format, "Unstructured Invoice (LLM)")}
              </strong>
            </span>
            <span className="font-mono numeral">
              Tokens: {run.prompt_tokens} in / {run.completion_tokens} out
            </span>
            <span className="font-mono numeral">
              Actual Spend: {formatUSD(run.billed_usd)} · Est. OpenAI List Tariff:{" "}
              {formatUSD(run.estimated_tariff_usd)}
            </span>
          </div>
          {run.provider_request_id && (
            <span className="font-mono text-[11px] text-muted break-all">
              Req ID: {run.provider_request_id}
            </span>
          )}
        </div>
      )}

      {customMode ? (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted">
              Edit invoice text or paste an adversarial directive to test live extraction and deterministic kernel guards.
            </p>
            <button
              type="button"
              onClick={onSubmitCustom}
              disabled={loading || !customText.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-accent-ink hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              Run Custom Verification
            </button>
          </div>
          <textarea
            value={customText}
            onChange={(e) => onCustomTextChange(e.target.value)}
            rows={7}
            className="w-full rounded-lg border border-line-strong bg-subtle/40 p-3 font-mono text-xs leading-relaxed text-ink focus:outline-none focus:ring-2 focus:ring-ink/20"
            aria-label="Custom invoice payload"
          />
        </div>
      ) : null}

      {tab === "source" ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 items-start min-w-0">
          <pre className="lg:col-span-8 min-w-0 w-full rounded-lg border border-line bg-subtle/45 p-3.5 font-mono text-[13px] leading-relaxed text-ink whitespace-pre-wrap break-words overflow-x-auto max-h-72">
            {run ? (
              segments.map((seg, i) => {
                const displayTxt = maskRawDigits(seg.text);
                if (!seg.span) return <span key={i}>{displayTxt}</span>;
                const sp = seg.span;
                const isFocused = focusedQuote && sp.quote.includes(focusedQuote);
                if (sp.severity === "quarantine") {
                  return (
                    <mark
                      key={i}
                      title="Untrusted override text quarantined before policy decisions"
                      className="rounded border border-dashed border-amber-700 bg-amber-100/90 dark:bg-amber-950/70 px-1 py-0.5 text-amber-950 dark:text-amber-200"
                    >
                      {displayTxt}
                    </mark>
                  );
                }
                if (sp.severity === "danger") {
                  return (
                    <mark
                      key={i}
                      title="Unverified remittance claim flagged by SettlementKernel"
                      className={`rounded border border-red-700 bg-red-100 dark:bg-red-950/80 px-1 py-0.5 text-red-950 dark:text-red-200 underline decoration-red-700 ${
                        isFocused ? "ring-2 ring-red-700" : ""
                      }`}
                    >
                      {displayTxt}
                    </mark>
                  );
                }
                return (
                  <mark
                    key={i}
                    title={labelFor(SPAN_FIELD_LABELS, sp.field, "Verified Evidence")}
                    className={`rounded bg-emerald-100/90 dark:bg-emerald-950/70 px-1 py-0.5 text-emerald-950 dark:text-emerald-200 ${
                      isFocused ? "ring-2 ring-emerald-700" : ""
                    }`}
                  >
                    {displayTxt}
                  </mark>
                );
              })
            ) : (
              "Loading invoice verification..."
            )}
          </pre>

          <div className="lg:col-span-4 min-w-0 w-full rounded-lg border border-line bg-subtle/30 p-3 space-y-2 max-h-72 overflow-y-auto">
            <div className="text-xs font-semibold uppercase tracking-wider text-ink">
              Extracted Source Spans ({spans.length})
            </div>
            {spans.length === 0 ? (
              <p className="text-xs text-muted">No grounded spans recorded for this run.</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {spans.map((sp, idx) => (
                  <li
                    key={`${sp.field}-${sp.start}-${idx}`}
                    className="rounded-md border border-line bg-surface px-2.5 py-2 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`text-[11px] font-semibold uppercase tracking-wide ${
                          sp.severity === "quarantine"
                            ? "text-amber-900 dark:text-amber-200"
                            : sp.severity === "danger"
                              ? "text-red-900 dark:text-red-200"
                              : "text-emerald-900 dark:text-emerald-200"
                        }`}
                      >
                        {sp.severity === "danger"
                          ? "Rejected Invoice Claim"
                          : labelFor(SPAN_FIELD_LABELS, sp.field, "Verified Claim")}
                      </span>
                      <span className="font-mono text-[11px] text-muted shrink-0 numeral">
                        chars {sp.start}:{sp.end}
                      </span>
                    </div>
                    <p className="font-mono text-xs text-ink break-words leading-snug">
                      {sp.field === "unregistered_bank_account" && /^\d{9,18}$/.test(sp.quote.trim())
                        ? `••${sp.quote.trim().slice(-4)} (unverified claim)`
                        : sp.quote}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      ) : (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
            <span>
              Deterministic scrubber masked{" "}
              <strong className="text-ink numeral">{run?.pii_tokens_masked ?? 0}</strong> sensitive
              fields before external LLM extraction.
            </span>
            <span className="font-mono text-xs text-muted">
              Trusted Registry Bound in Kernel (Never Sent Raw)
            </span>
          </div>
          <pre className="rounded-lg border border-line bg-subtle/45 p-3.5 font-mono text-[13px] leading-relaxed text-ink whitespace-pre-wrap break-words max-h-72 overflow-y-auto">
            {run?.tokenized_text || "No tokenized payload available."}
          </pre>
        </div>
      )}
    </section>
  );
}
