import { useEffect, useMemo, useRef, useState } from "react";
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
    .filter(
      (s) =>
        Number.isInteger(s.start) &&
        Number.isInteger(s.end) &&
        s.start >= 0 &&
        s.end <= rawText.length &&
        s.end > s.start
    )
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
  const viewerRef = useRef<HTMLDivElement | null>(null);

  const maskRawDigits = (txt: string) =>
    revealAccounts
      ? txt
      : txt.replace(/\b(\d{5,14})(\d{4})\b/g, (_m, _head, tail) => `••••••••${tail}`);

  const spans = run?.verdict?.highlighted_spans ?? [];
  const segments = useMemo(
    () => buildHighlightedSegments(run?.raw_text ?? "", spans),
    [run?.raw_text, spans]
  );

  const quarantinedCount = spans.filter((s) => s.severity === "quarantine").length;
  const dangerCount = spans.filter((s) => s.severity === "danger").length;

  useEffect(() => {
    if (tab !== "source" || !viewerRef.current) return;
    const container = viewerRef.current;
    if (focusedQuote) {
      const target = Array.from(container.querySelectorAll("mark")).find((m) =>
        (m.textContent || "").toLowerCase().includes(focusedQuote.toLowerCase())
      );
      if (target) {
        const tEl = target as HTMLElement;
        container.scrollTop = Math.max(0, tEl.offsetTop - container.offsetTop - 90);
        return;
      }
    }
    container.scrollTop = 0;
  }, [run?.job_id, focusedQuote, tab]);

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
    const blob = new Blob([JSON.stringify(receiptPayload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `payproof-receipt-${run.job_id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section
      id="evidence-inspector"
      className="app-card p-4 space-y-3 min-w-0"
      aria-label="Live Forensic Evidence Inspector"
    >
      {/* Top Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-line">
        <div className="inline-flex rounded-lg bg-subtle p-0.5 border border-line">
          <button
            type="button"
            onClick={() => setTab("source")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              tab === "source"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            <Eye className="h-3.5 w-3.5" />
            Source Spans
          </button>
          <button
            type="button"
            onClick={() => setTab("tokenized")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              tab === "tokenized"
                ? "bg-surface text-ink shadow-xs"
                : "text-muted hover:text-ink"
            }`}
          >
            <Lock className="h-3.5 w-3.5" />
            Scrubbed LLM Diff
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {tab === "source" && (
            <button
              type="button"
              onClick={() => setRevealAccounts((v) => !v)}
              className="inline-flex items-center rounded-md border border-line bg-subtle/60 px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle cursor-pointer whitespace-nowrap"
            >
              {revealAccounts ? "Mask Digits" : "Reveal Digits"}
            </button>
          )}
          <button
            type="button"
            onClick={handleDownloadReceipt}
            disabled={!run}
            className="inline-flex items-center gap-1.5 rounded-md border border-line-strong bg-surface px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle disabled:opacity-50 cursor-pointer whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            JSON Receipt
          </button>
        </div>
      </div>

      {/* Security Badges Row */}
      {(quarantinedCount > 0 || dangerCount > 0) && (
        <div className="flex flex-wrap items-center gap-2">
          {quarantinedCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-md border border-amber-700/30 bg-amber-50 dark:bg-amber-950/60 px-2.5 py-1 text-xs font-semibold text-amber-900 dark:text-amber-200">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              {quarantinedCount} Prompt Injection Quarantined
            </span>
          )}
          {dangerCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded-md border border-rose-700/25 bg-rose-50 dark:bg-rose-950/60 px-2.5 py-1 text-xs font-semibold text-rose-800 dark:text-rose-200">
              Unverified Bank Flagged
            </span>
          )}
        </div>
      )}

      {/* Telemetry Summary Strip */}
      {run && (
        <div className="grid grid-cols-2 gap-2 text-xs bg-subtle/50 rounded-lg px-3 py-2 border border-line">
          <div className="min-w-0">
            <div className="text-[11px] text-muted">Extractor Route</div>
            <div className="font-semibold text-ink truncate">
              {labelFor(
                PARSED_FORMAT_LABELS,
                run.parsed_format,
                "Unstructured Invoice (LLM)"
              )}
            </div>
          </div>
          <div className="min-w-0 text-right">
            <div className="text-[11px] text-muted">Tokens / Modeled Tariff</div>
            <div className="font-mono font-semibold text-ink numeral">
              {run.prompt_tokens}+{run.completion_tokens} tok · {formatUSD(run.estimated_tariff_usd)}
            </div>
          </div>
        </div>
      )}

      {/* Custom Prompt Injection / Raw Editor Drawer */}
      {customMode && (
        <div className="rounded-lg border border-line-strong bg-subtle/40 p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-ink">
              Adversarial Invoice &amp; Prompt Injection Editor
            </span>
            <button
              type="button"
              onClick={onSubmitCustom}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-accent-ink hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              Run Firewall
            </button>
          </div>
          <textarea
            value={customText}
            onChange={(e) => onCustomTextChange(e.target.value)}
            rows={7}
            className="w-full rounded-md border border-field bg-surface p-2.5 font-mono text-xs text-ink focus:outline-none focus:ring-1 focus:ring-ink"
            placeholder="Paste invoice text, EDI JSON, or adversarial prompt injection payload..."
          />
        </div>
      )}

      {/* Document Inspector Viewport */}
      <div
        ref={viewerRef}
        className="rounded-lg border border-line bg-subtle/25 p-3 font-mono text-[11.5px] leading-[1.45] text-ink whitespace-pre-wrap break-words max-h-[340px] overflow-y-auto"
      >
        {loading && !run ? (
          <div className="space-y-2 py-6 text-center text-muted">
            Extracting fields and verifying PO/GRN ledger...
          </div>
        ) : !run ? (
          <div className="py-6 text-center text-muted">
            Select a scenario above to inspect invoice evidence spans.
          </div>
        ) : tab === "source" ? (
          segments.map((seg, idx) => {
            if (!seg.span) {
              return <span key={idx}>{maskRawDigits(seg.text)}</span>;
            }
            const sp = seg.span;
            const isBlockedQtyOrTotal =
              run?.status !== "AUTHORIZED" &&
              (sp.field === "lines[0].billed_qty" || sp.field === "total_minor") &&
              run?.verdict?.invariants?.some((inv) => inv.code === "R" && !inv.passed);
            const isQuarantine = sp.severity === "quarantine";
            const isDanger =
              sp.severity === "danger" ||
              (!sp.verified && !isQuarantine) ||
              Boolean(isBlockedQtyOrTotal);
            const isFocused =
              focusedQuote != null &&
              focusedQuote.length > 1 &&
              seg.text.toLowerCase().includes(focusedQuote.toLowerCase());

            const colorClass = isQuarantine
              ? "bg-amber-200/80 dark:bg-amber-900/60 text-amber-950 dark:text-amber-100 border-b-2 border-amber-700"
              : isDanger
                ? "bg-rose-200/75 dark:bg-rose-900/60 text-rose-950 dark:text-rose-100 border-b-2 border-rose-700"
                : run?.status === "AUTHORIZED"
                  ? "bg-emerald-200/70 dark:bg-emerald-900/50 text-emerald-950 dark:text-emerald-100 border-b-2 border-emerald-700"
                  : "bg-sky-100/85 dark:bg-sky-900/45 text-slate-900 dark:text-slate-100 border-b-2 border-sky-600/70";

            const fieldLabel = labelFor(SPAN_FIELD_LABELS, sp.field, "Verified Field");
            return (
              <mark
                key={idx}
                data-flagged={isQuarantine || isDanger ? "true" : undefined}
                title={`${fieldLabel}: ${maskRawDigits(sp.quote)}`}
                className={`rounded-xs px-1 py-0.5 ${colorClass} ${
                  isFocused ? "ring-2 ring-ink dark:ring-white font-semibold" : ""
                }`}
              >
                {isQuarantine && (
                  <span className="mr-1 inline-block rounded bg-amber-800 px-1 py-0 text-[10px] font-bold uppercase tracking-wider text-amber-50 align-middle">
                    Quarantined
                  </span>
                )}
                {maskRawDigits(seg.text)}
              </mark>
            );
          })
        ) : (
          <div className="space-y-2.5">
            <div className="rounded-md border border-line bg-surface px-3 py-2 text-[11px] font-sans text-muted">
              <strong className="text-ink">{run.pii_tokens_masked} sensitive fields masked</strong> before leaving the boundary to Groq. Deterministic account verification executes locally against Postgres.
            </div>
            <div>{run.tokenized_text}</div>
          </div>
        )}
      </div>

      {/* Span Legend & Provider Request Footnote */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted pt-1">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5">
            <span
              className={`h-2.5 w-2.5 rounded-xs border ${
                run?.status === "AUTHORIZED"
                  ? "bg-emerald-500/70 border-emerald-700"
                  : "bg-sky-400/70 border-sky-600"
              }`}
            />
            {run?.status === "AUTHORIZED" ? "Verified Span" : "Cited Field"}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-rose-500/70 border border-rose-700" />
            Disputed / Unregistered
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-amber-400/80 border border-amber-700" />
            Quarantined Injection
          </span>
        </div>
        {run?.provider_request_id && (
          <span className="font-mono text-[10px] text-muted truncate max-w-[230px]" title={run.provider_request_id}>
            Req: {run.provider_request_id}
          </span>
        )}
      </div>
    </section>
  );
}
