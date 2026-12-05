/**
 * Display formatting helpers, normalized enum labels, and freeze-free theme switcher.
 * Guarantees raw database enums or UPPER_SNAKE_CASE codes never surface in rendered UI.
 */

export function formatINRFromMinor(
  minorUnits: number | string | null | undefined,
  options?: { decimals?: number }
): string {
  const n = typeof minorUnits === "string" ? Number(minorUnits) : Number(minorUnits ?? 0);
  const safeRupees = Number.isFinite(n) ? n / 100 : 0;
  const decimals = options?.decimals ?? (Number.isInteger(safeRupees) ? 0 : 2);
  const formatter = new Intl.NumberFormat("en-IN", {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
  const sign = safeRupees < 0 ? "-" : "";
  return `${sign}₹${formatter.format(Math.abs(safeRupees))}`;
}

export function formatMoneyFromMinor(minor: number, currency: string): string {
  return new Intl.NumberFormat(currency === "INR" ? "en-IN" : "en-US", {
    style: "currency",
    currency,
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(minor / 100);
}

export function formatUSD(value: number | null | undefined): string {
  const safe = Number.isFinite(Number(value)) ? Number(value) : 0;
  if (safe === 0) return "$0.00";
  if (safe < 0.01) return `$${safe.toFixed(5)}`;
  return `$${safe.toFixed(4)}`;
}

export function formatCount(value: number | null | undefined): string {
  const n = Number(value);
  const safe = Number.isFinite(n) ? Math.trunc(n) : 0;
  return new Intl.NumberFormat("en-IN").format(safe);
}

export function labelFor(
  labels: Readonly<Record<string, string>>,
  value: string | null | undefined,
  fallback: string
): string {
  const key = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (!key) return fallback;
  return Object.hasOwn(labels, key) ? labels[key] : fallback;
}

export const VERDICT_STATUS_LABELS: Readonly<Record<string, string>> = {
  authorized: "Authorization Cleared",
  blocked: "Payment Blocked",
  held_upstream_degraded: "Held for Safety",
  processing: "Verifying Invoice",
  queued: "Queued",
};

export const REASON_CODE_LABELS: Readonly<Record<string, string>> = {
  verified_three_way_match: "Verified Three-Way Match",
  short_ship_and_bank_swap: "4 Cases Missing & Unregistered Bank Swap",
  unregistered_bank_account: "Unregistered Bank Account",
  duplicate_invoice_replay: "Duplicate Invoice Replay",
  short_ship_variance: "Short-Ship Variance",
  arithmetic_mismatch: "Arithmetic Mismatch",
  insufficient_evidence: "Insufficient Grounding",
  unknown_supplier: "Unknown Supplier",
  conflicting_po_references: "Conflicting PO References",
  missing_po: "Missing Purchase Order",
  stale_fencing_token: "Stale Fencing Token",
  extraction_unavailable: "Extraction Unavailable",
  simulated_upstream_timeout_504: "Model Timeout Fail-Safe (504)",
  upstream_http_429: "Provider Rate-Limit Fail-Safe (429)",
  upstream_http_404: "Model Unavailable Fail-Safe (404)",
  upstream_http_413: "Provider Payload-Cap Fail-Safe (413)",
  upstream_http_503: "Provider Unavailable Fail-Safe (503)",
  upstream_http_504: "Provider Gateway Timeout Fail-Safe (504)",
};

export function formatReasonCode(code: string | null | undefined): string {
  const raw = typeof code === "string" ? code.trim() : "";
  if (!raw) return "Verification Check";
  const key = raw.toLowerCase();
  if (Object.hasOwn(REASON_CODE_LABELS, key)) {
    return REASON_CODE_LABELS[key];
  }
  const httpMatch = /^upstream_http_(\d+)$/.exec(key);
  if (httpMatch) {
    return `Provider Fail-Safe (HTTP ${httpMatch[1]})`;
  }
  return key
    .split("_")
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

export const PARSED_FORMAT_LABELS: Readonly<Record<string, string>> = {
  fixture_preview: "Bundled Demo Extraction (0 LLM Tokens)",
  unstructured_text: "Unstructured Invoice (LLM)",
  structured_edi_json: "Structured EDI (0 LLM Tokens)",
  replay_cache: "Replay Cache (0 LLM Tokens)",
};

export const STAGE_LABELS: Readonly<Record<string, string>> = {
  request_validation_and_enqueue: "Validate & Enqueue",
  job_lease_fencing: "DB Lease & Fencing",
  pii_tokenization: "PII Scrub & Bank Scan",
  sku_retrieval_and_extract: "SKU Retrieval & Extract",
  settlement_kernel_and_commit: "Kernel & Commit",
};

export const SPAN_FIELD_LABELS: Readonly<Record<string, string>> = {
  invoice_no: "Invoice Number",
  po_number: "Purchase Order Ref",
  vendor_id: "Supplier ID",
  vendor_name: "Supplier Legal Name",
  line_item: "Billed Line Item",
  billed_qty: "Billed Quantity",
  total_minor: "Grand Total",
  remittance_account: "Verified Bank Ref",
  remittance_ifsc: "IFSC Code",
  unregistered_bank_account: "Unregistered Bank Account",
  quarantined_injection: "Quarantined Prompt Injection",
  evidence: "Verified Field",
};

export const MODE_LABELS: Readonly<Record<string, string>> = {
  operated: "Operated Stack",
  routing_only: "Routing + EDI",
  retrieval_only: "Top-5 Retrieval",
  reference: "Reference (250 SKU)",
};

export function otlpDeliveryLabel(raw: string | null | undefined): string {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "http_201") return "Infriqa OTLP Gateway: HTTP 201 Created";
  if (s === "http_200") return "Infriqa OTLP Gateway: HTTP 200 OK";
  if (s === "recorded_local") return "Local Postgres Span Log";
  if (s === "local_only") return "Local Store";
  if (s.startsWith("http_")) return `Infriqa OTLP Gateway: HTTP ${s.replace("http_", "")}`;
  return "Trace Queued";
}

export function applyThemeWithoutFreeze(next: "light" | "dark"): void {
  const root = document.documentElement;
  root.classList.add("theme-switching");
  root.classList.toggle("dark", next === "dark");
  void root.offsetHeight;
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      root.classList.remove("theme-switching");
    });
  });
}
