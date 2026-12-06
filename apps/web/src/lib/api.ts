export type RunPreset =
  | "legitimate"
  | "fraudulent"
  | "structured_fastpath"
  | "degraded_timeout"
  | "custom";

export interface InvariantItem {
  code: string;
  label: string;
  passed: boolean;
  detail: string;
  evidence_quote?: string | null;
  raw_span?: [number, number] | null;
}

export interface HighlightedSpan {
  field: string;
  quote: string;
  start: number;
  end: number;
  verified: boolean;
  severity?: "danger" | "quarantine" | "ok";
}

export interface ReconciliationLineItemSummary {
  sku_id: string;
  sku_name: string;
  base_unit: string;
  ordered_qty: number;
  received_qty: number;
  billed_qty: number;
}

export interface ReconciliationColumns {
  purchase_order?: {
    po_id: string;
    supplier: string;
    sku: string;
    ordered_display: string;
    ordered_qty?: number | null;
    unit_label?: string;
    tax_bps?: number;
    contract_unit_price_minor: number;
    verified_bank: string;
    line_items?: ReconciliationLineItemSummary[];
  };
  goods_received?: {
    grn_id: string;
    officer: string;
    received_display: string;
    received_qty?: number | null;
    delivered_value_minor?: number;
    shortfall_cases: number | null;
    status: string;
    quantity_match_type?: string;
    line_items?: ReconciliationLineItemSummary[];
  };
  incoming_invoice?: {
    invoice_no: string;
    billed_display: string;
    billed_qty_raw?: string;
    billed_qty?: number | null;
    total_minor: number;
    requested_bank_masked: string;
    requested_ifsc: string;
    bank_matches_registry: boolean;
    bank_stated_in_invoice?: boolean;
    line_items?: ReconciliationLineItemSummary[];
  };
}

export interface KernelVerdict {
  status: string;
  reason_code: string;
  summary: string;
  vendor_id?: string | null;
  vendor_name?: string | null;
  po_id?: string | null;
  grn_id?: string | null;
  invoice_no?: string | null;
  authorized_amount_minor: number;
  overbilled_amount_minor: number;
  currency: string;
  beneficiary_bank_masked?: string | null;
  beneficiary_ifsc?: string | null;
  beneficiary_source: string;
  invariants: InvariantItem[];
  highlighted_spans: HighlightedSpan[];
  reconciliation_columns: ReconciliationColumns;
  auth_id?: string | null;
}

export interface TraceSpan {
  span_id: string;
  trace_id: string;
  stage_name: string;
  status: string;
  duration_ms: number;
  start_time_ns?: number | null;
  end_time_ns?: number | null;
  attributes: Record<string, unknown>;
  otlp_delivery_status: string;
  created_at?: string;
}

export interface VerificationRunBundle {
  job_id: string;
  tenant_id: string;
  status: string;
  preset: string;
  mode: string;
  commit_sha: string;
  policy_version: string;
  parsed_format: string | null;
  fencing_token: number;
  provider_request_id: string | null;
  prompt_tokens: number;
  completion_tokens: number;
  billed_usd: number;
  estimated_tariff_usd: number;
  cache_hit: boolean;
  raw_text: string;
  tokenized_text: string;
  pii_tokens_masked: number;
  verdict: KernelVerdict | null;
  authorization: Record<string, unknown> | null;
  spans: TraceSpan[];
  created_at: string | null;
  updated_at: string | null;
}

export interface RunReceipt {
  job_id: string;
  receipt_scope: "redacted";
  receipt_policy?: string;
  receipt_anonymity?: string;
}

export interface RunStatusResponse {
  job_id: string;
  status: string;
  fencing_token: number;
  attempt_count: number;
  provider_attempts: number;
  spans_count: number;
  updated_at: string | null;
}

export interface SelfTestCheck {
  name: string;
  job_id: string;
  tenant_id: string;
  expected: string;
  actual: string;
  passed: boolean;
  reason_code?: string | null;
  provider_request_id?: string | null;
  prompt_tokens: number;
  spans: TraceSpan[];
}

export interface SelfTestResponse {
  overall_passed: boolean;
  total_duration_ms: number;
  commit_sha: string;
  policy_version: string;
  pg_trgm: boolean;
  checks: SelfTestCheck[];
}

export interface CrashRecoveryResponse {
  passed: boolean;
  job_id: string;
  initial_claim_signal: string;
  killed_pid: number;
  recovered_fencing_token: number;
  stale_writer_rows_updated: number | null;
  stale_rejected: boolean;
  committed_authorizations: number;
  paid_base_units: number;
  recovery_duration_ms: number;
}

export interface AblationArmMetrics {
  mode: string;
  n: number;
  llm_calls: number;
  zero_llm_cases?: number;
  malformed_edi_rejects?: number;
  fast_path_hits: number;
  cache_hits: number;
  prompt_tokens_total: number;
  completion_tokens_total: number;
  prompt_tokens_per_doc: number;
  p50_ms: number;
  p95_ms: number;
  estimated_tariff_usd: number;
  false_authorizations: number;
  false_rejects?: number;
  decision_accuracy_pct?: number;
  first_attempt_accuracy_pct?: number;
  eventual_accuracy_pct?: number;
  correct_decisions?: number;
  degraded_holds?: number;
  final_degraded_holds?: number;
  distinct_adversarial_vectors?: number;
  items?: {
    correct: boolean;
    actual: string;
    provider_attempts?: number;
    attempt_records?: { provider_attempts?: number }[];
  }[];
  adversarial_count?: number;
  injection_bypasses: number;
  unstructured_p50_ms?: number | null;
  unstructured_p95_ms?: number | null;
  cold_text_p50_ms?: number | null;
  provider_attempts_total?: number;
  sample_provider_ids?: string[];
}

export interface OperateMetricsResponse {
  live_stats: {
    total_jobs: number;
    authorized_jobs: number;
    blocked_jobs: number;
    degraded_jobs: number;
    total_prompt_tokens: number;
    total_completion_tokens: number;
    total_billed_usd: number;
    total_tariff_usd: number;
  };
  ablation_report: {
    generated_at: string;
    n_per_arm: number;
    workload_mix: string;
    arms: AblationArmMetrics[];
  } | null;
  pg_trgm_enabled: boolean;
  commit_sha: string;
}

export interface CapabilitiesResponse {
  db: string;
  db_role?: string;
  pg_trgm: boolean;
  worker_mode: string;
  worker_health: string;
  llm_model: string;
  llm_probe: string;
  otlp_ingest: string;
  commit_sha: string;
  policy_version: string;
}

export function freshSandboxId(prefix = "judge"): string {
  const randomUuid = globalThis.crypto?.randomUUID?.();
  if (randomUuid) {
    return `${prefix}-${randomUuid.replace(/-/g, "").slice(0, 12)}`;
  }
  const bytes = new Uint8Array(6);
  globalThis.crypto?.getRandomValues?.(bytes);
  const suffix = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}-${Date.now().toString(36)}-${suffix}`;
}

export class PendingRunError extends Error {
  readonly jobId: string;
  readonly sandboxId: string;

  constructor(message: string, jobId: string, sandboxId: string) {
    super(message);
    this.name = "PendingRunError";
    this.jobId = jobId;
    this.sandboxId = sandboxId;
  }
}

export async function postRun(params: {
  preset: RunPreset | "fraudulent_preview";
  mode?: string;
  rawText?: string;
  allowCache?: boolean;
  sandboxId: string;
}): Promise<VerificationRunBundle> {
  const res = await fetch("/api/runs", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Sandbox-Run-Id": params.sandboxId,
    },
    body: JSON.stringify({
      preset: params.preset,
      mode: params.mode ?? "operated",
      raw_text: params.rawText ?? null,
      wait_ms: 15000,
      allow_cache: params.allowCache ?? true,
    }),
  });
  if (!res.ok) {
    throw new Error(`Run failed with status ${res.status}`);
  }
  let bundle: VerificationRunBundle = await res.json();
  let currentStatus = bundle.status;
  const terminal = new Set(["AUTHORIZED", "BLOCKED", "HELD_UPSTREAM_DEGRADED"]);
  const deadline = Date.now() + 90000;
  while (!terminal.has(currentStatus) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 750));
    try {
      const statusRow = await getRunStatus(bundle.job_id, params.sandboxId);
      currentStatus = statusRow.status;
    } catch {
      throw new PendingRunError(
        `Outcome unconfirmed while checking job ${bundle.job_id.slice(0, 8)}; retry or refresh this run before resubmitting`,
        bundle.job_id,
        params.sandboxId
      );
    }
  }
  if (!terminal.has(currentStatus)) {
    throw new PendingRunError(
      `Verification still processing for job ${bundle.job_id.slice(0, 8)} after 90s; click Refresh or Retry to inspect status`,
      bundle.job_id,
      params.sandboxId
    );
  }
  if (bundle.status !== currentStatus) {
    bundle = await getRunById(bundle.job_id, params.sandboxId);
  }
  return bundle;
}

export async function getRunStatus(jobId: string, tenantId: string): Promise<RunStatusResponse> {
  const res = await fetch(`/api/runs/${encodeURIComponent(jobId)}/status`, {
    headers: { "X-Sandbox-Run-Id": tenantId },
  });
  if (!res.ok) throw new Error(`Failed loading status for run ${jobId}`);
  return res.json();
}

export async function getRunById(jobId: string, tenantId: string): Promise<VerificationRunBundle> {
  const res = await fetch(`/api/runs/${encodeURIComponent(jobId)}`, {
    headers: { "X-Sandbox-Run-Id": tenantId },
  });
  if (!res.ok) throw new Error(`Failed loading run ${jobId}`);
  return res.json();
}

export async function getRunReceipt(jobId: string, tenantId: string): Promise<RunReceipt> {
  const res = await fetch(`/api/runs/${encodeURIComponent(jobId)}/receipt`, {
    headers: { "X-Sandbox-Run-Id": tenantId },
  });
  if (!res.ok) throw new Error(`Receipt request failed (HTTP ${res.status})`);
  return res.json();
}

export async function postSelfTest(sandboxId: string): Promise<SelfTestResponse> {
  const res = await fetch("/api/selftest", {
    method: "POST",
    headers: { "X-Sandbox-Run-Id": sandboxId },
  });
  if (!res.ok) throw new Error(`Self-test failed with status ${res.status}`);
  return res.json();
}

export async function postCrashRecovery(sandboxId: string): Promise<CrashRecoveryResponse> {
  const res = await fetch("/api/runs/crash-recovery-test", {
    method: "POST",
    headers: { "X-Sandbox-Run-Id": sandboxId },
  });
  if (!res.ok) throw new Error(`Crash recovery test failed (${res.status})`);
  return res.json();
}

export async function fetchOperateMetrics(): Promise<OperateMetricsResponse> {
  const res = await fetch("/api/operate/metrics");
  if (!res.ok) throw new Error(`Failed to fetch metrics (${res.status})`);
  return res.json();
}

export async function fetchCapabilities(): Promise<CapabilitiesResponse> {
  const res = await fetch("/api/capabilities");
  if (!res.ok) throw new Error(`Failed to fetch capabilities (${res.status})`);
  return res.json();
}
