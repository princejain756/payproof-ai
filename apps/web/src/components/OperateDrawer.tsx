import { Activity, Cpu, RefreshCw, ShieldCheck } from "lucide-react";
import type {
  CapabilitiesResponse,
  CrashRecoveryResponse,
  OperateMetricsResponse,
  VerificationRunBundle,
} from "../lib/api";
import {
  formatCount,
  formatUSD,
  labelFor,
  MODE_LABELS,
  otlpDeliveryLabel,
  STAGE_LABELS,
} from "../lib/displayLabels";

interface OperateDrawerProps {
  run: VerificationRunBundle | null;
  metrics: OperateMetricsResponse | null;
  capabilities: CapabilitiesResponse | null;
  crashResult: CrashRecoveryResponse | null;
  crashLoading: boolean;
  onRunCrashTest: () => void;
  onRefreshMetrics: () => void;
}

export function OperateDrawer({
  run,
  metrics,
  capabilities,
  crashResult,
  crashLoading,
  onRunCrashTest,
  onRefreshMetrics,
}: OperateDrawerProps) {
  const spans = run?.spans ?? [];
  const totalMs = Math.max(
    1,
    spans.reduce((acc, sp) => acc + (Number(sp.duration_ms) || 0), 0)
  );
  const otlpStatus =
    spans.find((s) => s.otlp_delivery_status && s.otlp_delivery_status !== "recorded_local")
      ?.otlp_delivery_status ?? spans[0]?.otlp_delivery_status;

  let runningStart = 0;
  const timelineSpans = spans.map((sp) => {
    const dur = Math.max(0.1, Number(sp.duration_ms) || 0);
    const startOffset = runningStart;
    runningStart += dur;
    const leftPct = Math.min(99.2, (startOffset / totalMs) * 100);
    const widthPct = Math.min(100 - leftPct, Math.max(0.8, (dur / totalMs) * 100));
    return {
      ...sp,
      startOffset,
      dur,
      leftPct,
      widthPct,
    };
  });

  const live = metrics?.live_stats;
  const accounted =
    (live?.authorized_jobs ?? 0) + (live?.blocked_jobs ?? 0) + (live?.degraded_jobs ?? 0);
  const inFlightOrTestJobs = Math.max(0, (live?.total_jobs ?? 0) - accounted);
  const fastStageMs = timelineSpans
    .filter((s) => s.dur < 15)
    .reduce((acc, s) => acc + s.dur, 0);

  return (
    <section
      id="operate-drawer"
      className="space-y-4 pt-3 border-t border-line min-w-0"
      aria-label="Execution Telemetry and Operate Controls"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-base font-semibold tracking-tight text-ink">
            Operate Telemetry, Worker Fencing &amp; Cost Ablation
          </h2>
          <p className="text-[13px] text-muted">
            OTLP export to Infriqa gateway (<code className="font-mono">/api/agent-ops/traces/ingest/otel-json</code>), PostgreSQL lease fencing, and 4-arm ablation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {capabilities && (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink">
              <Cpu className="h-3.5 w-3.5 text-emerald-800 shrink-0" />
              <span>Worker /healthz: {capabilities.worker_health.replace("http_", "HTTP ")}</span>
              <span className="text-muted">|</span>
              <span>pg_trgm: {capabilities.pg_trgm ? "On" : "Off"}</span>
            </span>
          )}
          <button
            type="button"
            onClick={onRefreshMetrics}
            className="inline-flex items-center gap-1 rounded-md border border-line-strong bg-surface px-2.5 py-1 text-xs font-medium text-ink hover:bg-subtle cursor-pointer"
          >
            <RefreshCw className="h-3 w-3" />
            Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 min-w-0">
        {/* Shared-Axis Millisecond Timeline */}
        <div className="app-card lg:col-span-7 p-4 space-y-3 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-ink shrink-0" />
              <h3 className="text-sm font-semibold text-ink">Run Stage Timeline (Linear ms Scale)</h3>
            </div>
            <span className="rounded border border-emerald-800/20 bg-emerald-50 dark:bg-emerald-950/60 px-2.5 py-0.5 text-xs font-semibold text-emerald-950 dark:text-emerald-200">
              {otlpDeliveryLabel(otlpStatus)}
            </span>
          </div>

          {run ? (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <div className="rounded-lg bg-subtle/60 px-2.5 py-2 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Fencing Token</div>
                  <div className="font-mono font-semibold text-ink numeral">#{run.fencing_token}</div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-2 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Run Elapsed</div>
                  <div className="font-mono font-semibold text-ink numeral">{totalMs.toFixed(1)} ms</div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-2 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Est. OpenAI Tariff</div>
                  <div className="font-mono font-semibold text-ink numeral">{formatUSD(run.estimated_tariff_usd)}</div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-2 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Groq Free-Tier Spend</div>
                  <div className="font-mono font-semibold text-ink numeral">{formatUSD(run.billed_usd)}</div>
                </div>
              </div>

              <div className="rounded-lg bg-subtle/40 px-3 py-1.5 text-xs font-mono text-ink flex flex-wrap items-center justify-between gap-2">
                <span className="break-all">Trace: {spans[0]?.trace_id ?? "Pending"}</span>
                {run.updated_at && (
                  <span className="text-muted text-[11px]">
                    UTC: {new Date(run.updated_at).toISOString().replace("T", " ").slice(0, 19)}Z
                  </span>
                )}
              </div>

              {/* Tabular Stage Rows with Shared Linear Timeline Bar & Explicit Ticks */}
              <div className="space-y-2 pt-1">
                <div className="grid grid-cols-12 items-center text-[11px] font-semibold text-muted border-b border-line pb-1.5">
                  <div className="col-span-4">Pipeline Stage</div>
                  <div className="col-span-5 flex justify-between font-mono px-1">
                    <span>0ms</span>
                    <span>{Math.round(totalMs / 2)}ms</span>
                    <span>{totalMs.toFixed(0)}ms</span>
                  </div>
                  <div className="col-span-3 text-right">Start / Dur</div>
                </div>

                {timelineSpans.map((sp) => {
                  const isOk = sp.status === "ok" || sp.status === "passed";
                  return (
                    <div key={sp.span_id} className="grid grid-cols-12 items-center gap-2 text-xs">
                      <div className="col-span-4 font-medium text-ink leading-tight">
                        {labelFor(STAGE_LABELS, sp.stage_name, sp.stage_name)}
                      </div>
                      <div className="col-span-5 relative h-2.5 rounded bg-subtle overflow-hidden border border-line/60">
                        <div className="absolute left-1/2 top-0 bottom-0 w-px bg-line-strong/40" aria-hidden="true" />
                        <div
                          className={`absolute top-0 bottom-0 rounded-xs ${
                            isOk ? "bg-emerald-800" : "bg-red-800"
                          }`}
                          style={{
                            left: `${sp.leftPct.toFixed(2)}%`,
                            width: `${sp.widthPct.toFixed(2)}%`,
                            minWidth: "3px",
                          }}
                        />
                      </div>
                      <div className="col-span-3 text-right font-mono text-[11px] text-ink numeral">
                        +{sp.startOffset.toFixed(0)}ms / {sp.dur.toFixed(1)}ms
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted border-t border-line pt-2">
                <span>
                  Deterministic stages summed to{" "}
                  <strong className="text-ink font-mono numeral">{fastStageMs.toFixed(1)} ms</strong> (min 4px bar floor for visibility).
                </span>
                <span className="inline-flex items-center gap-3">
                  <span className="inline-flex items-center gap-1">
                    <span className="inline-block h-2 w-2 rounded-xs bg-emerald-800" />
                    OK
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="inline-block h-2 w-2 rounded-xs bg-red-800" />
                    Blocked
                  </span>
                </span>
              </div>
            </>
          ) : (
            <p className="text-xs text-muted">Run any verification scenario to inspect linear span offsets.</p>
          )}
        </div>

        {/* Worker Crash Recovery Drill (no dead whitespace gap; explicit ordered event chain) */}
        <div className="app-card lg:col-span-5 p-4 space-y-3 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-ink">Worker SIGKILL &amp; Fencing Proof</h3>
            <button
              type="button"
              onClick={onRunCrashTest}
              disabled={crashLoading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-accent-ink hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              {crashLoading ? "Testing Recovery..." : "Simulate Worker Crash"}
            </button>
          </div>
          <p className="text-[13px] text-muted leading-relaxed">
            Claims a job at <code className="font-mono">fencing_token=1</code>, sends <code className="font-mono">SIGKILL</code>, expires its lease, reclaims at token <code className="font-mono">#2</code>, and probes a stale write at token <code className="font-mono">#1</code>.
          </p>

          {crashResult ? (
            <div className="rounded-lg border border-emerald-800/25 bg-emerald-50/75 dark:bg-emerald-950/40 p-3.5 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-950 dark:text-emerald-200">
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                  {crashResult.passed ? "Crash Recovery Verified" : "Recovery Check Failed"}
                </span>
                <span className="font-mono text-xs text-emerald-950 dark:text-emerald-200 numeral">
                  {crashResult.recovery_duration_ms.toFixed(1)} ms (forced expiry drill)
                </span>
              </div>
              <ol className="space-y-1 font-mono text-[11px] text-ink numeral list-decimal list-inside">
                <li>Job {crashResult.job_id.slice(0, 8)} claimed with fencing token #1</li>
                <li>Worker PID {crashResult.killed_pid} terminated via SIGKILL</li>
                <li>Peer worker reclaimed lease at token #{crashResult.recovered_fencing_token}</li>
                <li>Stale write probe (token #1): {crashResult.stale_writer_rows_updated} rows affected</li>
                <li>Total committed authorizations for job: {crashResult.committed_authorizations}</li>
              </ol>
            </div>
          ) : (
            <div className="rounded-lg border border-line bg-subtle/40 p-3 text-xs text-muted">
              Click <strong>Simulate Worker Crash</strong> to execute the live 5-step lease recovery proof.
            </div>
          )}
        </div>
      </div>

      {/* Live DB Disposition Totals + 4-Arm Ablation Scorecard */}
      <div className="app-card p-4 space-y-3 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-ink">4-Arm Extraction &amp; Routing Ablation</h3>
            <p className="text-[13px] text-muted">
              {metrics?.ablation_report
                ? `Measured across N = ${metrics.ablation_report.n_per_arm} requests/arm (${metrics.ablation_report.workload_mix}). GPT-4o-mini list tariff Dec 2026: $0.15/1M in, $0.60/1M out.`
                : "Compares unpruned 250-SKU prompts against top-5 pg_trgm retrieval, EDI fast-path, and SHA-256 replay cache."}
            </p>
          </div>
          {live && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono text-ink numeral" title="Cumulative database job counts since cluster init">
              <span className="rounded border border-line bg-subtle/50 px-2 py-0.5">
                DB Total: {formatCount(live.total_jobs)}
              </span>
              <span className="rounded border border-line bg-subtle/50 px-2 py-0.5">
                Cleared: {formatCount(live.authorized_jobs)}
              </span>
              <span className="rounded border border-line bg-subtle/50 px-2 py-0.5">
                Blocked: {formatCount(live.blocked_jobs)}
              </span>
              <span className="rounded border border-line bg-subtle/50 px-2 py-0.5">
                Held: {formatCount(live.degraded_jobs)}
              </span>
              <span className="rounded border border-line bg-subtle/50 px-2 py-0.5">
                Queue/Test: {formatCount(inFlightOrTestJobs)}
              </span>
            </div>
          )}
        </div>

        {metrics?.ablation_report ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-line-strong/60 text-xs font-semibold text-ink">
                  <th className="py-2 pr-3">Operating Arm</th>
                  <th className="py-2 px-3 text-right">N</th>
                  <th className="py-2 px-3 text-right">LLM Calls</th>
                  <th className="py-2 px-3 text-right">In Tok / Doc</th>
                  <th className="py-2 px-3 text-right">Out Tok Total</th>
                  <th className="py-2 px-3 text-right">p50 E2E</th>
                  <th className="py-2 px-3 text-right">Modeled GPT-4o-mini Tariff</th>
                  <th className="py-2 pl-3 text-right">False Auth / Inj. Bypass (of N)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {metrics.ablation_report.arms.map((arm) => {
                  const isOperated = arm.mode === "operated";
                  return (
                    <tr
                      key={arm.mode}
                      className={isOperated ? "bg-emerald-50/55 dark:bg-emerald-950/25 font-medium" : ""}
                    >
                      <td className="py-2 pr-3 text-ink">{labelFor(MODE_LABELS, arm.mode, arm.mode)}</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{arm.n}</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{arm.llm_calls}</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{arm.prompt_tokens_per_doc}</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{formatCount(arm.completion_tokens_total)}</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{arm.p50_ms.toFixed(1)} ms</td>
                      <td className="py-2 px-3 text-right font-mono numeral">{formatUSD(arm.estimated_tariff_usd)}</td>
                      <td className="py-2 pl-3 text-right font-mono numeral">
                        {arm.false_authorizations}/{arm.n} · {arm.injection_bypasses}/2
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-lg border border-line bg-subtle/40 px-3 py-2.5 text-xs text-muted">
            Benchmark results unavailable (<code className="font-mono">benchmarks/reports/latest_report.json</code> not generated yet).
          </div>
        )}
      </div>
    </section>
  );
}
