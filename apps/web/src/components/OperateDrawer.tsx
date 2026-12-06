import { useState } from "react";
import { Activity, Cpu, RefreshCw, ShieldCheck, Zap } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type {
  CapabilitiesResponse,
  CrashRecoveryResponse,
  OperateMetricsResponse,
  VerificationRunBundle,
} from "../lib/api";
import { computeSafetyMetrics, computeZeroLlmCases } from "../lib/ablationMetrics";
import {
  formatCount,
  formatUSD,
  labelFor,
  MODE_LABELS,
  STAGE_LABELS,
} from "../lib/displayLabels";

interface OperateDrawerProps {
  run: VerificationRunBundle | null;
  metrics: OperateMetricsResponse | null;
  capabilities: CapabilitiesResponse | null;
  lastRefreshedAt?: string | null;
  crashResult: CrashRecoveryResponse | null;
  crashLoading: boolean;
  onRunCrashTest: () => void;
  onRefreshMetrics: () => void;
}

type ChartMetricKey = "prompt_tokens_per_doc" | "p50_ms" | "estimated_tariff_usd";

const SHORT_ARM_NAMES: Readonly<Record<string, string>> = {
  reference: "Reference (250 SKU)",
  retrieval_only: "Top-5 Retrieval",
  routing_only: "Routing + EDI",
  operated: "Operated Stack",
};

const IDLE_RECOVERY_STEPS = [
  "Claim pending job with fencing token #1",
  "Deliver SIGKILL to worker PID while holding lease",
  "Expire lease TTL and reclaim via peer worker at token #2",
  "Reject stale token #1 write probe (0 rows affected)",
  "Verify exactly-once authorization ledger commit",
];

export function OperateDrawer({
  run,
  metrics,
  capabilities,
  lastRefreshedAt,
  crashResult,
  crashLoading,
  onRunCrashTest,
  onRefreshMetrics,
}: OperateDrawerProps) {
  const [chartMetric, setChartMetric] = useState<ChartMetricKey>("prompt_tokens_per_doc");

  const spans = run?.spans ?? [];
  const bounds = spans.flatMap(({ start_time_ns: start, end_time_ns: end }) =>
    typeof start === "number" && typeof end === "number" &&
    Number.isFinite(start) && Number.isFinite(end) && end >= start ? [{ start, end }] : []
  );
  const hasWallClock = bounds.length > 0 && bounds.length === spans.length;
  const startNs = hasWallClock ? Math.min(...bounds.map(({ start }) => start)) : 0;
  const totalMs = hasWallClock
    ? (Math.max(...bounds.map(({ end }) => end)) - startNs) / 1e6
    : spans.reduce((acc, sp) => acc + Math.max(0, Number(sp.duration_ms) || 0), 0);
  const axisMs = totalMs || 1;
  const otlpCounts = spans.reduce(
    (acc, sp) => {
      const st = sp.otlp_delivery_status || "";
      if (st === "http_200" || st === "http_201" || st === "http_202") {
        acc.delivered += 1;
      } else if (!st || st === "retry_pending" || st === "recorded_local" || st === "pending" || st === "local_only") {
        acc.pending += 1;
      } else {
        acc.failed += 1;
      }
      return acc;
    },
    { delivered: 0, pending: 0, failed: 0 }
  );
  const otlpBadgeText = (() => {
    if (spans.length === 0) return "OTLP Pending";
    if (otlpCounts.delivered === spans.length) {
      return `OTLP ${otlpCounts.delivered}/${spans.length} Delivered`;
    }
    const parts = [`OTLP ${otlpCounts.delivered}/${spans.length} Delivered`];
    if (otlpCounts.pending > 0) parts.push(`${otlpCounts.pending} Pending`);
    if (otlpCounts.failed > 0) parts.push(`${otlpCounts.failed} Failed`);
    return parts.join(" · ");
  })();

  let runningStart = 0;
  const timelineSpans = spans.map((sp, i) => {
    const dur = hasWallClock
      ? (bounds[i].end - bounds[i].start) / 1e6
      : Math.max(0, Number(sp.duration_ms) || 0);
    const startOffset = hasWallClock ? (bounds[i].start - startNs) / 1e6 : runningStart;
    runningStart += dur;
    const leftPct = (startOffset / axisMs) * 100;
    const widthPct = Math.min(100 - leftPct, (dur / axisMs) * 100);
    return {
      ...sp,
      startOffset,
      dur,
      leftPct,
      widthPct,
    };
  });

  const hasBlockedSpans = timelineSpans.some(
    (s) => s.status !== "ok" && s.status !== "passed"
  );

  const live = metrics?.live_stats;
  const accounted =
    (live?.authorized_jobs ?? 0) + (live?.blocked_jobs ?? 0) + (live?.degraded_jobs ?? 0);
  const inFlightOrTestJobs = Math.max(0, (live?.total_jobs ?? 0) - accounted);
  const fastStageMs = timelineSpans
    .filter((s) => s.dur < 15)
    .reduce((acc, s) => acc + s.dur, 0);

  const arms = metrics?.ablation_report?.arms ?? [];
  const refArm = arms.find((a) => a.mode === "reference");
  const opArm = arms.find((a) => a.mode === "operated");
  const retrArm = arms.find((a) => a.mode === "retrieval_only");
  const refHolds = refArm?.final_degraded_holds ?? refArm?.degraded_holds ?? 0;
  const retrHolds = retrArm?.final_degraded_holds ?? retrArm?.degraded_holds ?? 0;
  const refDegraded = refHolds > 0;
  const baselineArm =
    refDegraded && retrArm && retrHolds === 0 ? retrArm : refArm;
  const hasReport = Boolean(baselineArm && opArm);
  const refCompleted = refArm ? Math.max(0, refArm.n - refHolds) : 0;
  const refCompletedTokPerDoc =
    refArm && refCompleted > 0
      ? Math.round(refArm.prompt_tokens_total / refCompleted)
      : null;

  const tokReductionPct =
    baselineArm && opArm && baselineArm.prompt_tokens_per_doc > 0
      ? ((1 - opArm.prompt_tokens_per_doc / baselineArm.prompt_tokens_per_doc) * 100).toFixed(1)
      : null;
  const latencySpeedup =
    baselineArm && opArm && opArm.p50_ms > 0
      ? (baselineArm.p50_ms / opArm.p50_ms).toFixed(1)
      : null;
  const costReductionPct =
    baselineArm && opArm && baselineArm.estimated_tariff_usd > 0
      ? ((1 - opArm.estimated_tariff_usd / baselineArm.estimated_tariff_usd) * 100).toFixed(1)
      : null;
  const opFalseAuth = opArm?.false_authorizations ?? 0;
  const opFalseRejects = opArm?.false_rejects ?? 0;
  const opDistinctAdv = opArm?.distinct_adversarial_vectors ?? opArm?.adversarial_count ?? 0;
  const opInjBypass = opArm?.injection_bypasses ?? 0;
  const opZeroLlm = computeZeroLlmCases(opArm);
  const opDegraded = opArm ? (opArm.final_degraded_holds ?? opArm.degraded_holds ?? 0) : 0;
  const totalDegraded = arms.reduce((acc, arm) => acc + (
    arm.final_degraded_holds ?? arm.degraded_holds ?? arm.items?.filter((item) => item.actual === "HELD_UPSTREAM_DEGRADED").length ?? 0
  ), 0);
  const safety = computeSafetyMetrics(opArm);
  const accuracyHeadline = safety.binaryPct !== null ? `${safety.binaryPct}% Binary` : safety.strictPct !== null ? `${safety.strictPct}% Strict` : null;

  const chartData = arms.map((arm) => ({
    name: SHORT_ARM_NAMES[arm.mode] ?? arm.mode,
    mode: arm.mode,
    value:
      chartMetric === "estimated_tariff_usd"
        ? Number(arm.estimated_tariff_usd.toFixed(5))
        : Number(arm[chartMetric]),
    isOperated: arm.mode === "operated",
  }));

  return (
    <section
      id="operate-drawer"
      className="space-y-3 min-w-0"
      aria-label="Execution Telemetry and Operate Controls"
    >
      {/* Top Status & Refresh Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-base font-semibold tracking-tight text-ink">
            Operate Telemetry, Lease Fencing &amp; 4-Arm Ablation
          </h2>
          <p className="text-xs sm:text-[13px] text-muted">
            OTLP export to Infriqa gateway (<code className="font-mono">/api/agent-ops/traces/ingest/otel-json</code>), PostgreSQL lease fencing, and 4-arm ablation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {lastRefreshedAt && (
            <span className="font-mono text-[11px] text-muted numeral">
              Synced {lastRefreshedAt}
            </span>
          )}
          {capabilities && (
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-surface px-2.5 py-1 font-mono text-xs text-ink shadow-2xs">
              <Cpu className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-300 shrink-0" />
              <span>Worker /healthz: {capabilities.worker_health.replace("http_", "HTTP ")}</span>
              <span className="text-muted">|</span>
              <span>pg_trgm: {capabilities.pg_trgm ? "On" : "Off"}</span>
            </span>
          )}
          <button
            type="button"
            onClick={onRefreshMetrics}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line-strong bg-surface px-2.5 py-1 text-xs font-medium text-ink hover:bg-subtle cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* 4 Compact KPI Delta Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <div className="app-card p-3 space-y-0.5 min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Prompt Tokens / Doc
          </div>
          <div className="text-2xl font-bold tracking-tight text-emerald-700 dark:text-emerald-300 font-mono numeral">
            {tokReductionPct !== null ? `-${tokReductionPct}%` : "Unavailable"}
          </div>
          <div className="text-xs text-muted numeral">
            {hasReport
              ? refDegraded && retrArm && baselineArm === retrArm
                ? `vs Top-5 Retr (${retrArm.prompt_tokens_per_doc} -> ${opArm!.prompt_tokens_per_doc}) · Ref completed: ${refCompletedTokPerDoc ?? "n/a"} tok`
                : `${refArm!.prompt_tokens_per_doc} -> ${opArm!.prompt_tokens_per_doc} tok/doc`
              : "Benchmark report unavailable"}
          </div>
        </div>

        <div className="app-card p-3 space-y-0.5 min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Mixed p50 (Routing + Cache)
          </div>
          <div className="text-2xl font-bold tracking-tight text-emerald-700 dark:text-emerald-300 font-mono numeral">
            {latencySpeedup !== null ? `${latencySpeedup}x Faster` : "Unavailable"}
          </div>
          <div className="text-xs text-muted numeral">
            {hasReport
              ? `${opArm!.p50_ms.toFixed(0)}ms mixed (${opZeroLlm}/${opArm!.n} zero-LLM) · Cold text: ${opArm!.cold_text_p50_ms != null ? `${opArm!.cold_text_p50_ms.toFixed(0)}ms` : "n/a"} vs Ref cold: ${refArm?.cold_text_p50_ms != null ? `${refArm.cold_text_p50_ms.toFixed(0)}ms` : "n/a"}`
              : "Benchmark report unavailable"}
          </div>
        </div>

        <div className="app-card p-3 space-y-0.5 min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Modeled GPT-4o-mini Tariff
          </div>
          <div className="text-2xl font-bold tracking-tight text-emerald-700 dark:text-emerald-300 font-mono numeral">
            {costReductionPct !== null ? `-${costReductionPct}%` : "Unavailable"}
          </div>
          <div className="text-xs text-muted numeral">
            {hasReport
              ? refDegraded && retrArm && baselineArm === retrArm
                ? `vs Top-5 Retr (${formatUSD(retrArm.estimated_tariff_usd)} -> ${formatUSD(opArm!.estimated_tariff_usd)} modeled, $0.00 free-tier)`
                : `${formatUSD(refArm!.estimated_tariff_usd)} -> ${formatUSD(opArm!.estimated_tariff_usd)} modeled ($0.00 free-tier)`
              : "Benchmark report unavailable"}
          </div>
        </div>

        <div className="app-card p-3 space-y-0.5 min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">
            Operated Safety &amp; Strict Match
          </div>
          <div className="text-2xl font-bold tracking-tight text-emerald-700 dark:text-emerald-300 font-mono numeral">
            {accuracyHeadline !== null ? `${accuracyHeadline} (${opInjBypass} bypasses)` : "Unavailable"}
          </div>
          <div className="text-xs text-muted numeral">
            {hasReport
              ? `Binary: ${safety.binaryCorrect ?? "n/a"}/${opArm!.n} (${safety.binaryPct ?? "n/a"}%) · Strict: ${safety.strictCorrect ?? "n/a"}/${opArm!.n} (${safety.strictPct ?? "n/a"}%) · ${opZeroLlm} zero-LLM · ${opFalseAuth} false auth · ${opFalseRejects} false rej · ${opDistinctAdv} adv · ${opDegraded} holds`
              : "Benchmark report unavailable"}
          </div>
        </div>
      </div>

      {/* Primary Interactive Recharts 4-Arm Ablation Chart ABOVE THE FOLD */}
      <div className="app-card p-3.5 space-y-3 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-ink">
              4-Arm Extraction &amp; Routing Ablation
            </h3>
            <p className="text-xs text-muted">
              {metrics?.ablation_report
                ? `${metrics.ablation_report.generated_at.slice(0, 10)} · ${metrics.ablation_report.n_per_arm} requests/arm (${metrics.ablation_report.workload_mix}).`
                : "Compares full 250-SKU prompts against top-5 pg_trgm retrieval, EDI fast-path, and replay cache."}
            </p>
          </div>

          <div className="inline-flex flex-wrap rounded-lg bg-subtle p-0.5 border border-line">
            <button
              type="button"
              onClick={() => setChartMetric("prompt_tokens_per_doc")}
              className={`rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                chartMetric === "prompt_tokens_per_doc"
                  ? "bg-surface text-ink shadow-xs"
                  : "text-muted hover:text-ink"
              }`}
            >
              Tokens / Doc
            </button>
            <button
              type="button"
              onClick={() => setChartMetric("p50_ms")}
              className={`rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                chartMetric === "p50_ms"
                  ? "bg-surface text-ink shadow-xs"
                  : "text-muted hover:text-ink"
              }`}
            >
              p50 Latency
            </button>
            <button
              type="button"
              onClick={() => setChartMetric("estimated_tariff_usd")}
              className={`rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                chartMetric === "estimated_tariff_usd"
                  ? "bg-surface text-ink shadow-xs"
                  : "text-muted hover:text-ink"
              }`}
            >
              Modeled Cost (USD)
            </button>
          </div>
        </div>

        {arms.length > 0 ? (
          <>
            <div className="h-[200px] w-full min-w-0 rounded-lg border border-line bg-subtle/20 p-2">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 22, right: 16, left: 4, bottom: 2 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.22)" />
                  <XAxis
                    dataKey="name"
                    tick={{ fontSize: 11, fill: "currentColor" }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fontSize: 11, fill: "currentColor" }}
                    axisLine={false}
                    tickLine={false}
                    width={52}
                  />
                  <Tooltip
                    formatter={(val: unknown) => {
                      const n = Number(val ?? 0);
                      if (chartMetric === "prompt_tokens_per_doc") return [`${n} tok/doc`, "Prompt Tokens"];
                      if (chartMetric === "p50_ms") return [`${n.toFixed(1)} ms`, "Median Latency"];
                      return [`$${n.toFixed(5)}`, "Modeled GPT-4o-mini Tariff"];
                    }}
                    contentStyle={{
                      backgroundColor: "#0D1017",
                      border: "1px solid rgba(255,255,255,0.14)",
                      borderRadius: "8px",
                      color: "#F8FAFC",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={68} minPointSize={8}>
                    {chartData.map((entry) => (
                      <Cell
                        key={entry.mode}
                        fill={entry.isOperated ? "#10B981" : "#64748B"}
                      />
                    ))}
                    <LabelList
                      dataKey="value"
                      position="top"
                      formatter={(val: unknown) => {
                        const n = Number(val ?? 0);
                        if (chartMetric === "prompt_tokens_per_doc") return `${Math.round(n)} tok`;
                        if (chartMetric === "p50_ms") return `${Math.round(n)}ms`;
                        return `$${n.toFixed(4)}`;
                      }}
                      style={{ fontSize: 11, fontWeight: 600, fill: "currentColor" }}
                    />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            {totalDegraded > 0 && (
              <p className="text-[11px] text-muted">
                Note: Unpruned arms (Reference and Routing + EDI) record 0 tokens and $0.00 cost on failed TPM-held attempts; KPI deltas compare Operated Stack against 100%-completed Top-5 Retrieval.
              </p>
            )}

            {live && (
              <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono text-ink numeral">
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

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-line-strong/60 text-xs font-semibold text-ink">
                    <th className="py-1.5 pr-3">Operating Arm</th>
                    <th className="py-1.5 px-3 text-right">N</th>
                    <th className="py-1.5 px-3 text-right">LLM Calls</th>
                    <th className="py-1.5 px-3 text-right">In Tok / Doc</th>
                    <th className="py-1.5 px-3 text-right">Out Tok Total</th>
                    <th className="py-1.5 px-3 text-right">p50 E2E</th>
                    <th className="py-1.5 px-3 text-right">Modeled Tariff</th>
                    <th className="py-1.5 pl-3 text-right">Accuracy / Holds / Bypasses</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {arms.map((arm) => {
                    const isOperated = arm.mode === "operated";
                    return (
                      <tr
                        key={arm.mode}
                        className={
                          isOperated
                            ? "bg-emerald-50/60 dark:bg-emerald-950/30 font-medium"
                            : ""
                        }
                      >
                        <td className="py-1.5 pr-3 text-ink">
                          {labelFor(MODE_LABELS, arm.mode, arm.mode)}
                        </td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">{arm.n}</td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">
                          {arm.provider_attempts_total ?? arm.llm_calls}
                        </td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">
                          {arm.prompt_tokens_per_doc}
                        </td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">
                          {formatCount(arm.completion_tokens_total)}
                        </td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">
                          {arm.p50_ms.toFixed(1)} ms
                        </td>
                        <td className="py-1.5 px-3 text-right font-mono numeral">
                          {formatUSD(arm.estimated_tariff_usd)}
                        </td>
                        <td className="py-1.5 pl-3 text-right font-mono numeral">
                          {(arm.eventual_accuracy_pct ?? arm.decision_accuracy_pct) == null
                            ? "Unavailable"
                            : `${(arm.eventual_accuracy_pct ?? arm.decision_accuracy_pct)?.toFixed(1)}%`}
                          {" · "}{arm.degraded_holds ?? 0} holds
                          {" · "}{arm.injection_bypasses}/{arm.adversarial_count ?? 0}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <div className="rounded-lg border border-line bg-subtle/40 px-3 py-2.5 text-xs text-muted">
            Benchmark report pending (<code className="font-mono">benchmarks/reports/latest_report.json</code>).
          </div>
        )}
      </div>

      {/* Stage Timeline + Balanced 5-Step Worker Recovery Stepper */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 min-w-0">
        {/* Shared-Axis Millisecond Timeline */}
        <div className="app-card lg:col-span-7 p-3.5 space-y-2.5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-ink shrink-0" />
              <h3 className="text-sm font-semibold text-ink">
                Run Stage Timeline (Linear ms Scale)
              </h3>
            </div>
            <span className="rounded-md border border-emerald-700/20 bg-emerald-50 dark:bg-emerald-950/60 px-2.5 py-0.5 text-xs font-semibold text-emerald-900 dark:text-emerald-200">
              {otlpBadgeText}
            </span>
          </div>

          {run ? (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <div className="rounded-lg bg-subtle/60 px-2.5 py-1.5 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Fencing Token</div>
                  <div className="font-mono font-semibold text-ink numeral">
                    #{run.fencing_token}
                  </div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-1.5 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Run Elapsed</div>
                  <div className="font-mono font-semibold text-ink numeral">
                    {totalMs.toFixed(1)} ms
                  </div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-1.5 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Est. OpenAI Tariff</div>
                  <div className="font-mono font-semibold text-ink numeral">
                    {formatUSD(run.estimated_tariff_usd)}
                  </div>
                </div>
                <div className="rounded-lg bg-subtle/60 px-2.5 py-1.5 min-w-0">
                  <div className="text-[11px] font-medium text-muted">Tokens (In / Out)</div>
                  <div className="font-mono font-semibold text-ink numeral">
                    {formatCount(run.prompt_tokens)} / {formatCount(run.completion_tokens)}
                  </div>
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

              <div className="space-y-2 pt-0.5">
                <div className="grid grid-cols-12 items-center text-[11px] font-semibold text-muted border-b border-line pb-1">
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
                        <div
                          className="absolute left-1/2 top-0 bottom-0 w-px bg-line-strong/40"
                          aria-hidden="true"
                        />
                        <div
                          className={`absolute top-0 bottom-0 rounded-xs ${
                            isOk ? "bg-emerald-700" : "bg-rose-700"
                          }`}
                          style={{
                            left: `${sp.leftPct.toFixed(2)}%`,
                            width: `${sp.widthPct.toFixed(2)}%`,
                            minWidth: "6px",
                          }}
                        />
                      </div>
                      <div className="col-span-3 text-right font-mono text-[11px] text-ink numeral whitespace-nowrap">
                        +{sp.startOffset.toFixed(0)}ms / {sp.dur.toFixed(1)}ms
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted border-t border-line pt-2">
                <span>
                  Fast stages (&lt;15ms){" "}
                  <strong className="text-ink font-mono numeral">
                    {fastStageMs.toFixed(1)} ms
                  </strong>{" "}
                  (6px visibility floor)
                </span>
                <span className="inline-flex items-center gap-3">
                  <span className="inline-flex items-center gap-1">
                    <span className="inline-block h-2 w-2 rounded-xs bg-emerald-700" />
                    OK
                  </span>
                  {hasBlockedSpans && (
                    <span className="inline-flex items-center gap-1">
                      <span className="inline-block h-2 w-2 rounded-xs bg-rose-700" />
                      Blocked
                    </span>
                  )}
                </span>
              </div>
            </>
          ) : (
            <p className="text-xs text-muted">
              Run any verification scenario to inspect linear span offsets.
            </p>
          )}
        </div>

        {/* Worker Crash Recovery Drill with Balanced 5-Step Skeleton */}
        <div className="app-card lg:col-span-5 p-3.5 space-y-2.5 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <Zap className="h-4 w-4 text-ink shrink-0" />
              <h3 className="text-sm font-semibold text-ink">Worker SIGKILL &amp; Fencing</h3>
            </div>
            <button
              type="button"
              onClick={onRunCrashTest}
              disabled={crashLoading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-accent-ink hover:opacity-90 disabled:opacity-50 cursor-pointer"
            >
              {crashLoading ? "Testing Recovery..." : "Simulate Worker Crash"}
            </button>
          </div>
          <p className="text-xs text-muted leading-relaxed">
            Claims at <code className="font-mono">fencing_token=1</code>, delivers{" "}
            <code className="font-mono">SIGKILL</code>, expires lease, reclaims at{" "}
            <code className="font-mono">#2</code>, and probes a stale write at token{" "}
            <code className="font-mono">#1</code>.
          </p>

          {crashResult ? (
            <div className="rounded-lg border border-emerald-700/25 bg-emerald-50/75 dark:bg-emerald-950/40 p-3 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-950 dark:text-emerald-200">
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                  {crashResult.passed ? "Crash Recovery Verified" : "Recovery Check Failed"}
                </span>
                <span className="font-mono text-xs text-emerald-950 dark:text-emerald-200 numeral">
                  {crashResult.recovery_duration_ms.toFixed(1)} ms
                </span>
              </div>
              <ol className="space-y-1 font-mono text-[11px] text-ink numeral list-decimal list-inside">
                <li>Job {crashResult.job_id.slice(0, 8)} claimed with fencing token #1</li>
                <li>Worker PID {crashResult.killed_pid} terminated via SIGKILL</li>
                <li>Peer worker reclaimed lease at token #{crashResult.recovered_fencing_token}</li>
                <li>Stale settlement rejected: {crashResult.stale_rejected ? "yes" : "no"}</li>
                <li>{crashResult.committed_authorizations} authorization, {crashResult.paid_base_units} base units paid</li>
              </ol>
            </div>
          ) : (
            <div className="rounded-lg border border-line bg-subtle/35 p-3 space-y-2 text-xs">
              <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-muted">
                <span>5-Step Recovery Protocol</span>
                <span>Ready</span>
              </div>
              <ol className="space-y-1.5 font-mono text-[11px] text-muted list-decimal list-inside">
                {IDLE_RECOVERY_STEPS.map((st) => (
                  <li key={st} className="leading-snug">{st}</li>
                ))}
              </ol>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
