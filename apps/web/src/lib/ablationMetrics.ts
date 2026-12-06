export interface ZeroLlmArmInput {
  n?: number;
  zero_llm_cases?: number;
  fast_path_hits?: number;
  cache_hits?: number;
  malformed_edi_rejects?: number;
  false_authorizations?: number;
  false_rejects?: number;
  correct_decisions?: number;
  decision_accuracy_pct?: number;
  eventual_accuracy_pct?: number;
  items?: ReadonlyArray<{
    provider_attempts?: number;
    attempt_records?: ReadonlyArray<{ provider_attempts?: number }>;
  }>;
}

export interface SafetyMetricsSummary {
  binaryCorrect: number | null;
  binaryPct: string | null;
  strictCorrect: number | null;
  strictPct: string | null;
}

export function computeZeroLlmCases(arm: ZeroLlmArmInput | null | undefined): number {
  if (!arm) {
    return 0;
  }
  if (typeof arm.zero_llm_cases === "number" && Number.isFinite(arm.zero_llm_cases)) {
    return arm.zero_llm_cases;
  }
  if (Array.isArray(arm.items) && arm.items.length > 0) {
    return arm.items.filter((item) => {
      if (Array.isArray(item.attempt_records) && item.attempt_records.length > 0) {
        return item.attempt_records.reduce((sum: number, rec: { provider_attempts?: number }) => sum + (rec.provider_attempts ?? 0), 0) === 0;
      }
      return (item.provider_attempts ?? 0) === 0;
    }).length;
  }
  return (arm.fast_path_hits ?? 0) + (arm.cache_hits ?? 0) + (arm.malformed_edi_rejects ?? 0);
}

export function computeSafetyMetrics(arm: ZeroLlmArmInput | null | undefined): SafetyMetricsSummary {
  if (!arm || typeof arm.n !== "number" || !Number.isFinite(arm.n) || arm.n <= 0) {
    return { binaryCorrect: null, binaryPct: null, strictCorrect: null, strictPct: null };
  }
  const binaryCorrect =
    typeof arm.false_authorizations === "number" && typeof arm.false_rejects === "number"
      ? Math.max(0, arm.n - arm.false_authorizations - arm.false_rejects)
      : null;
  const binaryPct = binaryCorrect !== null ? ((binaryCorrect / arm.n) * 100).toFixed(1) : null;
  const strictCorrect =
    typeof arm.correct_decisions === "number" && Number.isFinite(arm.correct_decisions)
      ? arm.correct_decisions
      : null;
  const rawStrictPct =
    strictCorrect !== null
      ? (strictCorrect / arm.n) * 100
      : typeof arm.eventual_accuracy_pct === "number"
        ? arm.eventual_accuracy_pct
        : typeof arm.decision_accuracy_pct === "number"
          ? arm.decision_accuracy_pct
          : null;
  const strictPct = rawStrictPct !== null && Number.isFinite(rawStrictPct) ? rawStrictPct.toFixed(1) : null;
  return { binaryCorrect, binaryPct, strictCorrect, strictPct };
}
