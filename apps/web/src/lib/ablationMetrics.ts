export interface ZeroLlmArmInput {
  zero_llm_cases?: number;
  fast_path_hits?: number;
  cache_hits?: number;
  malformed_edi_rejects?: number;
  items?: ReadonlyArray<{
    provider_attempts?: number;
    attempt_records?: ReadonlyArray<{ provider_attempts?: number }>;
  }>;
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
