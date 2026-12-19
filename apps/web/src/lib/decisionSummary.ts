import type { KernelVerdict, RunPreset } from "./api";

export type TriadChoice =
  | "legitimate"
  | "fraudulent"
  | "injection"
  | "duplicate_replay"
  | null;

export interface BlockedSummaryDetails {
  isDuplicateReplay: boolean;
  excessLabel: string | null;
  authorizedLabel: string;
  extraBlockerLine: string | null;
}

function formatMinor(minor: number, currency: string): string {
  return new Intl.NumberFormat(currency === "INR" ? "en-IN" : "en-US", {
    style: "currency",
    currency,
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(minor / 100);
}

export function getBlockedSummaryDetails(
  verdict: Pick<
    KernelVerdict,
    "reason_code" | "overbilled_amount_minor" | "currency" | "invariants" | "reconciliation_columns"
  > | null | undefined,
  shortfall: number,
  amountAuthorizedMinor: number | null
): BlockedSummaryDetails {
  const currency = verdict?.currency ?? "INR";
  const reason = (verdict?.reason_code ?? "").trim().toUpperCase();
  const invU = (verdict?.invariants ?? []).find((item) => item.code === "U");
  const isDuplicateReplay =
    reason === "DUPLICATE_INVOICE_REPLAY" ||
    Boolean(invU && !invU.passed && /duplicate|replay|already/i.test(invU.detail ?? ""));

  const fmtAuth = formatMinor(amountAuthorizedMinor ?? 0, currency);
  const discrepancyMinor = verdict?.overbilled_amount_minor ?? 0;

  if (shortfall > 0 && discrepancyMinor > 0) {
    const unitWord = shortfall === 1 ? "case" : "cases";
    return {
      isDuplicateReplay,
      excessLabel: `${formatMinor(discrepancyMinor, currency)} value of ${shortfall} missing ${unitWord}`,
      authorizedLabel: `${fmtAuth} authorized`,
      extraBlockerLine: null,
    };
  }

  if (isDuplicateReplay && shortfall <= 0) {
    const received = verdict?.reconciliation_columns?.goods_received?.received_qty;
    const qtyNote =
      typeof received === "number" && Number.isFinite(received)
        ? ` (${received} cases received, 0 remaining)`
        : "";
    return {
      isDuplicateReplay: true,
      excessLabel: "Duplicate settlement prevented",
      authorizedLabel: `${fmtAuth} newly authorized`,
      extraBlockerLine: `Already authorized in this sandbox${qtyNote}. Duplicate settlement prevented.`,
    };
  }

  return {
    isDuplicateReplay,
    excessLabel: null,
    authorizedLabel: `${fmtAuth} authorized`,
    extraBlockerLine: null,
  };
}

export type VerifyDispatch =
  | { mode: "duplicate_replay" }
  | { mode: "single"; preset: RunPreset; rawText: string | undefined; triad: TriadChoice };

export function resolveVerifyRequest(params: {
  activePreset: RunPreset;
  activeTriad: TriadChoice;
  customMode: boolean;
  customText: string;
  defaultInjectionInvoice: string;
}): VerifyDispatch {
  if (params.activeTriad === "duplicate_replay") {
    return { mode: "duplicate_replay" };
  }
  if (params.activeTriad === "injection" && !params.customMode) {
    return {
      mode: "single",
      preset: "custom",
      rawText: params.defaultInjectionInvoice,
      triad: "injection",
    };
  }
  if (params.activePreset === "custom" && params.customMode) {
    return {
      mode: "single",
      preset: "custom",
      rawText: params.customText,
      triad: params.activeTriad,
    };
  }
  return {
    mode: "single",
    preset: params.activePreset,
    rawText: undefined,
    triad: params.activeTriad,
  };
}

export function canInspectSelfTestRun(tenantId: string | null | undefined): boolean {
  const id = (tenantId ?? "").trim();
  return id.length > 0 && !id.startsWith("diag-");
}

export interface ReconciliationReplayLabels {
  isDuplicateReplay: boolean;
  quantityLabel: string;
  amountLabel: string;
}

export function getReconciliationReplayLabels(
  verdict: Pick<
    KernelVerdict,
    "reason_code" | "overbilled_amount_minor" | "currency" | "invariants"
  > | null | undefined,
  shortfall: number
): ReconciliationReplayLabels {
  const currency = verdict?.currency ?? "INR";
  const reason = (verdict?.reason_code ?? "").trim().toUpperCase();
  const invU = (verdict?.invariants ?? []).find((item) => item.code === "U");
  const isDuplicateReplay =
    reason === "DUPLICATE_INVOICE_REPLAY" ||
    Boolean(invU && !invU.passed && /duplicate|replay|already/i.test(invU.detail ?? ""));

  if (isDuplicateReplay && shortfall <= 0) {
    return {
      isDuplicateReplay: true,
      quantityLabel: "Already settled",
      amountLabel: "Duplicate blocked",
    };
  }

  return {
    isDuplicateReplay,
    quantityLabel: shortfall > 0 ? `${shortfall} short` : "Variance",
    amountLabel: verdict?.overbilled_amount_minor
      ? `${formatMinor(verdict.overbilled_amount_minor, currency)} excess`
      : "Mismatch",
  };
}
