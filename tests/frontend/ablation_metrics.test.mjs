import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { computeZeroLlmCases } from "../../apps/web/src/lib/ablationMetrics.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_PATH = path.resolve(__dirname, "../../benchmarks/reports/latest_report.json");

test("computeZeroLlmCases counts pre-inference malformed EDI rejections accurately on committed report", () => {
  const report = JSON.parse(fs.readFileSync(REPORT_PATH, "utf8"));
  const armsByMode = Object.fromEntries(report.arms.map((arm) => [arm.mode, arm]));

  assert.equal(computeZeroLlmCases(armsByMode.operated), 12);
  assert.equal(computeZeroLlmCases(armsByMode.routing_only), 12);

  for (const arm of report.arms) {
    const zeroLlm = computeZeroLlmCases(arm);
    const llmCases = arm.items.filter((row) => (row.provider_attempts ?? 0) > 0).length;
    assert.equal(zeroLlm + llmCases, arm.n, `mode=${arm.mode} zeroLlm=${zeroLlm} llmCases=${llmCases} n=${arm.n}`);
  }

  assert.equal(
    computeZeroLlmCases({ fast_path_hits: 10, cache_hits: 1, malformed_edi_rejects: 1 }),
    12,
  );
  assert.equal(computeZeroLlmCases({ zero_llm_cases: 12, fast_path_hits: 10, cache_hits: 1 }), 12);
});
