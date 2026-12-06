import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { computeSafetyMetrics, computeZeroLlmCases } from "../../apps/web/src/lib/ablationMetrics.ts";
import { postRun } from "../../apps/web/src/lib/api.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_PATH = path.resolve(__dirname, "../../benchmarks/reports/latest_report.json");

test("computeZeroLlmCases and computeSafetyMetrics match committed report without defaulting missing values", () => {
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

  const opSafety = computeSafetyMetrics(armsByMode.operated);
  assert.equal(opSafety.binaryCorrect, 18);
  assert.equal(opSafety.binaryPct, "100.0");
  assert.equal(opSafety.strictCorrect, 17);
  assert.equal(opSafety.strictPct, "94.4");

  const missingSafety = computeSafetyMetrics({ n: 18 });
  assert.equal(missingSafety.binaryCorrect, null);
  assert.equal(missingSafety.strictCorrect, null);
});

test("postRun polls lightweight /status until terminal and fetches full bundle once", async () => {
  const calls = [];
  const origFetch = globalThis.fetch;
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn) => origSetTimeout(fn, 1);
  let statusPolls = 0;
  globalThis.fetch = async (url) => {
    calls.push(url);
    if (url === "/api/runs") {
      return { ok: true, json: async () => ({ job_id: "job-123", status: "QUEUED" }) };
    }
    if (url === "/api/runs/job-123/status") {
      statusPolls += 1;
      return {
        ok: true,
        json: async () => ({ job_id: "job-123", status: statusPolls >= 2 ? "AUTHORIZED" : "PROCESSING" }),
      };
    }
    if (url === "/api/runs/job-123") {
      return { ok: true, json: async () => ({ job_id: "job-123", status: "AUTHORIZED", spans: [] }) };
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  try {
    const res = await postRun({ preset: "structured_fastpath", sandboxId: "demo-test" });
    assert.equal(res.status, "AUTHORIZED");
    assert.deepEqual(calls, [
      "/api/runs",
      "/api/runs/job-123/status",
      "/api/runs/job-123/status",
      "/api/runs/job-123",
    ]);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.setTimeout = origSetTimeout;
  }
});
