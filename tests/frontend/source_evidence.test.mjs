import assert from "node:assert/strict";
import test from "node:test";
import { buildHighlightedSegments } from "../../apps/web/src/lib/sourceEvidence.ts";

test("Python code-point offsets still select the exact quote after an emoji", () => {
  const text = "📦 Invoice 07\nRemit to: 409281734201";
  const span = { field: "remittance_account", start: 13, end: 35, verified: true, quote: "Remit to: 409281734201" };
  const segments = buildHighlightedSegments(text, [span]);
  assert.equal(segments.map(({ text }) => text).join(""), text);
  assert.equal(segments.find((segment) => segment.span === span)?.text, span.quote);
  assert.notEqual(text.slice(span.start, span.end), span.quote);
});
