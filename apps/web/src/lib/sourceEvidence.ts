import type { HighlightedSpan } from "./api";

interface Segment {
  text: string;
  span?: HighlightedSpan;
}

export function buildHighlightedSegments(rawText: string, spans: HighlightedSpan[]): Segment[] {
  if (!rawText) return [];
  const codepoints = Array.from(rawText);
  const valid = spans
    .filter(
      (s) =>
        Number.isInteger(s.start) &&
        Number.isInteger(s.end) &&
        s.start >= 0 &&
        s.end <= codepoints.length &&
        s.end > s.start
    )
    .sort((a, b) => a.start - b.start || (Number(b.severity === "quarantine") - Number(a.severity === "quarantine")));

  const clean: HighlightedSpan[] = [];
  let cursor = 0;
  for (const sp of valid) {
    if (sp.start >= cursor) {
      clean.push(sp);
      cursor = sp.end;
    }
  }

  const out: Segment[] = [];
  let idx = 0;
  for (const sp of clean) {
    if (sp.start > idx) {
      out.push({ text: codepoints.slice(idx, sp.start).join("") });
    }
    out.push({ text: codepoints.slice(sp.start, sp.end).join(""), span: sp });
    idx = sp.end;
  }
  if (idx < codepoints.length) {
    out.push({ text: codepoints.slice(idx).join("") });
  }
  return out;
}
