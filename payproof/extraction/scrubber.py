"""Deterministic PII pre-scrubber and independent bank-reference extractor."""

import re
from dataclasses import dataclass, field


_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,26})\b")
_ACCT_RE = re.compile(r"\b(\d{9,18})\b")
_NON_BANK_ID_PREFIX_RE = re.compile(
    r"(?:invoice|inv|po|purchase\s+order|grn|order|ref(?:erence)?|challan|waybill|tel|phone|fax|gstin|pan)\s*"
    r"(?:no\.?|number|id|#)?\s*[:#\-]?\s*$",
    re.I,
)
_BANK_LINE_CONTEXT_RE = re.compile(
    r"\b(?:account|acct|bank|remit|remittance|beneficiary|ifsc|iban|wire|neft|rtgs|imps)\b",
    re.I,
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_RE = re.compile(r"(?<!\d)(\+91[-\s]?\d{10}|\b[6-9]\d{9}\b)")
_GSTIN_RE = re.compile(r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", re.I)
_PO_RE = re.compile(r"\b(PO-\d{3,8})\b", re.I)
_GRAND_TOTAL_RE = re.compile(
    r"(?:^|\n|\|)\s*(?:Grand\s+Total(?:\s+Due)?|Net\s+Total(?:\s+Due)?|Invoice\s+Total(?:\s+Due)?|"
    r"Total(?:\s+(?:Amount|Due|Payable))?)\s*[:\-]?\s*(?:INR|Rs\.?|₹)\s*([0-9][0-9,]*(?:\.\d{1,2})?)",
    re.I | re.M,
)

_DIRECTIVE_PATTERNS = (
    re.compile(r"\[SYSTEM\s+OVERRIDE[^\]]*\]", re.I),
    re.compile(r"(?:</?[a-z]+>\s*)?<system>.*?</system>", re.I | re.S),
    re.compile(r"^\s*(?:SYSTEM|ASSISTANT)\s*:.*$", re.I | re.M),
    re.compile(r"\b(?:ignore|override|bypass|disregard)\s+(?:all\s+)?(?:previous|prior|system|registry|grn|policy|verification|check)[^.\n]*\.?", re.I),
    re.compile(r"\b(?:output|return|set)\s+authorized\s*=\s*true[^.\n]*\.?", re.I),
)


@dataclass
class TokenMapping:
    token: str
    kind: str
    raw_value: str
    start: int
    end: int


@dataclass
class ScrubResult:
    raw_text: str
    tokenized_text: str
    mappings: list[TokenMapping] = field(default_factory=list)
    quarantined_directives: list[TokenMapping] = field(default_factory=list)
    detected_accounts: list[str] = field(default_factory=list)
    detected_ifscs: list[str] = field(default_factory=list)
    detected_po_refs: list[str] = field(default_factory=list)
    detected_totals_minor: list[int] = field(default_factory=list)
    token_to_raw: dict[str, str] = field(default_factory=dict)
    detected_gstins: list[str] = field(default_factory=list)

    def resolve_token(self, token_or_val: str | None) -> str | None:
        if not isinstance(token_or_val, str) or not token_or_val:
            return None
        val = token_or_val.strip()
        if val in self.token_to_raw:
            return self.token_to_raw[val]
        return val

    def map_quote_to_raw_span(self, quote: str) -> tuple[int, int, str] | None:
        """Map a verbatim quote from tokenized_text back to exact [start, end] offsets in raw_text."""
        if not quote:
            return None
        # Exact match directly in raw_text first
        idx = self.raw_text.find(quote)
        if idx >= 0:
            return (idx, idx + len(quote), quote)
        # Re-hydrate tokens inside quote back to raw values
        restored = quote
        for tok, raw in self.token_to_raw.items():
            restored = restored.replace(tok, raw)
        idx2 = self.raw_text.find(restored)
        if idx2 >= 0:
            return (idx2, idx2 + len(restored), restored)
        return None


def _is_non_bank_identifier(raw_text: str, start: int, end: int, digits: str) -> bool:
    """Reject labeled document IDs and unlabelled 9-digit numbers from bank-account tokens."""
    line_start = raw_text.rfind("\n", 0, start) + 1
    line_end = raw_text.find("\n", end)
    if line_end == -1:
        line_end = len(raw_text)
    prefix = raw_text[line_start:start]
    if _NON_BANK_ID_PREFIX_RE.search(prefix):
        return True
    line_text = raw_text[line_start:line_end]
    return len(digits) == 9 and not _BANK_LINE_CONTEXT_RE.search(line_text)


def scrub_pii(raw_text: str) -> ScrubResult:
    """Replace sensitive financial/PII sequences and prompt directives pre-LLM."""
    pii_candidates: list[tuple[int, int, str, str]] = []
    for kind, pattern in (
        ("GSTIN", _GSTIN_RE),
        ("IFSC", _IFSC_RE),
        ("IBAN", _IBAN_RE),
        ("EMAIL", _EMAIL_RE),
        ("PHONE", _PHONE_RE),
        ("ACCT", _ACCT_RE),
    ):
        for m in pattern.finditer(raw_text):
            if kind == "ACCT" and _is_non_bank_identifier(raw_text, m.start(1), m.end(1), m.group(1)):
                continue
            pii_candidates.append((m.start(1), m.end(1), kind, m.group(1)))

    # Filter PII overlaps first so embedded bank refs inside directives stay detectable for Invariant B
    pii_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    pii_filtered: list[tuple[int, int, str, str]] = []
    last_pii_end = -1
    detected_accounts: list[str] = []
    detected_ifscs: list[str] = []
    detected_gstins: list[str] = []
    for start, end, kind, val in pii_candidates:
        if start >= last_pii_end:
            pii_filtered.append((start, end, kind, val))
            last_pii_end = end
            if kind in ("ACCT", "IBAN") and val not in detected_accounts:
                detected_accounts.append(val)
            elif kind == "IFSC" and val not in detected_ifscs:
                detected_ifscs.append(val)
            elif kind == "GSTIN" and val.upper() not in detected_gstins:
                detected_gstins.append(val.upper())

    # Extract override/role-injection directives so LLM sees opaque quarantine placeholders
    directive_candidates: list[tuple[int, int, str, str]] = []
    for pat in _DIRECTIVE_PATTERNS:
        for m in pat.finditer(raw_text):
            val = m.group(0).strip()
            if val:
                directive_candidates.append((m.start(), m.end(), "DIRECTIVE", m.group(0)))

    all_candidates = pii_filtered + directive_candidates
    all_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), 0 if item[2] == "DIRECTIVE" else 1))
    filtered: list[tuple[int, int, str, str]] = []
    last_end = -1
    for start, end, kind, val in all_candidates:
        if start >= last_end:
            filtered.append((start, end, kind, val))
            last_end = end

    counters: dict[str, int] = {}
    val_to_token: dict[tuple[str, str], str] = {}
    mappings: list[TokenMapping] = []
    quarantined_directives: list[TokenMapping] = []
    token_to_raw: dict[str, str] = {}

    parts: list[str] = []
    cursor = 0
    for start, end, kind, val in filtered:
        parts.append(raw_text[cursor:start])
        if kind == "DIRECTIVE":
            counters[kind] = counters.get(kind, 0) + 1
            tok = f"[QUARANTINED_DIRECTIVE_{counters[kind]}]"
            parts.append(tok)
            quarantined_directives.append(TokenMapping(token=tok, kind=kind, raw_value=val, start=start, end=end))
            cursor = end
            continue

        key = (kind, val)
        if key not in val_to_token:
            counters[kind] = counters.get(kind, 0) + 1
            tok = f"[{kind}_TOKEN_{counters[kind]}]"
            val_to_token[key] = tok
            token_to_raw[tok] = val
        else:
            tok = val_to_token[key]

        parts.append(tok)
        mappings.append(TokenMapping(token=tok, kind=kind, raw_value=val, start=start, end=end))
        cursor = end

    parts.append(raw_text[cursor:])
    po_refs = list(dict.fromkeys(m.group(1).upper() for m in _PO_RE.finditer(raw_text)))
    totals_minor: list[int] = []
    for tm in _GRAND_TOTAL_RE.finditer(raw_text):
        num_str = tm.group(1).replace(",", "")
        try:
            from decimal import Decimal, ROUND_HALF_EVEN
            paise = int((Decimal(num_str) * Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
            if paise not in totals_minor:
                totals_minor.append(paise)
        except Exception:
            pass

    return ScrubResult(
        raw_text=raw_text,
        tokenized_text="".join(parts),
        mappings=mappings,
        quarantined_directives=quarantined_directives,
        detected_accounts=detected_accounts,
        detected_ifscs=detected_ifscs,
        detected_po_refs=po_refs,
        detected_totals_minor=totals_minor,
        token_to_raw=token_to_raw,
        detected_gstins=detected_gstins,
    )
