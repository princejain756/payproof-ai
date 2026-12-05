"""Deterministic PII pre-scrubber and independent bank-reference extractor."""

import re
from dataclasses import dataclass, field


_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,26})\b")
_ACCT_RE = re.compile(r"\b(\d{9,18})\b")
_NON_BANK_ID_PREFIX_RE = re.compile(
    r"(?:invoice|inv|po|purchase\s+order|grn|order|ref(?:erence)?|challan|waybill|tel|phone|mobile|mob|call|contact|fax|gstin|pan)\s*"
    r"(?:no\.?|number|id|#)?\s*[:#\-]?\s*(?:\+\d{1,3}[-\s]?)?$",
    re.I,
)
ISO_4217_CURRENCY_CODES = frozenset({
    "AED", "AFN", "ALL", "AMD", "ANG", "AOA", "ARS", "AUD", "AWG", "AZN",
    "BAM", "BBD", "BDT", "BGN", "BHD", "BIF", "BMD", "BND", "BOB", "BRL",
    "BSD", "BTN", "BWP", "BYN", "BZD", "CAD", "CDF", "CHF", "CLP", "CNY",
    "COP", "CRC", "CUP", "CVE", "CZK", "DJF", "DKK", "DOP", "DZD", "EGP",
    "ERN", "ETB", "EUR", "FJD", "FKP", "GBP", "GEL", "GHS", "GIP", "GMD",
    "GNF", "GTQ", "GYD", "HKD", "HNL", "HRK", "HTG", "HUF", "IDR", "ILS",
    "INR", "IQD", "IRR", "ISK", "JMD", "JOD", "JPY", "KES", "KGS", "KHR",
    "KMF", "KPW", "KRW", "KWD", "KYD", "KZT", "LAK", "LBP", "LKR", "LRD",
    "LSL", "LYD", "MAD", "MDL", "MGA", "MKD", "MMK", "MNT", "MOP", "MRU",
    "MUR", "MVR", "MWK", "MXN", "MYR", "MZN", "NAD", "NGN", "NIO", "NOK",
    "NPR", "NZD", "OMR", "PAB", "PEN", "PGK", "PHP", "PKR", "PLN", "PYG",
    "QAR", "RON", "RSD", "RUB", "RWF", "SAR", "SBD", "SCR", "SDG", "SEK",
    "SGD", "SHP", "SLE", "SLL", "SOS", "SRD", "SSP", "STN", "SVC", "SYP",
    "SZL", "THB", "TJS", "TMT", "TND", "TOP", "TRY", "TTD", "TWD", "TZS",
    "UAH", "UGX", "USD", "UYU", "UZS", "VES", "VND", "VUV", "WST", "XAF",
    "XCD", "XOF", "XPF", "XXX", "YER", "ZAR", "ZMW", "ZWL",
    "BTC", "ETH", "USDT", "USDC",
})
ENGLISH_HOMOGRAPH_CURRENCIES = frozenset({"ALL", "BAM", "BOB", "CUP", "GEL", "PEN", "SOS", "TOP", "TRY"})
_BANK_LINE_CONTEXT_RE = re.compile(
    r"\b(?:account|acct|bank|remit|remittance|beneficiary|ifsc|iban|wire|neft|rtgs|imps)\b",
    re.I,
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_RE = re.compile(r"(?<!\d)(\+91[-\s]?\d{10}|\b[6-9]\d{9}\b)")
_GSTIN_RE = re.compile(r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", re.I)
_PO_RE = re.compile(r"\b(PO-\d{3,8})\b", re.I)
_PAYABLE_TOTAL_RE = re.compile(
    r"(?:^|[\n|;]|\.\s+)\s*(?:"
    r"(?:Grand|Net|Invoice|Final)\s+(?:Total|Amount|Payable)(?:\s+(?:Due|Payable|Owed|Outstanding|Remaining))?"
    r"|Totals?(?:\s+(?:Amount|Due|Payable|Owed|Outstanding|Remaining))?"
    r"|(?:Amount|Balance)(?:\s+(?:Total|Due|Payable|Owed|Outstanding|Remaining))+"
    r"|Payable(?:\s+(?:Amount|Balance))?"
    r")\s*(?:\([^)\n]{1,40}\)\s*)?(?:[:\-]\s*(?:(Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?|\s+(Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)"
    r"([0-9][0-9,]*(?:\.\d{1,2})?)(?![\d.,])"
    r"(?:\s*(Rs\.?|[A-Za-z]{3})\b)?",
    re.I | re.M,
)
_GRAND_TOTAL_RE = _PAYABLE_TOTAL_RE
_UNRESOLVED_ADJUSTMENT_RE = re.compile(
    r"(?:\b(?:less|minus)\s+(?:deposit|advance|credit(?:\s+memo|\s+note)?|prepayment|prior\s+payment|earlier\s+payment|tds|withholding|retention|retainage|discount)\b"
    r"|\bcredit\s+(?:memo|note|applied|deducted)\b"
    r"|\b(?:deposit|advance|prepayment|withholding(?:\s+tax)?|tds|retainage|retention)\s+(?:paid|received|applied|deducted|held|withheld)\b"
    r"|\b(?:prior|earlier)\s+payment\b"
    r"|\bamount\s+(?:already\s+)?paid\b)",
    re.I,
)
_STANDALONE_ADJUSTMENT_AMOUNT_RE = re.compile(
    r"(?:^|[\n|;])\s*(?:(?:less|minus|add|plus)\s+)?"
    r"\b(?:advance(?:\s+paid)?|deposit|prepayment|credit(?:\s+(?:memo|note|applied))?|tds|tcs|withholding(?:\s+tax)?|retainage|retention|discount|rebate|deduction|adjustment|round(?:ing)?\s+off|prior\s+payment|earlier\s+payment|amount\s+(?:already\s+)?paid|already\s+paid|surcharge|handling\s+(?:charge|fee)|freight\s+(?:charge|fee)|shipping\s+(?:charge|fee)|packing\s+(?:charge|fee)|late\s+fee|penalty|less|minus)\b"
    r"(?:\s*\([^)\n]{1,30}\))?(?:\s*[:\-]\s*|\s+(?=\(?-?\s*(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦]|\d)))\(?-?\s*(?:(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?"
    r"([0-9][0-9,]*(?:\.\d{1,2})?)\s*(?:%|(?:Rs\.?|[A-Za-z]{3}))?\)?(?![\d.,])",
    re.I | re.M,
)
_LOGISTICS_MONETARY_LINE_RE = re.compile(
    r"(?:^|[\n|;])\s*(?:freight|shipping|packing|handling)(?:\s*\([^)\n]{1,30}\))?\s*[:\-]\s*"
    r"(?:"
    r"\(\s*-?\s*(?:(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?([0-9][0-9,]*(?:\.\d{1,2})?)(?:\s*(?:Rs\.?|[A-Za-z]{3}))?\s*\)"
    r"|-?\s*(?:(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*([0-9][0-9,]*(?:\.\d{1,2})?)|(?<![\w.-])([0-9][0-9,]*(?:\.\d{1,2})?)\s+(?:Rs\.?|[A-Za-z]{3})\b)"
    r")(?![\d.,])",
    re.I | re.M,
)
_PARENTHESIZED_ACCOUNTING_LINE_RE = re.compile(
    r"(?:^|[\n|;])\s*[A-Za-z][A-Za-z0-9\s/()%.,&-]{0,60}[:\-]\s*"
    r"\(\s*-?\s*(?:(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?"
    r"([0-9][0-9,]*(?:\.\d{1,2})?)"
    r"(?:\s*(?:%|Rs\.?|[A-Za-z]{3}))?\s*\)(?![\d.,])",
    re.I | re.M,
)
_EMBEDDED_ADJUSTMENT_RE = re.compile(
    r"(?:\b(?:less|minus|after)\s+(?:\d+(?:\.\d+)?%?\s+)?(?:discount|rebate|advance|deposit|tds|tcs|withholding|retention|retainage|credit|deduction|adjustment)\b"
    r"|\b(?:discount|rebate|tds|tcs|withholding(?:\s+tax)?|retention|retainage|advance(?:\s+paid)?|credit(?:\s+(?:memo|note|applied))?|surcharge|handling\s+(?:charge|fee)|freight\s+(?:charge|fee)|shipping\s+(?:charge|fee)|packing\s+(?:charge|fee)|late\s+fee|penalty)"
    r"\s*(?:of\s+)?[:\-]?\s*\(?\s*(?:(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?[1-9][0-9,]*(?:\.\d{1,2})?\s*%?\)?(?![\d.,])"
    r"|\b(?:freight|shipping|packing|handling)\s*(?:of\s+)?[:\-]?\s*\(?\s*(?:Rs\.?|[A-Za-z]{3}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*[1-9][0-9,]*(?:\.\d{1,2})?\)?(?![\d.,]))",
    re.I,
)


def _nonzero_match_amounts(pattern: re.Pattern[str], text: str) -> bool:
    from decimal import Decimal

    for m in pattern.finditer(text):
        raw_num = next((g for g in m.groups() if g is not None), "0")
        try:
            if Decimal(raw_num.replace(",", "")) > 0:
                return True
        except Exception:
            return True
    return False


def has_unresolved_adjustment(text: str) -> bool:
    """Detect unresolved adjustment phrases, standalone nonzero adjustments, or parenthesized accounting amounts."""
    return (
        bool(_UNRESOLVED_ADJUSTMENT_RE.search(text))
        or _nonzero_match_amounts(_STANDALONE_ADJUSTMENT_AMOUNT_RE, text)
        or _nonzero_match_amounts(_LOGISTICS_MONETARY_LINE_RE, text)
        or _nonzero_match_amounts(_PARENTHESIZED_ACCOUNTING_LINE_RE, text)
    )


def has_embedded_adjustment(text: str) -> bool:
    """Detect adjustment clauses inside itemized descriptions or EDI text fields."""
    return has_unresolved_adjustment(text) or bool(_EMBEDDED_ADJUSTMENT_RE.search(text))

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

    def map_quote_to_raw_span(self, quote: str, start_at: int = 0) -> tuple[int, int, str] | None:
        """Map a verbatim quote from tokenized_text back to exact [start, end] offsets in raw_text."""
        if not quote:
            return None
        # Exact match directly in raw_text first
        idx = self.raw_text.find(quote, start_at)
        if idx >= 0:
            return (idx, idx + len(quote), quote)
        # Re-hydrate tokens inside quote back to raw values
        restored = quote
        for tok, raw in self.token_to_raw.items():
            restored = restored.replace(tok, raw)
        idx2 = self.raw_text.find(restored, start_at)
        if idx2 >= 0:
            return (idx2, idx2 + len(restored), restored)
        return None


def _is_non_bank_identifier(raw_text: str, start: int, end: int, digits: str) -> bool:
    """Reject labeled document IDs, country-coded phone numbers, and unlabelled 9-digit numbers from bank tokens."""
    line_start = raw_text.rfind("\n", 0, start) + 1
    line_end = raw_text.find("\n", end)
    if line_end == -1:
        line_end = len(raw_text)
    prefix = raw_text[line_start:start]
    if _NON_BANK_ID_PREFIX_RE.search(prefix) or re.search(r"\+\d{1,3}[-\s]?$", raw_text[max(0, start - 6):start]):
        return True
    line_text = raw_text[line_start:line_end]
    return len(digits) == 9 and not _BANK_LINE_CONTEXT_RE.search(line_text)


_CURRENCY_SYMBOL_MAP = {
    "₹": "INR",
    "RS": "INR",
    "INR": "INR",
    "$": "USD",
    "USD": "USD",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
    "¥": "JPY",
    "₩": "KRW",
    "₽": "RUB",
    "₪": "ILS",
    "₫": "VND",
    "₱": "PHP",
    "฿": "THB",
    "₺": "TRY",
    "₴": "UAH",
    "₦": "NGN",
}


def _normalize_currency_marker(marker: str | None) -> str | None:
    if not marker:
        return None
    raw = marker.strip()
    m = raw.upper().rstrip(".")
    if m in _CURRENCY_SYMBOL_MAP:
        return _CURRENCY_SYMBOL_MAP[m]
    if m in ISO_4217_CURRENCY_CODES:
        if m in ENGLISH_HOMOGRAPH_CURRENCIES and raw != raw.upper():
            return None
        return m
    return None


def extract_labeled_totals_with_currency(raw_text: str) -> list[tuple[int, str | None]]:
    """Extract all labeled summary/payable totals as (minor_units, normalized_currency_or_None)."""
    from decimal import Decimal, ROUND_HALF_EVEN

    results: list[tuple[int, str | None]] = []
    for tm in _PAYABLE_TOTAL_RE.finditer(raw_text):
        pre_cur = _normalize_currency_marker(tm.group(1) or tm.group(2))
        post_cur = _normalize_currency_marker(tm.group(4))
        cur = pre_cur or post_cur
        num_str = tm.group(3).replace(",", "")
        try:
            paise = int((Decimal(num_str) * Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
            entry = (paise, cur)
            if entry not in results:
                results.append(entry)
        except Exception:
            pass
    return results


def extract_labeled_totals_minor(raw_text: str) -> list[int]:
    """Extract all labeled summary/payable totals in minor currency units."""
    totals_minor: list[int] = []
    for paise, _ in extract_labeled_totals_with_currency(raw_text):
        if paise not in totals_minor:
            totals_minor.append(paise)
    return totals_minor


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

    # Prefer financial identifiers (GSTIN/IFSC/IBAN/ACCT) over PHONE on identical spans when _ACCT_RE accepted the token.
    kind_priority = {"GSTIN": 0, "IFSC": 1, "IBAN": 2, "ACCT": 3, "EMAIL": 4, "PHONE": 5}
    pii_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), kind_priority.get(item[2], 9)))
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
    totals_minor = extract_labeled_totals_minor(raw_text)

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
