"""Deterministic PII pre-scrubber and independent bank-reference extractor."""

import json
import re
from dataclasses import dataclass, field


_UNI_HWS = r" \t\u00a0\u1680\u2000-\u200b\u202f\u205f\u3000"
_UNI_DASH = r"\-\u2010-\u2015\u2212"
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", re.I)
_IFSC_SEP_RE = re.compile(
    rf"(?<![A-Za-z0-9-])([A-Z](?:[{_UNI_HWS}{_UNI_DASH}]?[A-Z]){{3}}[{_UNI_HWS}{_UNI_DASH}]?0(?:[{_UNI_HWS}{_UNI_DASH}]?[A-Z0-9]){{6}})(?![A-Za-z0-9-])",
    re.I,
)
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,26})\b", re.I)
_IBAN_SEP_RE = re.compile(
    rf"(?<![A-Za-z0-9-])([A-Z](?:[{_UNI_HWS}{_UNI_DASH}]?[A-Z])(?:[{_UNI_HWS}{_UNI_DASH}]?\d){{2}}(?:[{_UNI_HWS}{_UNI_DASH}]?[A-Z0-9]){{10,30}})(?![A-Za-z0-9-])",
    re.I,
)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_ACCT_RE = re.compile(r"\b(\d{9,18})\b")
_ACCT_SEP_RE = re.compile(
    rf"(?<![A-Za-z0-9-])(?<!\d[.,:/])(\d{{2,6}}(?:[{_UNI_HWS}{_UNI_DASH}]\d{{2,6}}){{1,5}})(?![A-Za-z0-9-])(?![.,:/]\d)"
)
_ACCT_BANK_CTX_SEP_RE = re.compile(
    rf"(?<![A-Za-z0-9])(\d{{2,6}}(?:[{_UNI_HWS}{_UNI_DASH}/._]+\d{{2,6}}){{2,6}})(?![A-Za-z0-9])"
)
_NON_BANK_ID_PREFIX_RE = re.compile(
    r"(?:invoice|inv|po|purchase\s+order|grn|order|ref(?:erence)?|challan|waybill|"
    r"hsn|sac|batch|lot|serial|sku|docket|awb|cin|tan|tin|date|time|timestamp|"
    r"tel|phone|mobile|mob|call|contact|fax|gstin|pan)\s*"
    r"(?:no\.?|number|id|code|#)?\s*[:#\-]?\s*(?:\+\d{1,3}[-\s]?)?$",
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
    r"\b(?:account|acct|bank|remit|remittance|beneficiary|ifsc|iban|wire|neft|rtgs|imps|branch|routing|swift|bic|payment\s+details|pay\s+to|transfer|credit\s+to)\b",
    re.I,
)
_BANK_LABEL_QUALIFIERS = (
    r"(?:remit(?:tance)?(?:[ \t]+to)?|pay[ \t]+to|credit[ \t]+to|beneficiary|bank|transfer|settlement|payout)"
)
_BANK_LABEL_SUFFIX = r"(?:[ \t]+(?:details?|info(?:rmation)?))?(?:[ \t]+(?:ref(?:erence)?|no\.?|number|id|code|#)){0,2}"
_IFSC_LABEL_CORE = rf"\b(?:{_BANK_LABEL_QUALIFIERS}[ \t]+)?ifsc{_BANK_LABEL_SUFFIX}"
_ACCT_LABEL_CORE = (
    rf"\b(?:(?:{_BANK_LABEL_QUALIFIERS}[ \t]+)?(?:account|acct|a/c|iban|swift|bic|routing)"
    rf"|{_BANK_LABEL_QUALIFIERS}(?:[ \t]+(?:account|acct|a/c))?){_BANK_LABEL_SUFFIX}"
)
_STRICT_ACCT_LABEL_RE = re.compile(
    rf"\b(?:account|acct|a/c|iban|swift|bic|routing"
    rf"|(?:{_BANK_LABEL_QUALIFIERS})[ \t]+(?:account|acct|a/c|ref(?:erence)?|no\.?|number|id|code|#))\b",
    re.I,
)
_BANK_LABEL_PREFIX_RE = re.compile(
    rf"(?:{_IFSC_LABEL_CORE}|{_ACCT_LABEL_CORE})[ \t]*[:#\-]?[ \t]*[\[\(\{{\<\"']?[ \t]*$",
    re.I,
)
_IFSC_SPACE_PROSE_WORDS = frozenset({
    "CASE", "ITEM", "UNIT", "LINE", "DATE", "CODE", "PAGE", "PART", "STEP", "LOTS",
    "BAGS", "PACK", "TERM", "DAYS", "YEAR", "FORM", "NOTE", "BILL", "SHIP", "FROM",
    "PAID", "ZERO", "TIME", "RATE", "AREA", "ZONE", "SITE", "PORT", "TYPE", "SIZE",
})
_NON_BANK_HEADER_LABEL_CORE = (
    rf"\b(?:vendor|supplier|buyer|bill[{_UNI_HWS}]+to|ship[{_UNI_HWS}]+to|sold[{_UNI_HWS}]+to|"
    rf"invoice|inv|purchase[{_UNI_HWS}]+order|p\.?[{_UNI_HWS}]*o\.?|grn|date|due[{_UNI_HWS}]+date|"
    rf"gstin|pan|subtotal|tax|total|amount|currency|qty|quantity|rate|email|e-mail|phone|mobile|mob|tel|contact|address|note|terms)"
    rf"(?:[{_UNI_HWS}]+(?:no\.?|number|id|code|ref(?:erence)?|#))?"
)
_LABELED_IFSC_FIELD_RE = re.compile(
    rf"({_IFSC_LABEL_CORE})[{_UNI_HWS}]*[:#](?:[{_UNI_HWS}]*\r?\n[{_UNI_HWS}]*|[{_UNI_HWS}]*)"
    rf"(?!(?:{_IFSC_LABEL_CORE}|{_ACCT_LABEL_CORE}|{_NON_BANK_HEADER_LABEL_CORE})[{_UNI_HWS}]*[:#])([^\r\n,;]+)",
    re.I,
)
_LABELED_ACCT_FIELD_RE = re.compile(
    rf"({_ACCT_LABEL_CORE})[{_UNI_HWS}]*[:#](?:[{_UNI_HWS}]*\r?\n[{_UNI_HWS}]*|[{_UNI_HWS}]*)"
    rf"(?!(?:{_IFSC_LABEL_CORE}|{_ACCT_LABEL_CORE}|{_NON_BANK_HEADER_LABEL_CORE})[{_UNI_HWS}]*[:#])([^\r\n,;]+)",
    re.I,
)
_BANK_FIELD_PLACEHOLDERS = frozenset({
    "NA", "N/A", "NONE", "NULL", "MISSING", "TBD", "PENDING", "ONFILE", "ON FILE",
    "ASPERREGISTRY", "VERIFIED", "TRUSTED", "UNKNOWN",
})
_TRUSTED_SCRUB_TOKEN_RE = re.compile(
    r"^\[(?:GSTIN|IFSC|IBAN|ACCT|EMAIL|PHONE)_TOKEN_\d+\]$|^\[QUARANTINED_DIRECTIVE_\d+\]$"
)
_INTL_PHONE_ONLY_RE = re.compile(r"^\+\d{1,3}[-\s]?\d{10}$")
_LABELED_WRAPPER_PAIRS = {"[": "]", "(": ")", "{": "}", "<": ">", '"': '"', "'": "'"}
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PHONE_RE = re.compile(r"(?<!\d)(\+91[-\s]?\d{10}|\b[6-9]\d{9}\b)")
_GSTIN_RE = re.compile(r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", re.I)
_PO_RE = re.compile(r"(?<![A-Z0-9/_-])(PO-(?=[A-Z0-9/_-]*\d)[A-Z0-9/_-]{0,60}[A-Z0-9])(?![\w/-])", re.I)
_LABELED_PO_DELIM_RE = re.compile(
    r"\b(?:purchase\s+order|p\.?\s*o\.?)(?:\s+(?:ref(?:erence)?|no\.?|number|id))?\s*[:#]\s*"
    r"([A-Z0-9](?:[A-Z0-9/_-]{0,62}[A-Z0-9])?)\b",
    re.I,
)
_LABELED_PO_KEYWORD_RE = re.compile(
    r"\b(?:purchase\s+order|p\.?\s*o\.?)\s+(?:ref(?:erence)?|no\.?|number|id|#)\s*[:#\-]?\s*"
    r"((?=[A-Z0-9/_-]*\d)[A-Z0-9](?:[A-Z0-9/_-]{0,62}[A-Z0-9])?)\b",
    re.I,
)
_PO_STOP_WORDS = frozenset({
    "NA", "N/A", "NONE", "NULL", "MISSING", "TBD", "PENDING", "REF", "REFERENCE",
    "NO", "NUMBER", "ID", "DATE", "REQUIRED", "ATTACHED", "VERIFIED", "OPEN",
    "CLOSED", "TOTAL", "AMOUNT", "STATUS", "DETAILS",
})


def normalize_bank_ref(val: str | None) -> str:
    """Normalize IFSC, IBAN, or bank account strings by stripping spaces/Unicode dashes and uppercasing."""
    return re.sub(rf"[{_UNI_HWS}{_UNI_DASH}]+", "", (val or "").strip()).upper()


def extract_po_references(text: str) -> list[str]:
    """Extract canonical uppercase PO references across PO-* and labeled purchase order formats."""
    found: list[str] = []
    for m in _PO_RE.finditer(text):
        tok = m.group(1).strip().upper()
        if tok and tok not in found:
            found.append(tok)
    for pat, require_digit in ((_LABELED_PO_DELIM_RE, False), (_LABELED_PO_KEYWORD_RE, True)):
        for m in pat.finditer(text):
            tok = m.group(1).strip().upper()
            if not tok or tok in _PO_STOP_WORDS:
                continue
            if require_digit and not any(c.isdigit() for c in tok):
                continue
            if tok not in found:
                found.append(tok)
    return found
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
class FinancialSpan:
    kind: str
    raw_value: str
    canonical: str
    start: int
    end: int
    is_ambiguous: bool = False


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
    token_to_raw_literal: dict[str, str] = field(default_factory=dict)
    decoded_to_raw_spans: dict[str, list[tuple[int, int, str]]] = field(default_factory=dict)
    edi_tokenized: bool = False
    detected_gstins: list[str] = field(default_factory=list)
    ambiguous_bank_fields: list[str] = field(default_factory=list)
    financial_detections: list[FinancialSpan] = field(default_factory=list)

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
        if self.edi_tokenized and quote in self.decoded_to_raw_spans:
            for inner_start, inner_end, raw_inner in self.decoded_to_raw_spans[quote]:
                if inner_start >= start_at:
                    return (inner_start, inner_end, raw_inner)
        idx = self.raw_text.find(quote, start_at)
        if idx >= 0:
            return (idx, idx + len(quote), quote)
        restored_lit = quote
        restored = quote
        for tok, raw in self.token_to_raw.items():
            lit = self.token_to_raw_literal.get(tok, raw)
            restored_lit = restored_lit.replace(tok, lit)
            restored = restored.replace(tok, raw)
        idx_lit = self.raw_text.find(restored_lit, start_at)
        if idx_lit >= 0:
            return (idx_lit, idx_lit + len(restored_lit), restored_lit)
        idx2 = self.raw_text.find(restored, start_at)
        if idx2 >= 0:
            return (idx2, idx2 + len(restored), restored)
        for target in (quote, restored):
            for decoded_str, occs in self.decoded_to_raw_spans.items():
                d_idx = decoded_str.find(target)
                while d_idx >= 0:
                    for inner_start, _, raw_inner in occs:
                        _, char_spans = _decode_json_string_with_offsets(raw_inner, inner_start)
                        if d_idx + len(target) <= len(char_spans) and target:
                            raw_s = char_spans[d_idx][0]
                            raw_e = char_spans[d_idx + len(target) - 1][1]
                            if raw_s >= start_at:
                                return (raw_s, raw_e, self.raw_text[raw_s:raw_e])
                    d_idx = decoded_str.find(target, d_idx + 1)
        return None


def _line_bounds_and_prefix(text: str, start: int, end: int) -> tuple[str, str]:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:start], text[line_start:line_end]


def _is_non_bank_identifier(raw_text: str, start: int, end: int, digits: str) -> bool:
    """Reject labeled document IDs, country-coded phone numbers, and unlabelled 9-digit numbers from bank tokens."""
    if re.search(r"\+(?:\d{1,3}[-\s]?)?$", raw_text[max(0, start - 6):start]):
        return True
    prefix, line_text = _line_bounds_and_prefix(raw_text, start, end)
    if _BANK_LABEL_PREFIX_RE.search(prefix):
        return False
    if _NON_BANK_ID_PREFIX_RE.search(prefix):
        return True
    return len(digits) == 9 and not _BANK_LINE_CONTEXT_RE.search(line_text)


_SIMPLE_JSON_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _decode_json_string_with_offsets(raw_inner: str, base_offset: int) -> tuple[str, list[tuple[int, int]]]:
    """Decode RFC 8259 string contents while mapping each decoded char index back to exact raw offsets."""
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch != "\\":
            chars.append(ch)
            spans.append((base_offset + i, base_offset + i + 1))
            i += 1
            continue
        if i + 1 >= n:
            chars.append(ch)
            spans.append((base_offset + i, base_offset + i + 1))
            i += 1
            continue
        esc = raw_inner[i + 1]
        if esc in _SIMPLE_JSON_ESCAPES:
            chars.append(_SIMPLE_JSON_ESCAPES[esc])
            spans.append((base_offset + i, base_offset + i + 2))
            i += 2
            continue
        if esc == "u" and i + 6 <= n:
            hex1 = raw_inner[i + 2:i + 6]
            try:
                cu1 = int(hex1, 16)
            except ValueError:
                chars.append(ch)
                spans.append((base_offset + i, base_offset + i + 1))
                i += 1
                continue
            if (
                0xD800 <= cu1 <= 0xDBFF
                and i + 12 <= n
                and raw_inner[i + 6:i + 8] == "\\u"
            ):
                try:
                    cu2 = int(raw_inner[i + 8:i + 12], 16)
                except ValueError:
                    cu2 = -1
                if 0xDC00 <= cu2 <= 0xDFFF:
                    cp = 0x10000 + ((cu1 - 0xD800) << 10) + (cu2 - 0xDC00)
                    chars.append(chr(cp))
                    spans.append((base_offset + i, base_offset + i + 12))
                    i += 12
                    continue
            if 0xD800 <= cu1 <= 0xDFFF:
                for offset in range(6):
                    chars.append(raw_inner[i + offset])
                    spans.append((base_offset + i + offset, base_offset + i + offset + 1))
                i += 6
                continue
            chars.append(chr(cu1))
            spans.append((base_offset + i, base_offset + i + 6))
            i += 6
            continue
        chars.append(ch)
        spans.append((base_offset + i, base_offset + i + 1))
        i += 1
    return "".join(chars), spans


def _parse_edi_json_no_dups(raw_text: str) -> dict | None:
    if not raw_text.lstrip().startswith("{"):
        return None

    def _no_dups(pairs: list[tuple[str, object]]) -> dict:
        obj: dict = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate key")
            obj[k] = v
        return obj

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_no_dups)
    except (ValueError, RecursionError):
        return None
    if isinstance(parsed, dict) and parsed.get("schema") == "payproof.edi.invoice.v1":
        return parsed
    return None


_SAFE_EDI_NUMERIC_KEYS = frozenset({
    "unit_price_minor", "subtotal_minor", "tax_minor", "total_minor",
    "qty", "billed_qty", "line_no", "tax_bps", "tolerance_bps",
    "payable_total_minor", "amount_due_minor", "grand_total_minor", "net_payable_minor",
})


def _iter_edi_json_tokens(raw_text: str) -> list[tuple[str, str | None, int, int, str]]:
    """Scan RFC 8259 JSON text and yield (kind='key'|'str'|'num', key_or_none, start, end, raw_slice)."""
    out: list[tuple[str, str | None, int, int, str]] = []
    n = len(raw_text)
    i = 0
    stack: list[list[object]] = []  # [container_kind ('{' | '['), active_key, expecting_value]
    while i < n:
        ch = raw_text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "{":
            stack.append(["{", None, False])
            i += 1
            continue
        if ch == "}":
            if stack:
                stack.pop()
            if stack and stack[-1][0] == "{":
                stack[-1][1] = None
                stack[-1][2] = False
            i += 1
            continue
        if ch == "[":
            cur_key = stack[-1][1] if stack and stack[-1][0] == "{" and stack[-1][2] else None
            stack.append(["[", cur_key, True])
            i += 1
            continue
        if ch == "]":
            if stack:
                stack.pop()
            if stack and stack[-1][0] == "{":
                stack[-1][1] = None
                stack[-1][2] = False
            i += 1
            continue
        if ch == ":":
            if stack and stack[-1][0] == "{":
                stack[-1][2] = True
            i += 1
            continue
        if ch == ",":
            if stack:
                if stack[-1][0] == "{":
                    stack[-1][1] = None
                    stack[-1][2] = False
                elif stack[-1][0] == "[":
                    stack[-1][2] = True
            i += 1
            continue
        if ch == '"':
            q_start = i
            i += 1
            while i < n:
                if raw_text[i] == "\\":
                    i += 2
                    continue
                if raw_text[i] == '"':
                    break
                i += 1
            if i >= n:
                break
            inner_start = q_start + 1
            inner_end = i
            raw_inner = raw_text[inner_start:inner_end]
            i += 1
            look = i
            while look < n and raw_text[look] in " \t\r\n":
                look += 1
            if look < n and raw_text[look] == ":" and stack and stack[-1][0] == "{":
                try:
                    decoded_key = json.loads(raw_text[q_start:inner_end + 1])
                except ValueError:
                    decoded_key = raw_inner
                stack[-1][1] = str(decoded_key)
                stack[-1][2] = False
                out.append(("key", None, inner_start, inner_end, raw_inner))
            else:
                key_name = stack[-1][1] if stack else None
                out.append(("str", str(key_name) if isinstance(key_name, str) else None, inner_start, inner_end, raw_inner))
                if stack and stack[-1][0] == "{":
                    stack[-1][1] = None
                    stack[-1][2] = False
            continue
        if ch in "-0123456789":
            num_start = i
            i += 1
            while i < n and raw_text[i] in "0123456789.eE+-":
                i += 1
            raw_num = raw_text[num_start:i]
            key_name = stack[-1][1] if stack else None
            out.append(("num", str(key_name) if isinstance(key_name, str) else None, num_start, i, raw_num))
            if stack and stack[-1][0] == "{":
                stack[-1][1] = None
                stack[-1][2] = False
            continue
        i += 1
    return out


def _iter_edi_json_string_values(raw_text: str) -> list[tuple[str | None, int, int, str]]:
    """Backwards-compatible view yielding string value tokens from RFC 8259 JSON."""
    return [(k, s, e, r) for kind, k, s, e, r in _iter_edi_json_tokens(raw_text) if kind == "str"]


_LABELED_STOP_CLAUSE_RE = re.compile(
    r"[ \t]+\(|[ \t]*\||[ \t]+(?:ifsc|account|acct|a/c|bank|branch|beneficiary|remit|po|invoice|inv|gstin|tel|phone|mobile|email|contact)\b",
    re.I,
)


def _is_ignored_non_bank_val(val: str) -> bool:
    return bool(
        _GSTIN_RE.match(val)
        or _EMAIL_RE.match(val)
        or _UUID_RE.match(val)
        or _PO_RE.match(val)
        or re.match(r"^(?:19|20)\d{2}[-/]\d{2}[-/]\d{2}(?:\s|$)", val)
        or re.match(r"^\d{1,2}[/-]\d{1,2}[/-]\d{2,4}(?:\s|$)", val)
    )


_MALFORMED_BANK_CONT_RE = re.compile(
    rf"^(?:[?#!~\\|]|[{_UNI_DASH}/._*]{{2,}}[A-Za-z0-9X*•#]|[{_UNI_DASH}/._*][X*•#?#!~]|"
    rf"[A-Za-z]*[?#!~]|[{_UNI_HWS}]+[{_UNI_DASH}/._*]{{2,}}[A-Za-z0-9X*•#])"
)
_MALFORMED_BANK_SEG_RE = re.compile(
    rf"(?:[{_UNI_HWS}]*(?:[?#!~\\|]+|[{_UNI_DASH}/._*]+)[{_UNI_HWS}]*[0-9A-Za-zX*•#?#!~]+|[?#!~]+)+"
)


def _extend_malformed_bank_span(val: str, end_pos: int) -> tuple[str, str]:
    """Capture a complete malformed bank/IFSC continuation so no tail fragment leaks."""
    tail = val[end_pos:]
    m_seg = _MALFORMED_BANK_SEG_RE.match(tail)
    if m_seg:
        raw_tok = val[:end_pos + m_seg.end()]
    else:
        m_word = re.match(r"[^\s,;]+", tail)
        raw_tok = val[:end_pos + (m_word.end() if m_word else 0)]
    canon = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._*]+", "", raw_tok).upper()
    return raw_tok, canon


def _find_balanced_close(text: str, open_ch: str, close_ch: str) -> int:
    """Return index of matching close delimiter for open_ch at index 0, or -1 if unclosed."""
    if open_ch == close_ch:
        return text.find(close_ch, 1)
    depth = 1
    for i in range(1, len(text)):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def _peel_nested_wrappers(text: str) -> tuple[str, bool]:
    """Iteratively unwrap nested balanced wrappers and report whether any outer wrapper was unclosed."""
    cur = text.strip()
    saw_unclosed = False
    for _ in range(4):
        if not cur or cur[0] not in _LABELED_WRAPPER_PAIRS:
            break
        open_ch = cur[0]
        close_ch = _LABELED_WRAPPER_PAIRS[open_ch]
        close_idx = _find_balanced_close(cur, open_ch, close_ch)
        if close_idx > 0 and close_idx == len(cur) - 1:
            cur = cur[1:close_idx].strip()
            continue
        if close_idx == -1:
            saw_unclosed = True
            cur = cur[1:].strip()
            continue
        break
    return cur, saw_unclosed


def _parse_unwrapped_bank_value(val: str, kind: str, label_text: str) -> tuple[str | None, str | None, str | None, bool]:
    if not val:
        return (None, None, None, False)
    if _TRUSTED_SCRUB_TOKEN_RE.fullmatch(val.split(None, 1)[0]):
        return (None, None, None, False)
    if _INTL_PHONE_ONLY_RE.fullmatch(val) and kind != "IFSC":
        return (None, None, None, False)
    if _is_ignored_non_bank_val(val):
        return (None, None, None, False)
    placeholder_norm = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._]+", "", val).upper()
    if not placeholder_norm or placeholder_norm in _BANK_FIELD_PLACEHOLDERS:
        return (None, None, None, False)
    head = val.split(None, 1)[0]

    if kind == "IFSC":
        m_ifsc = re.match(
            rf"([A-Za-z0-9]+(?:[{_UNI_HWS}{_UNI_DASH}/._*](?![A-Za-z]{{3,}}(?:\s|$)|[A-Za-z0-9._%+-]*@)[A-Za-z0-9]+)*)",
            val,
        )
        if m_ifsc:
            tail = val[m_ifsc.end():]
            if _MALFORMED_BANK_CONT_RE.match(tail):
                full_raw, full_canon = _extend_malformed_bank_span(val, m_ifsc.end())
                return ("IFSC", full_raw, full_canon, True)
            raw_tok = m_ifsc.group(1)
            norm = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._*]+", "", raw_tok).upper()
            if len(norm) >= 4 and any(c.isdigit() for c in norm):
                return ("IFSC", raw_tok, norm, False)
        if any(c.isdigit() for c in val):
            return ("IFSC", val, re.sub(rf"[{_UNI_HWS}]+", "", val).upper(), True)
        return (None, None, None, False)

    if re.match(rf"^(?:[X*•#]{{2,}}[{_UNI_HWS}{_UNI_DASH}/._*]?)+[0-9]{{2,8}}$", head, re.I) or re.match(
        r"^[0-9]{2,8}(?:[?#!][0-9A-Za-z]{1,8})+$", head
    ):
        return ("ACCT", head, head.upper(), True)

    m_iban = re.match(
        rf"([A-Za-z]{{2}}\d{{2}}(?:[{_UNI_HWS}{_UNI_DASH}/._*]?(?![A-Za-z0-9._%+-]*@)[A-Za-z0-9]{{1,8}})+)",
        val,
    )
    if m_iban:
        tail = val[m_iban.end():]
        if _MALFORMED_BANK_CONT_RE.match(tail) and not tail.startswith("@"):
            full_raw, full_canon = _extend_malformed_bank_span(val, m_iban.end())
            return ("IBAN", full_raw, full_canon, True)
        norm_iban = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._*]+", "", m_iban.group(1)).upper()
        if 14 <= len(norm_iban) <= 34 and sum(c.isdigit() for c in norm_iban) >= 6:
            return ("IBAN", m_iban.group(1), norm_iban, False)

    m_num = re.match(rf"(\d+(?:[{_UNI_HWS}{_UNI_DASH}/._*]\d+)*)", val)
    if m_num:
        tail = val[m_num.end():]
        if _MALFORMED_BANK_CONT_RE.match(tail):
            full_raw, full_canon = _extend_malformed_bank_span(val, m_num.end())
            return ("ACCT", full_raw, full_canon, True)
        if re.match(r"^%", tail):
            return (None, None, None, False)
        raw_tok = m_num.group(1)
        norm = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._*]+", "", raw_tok)
        if re.match(r"^[A-Za-z0-9._%+-]*@", tail):
            if len(norm) >= 6:
                return ("ACCT", raw_tok, norm, False)
            return (None, None, None, False)
        if 6 <= len(norm) <= 22:
            return ("ACCT", raw_tok, norm, False)
        if 3 <= len(norm) < 6 and _STRICT_ACCT_LABEL_RE.search(label_text):
            return ("ACCT", raw_tok, norm, True)

    digit_cnt = sum(c.isdigit() for c in val)
    if (
        (_STRICT_ACCT_LABEL_RE.search(label_text) or kind == "IFSC")
        and digit_cnt >= 4
        and not re.match(r"^\d{1,2}[/-]\d{1,2}[/-]\d{2,4}$", head)
        and "@" not in val
        and "%" not in val
    ):
        norm_clean = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}+/._*?#!~\\|]+", "", val).upper()
        return (kind, val, norm_clean or re.sub(r"\s+", "", val).upper(), True)
    return (None, None, None, False)


def _extract_labeled_bank_field(raw_field: str, kind: str, label_text: str) -> tuple[str | None, str | None, str | None, bool]:
    """Parse one labeled bank or IFSC field into (actual_kind, raw_token, canonical_norm, is_ambiguous)."""
    stripped = raw_field.strip()
    if not stripped:
        return (None, None, None, False)
    first_tok = stripped.split(None, 1)[0]
    if _TRUSTED_SCRUB_TOKEN_RE.fullmatch(first_tok):
        return (None, None, None, False)

    open_ch = stripped[0]
    if open_ch in _LABELED_WRAPPER_PAIRS:
        close_ch = _LABELED_WRAPPER_PAIRS[open_ch]
        close_idx = _find_balanced_close(stripped, open_ch, close_ch)
        if close_idx > 0:
            full_wrapped = stripped[:close_idx + 1]
            if _TRUSTED_SCRUB_TOKEN_RE.fullmatch(full_wrapped):
                return (None, None, None, False)
            inner_peeled, _ = _peel_nested_wrappers(stripped[1:close_idx])
            inner_clean = _LABELED_STOP_CLAUSE_RE.split(inner_peeled, maxsplit=1)[0].strip()
            ak, _, norm, is_amb = _parse_unwrapped_bank_value(inner_clean, kind, label_text)
            if ak and norm:
                return (ak, full_wrapped, norm, is_amb)
            if (
                any(c.isdigit() for c in inner_clean)
                and not _is_ignored_non_bank_val(inner_clean)
                and "@" not in inner_clean
                and "%" not in inner_clean
                and not (_INTL_PHONE_ONLY_RE.fullmatch(inner_clean) and kind != "IFSC")
            ):
                return (kind, full_wrapped, re.sub(rf"[{_UNI_HWS}{_UNI_DASH}+/._*?#!~\\|]+", "", inner_clean).upper(), True)
            return (None, None, None, False)
        unclosed_peeled, _ = _peel_nested_wrappers(stripped[1:])
        unclosed_inner = _LABELED_STOP_CLAUSE_RE.split(unclosed_peeled, maxsplit=1)[0].strip()
        ak, raw_tok, norm, is_amb = _parse_unwrapped_bank_value(unclosed_inner, kind, label_text)
        if ak and raw_tok and norm:
            pos = stripped.find(raw_tok, 1)
            raw_span = stripped[:pos + len(raw_tok)] if pos >= 1 else f"{open_ch}{raw_tok}"
            return (ak, raw_span, norm, is_amb)
        if (
            any(c.isdigit() for c in unclosed_inner)
            and (_STRICT_ACCT_LABEL_RE.search(label_text) or kind == "IFSC")
            and not _is_ignored_non_bank_val(unclosed_inner)
            and "@" not in unclosed_inner
            and "%" not in unclosed_inner
        ):
            pos = stripped.find(unclosed_inner, 1)
            raw_span = stripped[:pos + len(unclosed_inner)] if pos >= 1 else f"{open_ch}{unclosed_inner}"
            return (kind, raw_span, re.sub(rf"[{_UNI_HWS}]+", "", unclosed_inner).upper(), True)
        return (None, None, None, False)

    val = _LABELED_STOP_CLAUSE_RE.split(stripped, maxsplit=1)[0].strip()
    return _parse_unwrapped_bank_value(val, kind, label_text)


_PII_KIND_PRIORITY = {"GSTIN": 0, "IFSC": 1, "IBAN": 2, "ACCT": 3, "EMAIL": 4, "PHONE": 5}


def _resolve_pii_detection_and_redaction(
    pii_candidates: list[tuple[int, int, str, str, str, bool]],
    raw_text: str,
    ambiguous_raw_set: set[str] | None = None,
) -> tuple[list[tuple[int, int, str, str, str]], list[str], list[str], list[str], list[FinancialSpan]]:
    """Separate security-sensitive identifier discovery and offset spans from non-overlapping display redaction."""
    if not pii_candidates:
        return ([], [], [], [], [])

    enclosing_protected = [c for c in pii_candidates if c[2] in ("IBAN", "GSTIN", "EMAIL")]
    financial_spans = [c for c in pii_candidates if c[2] in ("GSTIN", "IFSC", "IBAN", "ACCT")]
    labeled_ifscs = [c for c in pii_candidates if c[5] and c[2] == "IFSC"]
    labeled_accts = [c for c in pii_candidates if c[5] and c[2] in ("ACCT", "IBAN")]

    cleaned: list[tuple[int, int, str, str, str, bool]] = []
    seen_exact: set[tuple[int, int, str, str]] = set()
    for cand in pii_candidates:
        s, e, kind, raw_lit, canonical, is_labeled = cand
        if kind == "PHONE" and any(not (e <= fs or s >= fe) for fs, fe, *_ in financial_spans):
            continue
        if not is_labeled and kind == "ACCT" and any(
            es <= s and e <= ee and not (es == s and ee == e) for es, ee, *_ in enclosing_protected
        ):
            continue
        if not is_labeled and kind == "ACCT" and any(
            ls <= s and e <= le and (ls < s or le > e) for ls, le, *_ in labeled_accts
        ):
            continue
        if not is_labeled and kind == "IFSC" and any(
            ls <= s and e <= le and (ls < s or le > e) for ls, le, *_ in labeled_ifscs
        ):
            continue
        exact_key = (s, e, kind, canonical)
        if exact_key not in seen_exact:
            seen_exact.add(exact_key)
            cleaned.append(cand)

    cleaned.sort(key=lambda item: (item[0], -(item[1] - item[0]), _PII_KIND_PRIORITY.get(item[2], 9)))
    detected_accounts: list[str] = []
    detected_ifscs: list[str] = []
    detected_gstins: list[str] = []
    fin_detections: list[FinancialSpan] = []
    amb_set = ambiguous_raw_set or set()
    for s, e, kind, raw_lit, canonical, _ in cleaned:
        if kind in ("ACCT", "IBAN") and canonical not in detected_accounts:
            detected_accounts.append(canonical)
        elif kind == "IFSC" and canonical not in detected_ifscs:
            detected_ifscs.append(canonical)
        elif kind == "GSTIN" and canonical.upper() not in detected_gstins:
            detected_gstins.append(canonical.upper())
        if kind in ("GSTIN", "IFSC", "IBAN", "ACCT"):
            fin_detections.append(
                FinancialSpan(
                    kind=kind,
                    raw_value=raw_lit,
                    canonical=canonical,
                    start=s,
                    end=e,
                    is_ambiguous=(raw_lit in amb_set),
                )
            )

    redaction_spans: list[tuple[int, int, str, str, str]] = []
    for s, e, kind, raw_lit, canonical, _ in cleaned:
        if not redaction_spans:
            redaction_spans.append((s, e, kind, raw_lit, canonical))
            continue
        ps, pe, pkind, praw, pcanon = redaction_spans[-1]
        if s < pe:
            ns, ne = ps, max(pe, e)
            keep_new = _PII_KIND_PRIORITY.get(kind, 9) < _PII_KIND_PRIORITY.get(pkind, 9) or (
                _PII_KIND_PRIORITY.get(kind, 9) == _PII_KIND_PRIORITY.get(pkind, 9) and (e - s) > (pe - ps)
            )
            best_kind = kind if keep_new else pkind
            best_canon = canonical if keep_new else pcanon
            redaction_spans[-1] = (ns, ne, best_kind, raw_text[ns:ne], best_canon)
        else:
            redaction_spans.append((s, e, kind, raw_lit, canonical))

    return (redaction_spans, detected_accounts, detected_ifscs, detected_gstins, fin_detections)


def _previous_nonempty_line(text: str, pos: int) -> str:
    line_start = text.rfind("\n", 0, pos)
    if line_start <= 0:
        return ""
    cur_end = line_start
    while cur_end > 0:
        prev_start = text.rfind("\n", 0, cur_end) + 1
        candidate = text[prev_start:cur_end].strip()
        if candidate:
            return candidate
        cur_end = prev_start - 1
    return ""


def _collect_pii_and_directive_spans(
    text: str, *, force_bank_context: bool = False
) -> tuple[list[tuple[int, int, str, str, str, bool]], list[tuple[int, int, str, str, str]], list[str]]:
    """Return (tagged_pii_candidates, directive_candidates, ambiguous_bank_fields)."""
    uuid_spans = [(m.start(), m.end()) for m in _UUID_RE.finditer(text)]
    pii_candidates: list[tuple[int, int, str, str, str, bool]] = []
    ambiguous_bank_fields: list[str] = []
    for kind, pattern in (
        ("GSTIN", _GSTIN_RE),
        ("IFSC", _IFSC_RE),
        ("IFSC_SEP", _IFSC_SEP_RE),
        ("IBAN", _IBAN_RE),
        ("IBAN_SEP", _IBAN_SEP_RE),
        ("EMAIL", _EMAIL_RE),
        ("PHONE", _PHONE_RE),
        ("ACCT", _ACCT_RE),
        ("ACCT_SEP", _ACCT_SEP_RE),
        ("ACCT_BANK_CTX_SEP", _ACCT_BANK_CTX_SEP_RE),
    ):
        for m in pattern.finditer(text):
            s, e, val = m.start(1), m.end(1), m.group(1)
            if kind in ("IFSC", "IFSC_SEP", "IBAN", "IBAN_SEP", "ACCT", "ACCT_SEP", "ACCT_BANK_CTX_SEP") and any(
                not (e <= us or s >= ue) for us, ue in uuid_spans
            ):
                continue
            prefix, line_text = _line_bounds_and_prefix(text, s, e)
            prev_line = _previous_nonempty_line(text, s)
            has_bank_ctx = (
                force_bank_context
                or bool(_BANK_LINE_CONTEXT_RE.search(line_text))
                or bool(
                    prev_line
                    and _BANK_LINE_CONTEXT_RE.search(prev_line)
                    and prev_line.rstrip().endswith((":", "#"))
                )
            )
            if kind == "IFSC_SEP":
                norm = normalize_bank_ref(val)
                if not _IFSC_RE.fullmatch(norm):
                    continue
                prose_head = re.sub(r"[\s-]+", "", val)[:4].upper()
                is_prose_prefix = len(val) > 4 and bool(re.search(r"[\s-]", val[:5])) and prose_head in _IFSC_SPACE_PROSE_WORDS
                digit_tail = sum(c.isdigit() for c in norm[5:])
                if not has_bank_ctx and (
                    _NON_BANK_ID_PREFIX_RE.search(prefix)
                    or is_prose_prefix
                    or digit_tail < 3
                ):
                    continue
                pii_candidates.append((s, e, "IFSC", val, norm, False))
                continue
            if kind in ("IBAN", "IBAN_SEP"):
                norm = normalize_bank_ref(val)
                if not (14 <= len(norm) <= 34):
                    continue
                if _NON_BANK_ID_PREFIX_RE.search(prefix) and not _BANK_LABEL_PREFIX_RE.search(prefix) and not has_bank_ctx:
                    continue
                digit_count = sum(c.isdigit() for c in norm)
                if not (has_bank_ctx or digit_count >= 8):
                    continue
                pii_candidates.append((s, e, "IBAN", val, norm, False))
                continue
            if kind == "ACCT":
                if not force_bank_context and _is_non_bank_identifier(text, s, e, val):
                    continue
                pii_candidates.append((s, e, "ACCT", val, normalize_bank_ref(val), False))
                continue
            if kind in ("ACCT_SEP", "ACCT_BANK_CTX_SEP"):
                if kind == "ACCT_BANK_CTX_SEP" and not has_bank_ctx:
                    continue
                digits = re.sub(rf"[{_UNI_HWS}{_UNI_DASH}/._]+", "", val)
                if not digits.isdigit() or not (9 <= len(digits) <= 18):
                    continue
                if kind == "ACCT_BANK_CTX_SEP" and len(digits) <= 8 and re.match(r"^\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}$", val):
                    continue
                if not has_bank_ctx:
                    if "\t" in val:
                        continue
                    if re.match(r"^(?:19|20)\d{2}-\d{2}-\d{2}\b", val):
                        continue
                if not force_bank_context and _is_non_bank_identifier(text, s, e, digits):
                    continue
                pii_candidates.append((s, e, "ACCT", val, digits, False))
                continue
            canonical = val.upper() if kind in ("IFSC", "GSTIN") else val
            pii_candidates.append((s, e, kind, val, canonical, False))

    # Structural labeled bank/IFSC extraction using shared grammar (does not discard overlapping PII spans).
    for field_kind, pat in (("IFSC", _LABELED_IFSC_FIELD_RE), ("ACCT", _LABELED_ACCT_FIELD_RE)):
        for m in pat.finditer(text):
            label_text = m.group(1)
            raw_field = m.group(2)
            leading_ws = len(raw_field) - len(raw_field.lstrip())
            s = m.start(2) + leading_ws
            actual_kind, raw_clean, norm, is_ambiguous = _extract_labeled_bank_field(raw_field, field_kind, label_text)
            if not actual_kind or not raw_clean or not norm:
                continue
            e = s + len(raw_clean)
            if is_ambiguous:
                if raw_clean not in ambiguous_bank_fields:
                    ambiguous_bank_fields.append(raw_clean)
                pii_candidates.append((s, e, actual_kind, raw_clean, norm, True))
            else:
                pii_candidates.append((s, e, actual_kind, raw_clean, norm, True))

    directive_candidates: list[tuple[int, int, str, str, str]] = []
    for pat in _DIRECTIVE_PATTERNS:
        for m in pat.finditer(text):
            val = m.group(0).strip()
            if val:
                directive_candidates.append((m.start(), m.end(), "DIRECTIVE", m.group(0), m.group(0)))
    return pii_candidates, directive_candidates, ambiguous_bank_fields


def redact_sensitive_text(text: str) -> str:
    """Redact bank accounts, IFSC, IBAN, GSTIN, emails, and phones in telemetry text using canonical scrubber rules."""
    if not text:
        return text
    pii_candidates, _, _ = _collect_pii_and_directive_spans(text)
    redaction_spans, _, _, _, _ = _resolve_pii_detection_and_redaction(pii_candidates, text)
    out: list[str] = []
    cursor = 0
    for start, end, kind, _, _ in redaction_spans:
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append(f"[REDACTED_{kind}]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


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
    """Replace sensitive financial/PII sequences and prompt directives pre-LLM (JSON-aware for valid EDI)."""
    edi_obj = _parse_edi_json_no_dups(raw_text)
    decoded_to_raw_spans: dict[str, list[tuple[int, int, str]]] = {}
    edi_tokenized = False
    pii_candidates: list[tuple[int, int, str, str, str, bool]] = []
    directive_candidates: list[tuple[int, int, str, str, str]] = []
    ambiguous_bank_fields: list[str] = []
    po_scan_chunks: list[str] = [raw_text]

    if edi_obj is not None:
        edi_tokenized = True
        quoted_scalar_spans: set[tuple[int, int]] = set()
        for tok_kind, key_name, inner_start, inner_end, raw_slice in _iter_edi_json_tokens(raw_text):
            if tok_kind == "num":
                kn = (key_name or "").strip().lower()
                if kn in _SAFE_EDI_NUMERIC_KEYS or not raw_slice.isdigit():
                    continue
                has_key_ctx = bool(re.search(r"(?:account|acct|bank|remit|beneficiary|ifsc|iban|phone|mobile|mob|tel|contact)", kn, re.I))
                if (9 <= len(raw_slice) <= 18) or (has_key_ctx and len(raw_slice) >= 6):
                    p_kind = "PHONE" if (len(raw_slice) == 10 and re.search(r"(?:phone|mobile|mob|tel|contact)", kn, re.I) and raw_slice[0] in "6789") else "ACCT"
                    pii_candidates.append((inner_start, inner_end, p_kind, raw_slice, raw_slice, True))
                    quoted_scalar_spans.add((inner_start, inner_end))
                continue

            decoded_str, char_spans = _decode_json_string_with_offsets(raw_slice, inner_start)
            if tok_kind == "str":
                decoded_to_raw_spans.setdefault(decoded_str, []).append((inner_start, inner_end, raw_slice))
                po_scan_chunks.append(decoded_str)
            stripped = decoded_str.strip()
            if tok_kind == "str" and key_name == "remittance_account" and stripped:
                pii_candidates.append((inner_start, inner_end, "ACCT", raw_slice, normalize_bank_ref(stripped), True))
                continue
            if tok_kind == "str" and key_name == "remittance_ifsc" and stripped:
                pii_candidates.append((inner_start, inner_end, "IFSC", raw_slice, normalize_bank_ref(stripped), True))
                continue
            if tok_kind == "str" and key_name in ("vendor_gstin", "gstin", "buyer_gstin") and _GSTIN_RE.search(stripped):
                pii_candidates.append((inner_start, inner_end, "GSTIN", raw_slice, stripped.upper(), True))
                continue
            if not char_spans:
                continue
            key_has_bank_ctx = bool(key_name and _BANK_LINE_CONTEXT_RE.search(key_name))
            sub_pii, sub_dir, sub_amb = _collect_pii_and_directive_spans(decoded_str, force_bank_context=key_has_bank_ctx)
            for ds, de, kind, _, canonical, is_lbl in sub_pii:
                if ds < de <= len(char_spans):
                    rs = char_spans[ds][0]
                    re_ = char_spans[de - 1][1]
                    pii_candidates.append((rs, re_, kind, raw_text[rs:re_], canonical, is_lbl))
            for ds, de, kind, _, _ in sub_dir:
                if ds < de <= len(char_spans):
                    rs = char_spans[ds][0]
                    re_ = char_spans[de - 1][1]
                    directive_candidates.append((rs, re_, kind, raw_text[rs:re_], raw_text[rs:re_]))
            for amb in sub_amb:
                if amb not in ambiguous_bank_fields:
                    ambiguous_bank_fields.append(amb)
    else:
        quoted_scalar_spans = set()
        pii_candidates, directive_candidates, ambiguous_bank_fields = _collect_pii_and_directive_spans(raw_text)

    pii_filtered, detected_accounts, detected_ifscs, detected_gstins, financial_detections = (
        _resolve_pii_detection_and_redaction(pii_candidates, raw_text, set(ambiguous_bank_fields))
    )

    # Union overlapping PII and directive display-redaction intervals while keeping identifier discovery intact.
    all_candidates = pii_filtered + directive_candidates
    all_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), 0 if item[2] == "DIRECTIVE" else 1))
    filtered: list[tuple[int, int, str, str, str]] = []
    for start, end, kind, raw_lit, canonical in all_candidates:
        if not filtered:
            filtered.append((start, end, kind, raw_lit, canonical))
            continue
        ps, pe, pkind, _, _ = filtered[-1]
        if start < pe:
            ns, ne = ps, max(pe, end)
            if pkind == "DIRECTIVE" or kind == "DIRECTIVE":
                filtered[-1] = (ns, ne, "DIRECTIVE", raw_text[ns:ne], raw_text[ns:ne])
            elif end > pe:
                filtered[-1] = (ns, ne, pkind, raw_text[ns:ne], canonical)
        else:
            filtered.append((start, end, kind, raw_lit, canonical))

    counters: dict[str, int] = {}
    val_to_token: dict[tuple[str, str], str] = {}
    mappings: list[TokenMapping] = []
    quarantined_directives: list[TokenMapping] = []
    token_to_raw: dict[str, str] = {}
    token_to_raw_literal: dict[str, str] = {}

    parts: list[str] = []
    cursor = 0
    for start, end, kind, raw_lit, canonical in filtered:
        parts.append(raw_text[cursor:start])
        if kind == "DIRECTIVE":
            counters[kind] = counters.get(kind, 0) + 1
            tok = f"[QUARANTINED_DIRECTIVE_{counters[kind]}]"
            parts.append(tok)
            quarantined_directives.append(TokenMapping(token=tok, kind=kind, raw_value=raw_lit, start=start, end=end))
            cursor = end
            continue

        key = (kind, canonical)
        if key not in val_to_token:
            counters[kind] = counters.get(kind, 0) + 1
            tok = f"[{kind}_TOKEN_{counters[kind]}]"
            val_to_token[key] = tok
            token_to_raw[tok] = canonical
            token_to_raw_literal[tok] = raw_lit
        else:
            tok = val_to_token[key]

        replacement = f'"{tok}"' if (start, end) in quoted_scalar_spans else tok
        parts.append(replacement)
        mappings.append(TokenMapping(token=tok, kind=kind, raw_value=raw_lit, start=start, end=end))
        cursor = end

    parts.append(raw_text[cursor:])
    po_refs: list[str] = []
    for chunk in po_scan_chunks:
        for ref in extract_po_references(chunk):
            if ref not in po_refs:
                po_refs.append(ref)
    if edi_obj is not None and isinstance(edi_obj.get("po_number"), str):
        edi_po_norm = edi_obj["po_number"].strip().upper()
        if edi_po_norm and edi_po_norm not in po_refs:
            po_refs.append(edi_po_norm)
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
        token_to_raw_literal=token_to_raw_literal,
        decoded_to_raw_spans=decoded_to_raw_spans,
        edi_tokenized=edi_tokenized,
        detected_gstins=detected_gstins,
        ambiguous_bank_fields=ambiguous_bank_fields,
        financial_detections=financial_detections,
    )
