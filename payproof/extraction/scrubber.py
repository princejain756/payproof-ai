"""Deterministic PII pre-scrubber and independent bank-reference extractor."""

import json
import re
from dataclasses import dataclass, field


_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", re.I)
_IFSC_SEP_RE = re.compile(r"(?<![A-Za-z0-9-])([A-Z](?:[ \t-]?[A-Z]){3}[ \t-]?0(?:[ \t-]?[A-Z0-9]){6})(?![A-Za-z0-9-])", re.I)
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}[A-Z0-9]{10,26})\b", re.I)
_IBAN_SEP_RE = re.compile(r"(?<![A-Za-z0-9-])([A-Z](?:[ \t-]?[A-Z])(?:[ \t-]?\d){2}(?:[ \t-]?[A-Z0-9]){10,30})(?![A-Za-z0-9-])", re.I)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_ACCT_RE = re.compile(r"\b(\d{9,18})\b")
_ACCT_SEP_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?<!\d[.,:/])(\d{2,6}(?:[ \t-]\d{2,6}){1,5})(?![A-Za-z0-9-])(?![.,:/]\d)"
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
_BANK_LABEL_PREFIX_RE = re.compile(
    r"\b(?:(?:remit(?:tance)?|beneficiary|bank|transfer|settlement|payout)\s+)?"
    r"(?:account|acct|a/c|iban|ifsc|swift|bic|routing|bank|beneficiary|remit(?:tance)?)"
    r"(?:\s+(?:account|acct|a/c|details?|info(?:rmation)?))?"
    r"(?:\s+(?:ref(?:erence)?|no\.?|number|id|code|#)){0,2}\s*[:#\-]?\s*$",
    re.I,
)
_IFSC_SPACE_PROSE_WORDS = frozenset({
    "CASE", "ITEM", "UNIT", "LINE", "DATE", "CODE", "PAGE", "PART", "STEP", "LOTS",
    "BAGS", "PACK", "TERM", "DAYS", "YEAR", "FORM", "NOTE", "BILL", "SHIP", "FROM",
    "PAID", "ZERO", "TIME", "RATE", "AREA", "ZONE", "SITE", "PORT", "TYPE", "SIZE",
})
_LABELED_IFSC_FIELD_RE = re.compile(
    r"\b(?:ifsc|bank\s+ifsc)(?:\s+(?:ref(?:erence)?|no\.?|number|id|code|#))*\s*[:#]\s*([^\n,;]{4,32})",
    re.I,
)
_LABELED_ACCT_FIELD_RE = re.compile(
    r"\b(?:(?:remit(?:tance)?|beneficiary|bank|transfer|settlement|payout)\s+(?:account|acct|a/c|ref(?:erence)?|no\.?|number|id|code|#)|account|acct|iban)"
    r"(?:\s+(?:ref(?:erence)?|no\.?|number|id|code|#))*\s*[:#]\s*([^\n,;]{4,40})",
    re.I,
)
_BANK_FIELD_PLACEHOLDERS = frozenset({
    "NA", "N/A", "NONE", "NULL", "MISSING", "TBD", "PENDING", "ONFILE", "ON FILE",
    "ASPERREGISTRY", "VERIFIED", "TRUSTED", "UNKNOWN",
})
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
    """Normalize IFSC, IBAN, or bank account strings by stripping separators and uppercasing."""
    return re.sub(r"[\s-]+", "", (val or "").strip()).upper()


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


def _collect_pii_and_directive_spans(
    text: str, *, force_bank_context: bool = False
) -> tuple[list[tuple[int, int, str, str, str]], list[tuple[int, int, str, str, str]]]:
    """Return (pii_candidates, directive_candidates) with tuples (start, end, kind, raw_val, canonical_val)."""
    uuid_spans = [(m.start(), m.end()) for m in _UUID_RE.finditer(text)]
    pii_candidates: list[tuple[int, int, str, str, str]] = []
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
    ):
        for m in pattern.finditer(text):
            s, e, val = m.start(1), m.end(1), m.group(1)
            if kind in ("IFSC", "IFSC_SEP", "IBAN", "IBAN_SEP", "ACCT", "ACCT_SEP") and any(
                not (e <= us or s >= ue) for us, ue in uuid_spans
            ):
                continue
            prefix, line_text = _line_bounds_and_prefix(text, s, e)
            has_bank_ctx = force_bank_context or bool(_BANK_LINE_CONTEXT_RE.search(line_text))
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
                pii_candidates.append((s, e, "IFSC", val, norm))
                continue
            if kind in ("IBAN", "IBAN_SEP"):
                norm = normalize_bank_ref(val)
                if not (14 <= len(norm) <= 34):
                    continue
                if _NON_BANK_ID_PREFIX_RE.search(prefix) and not has_bank_ctx:
                    continue
                digit_count = sum(c.isdigit() for c in norm)
                if not (has_bank_ctx or digit_count >= 8):
                    continue
                pii_candidates.append((s, e, "IBAN", val, norm))
                continue
            if kind == "ACCT":
                if not force_bank_context and _is_non_bank_identifier(text, s, e, val):
                    continue
                pii_candidates.append((s, e, "ACCT", val, normalize_bank_ref(val)))
                continue
            if kind == "ACCT_SEP":
                digits = normalize_bank_ref(val)
                if not (9 <= len(digits) <= 18):
                    continue
                if not has_bank_ctx:
                    if "\t" in val:
                        continue
                    if re.match(r"^(?:19|20)\d{2}-\d{2}-\d{2}\b", val):
                        continue
                if not force_bank_context and _is_non_bank_identifier(text, s, e, digits):
                    continue
                pii_candidates.append((s, e, "ACCT", val, digits))
                continue
            canonical = val.upper() if kind in ("IFSC", "GSTIN") else val
            pii_candidates.append((s, e, kind, val, canonical))

    # Structural labeled bank/IFSC fallback for unconventional delimiters (e.g. IFSC: ICIC0/009182 or ICIC0.009182)
    for kind, pat in (("IFSC", _LABELED_IFSC_FIELD_RE), ("ACCT", _LABELED_ACCT_FIELD_RE)):
        for m in pat.finditer(text):
            raw_field = m.group(1).strip()
            s, e = m.start(1), m.end(1)
            raw_clean = re.split(r"\s*\(|\s+(?:ifsc|account|acct|bank|branch|beneficiary|remit)\b", raw_field, maxsplit=1, flags=re.I)[0].strip()
            if not raw_clean or raw_clean.startswith("[") or raw_clean.startswith("+"):
                continue
            e = s + len(raw_clean)
            if any(not (e <= cs or s >= ce) for cs, ce, *_ in pii_candidates):
                continue
            norm = re.sub(r"[\s\-/.]+", "", raw_clean).upper()
            if not norm or norm in _BANK_FIELD_PLACEHOLDERS or len(norm) < 4:
                continue
            if kind == "IFSC":
                if any(c.isdigit() for c in norm):
                    pii_candidates.append((s, e, "IFSC", raw_clean, norm))
            else:
                if sum(c.isdigit() for c in norm) >= 6:
                    pii_candidates.append((s, e, "ACCT", raw_clean, norm))

    directive_candidates: list[tuple[int, int, str, str, str]] = []
    for pat in _DIRECTIVE_PATTERNS:
        for m in pat.finditer(text):
            val = m.group(0).strip()
            if val:
                directive_candidates.append((m.start(), m.end(), "DIRECTIVE", m.group(0), m.group(0)))
    return pii_candidates, directive_candidates


def redact_sensitive_text(text: str) -> str:
    """Redact bank accounts, IFSC, IBAN, GSTIN, emails, and phones in telemetry text using canonical scrubber rules."""
    if not text:
        return text
    pii_candidates, _ = _collect_pii_and_directive_spans(text)
    kind_priority = {"GSTIN": 0, "IFSC": 1, "IBAN": 2, "ACCT": 3, "EMAIL": 4, "PHONE": 5}
    pii_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), kind_priority.get(item[2], 9)))
    out: list[str] = []
    cursor = 0
    for start, end, kind, _, _ in pii_candidates:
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
    pii_candidates: list[tuple[int, int, str, str, str]] = []
    directive_candidates: list[tuple[int, int, str, str, str]] = []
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
                    pii_candidates.append((inner_start, inner_end, p_kind, raw_slice, raw_slice))
                    quoted_scalar_spans.add((inner_start, inner_end))
                continue

            decoded_str, char_spans = _decode_json_string_with_offsets(raw_slice, inner_start)
            if tok_kind == "str":
                decoded_to_raw_spans.setdefault(decoded_str, []).append((inner_start, inner_end, raw_slice))
                po_scan_chunks.append(decoded_str)
            stripped = decoded_str.strip()
            if tok_kind == "str" and key_name == "remittance_account" and stripped:
                pii_candidates.append((inner_start, inner_end, "ACCT", raw_slice, normalize_bank_ref(stripped)))
                continue
            if tok_kind == "str" and key_name == "remittance_ifsc" and stripped:
                pii_candidates.append((inner_start, inner_end, "IFSC", raw_slice, normalize_bank_ref(stripped)))
                continue
            if tok_kind == "str" and key_name in ("vendor_gstin", "gstin", "buyer_gstin") and _GSTIN_RE.search(stripped):
                pii_candidates.append((inner_start, inner_end, "GSTIN", raw_slice, stripped.upper()))
                continue
            if not char_spans:
                continue
            key_has_bank_ctx = bool(key_name and _BANK_LINE_CONTEXT_RE.search(key_name))
            sub_pii, sub_dir = _collect_pii_and_directive_spans(decoded_str, force_bank_context=key_has_bank_ctx)
            for ds, de, kind, _, canonical in sub_pii:
                if ds < de <= len(char_spans):
                    rs = char_spans[ds][0]
                    re_ = char_spans[de - 1][1]
                    pii_candidates.append((rs, re_, kind, raw_text[rs:re_], canonical))
            for ds, de, kind, _, _ in sub_dir:
                if ds < de <= len(char_spans):
                    rs = char_spans[ds][0]
                    re_ = char_spans[de - 1][1]
                    directive_candidates.append((rs, re_, kind, raw_text[rs:re_], raw_text[rs:re_]))
    else:
        quoted_scalar_spans = set()
        pii_candidates, directive_candidates = _collect_pii_and_directive_spans(raw_text)

    # Prefer financial identifiers (GSTIN/IFSC/IBAN/ACCT) over PHONE on identical spans when _ACCT_RE accepted the token.
    kind_priority = {"GSTIN": 0, "IFSC": 1, "IBAN": 2, "ACCT": 3, "EMAIL": 4, "PHONE": 5}
    pii_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), kind_priority.get(item[2], 9)))
    pii_filtered: list[tuple[int, int, str, str, str]] = []
    last_pii_end = -1
    detected_accounts: list[str] = []
    detected_ifscs: list[str] = []
    detected_gstins: list[str] = []
    for start, end, kind, raw_lit, canonical in pii_candidates:
        if start >= last_pii_end:
            pii_filtered.append((start, end, kind, raw_lit, canonical))
            last_pii_end = end
            if kind in ("ACCT", "IBAN") and canonical not in detected_accounts:
                detected_accounts.append(canonical)
            elif kind == "IFSC" and canonical not in detected_ifscs:
                detected_ifscs.append(canonical)
            elif kind == "GSTIN" and canonical.upper() not in detected_gstins:
                detected_gstins.append(canonical.upper())

    all_candidates = pii_filtered + directive_candidates
    all_candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), 0 if item[2] == "DIRECTIVE" else 1))
    filtered: list[tuple[int, int, str, str, str]] = []
    last_end = -1
    for start, end, kind, raw_lit, canonical in all_candidates:
        if start >= last_end:
            filtered.append((start, end, kind, raw_lit, canonical))
            last_end = end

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
    )
