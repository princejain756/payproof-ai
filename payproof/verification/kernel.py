"""Deterministic SettlementKernel enforcing all 7 payment-boundary invariants."""

import hashlib
import json
import re
import time
import unicodedata
import uuid
from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from fractions import Fraction
from psycopg.types.json import Jsonb

from payproof.extraction.extractor import _edi_payload, _parse_edi_fields, try_parse_structured_edi
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from payproof.extraction.scrubber import (
    ENGLISH_HOMOGRAPH_CURRENCIES,
    ISO_4217_CURRENCY_CODES,
    ScrubResult,
    _GSTIN_RE,
    _LOGISTICS_MONETARY_LINE_RE,
    _PARENTHESIZED_ACCOUNTING_LINE_RE,
    _PAYABLE_TOTAL_RE,
    _STANDALONE_ADJUSTMENT_AMOUNT_RE,
    _UNRESOLVED_ADJUSTMENT_RE,
    extract_labeled_totals_minor,
    extract_labeled_totals_with_currency,
    extract_po_references,
    has_unresolved_adjustment,
    normalize_bank_ref,
    scrub_pii,
)
from payproof.ledger.db import db_conn
from payproof.telemetry.otlp import record_local_span


def normalize_invoice_no(invoice_no: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (invoice_no or "").upper())


def _mask_acct(acct: str) -> str:
    s = (acct or "").strip()
    return f"••{s[-4:]}" if len(s) >= 4 else "••????"


@dataclass
class InvariantResult:
    code: str
    label: str
    passed: bool
    detail: str
    evidence_quote: str | None = None
    raw_span: list[int] | None = None


@dataclass
class KernelVerdict:
    status: str  # AUTHORIZED | BLOCKED | HELD_UPSTREAM_DEGRADED
    reason_code: str
    summary: str
    vendor_id: str | None = None
    vendor_name: str | None = None
    po_id: str | None = None
    grn_id: str | None = None
    invoice_no: str | None = None
    authorized_amount_minor: int = 0
    overbilled_amount_minor: int = 0
    currency: str = "INR"
    beneficiary_bank_masked: str | None = None
    beneficiary_ifsc: str | None = None
    beneficiary_source: str = "TRUSTED_REGISTRY"
    beneficiary_registry_hash: str | None = None
    invariants: list[dict] = field(default_factory=list)
    highlighted_spans: list[dict] = field(default_factory=list)
    reconciliation_columns: dict = field(default_factory=dict)
    auth_id: str | None = None
    stale_rejected: bool = False


def evaluate_and_commit(
    *,
    job_id: str,
    tenant_id: str,
    fencing_token: int,
    scrub: ScrubResult,
    extraction: dict | None,
    commit_entitlement: bool = True,
    job_update_fields: dict | None = None,
) -> KernelVerdict:
    """Evaluate policy and persist settlement and receipt in one fenced transaction."""
    started_ns = time.time_ns()
    started = time.perf_counter()
    with db_conn() as conn:
        with conn.cursor() as cur:
            if commit_entitlement:
                cur.execute(
                    """
                    SELECT fencing_token, status, lease_until, clock_timestamp() AS db_now, commit_sha, policy_version, tenant_id, verdict_json
                    FROM verification_jobs WHERE job_id = %s FOR UPDATE
                    """,
                    (job_id,),
                )
                job_row = cur.fetchone()
                if (
                    job_row is None
                    or int(job_row["fencing_token"]) != int(fencing_token)
                    or job_row["tenant_id"] != tenant_id
                ):
                    conn.rollback()
                    return KernelVerdict(
                        status="BLOCKED",
                        reason_code="STALE_FENCING_TOKEN",
                        summary="Stale fencing token rejected at commit boundary.",
                        stale_rejected=True,
                    )

                cur.execute("SELECT * FROM payment_authorizations WHERE job_id = %s", (job_id,))
                auth = cur.fetchone()
                is_recovery = False
                if auth:
                    verdict = _recover_authorization(auth, job_row["verdict_json"])
                    is_recovery = True
                    if verdict.status == "AUTHORIZED" and job_row["status"] == "AUTHORIZED" and job_row["verdict_json"]:
                        job_update_fields = {} if job_update_fields is not None else None
                elif job_row["status"] in ("BLOCKED", "HELD_UPSTREAM_DEGRADED"):
                    verdict = KernelVerdict(**job_row["verdict_json"])
                    is_recovery = True
                    job_update_fields = {} if job_update_fields is not None else None
                elif job_row["lease_until"] is None or job_row["lease_until"] <= job_row["db_now"]:
                    conn.rollback()
                    return KernelVerdict(
                        status="BLOCKED",
                        reason_code="STALE_FENCING_TOKEN",
                        summary="Worker lease expired before commit boundary.",
                        stale_rejected=True,
                    )
                else:
                    verdict = _evaluate_in_tx(cur, job_id, tenant_id, fencing_token, scrub, extraction, True)
                    if verdict.stale_rejected:
                        conn.rollback()
                        return verdict
                if not is_recovery:
                    if job_update_fields is not None:
                        persisted = _persist_job_in_tx(
                            cur,
                            job_id,
                            fencing_token,
                            verdict.status,
                            verdict.__dict__,
                            job_update_fields,
                            require_active_lease=True,
                        )
                        if not persisted:
                            conn.rollback()
                            return KernelVerdict(
                                status="BLOCKED",
                                reason_code="STALE_FENCING_TOKEN",
                                summary="Worker lease expired before terminal persistence.",
                                stale_rejected=True,
                            )
                    else:
                        cur.execute(
                            """
                            SELECT (fencing_token = %s AND status = 'PROCESSING' AND lease_until IS NOT NULL AND lease_until > clock_timestamp()) AS lease_valid
                            FROM verification_jobs
                            WHERE job_id = %s
                            """,
                            (fencing_token, job_id),
                        )
                        terminal_lease = cur.fetchone()
                        if not (terminal_lease and terminal_lease["lease_valid"]):
                            conn.rollback()
                            return KernelVerdict(
                                status="BLOCKED",
                                reason_code="STALE_FENCING_TOKEN",
                                summary="Worker lease expired before terminal persistence.",
                                stale_rejected=True,
                            )
                elif job_update_fields is not None:
                    if not _persist_job_in_tx(
                        cur,
                        job_id,
                        fencing_token,
                        verdict.status,
                        verdict.__dict__,
                        job_update_fields,
                        require_active_lease=False,
                    ):
                        raise RuntimeError("Fenced job receipt recovery update failed")
                if job_update_fields is not None:
                    if trace_id := job_update_fields.get("trace_id"):
                        record_local_span(
                            trace_id=trace_id,
                            job_id=job_id,
                            tenant_id=tenant_id,
                            stage_name="settlement_kernel_and_commit",
                            status="ok" if verdict.status == "AUTHORIZED" else "blocked",
                            duration_ms=(time.perf_counter() - started) * 1000,
                            start_time_ns=started_ns,
                            attributes={
                                "verdict": verdict.status,
                                "reason_code": verdict.reason_code,
                                "beneficiary_source": verdict.beneficiary_source,
                                "fencing_token": fencing_token,
                            },
                            cur=cur,
                        )
                conn.commit()
                return verdict

            return _evaluate_in_tx(cur, job_id, tenant_id, fencing_token, scrub, extraction, False)


def _persist_job_in_tx(
    cur,
    job_id,
    fencing_token,
    final_status,
    verdict_dict,
    job_update_fields,
    *,
    require_active_lease: bool = True,
) -> bool:
    """Persist a receipt using the caller's transaction, fencing token, and active lease check."""
    fields = {
        "tokenized_text", "parsed_format", "provider_request_id", "prompt_tokens",
        "completion_tokens", "billed_usd", "estimated_tariff_usd", "cache_hit",
        "extraction_json", "trace_id", "commit_sha", "policy_version", "provider_attempts",
    }
    assignments = ["status = %s", "verdict_json = %s", "lease_until = NULL", "updated_at = clock_timestamp()"]
    values = [final_status, Jsonb(verdict_dict)]
    for name, value in job_update_fields.items():
        if name not in fields:
            raise ValueError(f"Unsupported job receipt field: {name}")
        assignments.append(f"{name} = %s")
        values.append(Jsonb(value) if name == "extraction_json" and value is not None else value)
    lease_clause = (
        " AND status = 'PROCESSING' AND lease_until IS NOT NULL AND lease_until > clock_timestamp()"
        if require_active_lease
        else ""
    )
    cur.execute(
        f"UPDATE verification_jobs SET {', '.join(assignments)} WHERE job_id = %s AND fencing_token = %s{lease_clause}",
        (*values, job_id, fencing_token),
    )
    return cur.rowcount == 1


def _recover_authorization(auth: dict, stored_verdict: dict | None) -> KernelVerdict:
    amount = auth.get("authorized_amount_minor")
    if not isinstance(amount, int) or amount <= 0 or auth.get("beneficiary_source") != "TRUSTED_REGISTRY":
        return KernelVerdict(
            status="BLOCKED",
            reason_code="LEGACY_AUTHORIZATION_QUARANTINED",
            summary="Existing authorization failed positive-amount or trusted-registry validation and is quarantined for manual reconciliation.",
            vendor_id=auth.get("vendor_id"),
            po_id=auth.get("po_id"),
            invoice_no=auth.get("normalized_invoice_no"),
            authorized_amount_minor=0,
            currency=auth.get("currency") or "INR",
            auth_id=None,
        )
    if stored_verdict and stored_verdict.get("status") == "AUTHORIZED":
        return KernelVerdict(**stored_verdict)
    return KernelVerdict(
        status="AUTHORIZED",
        reason_code="VERIFIED_THREE_WAY_MATCH",
        summary="Existing authorization recovered from the payment ledger.",
        vendor_id=auth["vendor_id"],
        po_id=auth["po_id"],
        invoice_no=auth["normalized_invoice_no"],
        authorized_amount_minor=amount,
        currency=auth["currency"],
        beneficiary_bank_masked=auth["beneficiary_bank_masked"],
        beneficiary_ifsc=auth["beneficiary_ifsc"],
        beneficiary_registry_hash=auth.get("beneficiary_registry_hash") or None,
        auth_id=str(auth["auth_id"]),
    )


def _supplier_name(name: str) -> str:
    return " ".join(re.findall(r"[^\W_]+", name.casefold()))


def _decimal(value) -> Decimal | None:
    try:
        number = Decimal(str(value))
    except InvalidOperation:
        return None
    if number.is_finite() and number.copy_abs() <= 2**63 - 1 and number.as_tuple().exponent >= -18:
        return number
    return None


def _quantity_label(quantity: Fraction, unit: str) -> str:
    plural = "boxes" if unit == "box" else f"{unit}s"
    return f"{quantity} {unit if quantity == 1 else plural}"


_SOURCE_NUMBER_RE = re.compile(r"(?<![\w.,+-])\d+(?:,\d+)*(?:\.\d+)?(?!\w|[.,/]\d)")
_SOURCE_QUANTITY_RE = re.compile(
    r"(?<![\w.,/+-])([0-9]+(?:,\d+)*(?:[./]\d+)?)\s+([a-z_]+)\b", re.I
)
_QUANTITY_LABEL_RE = re.compile(r"^\s*(?:billed\s+)?(?:qty|quantity)\s*:", re.I)
_LINE_CONTINUATION_RE = re.compile(
    r"^\s*(?:billed\s+)?(?:qty|quantity|unit\s+price|rate|line\s+subtotal|line\s+total|subtotal|amount)\s*:",
    re.I,
)


def _unit_name(value: str) -> str:
    return "box" if value == "boxes" else value.rstrip("s")


def _money_grounded(raw_text: str, total: Decimal, lines_ext: list, *, structured: bool) -> bool:
    numbers = Counter(Decimal(match.group().replace(",", "")) for match in _SOURCE_NUMBER_RE.finditer(raw_text))
    scale = 1 if structured else 100
    if total <= 0 or numbers[total / scale] == 0 or not lines_ext:
        return False
    # One occurrence of the grand total cannot also serve as evidence for a line amount.
    numbers[total / scale] -= 1
    for *_, price, subtotal, gross in lines_ext:
        for amount in (subtotal, price, gross):
            key = amount / scale
            if numbers[key] > 0:
                numbers[key] -= 1
                break
        else:
            return False
    return True


_LABELED_INVOICE_PATTERNS = (
    re.compile(r"(?:TAX\s+)?INVOICE\s*(?:NO\.?|NUMBER|ID|#)\s*[:#\-]?\s*([A-Z0-9][A-Z0-9/_-]{2,31})\b", re.I),
    re.compile(r"\bINV\s*(?:NO\.?|#)\s*[:#\-]?\s*([A-Z0-9][A-Z0-9/_-]{2,31})\b", re.I),
    re.compile(r"(?:^|\n)\s*INVOICE\s*:\s*([A-Z0-9][A-Z0-9/_-]{2,31})\b", re.I),
)


def _extract_labeled_invoice_nos(source_text: str, source_edi: dict | None) -> list[str]:
    if source_edi is not None:
        norm = normalize_invoice_no(str(source_edi.get("invoice_no") or ""))
        return [norm] if norm else []
    found: list[str] = []
    for pat in _LABELED_INVOICE_PATTERNS:
        for m in pat.finditer(source_text):
            norm = normalize_invoice_no(m.group(1))
            if norm and norm not in found:
                found.append(norm)
    return found


def _supplier_grounded(
    cur,
    tenant_id: str,
    source_text: str,
    vendor: dict | None,
    source_edi: dict | None,
    source_gstins: list[str],
) -> tuple[bool, bool, str]:
    if vendor is None:
        return False, False, "Supplier identifier, legal name, or GSTIN does not match the trusted registry"

    target_vid = vendor["vendor_id"]
    target_name = _supplier_name(vendor["legal_name"])
    target_gstin = (vendor.get("gstin") or "").strip().upper()

    if source_edi is not None:
        if source_edi.get("edi_gstin_conflict"):
            return False, False, "Conflicting structured EDI supplier GSTIN aliases"
        edi_name = _supplier_name(str(source_edi.get("vendor_name") or ""))
        edi_vid = str(source_edi.get("vendor_id") or "").strip().upper()
        edi_gstin = str(source_edi.get("vendor_gstin") or "").strip().upper()
        all_gstins = list(dict.fromkeys([*source_gstins, *([edi_gstin] if edi_gstin else [])]))
        gstin_ok = (not all_gstins) or (bool(target_gstin) and all(g == target_gstin for g in all_gstins))
        ok = (edi_name == target_name) and (not edi_vid or edi_vid == target_vid) and gstin_ok
        if not gstin_ok:
            return False, False, "Structured EDI supplier GSTIN conflicts with trusted registry"
        return ok, bool(all_gstins), (
            f"Matched {vendor['legal_name']} ({target_vid}). Structured EDI feed verified"
            if ok
            else "Structured EDI supplier identity does not match registry"
        )

    cur.execute("SELECT vendor_id, legal_name, gstin FROM vendors WHERE tenant_id = %s AND active = TRUE", (tenant_id,))
    active_vendors = cur.fetchall()
    supplier_text = _strip_buyer_context_lines(source_text)
    norm_source = f" {_supplier_name(supplier_text)} "
    conflicting = [
        other for other in active_vendors
        if other["vendor_id"] != target_vid and (
            (other.get("gstin") and other["gstin"].strip().upper() in source_gstins)
            or (other.get("legal_name") and f" {_supplier_name(other['legal_name'])} " in norm_source)
        )
    ]
    if conflicting:
        return False, False, "Ambiguous document contains conflicting active supplier identities"

    gstin_matched = bool(source_gstins) and bool(target_gstin) and all(g == target_gstin for g in source_gstins)
    supplier_headers = [
        f" {_supplier_name(m.group(1))} "
        for line in supplier_text.splitlines()
        for m in (_EXPLICIT_SUPPLIER_HEADER_RE.match(line),)
        if m and _supplier_name(m.group(1))
    ]
    if supplier_headers:
        name_matched = bool(target_name) and all(
            hdr.lstrip().startswith(f"{target_name} ") for hdr in supplier_headers
        )
        if not name_matched:
            return False, False, "Explicit supplier header contradicts trusted registry legal name"
    else:
        name_matched = bool(target_name) and f" {target_name} " in norm_source
    if source_gstins and not gstin_matched:
        return False, False, "Supplier GSTIN conflicts with trusted registry"
    if not name_matched and not gstin_matched:
        return False, False, "Supplier legal name or GSTIN is not grounded in source document"

    gstin_detail = f"GSTIN {vendor['gstin']} verified" if gstin_matched else "GSTIN absent; matched legal name"
    return True, gstin_matched, f"Matched {vendor['legal_name']} ({target_vid}). {gstin_detail}"


_BUYER_CONTEXT_RE = re.compile(
    r"\b(?:buyer|bill\s+to|billed\s+to|ship\s+to|shipped\s+to|customer|consignee|recipient|client|purchaser)\b",
    re.I,
)
_SUPPLIER_CONTEXT_RE = re.compile(
    r"\b(?:supplier|vendor|seller|from|remit\s+to|issued\s+by)\b",
    re.I,
)
_EXPLICIT_SUPPLIER_HEADER_RE = re.compile(
    r"^\s*(?:from|supplier|vendor|seller|issued\s+by)\s*[:\-]\s*(.+)$",
    re.I,
)
_BUYER_BLOCK_STOP_RE = re.compile(
    r"^\s*(?:tax\s+invoice|invoice(?:\s*(?:no\.?|number|id|#|:))|purchase\s+order|po[-\s:#]|line\s+\d+|qty|quantity|subtotal|sub-total|grand\s+total|total\b|remit)",
    re.I,
)


def _strip_buyer_context_lines(source_text: str) -> str:
    """Remove buyer/bill-to/ship-to lines and immediate continuation lines from free-text supplier evidence."""
    kept: list[str] = []
    in_buyer_block = False
    buyer_lines_skipped = 0
    for line in source_text.splitlines():
        stripped = line.strip()
        if not stripped:
            kept.append("")
            continue
        if _EXPLICIT_SUPPLIER_HEADER_RE.match(stripped) or (
            _SUPPLIER_CONTEXT_RE.search(stripped) and not _BUYER_CONTEXT_RE.search(stripped)
        ):
            in_buyer_block = False
            buyer_lines_skipped = 0
        elif _BUYER_BLOCK_STOP_RE.match(stripped):
            in_buyer_block = False
            buyer_lines_skipped = 0

        buyer_match = _BUYER_CONTEXT_RE.search(line)
        if buyer_match:
            before = line[:buyer_match.start()].strip(" |;,-")
            if before:
                kept.append(before)
            else:
                in_buyer_block = True
                buyer_lines_skipped = 0
            continue

        if in_buyer_block:
            buyer_lines_skipped += 1
            if buyer_lines_skipped >= 10:
                in_buyer_block = False
            continue
        kept.append(line)
    return "\n".join(kept)


def _extract_supplier_gstins(source_text: str, source_edi: dict | None) -> list[str]:
    """Partition supplier GSTINs cleanly using JSON fields for EDI or block-aware scanning for free text."""
    if source_edi is not None:
        raw_list = source_edi.get("supplier_gstins")
        if isinstance(raw_list, list):
            return list(dict.fromkeys(str(g).strip().upper() for g in raw_list if str(g).strip()))
        edi_gstin = str(source_edi.get("vendor_gstin") or "").strip().upper()
        return [edi_gstin] if edi_gstin else []

    found: list[str] = []
    lines = source_text.splitlines()
    for idx, line in enumerate(lines):
        for m in _GSTIN_RE.finditer(line):
            prefix = line[:m.start(1)]
            if _BUYER_CONTEXT_RE.search(prefix) and not _SUPPLIER_CONTEXT_RE.search(prefix):
                continue
            if not _SUPPLIER_CONTEXT_RE.search(prefix):
                is_buyer_block = False
                steps = 0
                for back in range(idx - 1, -1, -1):
                    prev = lines[back].strip()
                    if not prev:
                        continue
                    steps += 1
                    if _EXPLICIT_SUPPLIER_HEADER_RE.match(prev) or (
                        _SUPPLIER_CONTEXT_RE.search(prev) and not _BUYER_CONTEXT_RE.search(prev)
                    ):
                        break
                    if _BUYER_BLOCK_STOP_RE.match(prev):
                        break
                    if _BUYER_CONTEXT_RE.search(prev):
                        is_buyer_block = True
                        break
                    if steps >= 10:
                        break
                if is_buyer_block:
                    continue
            g = m.group(1).upper()
            if g not in found:
                found.append(g)
    return found


_MONETARY_CURRENCY_PATTERNS = {
    "INR": re.compile(
        r"(?:(?:₹|\bRs\.?|\bINR\b)\s*[0-9][\d,]*(?:\.\d{1,2})?(?![A-Za-z])|"
        r"(?<![\w.-])[0-9][\d,]*(?:\.\d{1,2})?\s+(?:INR|Rs\.?)\b|"
        r'["\']?currency["\']?\s*[:\-]\s*["\']?(?:INR|Rs\.?|₹)["\']?)',
        re.I,
    ),
    "USD": re.compile(
        r"(?:(?:\$|\bUSD\b)\s*[0-9][\d,]*(?:\.\d{1,2})?(?![A-Za-z])|"
        r"(?<![\w.-])[0-9][\d,]*(?:\.\d{1,2})?\s+USD\b|"
        r'["\']?currency["\']?\s*[:\-]\s*["\']?(?:USD|\$)["\']?)',
        re.I,
    ),
    "EUR": re.compile(
        r"(?:(?:€|\bEUR\b)\s*[0-9][\d,]*(?:\.\d{1,2})?(?![A-Za-z])|"
        r"(?<![\w.-])[0-9][\d,]*(?:\.\d{1,2})?\s+EUR\b|"
        r'["\']?currency["\']?\s*[:\-]\s*["\']?(?:EUR|€)["\']?)',
        re.I,
    ),
    "GBP": re.compile(
        r"(?:(?:£|\bGBP\b)\s*[0-9][\d,]*(?:\.\d{1,2})?(?![A-Za-z])|"
        r"(?<![\w.-])[0-9][\d,]*(?:\.\d{1,2})?\s+GBP\b|"
        r'["\']?currency["\']?\s*[:\-]\s*["\']?(?:GBP|£)["\']?)',
        re.I,
    ),
}


_SUPPORTED_SETTLEMENT_CURRENCIES = frozenset({"INR", "USD", "EUR", "GBP"})
_EXTRA_CURRENCY_SYMBOLS = {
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


def _detect_monetary_currencies(raw_text: str) -> set[str]:
    detected: set[str] = set()
    for code, pattern in _MONETARY_CURRENCY_PATTERNS.items():
        if pattern.search(raw_text):
            detected.add(code)
    for sym, code in _EXTRA_CURRENCY_SYMBOLS.items():
        if re.search(rf"{re.escape(sym)}\s*[0-9]", raw_text):
            detected.add(code)
    for m in re.finditer(
        r'["\']?currency["\']?\s*[:\-=]\s*["\']?([A-Za-z]{3})["\']?',
        raw_text,
        re.I,
    ):
        detected.add(m.group(1).upper())
    for m in re.finditer(
        r"(?<![A-Za-z0-9_-])([A-Za-z]{3})\s+[0-9][\d,]*(?:\.\d{1,2})?|(?<![A-Za-z0-9_-])[0-9][\d,]*(?:\.\d{1,2})?\s+([A-Za-z]{3})\b",
        raw_text,
        re.I,
    ):
        raw_tok = m.group(1) or m.group(2) or ""
        tok = raw_tok.upper()
        if tok in ISO_4217_CURRENCY_CODES:
            if tok in ENGLISH_HOMOGRAPH_CURRENCIES and raw_tok != tok:
                continue
            detected.add(tok)
    return detected


def _currency_grounded(
    raw_text: str,
    po_currency: str,
    labeled_totals: list[tuple[int, str | None]] | None = None,
) -> bool:
    currency = po_currency.upper()
    if currency not in _SUPPORTED_SETTLEMENT_CURRENCIES:
        return False
    detected = _detect_monetary_currencies(raw_text)
    if detected != {currency}:
        return False
    if labeled_totals is not None:
        if any(cur is not None and cur != currency for _, cur in labeled_totals):
            return False
    return True


_SPEC_DIM_INCH_RE = re.compile(
    r'(?<![\w./-])(?:(\d+)\s*[-\s]\s*(\d+/\d+)|(\d+(?:/\d+)?(?:\.\d+)?))\s*(?:-?\s*inch(?:es)?\b|\s*in\b|")',
    re.I,
)
_SPEC_DN_MM_RE = re.compile(r"\b(?:dn\s*(\d+(?:\.\d+)?)|(\d+(?:\.\d+)?)\s*mm)\b", re.I)
_SPEC_MODEL_RE = re.compile(r"(?<![\w-])(\d{4,})(?:-([a-z0-9]+))?\b", re.I)
_BASE_MATERIALS = frozenset({
    "brass", "bronze", "steel", "stainless", "ptfe", "aluminum", "aluminium",
    "copper", "plastic", "pvc", "cpvc", "hdpe", "nylon", "rubber", "epdm", "viton", "nbr",
    "iron", "titanium", "ceramic", "carbon", "inconel", "monel", "hastelloy",
    "duplex", "galvanized", "zinc", "nickel", "chrome", "graphite",
})
_MATERIAL_ALIASES = {
    "aluminium": "aluminum",
    "teflon": "ptfe",
}
_STAINLESS_GRADES = frozenset({
    "304", "304l", "316", "316l", "316ti", "321", "347", "410", "420", "430",
    "904l", "2205", "2507", "f304", "f304l", "f316", "f316l", "cf8", "cf8m",
})
_SPEC_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\ufeff]")
_SPEC_SPACE_RE = re.compile(r"[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")
_SPEC_DASH_RE = re.compile(r"[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")
_SPEC_SLASH_RE = re.compile(r"[\u2044\u2215]")


def _normalize_spec_text(text: str) -> str:
    """Normalize Unicode compatibility forms, whitespace, dashes, and slashes before spec comparison."""
    norm = unicodedata.normalize("NFKC", text)
    norm = _SPEC_ZERO_WIDTH_RE.sub("", norm)
    norm = _SPEC_SPACE_RE.sub(" ", norm)
    norm = _SPEC_DASH_RE.sub("-", norm)
    norm = _SPEC_SLASH_RE.sub("/", norm)
    return norm.casefold()


_PREF_GRADE_RE = re.compile(
    r"\b(ss|stainless(?:[ \t]+steel)?|aisi|sae|uns|astm|asme|alloy|duplex|super[ \t]+duplex|inconel|monel|hastelloy|grade)"
    r"[ \t\-/_]*(?!(?:total|invoice|inv|po|qty|date|hsn|gst|tax|page|no|id)\b)"
    r"([a-z]{0,2}[0-9]{2,5}[a-z0-9]{0,4}(?:-[a-z0-9]+)?)\b",
    re.I,
)
_BARE_ALLOY_GRADE_RE = re.compile(
    r"\b(?:(ss304l?|ss316l?|ss316ti|ss321|ss347|ss410|ss420|ss430|ss904l|aisi304l?|aisi316l?|aisi317l?)"
    r"|(304l|316l|316ti|904l|f304l?|f316l?|cf8m?|wcb|a105|a182|a216|a351|a312))\b",
    re.I,
)


def _extract_material_specs(text: str) -> set[str]:
    """Extract canonical base material and separator/Unicode-normalized alloy/grade identifiers."""
    out: set[str] = set()
    lowered = _normalize_spec_text(text)
    for word in re.findall(r"[a-z]+", lowered):
        canon = _MATERIAL_ALIASES.get(word, word)
        if canon in _BASE_MATERIALS:
            out.add(canon)
    for m in _PREF_GRADE_RE.finditer(lowered):
        prefix = re.sub(r"\s+", " ", m.group(1)).strip()
        grade = m.group(2).lower()
        out.add(f"grade:{grade}")
        if prefix.startswith("ss") or "stainless" in prefix or grade in _STAINLESS_GRADES:
            out.add("stainless")
    for m in _BARE_ALLOY_GRADE_RE.finditer(lowered):
        tok = (m.group(1) or m.group(2) or "").lower()
        if not tok:
            continue
        if tok.startswith("ss"):
            grade = tok[2:]
            out.add("stainless")
        elif tok.startswith("aisi"):
            grade = tok[4:]
        else:
            grade = tok
        out.add(f"grade:{grade}")
        if grade in _STAINLESS_GRADES:
            out.add("stainless")
    return out
_SKU_SPEC_STRIP_RE = re.compile(r"\b(?:[a-z0-9/.-]*\d[a-z0-9/.-]*|inch|inches)\b", re.I)
_MONETARY_AMOUNT_STRIP_RE = re.compile(
    r"(?:₹|rs\.?|\binr\b|\busd\b|\beur\b|\bgbp\b|\$|€|£)\s*[0-9][\d,]*(?:\.\d+)?|"
    r"@\s*[0-9][\d,]*(?:\.\d+)?",
    re.I,
)
_SPEC_NOISE_RE = re.compile(
    r"(?:₹|rs\.?|\binr\b|\busd\b|\beur\b|\bgbp\b|\$|€|£)\s*[0-9][\d,]*(?:\.\d+)?|"
    r"@\s*[0-9][\d,]*(?:\.\d+)?|"
    r"\b[0-9]{1,3}(?:,[0-9]{2,3})+(?:\.\d+)?\b|\b\d+\.\d+\b",
    re.I,
)


def _parse_inch_specs(text: str) -> set[Fraction]:
    out: set[Fraction] = set()
    for m in _SPEC_DIM_INCH_RE.finditer(text):
        try:
            if m.group(1) and m.group(2):
                out.add(Fraction(int(m.group(1))) + Fraction(m.group(2)))
            elif m.group(3):
                out.add(Fraction(m.group(3)))
        except (ValueError, ZeroDivisionError):
            continue
    return out


def _parse_dn_mm_specs(text: str) -> set[Fraction]:
    out: set[Fraction] = set()
    for m in _SPEC_DN_MM_RE.finditer(text):
        val = m.group(1) or m.group(2)
        if val:
            try:
                out.add(Fraction(val))
            except (ValueError, ZeroDivisionError):
                continue
    return out


def _item_grounded(text: str, sku_id: str, po_line: dict) -> bool:
    lower_name = _normalize_spec_text(po_line["sku_name"])
    allowed_catalog = _normalize_spec_text(" ".join([po_line["sku_name"], *po_line["sku_aliases"]]))
    lower_text = _normalize_spec_text(text)
    clean_dim_text = re.sub(rf"(?<![\w-]){re.escape(_normalize_spec_text(sku_id))}(?![\w-])", " ", lower_text)
    clean_dim_text = _MONETARY_AMOUNT_STRIP_RE.sub(" ", clean_dim_text)
    clean_model_text = _SPEC_NOISE_RE.sub(" ", clean_dim_text)

    name_inches = _parse_inch_specs(lower_name)
    text_inches = _parse_inch_specs(clean_dim_text)
    if name_inches and text_inches and not (text_inches <= name_inches):
        return False

    name_dn_mm = _parse_dn_mm_specs(lower_name)
    text_dn_mm = _parse_dn_mm_specs(clean_dim_text)
    if name_dn_mm and text_dn_mm and not (text_dn_mm <= name_dn_mm):
        return False

    name_models = [(m.group(1), (m.group(2) or "").lower()) for m in _SPEC_MODEL_RE.finditer(lower_name)]
    text_models = [(m.group(1), (m.group(2) or "").lower()) for m in _SPEC_MODEL_RE.finditer(clean_model_text)]
    if name_models and text_models:
        name_bases = {base for base, _ in name_models}
        text_bases = {base for base, _ in text_models}
        if not (text_bases <= name_bases):
            return False
        for base, t_suf in text_models:
            matching_name_suffixes = {n_suf for n_base, n_suf in name_models if n_base == base and n_suf}
            if matching_name_suffixes and t_suf and t_suf not in matching_name_suffixes:
                return False

    name_materials = _extract_material_specs(lower_name)
    allowed_materials = _extract_material_specs(allowed_catalog)
    text_materials = _extract_material_specs(clean_dim_text)
    if name_materials and text_materials and not (text_materials <= allowed_materials):
        return False
    text_grades = {m for m in text_materials if m.startswith("grade:")}
    if text_grades and not (text_grades <= allowed_materials):
        return False

    for label in (sku_id, *po_line["sku_aliases"]):
        if label and re.search(rf"(?<![\w-]){re.escape(label)}(?![\w-])", text, re.I):
            return True

    clean_name = _SKU_SPEC_STRIP_RE.sub(" ", lower_name)
    name_alpha = set(re.findall(r"[a-z]{4,}", clean_name))
    source_alpha = set(re.findall(r"[a-z]{4,}", lower_text))
    if not name_alpha or len(name_alpha & source_alpha) < min(3, len(name_alpha)):
        return False

    if name_models and text_models and not ({b for b, _ in name_models} & {b for b, _ in text_models}):
        return False

    return True


_PACKAGING_UNIT_WORDS = frozenset({
    "pallet", "half_pallet", "case", "box", "coil", "unit", "piece", "pcs", "pc",
    "ea", "each", "pack", "carton", "crate", "drum", "bag", "roll", "set", "kit",
    "dozen", "doz", "bundle", "tin", "can", "bottle", "jar", "tray", "strip", "sheet", "pair",
    "kg", "g", "lb", "l", "ltr", "liter", "litre", "m", "meter", "metre",
})
_PACK_RATIO_EQ_RE = re.compile(
    r"(?<![\w.,/+-])([0-9]+(?:,\d+)*(?:[./]\d+)?)\s+([a-z_]+)\s*=\s*([0-9]+(?:,\d+)*(?:[./]\d+)?)\s+([a-z_]+)\b",
    re.I,
)
_PACK_RATIO_PER_RE = re.compile(
    r"(?<![\w.,/+-])([0-9]+(?:,\d+)*(?:[./]\d+)?)\s+([a-z_]+)\s*(?:/|\bper\b)\s*([a-z_]+)\b",
    re.I,
)


def _source_quantities(text: str) -> set[tuple[Fraction, str]]:
    quantities = set()
    for match in _SOURCE_QUANTITY_RE.finditer(text):
        try:
            quantities.add((Fraction(match[1].replace(",", "")), _unit_name(match[2].lower())))
        except (ValueError, ZeroDivisionError):
            continue
    return quantities


def _billed_quantities(line: tuple, po_line: dict) -> set[tuple[Fraction, str]]:
    _, billed_qty, billed_unit, billed_base, *_ = line
    return {(billed_qty, billed_unit), (billed_base, po_line["base_unit"])}


def _row_quantities_consistent(
    text: str,
    line: tuple,
    po_line: dict,
    *,
    require_explicit_quantity: bool = True,
) -> bool:
    """Require all explicit packaging ratios and billed quantities in text to agree on authoritative base units."""
    pack_conversions = {k.strip().lower(): Fraction(str(v)) for k, v in (po_line.get("pack_conversions") or {}).items()}
    allowed_units = set(pack_conversions) | _PACKAGING_UNIT_WORDS
    billed_base = line[3]
    quantities = _billed_quantities(line, po_line)

    chars = list(text)
    for m in _PACK_RATIO_EQ_RE.finditer(text):
        u1 = _unit_name(m[2].lower())
        u2 = _unit_name(m[4].lower())
        if u1 in allowed_units and u2 in allowed_units:
            if u1 not in pack_conversions or u2 not in pack_conversions:
                return False
            try:
                q1 = Fraction(m[1].replace(",", ""))
                q2 = Fraction(m[3].replace(",", ""))
            except (ValueError, ZeroDivisionError):
                return False
            if q1 * pack_conversions[u1] != q2 * pack_conversions[u2]:
                return False
            for idx in range(m.start(), m.end()):
                chars[idx] = " "

    qty_text = "".join(chars)
    for m in _PACK_RATIO_PER_RE.finditer(qty_text):
        u_num = _unit_name(m[2].lower())
        u_den = _unit_name(m[3].lower())
        if u_num in allowed_units and u_den in allowed_units:
            if u_num not in pack_conversions or u_den not in pack_conversions:
                return False
            try:
                q_num = Fraction(m[1].replace(",", ""))
            except (ValueError, ZeroDivisionError):
                return False
            if q_num * pack_conversions[u_num] != pack_conversions[u_den]:
                return False
            for idx in range(m.start(), m.end()):
                chars[idx] = " "

    qty_text = "".join(chars)
    matched: list[tuple[Fraction, str]] = []
    for match in _SOURCE_QUANTITY_RE.finditer(qty_text):
        u = _unit_name(match[2].lower())
        if u not in allowed_units:
            continue
        try:
            q = Fraction(match[1].replace(",", ""))
        except (ValueError, ZeroDivisionError):
            return False
        matched.append((q, u))

    if not matched:
        return not require_explicit_quantity
    if require_explicit_quantity and not (quantities & set(matched)):
        return False
    return all(u in pack_conversions and q * pack_conversions[u] == billed_base for q, u in matched)


_CUR_TOKEN_OPT = r"(?:(?:₹|\bRs\.?|\bINR\b|\bUSD\b|\bEUR\b|\bGBP\b|\$|€|£)\s*)?"
_AMT_NUM = r"([0-9][0-9,]*(?:\.\d{1,2})?)"
_RATE_AT_RE = re.compile(rf"@\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])", re.I)
_RATE_LABELED_RE = re.compile(
    rf"\b(?:unit\s+price|unit\s+rate|rate)\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I,
)
_RATE_PER_UNIT_PREFIX_RE = re.compile(
    rf"(?:₹|\bRs\.?|\bINR\b|\bUSD\b|\bEUR\b|\bGBP\b|\$|€|£)\s*{_AMT_NUM}\s*(?:/|\bper\b)\s*([a-z_]+)\b",
    re.I,
)
_RATE_PER_UNIT_AT_LABELED_RE = re.compile(
    rf"(?:@|\b(?:unit\s+price|unit\s+rate|rate)\s*[:\-])\s*{_CUR_TOKEN_OPT}{_AMT_NUM}\s*(?:/|\bper\b)\s*([a-z_]+)\b",
    re.I,
)
_RATE_PER_UNIT_SUFFIX_CUR_RE = re.compile(
    rf"(?<![\w.-]){_AMT_NUM}\s+(?:INR|Rs\.?|USD|EUR|GBP)\s*(?:/|\bper\b)\s*([a-z_]+)\b",
    re.I,
)
_MONETARY_FORMATTED_NUM = r"((?:\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+\.\d{1,2}))"
_RATE_PER_UNIT_BARE_MONEY_RE = re.compile(
    rf"(?<![\w./-]){_MONETARY_FORMATTED_NUM}\s*(?:/|\bper\b)\s*([a-z_]+)\b",
    re.I,
)
_RATE_PER_UNIT_RE = _RATE_PER_UNIT_PREFIX_RE
_LINE_SUBTOTAL_ROLE_RE = re.compile(
    rf"\b(?:line\s+sub[\s-]?total|line\s+net(?:\s+amount)?|sub[\s-]?total|net\s+amount|taxable\s+(?:value|amount))\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I,
)
_LINE_GROSS_EXPLICIT_RE = re.compile(
    rf"\b(?:line\s+gross|line\s+total\s*\([^)\n]*(?:incl|gst|tax)[^)\n]*\)|gross\s+(?:line\s+)?(?:total|amount))\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I,
)
_LINE_TOTAL_OR_AMT_RE = re.compile(
    rf"\b(?:line\s+total|line\s+amount|total|amount)\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I,
)
_LINE_TAX_ROLE_RE = re.compile(
    rf"\b(?:line\s+tax|line\s+gst|cgst\s*\+\s*sgst|sgst\s*\+\s*cgst|igst|gst|vat|tax)(?:\s*\([^)\n]{{1,20}}\))?\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I,
)
_LINE_UNLABELED_MONEY_RE = re.compile(
    rf"(?:(?:₹|\bRs\.?|\bINR\b|\bUSD\b|\bEUR\b|\bGBP\b|\$|€|£)\s*{_AMT_NUM}(?![A-Za-z])|(?<![\w.-]){_AMT_NUM}\s+(?:INR|Rs\.?|USD|EUR|GBP)\b)(?![\d.,])",
    re.I,
)

_DOC_SUBTOTAL_RE = re.compile(
    rf"(?:^|[\n|;])\s*(?:(?:Invoice|Net|Taxable)\s+)?Sub[\s-]?total\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I | re.M,
)
_DOC_TAX_COMBINED_RE = re.compile(
    rf"(?:^|[\n|;])\s*(?:(?:Total\s+)?(?:CGST\s*\+\s*SGST|SGST\s*\+\s*CGST|IGST|GST|VAT|Tax)|Tax\s+Amount)(?:\s*\([^)\n]{{1,30}}\))?\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I | re.M,
)
_DOC_TAX_COMPONENT_RE = re.compile(
    rf"(?:^|[\n|;])\s*(?:CGST|SGST|UTGST)(?:\s*\([^)\n]{{1,20}}\))?\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])",
    re.I | re.M,
)
_DOC_SUMMARY_SEGMENT_RE = re.compile(
    rf"^\s*(?:"
    rf"(?:(?:Invoice|Net|Taxable)\s+)?Sub[\s-]?total\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])"
    rf"|(?:(?:Total\s+)?(?:CGST\s*\+\s*SGST|SGST\s*\+\s*CGST|IGST|GST|VAT|Tax)|Tax\s+Amount)(?:\s*\([^)\n]{{1,30}}\))?\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])"
    rf"|(?:CGST|SGST|UTGST)(?:\s*\([^)\n]{{1,20}}\))?\s*[:\-]\s*{_CUR_TOKEN_OPT}{_AMT_NUM}(?![\d.,])"
    rf"|(?:(?:Grand|Net|Invoice|Final)\s+(?:Total|Amount|Payable)(?:\s+(?:Due|Payable|Owed|Outstanding|Remaining))?"
    rf"|Totals?(?:\s+(?:Amount|Due|Payable|Owed|Outstanding|Remaining))?"
    rf"|(?:Amount|Balance)(?:\s+(?:Total|Due|Payable|Owed|Outstanding|Remaining))+"
    rf"|Payable(?:\s+(?:Amount|Balance))?)"
    rf"(?:\s*\([^)\n]{{1,40}}\))?(?:\s*[:\-]\s*(?:(?:Rs\.?|[A-Za-z]{{3}}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)?|\s+(?:Rs\.?|[A-Za-z]{{3}}|[₹$€£¥₩₽₪₫₱฿₺₴₦])\s*)[0-9][0-9,]*(?:\.\d{{1,2}})?(?:\s*(?:Rs\.?|[A-Za-z]{{3}}))?(?![\d.,])"
    rf")\s*$",
    re.I,
)
_UNACCOUNTED_ITEM_MARKER_RE = re.compile(
    r"^\s*(?:line|item|row|sr\.?\s*no\.?)\s*\d+\s*[:.)\-]|\bSKU-[A-Z0-9-]+\b",
    re.I,
)


def _line_monetary_amounts_consistent(
    block_text: str,
    *,
    expected_rate: Decimal,
    expected_subtotal: Decimal,
    expected_gross: Decimal,
    po_line: dict,
    allow_doc_summary_labels: bool = True,
) -> tuple[bool, set[Decimal]]:
    """Validate explicit monetary amounts inside a matched item row against typed financial roles."""
    expected_tax = expected_gross - expected_subtotal
    expected_rate_minor = int((expected_rate * Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
    pack_conversions = {k.strip().lower(): Fraction(str(v)) for k, v in (po_line.get("pack_conversions") or {}).items()}
    allowed_units = set(pack_conversions) | _PACKAGING_UNIT_WORDS
    extra_valid_amounts: set[Decimal] = set()
    line_amounts = {expected_rate, expected_subtotal, expected_gross}
    consumed_spans: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= cs or start >= ce) for cs, ce in consumed_spans)

    def _val(raw_num: str) -> Decimal:
        return Decimal(raw_num.replace(",", ""))

    for pat in (_RATE_PER_UNIT_AT_LABELED_RE, _RATE_PER_UNIT_PREFIX_RE, _RATE_PER_UNIT_SUFFIX_CUR_RE):
        for m in pat.finditer(block_text):
            u = _unit_name(m.group(2).lower())
            span = (m.start(1), m.end(1))
            if u not in pack_conversions:
                return False, extra_valid_amounts
            expected_unit_minor = Fraction(expected_rate_minor) * pack_conversions[u]
            stated_minor = Fraction(_val(m.group(1))) * 100
            if stated_minor != expected_unit_minor:
                return False, extra_valid_amounts
            extra_valid_amounts.add(_val(m.group(1)))
            if not _overlaps(*span):
                consumed_spans.append(span)

    for m in _RATE_PER_UNIT_BARE_MONEY_RE.finditer(block_text):
        u = _unit_name(m.group(2).lower())
        span = (m.start(1), m.end(1))
        if _overlaps(*span):
            continue
        if u not in allowed_units:
            continue
        if u not in pack_conversions:
            return False, extra_valid_amounts
        expected_unit_minor = Fraction(expected_rate_minor) * pack_conversions[u]
        stated_minor = Fraction(_val(m.group(1))) * 100
        if stated_minor != expected_unit_minor:
            return False, extra_valid_amounts
        extra_valid_amounts.add(_val(m.group(1)))
        consumed_spans.append(span)

    for m in _RATE_AT_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        if not _overlaps(*span):
            if _val(m.group(1)) != expected_rate:
                return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _RATE_LABELED_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        if not _overlaps(*span):
            if _val(m.group(1)) != expected_rate:
                return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _LINE_SUBTOTAL_ROLE_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        is_line_scoped = bool(re.match(r"^\s*line\b", m.group(0), re.I))
        if not _overlaps(*span):
            if is_line_scoped or allow_doc_summary_labels:
                if _val(m.group(1)) != expected_subtotal:
                    return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _LINE_GROSS_EXPLICIT_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        if not _overlaps(*span):
            if _val(m.group(1)) != expected_gross:
                return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _LINE_TOTAL_OR_AMT_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        is_line_scoped = bool(re.match(r"^\s*line\b", m.group(0), re.I))
        if not _overlaps(*span):
            if is_line_scoped or allow_doc_summary_labels:
                if _val(m.group(1)) not in (expected_subtotal, expected_gross):
                    return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _LINE_TAX_ROLE_RE.finditer(block_text):
        span = (m.start(1), m.end(1))
        is_line_scoped = bool(re.match(r"^\s*line\b", m.group(0), re.I))
        if not _overlaps(*span):
            if is_line_scoped or allow_doc_summary_labels:
                if _val(m.group(1)) != expected_tax:
                    return False, extra_valid_amounts
            consumed_spans.append(span)

    for m in _LINE_UNLABELED_MONEY_RE.finditer(block_text):
        grp = 1 if m.group(1) is not None else 2
        span = (m.start(grp), m.end(grp))
        if not _overlaps(*span):
            if _val(m.group(grp)) not in line_amounts:
                return False, extra_valid_amounts
            consumed_spans.append(span)

    return True, extra_valid_amounts


def _doc_subtotal_and_tax_consistent(
    source_text: str, computed_subtotal_minor: Decimal, computed_tax_minor: Decimal
) -> bool:
    """Validate standalone document-level subtotal and tax lines match computed totals."""
    for m in _DOC_SUBTOTAL_RE.finditer(source_text):
        paise = (Decimal(m.group(1).replace(",", "")) * Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN)
        if paise != computed_subtotal_minor:
            return False

    combined_spans: list[tuple[int, int]] = []
    for m in _DOC_TAX_COMBINED_RE.finditer(source_text):
        combined_spans.append((m.start(), m.end()))
        paise = (Decimal(m.group(1).replace(",", "")) * Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN)
        if paise != computed_tax_minor:
            return False

    split_tax_sum = Decimal(0)
    saw_split_tax = False
    for m in _DOC_TAX_COMPONENT_RE.finditer(source_text):
        if any(not (m.end() <= cs or m.start() >= ce) for cs, ce in combined_spans):
            continue
        saw_split_tax = True
        split_tax_sum += (Decimal(m.group(1).replace(",", "")) * Decimal(100)).quantize(
            Decimal("1"), rounding=ROUND_HALF_EVEN
        )
    if saw_split_tax and split_tax_sum != computed_tax_minor:
        return False

    return True


def _edi_line_object_ranges(raw_text: str) -> list[tuple[int, int, dict]]:
    """Locate exact raw character [start, end) spans for each object in top-level JSON 'lines'."""
    decoder = json.JSONDecoder()
    n = len(raw_text)

    def _skip_ws(idx: int) -> int:
        while idx < n and raw_text[idx].isspace():
            idx += 1
        return idx

    pos = _skip_ws(0)
    if pos >= n or raw_text[pos] != "{":
        return []
    pos = _skip_ws(pos + 1)
    while pos < n and raw_text[pos] != "}":
        if raw_text[pos] != '"':
            return []
        try:
            key, pos = decoder.raw_decode(raw_text, pos)
        except ValueError:
            return []
        pos = _skip_ws(pos)
        if pos >= n or raw_text[pos] != ":":
            return []
        pos = _skip_ws(pos + 1)
        if key == "lines":
            if pos >= n or raw_text[pos] != "[":
                return []
            pos = _skip_ws(pos + 1)
            ranges: list[tuple[int, int, dict]] = []
            while pos < n and raw_text[pos] != "]":
                try:
                    elem, next_pos = decoder.raw_decode(raw_text, pos)
                except ValueError:
                    return []
                if not isinstance(elem, dict):
                    return []
                ranges.append((pos, next_pos, elem))
                pos = _skip_ws(next_pos)
                if pos < n and raw_text[pos] == ",":
                    pos = _skip_ws(pos + 1)
                elif pos < n and raw_text[pos] == "]":
                    break
                else:
                    return []
            return ranges
        try:
            _, pos = decoder.raw_decode(raw_text, pos)
        except ValueError:
            return []
        pos = _skip_ws(pos)
        if pos < n and raw_text[pos] == ",":
            pos = _skip_ws(pos + 1)
        elif pos < n and raw_text[pos] == "}":
            break
        else:
            return []
    return []


_HEADER_LABEL_RE = re.compile(
    r"^(?:"
    r"(?:tax\s+)?invoice(?:\s*(?:no\.?|number|id|#)\s*[:#\-]?\s*[A-Z0-9][A-Z0-9/_-]{0,31})?"
    r"|(?:remittance|payment|bank|billing|shipping|line\s*items?|items?|order)\s*(?:details?|instructions?|info(?:rmation)?|summary)?"
    r"|(?:urgent\s+remittance\s+update)"
    r"|(?:bill|ship|sold|remit)\s*to"
    r"|[-=_*]{3,}"
    r")\s*[:#\-]?\s*$",
    re.I,
)
_TABLE_COL_HEADER_RE = re.compile(
    r"^(?:(?:item|description|desc|sku|particulars|qty|quantity|uom|unit|rate|price|unit\s+price|subtotal|tax|gst|amount|total)[\s|,/]*)+$",
    re.I,
)
_METADATA_LINE_RE = re.compile(
    r"^(?:"
    r"(?:from|supplier|vendor|seller|issued\s+by|buyer|billed\s+to|consignee|recipient|contact|email|e-mail|phone|tel|mobile|mob|fax|gstin|pan|cin|gst\s*(?:no\.?|number|id)?)\b"
    r"|(?:purchase\s+order(?:\s+(?:ref(?:erence)?|no\.?|number|id))?|po\s*(?:ref(?:erence)?|no\.?|number|id)|p\.?\s*o\.?\s*[:#])"
    r"|(?:invoice\s*(?:no\.?|number|id|date)|inv\s*(?:no\.?|#)|date|due\s+date|payment\s+terms|terms|currency|grn(?:\s*(?:no\.?|id|ref))?|delivery\s+note|challan|waybill|ref(?:erence)?)"
    r"|(?:(?:remit(?:tance)?(?:\s+to)?|pay\s+to|credit\s+to|beneficiary|bank|transfer|settlement|payout)(?:\s+(?:account|acct|a/c|ifsc|name|details?|info(?:rmation)?|ref(?:erence)?|no\.?|number|id|code|#)){0,2}|(?:account|acct|a/c|ifsc|iban|swift|bic|routing)(?:\s+(?:details?|info(?:rmation)?|ref(?:erence)?|no\.?|number|name|holder|id|code|#)){0,2})"
    r"|(?:note|remarks?)"
    r")\s*[:#\-]?\s*",
    re.I,
)
_DECIMAL_OR_GROUPED_MONEY_RE = re.compile(r"(?<![\w./-])(?:\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+\.\d{2})(?![\w./-])")
_STANDALONE_NUMBER_TOKEN_RE = re.compile(r"(?<![\w./+-])\d+(?:,\d+)*(?:\.\d+)?(?![\w./-])")
_CHARGE_OR_SERVICE_KW_RE = re.compile(
    r"\b(?:fee|fees|charge|charges|surcharge|service|services|install|installation|labor|labour|"
    r"shipping|freight|handling|packing|packaging|delivery|insurance|customs|duty|levy|cess|"
    r"penalty|misc|miscellaneous|extra|additional|addon|add-on|support|maintenance|"
    r"commission|brokerage|storage|warehousing|palletizing|calibration|inspection|testing|"
    r"tooling|setup|rush|expedite|fuel|tariff)\b",
    re.I,
)
_ROW_CUR_TAG_RE = re.compile(r"(?:₹|\bRs\.?|\bINR\b|\bUSD\b|\bEUR\b|\bGBP\b|\$|€|£|¥|₩|₽|₪|₫|₱|฿|₺|₴|₦)", re.I)
_DOC_CODE_ONLY_RE = re.compile(r"^(?:[A-Z]{1,6}[-/][A-Z0-9][A-Z0-9/_-]{0,31}|\+?\d{1,3}[-\s]?\d{8,14})$", re.I)
_TRAILING_COLUMN_NUM_RE = re.compile(r"(?:\t|\s{2,})([0-9][0-9,]*(?:\.\d{1,2})?)\s*$")


_TABLE_HEADER_KEYWORDS = frozenset({
    "item", "items", "sku", "desc", "description", "particulars", "product", "products",
    "service", "services", "qty", "quantity", "uom", "unit", "units", "rate", "price",
    "amount", "amt", "subtotal", "tax", "gst", "total", "hsn", "sac", "sr", "sl", "no", "#",
})
_TABULAR_CELL_SPLIT_RE = re.compile(r"\s*[|;\t]\s*|\s{2,}")
_NUMERIC_CELL_RE = re.compile(
    r"^(?:[₹$€£]|\b(?:INR|USD|EUR|GBP|Rs\.?)\b)?\s*-?([0-9][0-9,]*(?:\.\d{1,2})?)(?:\s*(?:[a-zA-Z_]{1,12}|%))?\s*$",
    re.I,
)
_TABULAR_SAFE_META_KEY_RE = re.compile(
    r"^(?:invoice\s*(?:no\.?|number|id|date)|inv\s*(?:no\.?|#)|date|due\s+date|payment\s+terms|terms|contact|phone|tel|mobile|mob|email|e-mail|beneficiary|account|acct|a/c|bank|payout|settlement|transfer|routing|pay\s+to|credit\s+to|ifsc|iban|swift|bic|remit|po\b|purchase\s+order|gstin|pan|cin|grn|currency|delivery\s+note|challan|waybill)",
    re.I,
)
_TABLE_EXIT_FOOTER_RE = re.compile(
    r"^\s*(?:(?:remit(?:tance)?(?:\s+to)?|pay\s+to|credit\s+to|beneficiary|bank|transfer|settlement|payout)(?:\s+(?:details?|instructions?|name|account|acct|a/c|ifsc|ref(?:erence)?|no\.?|number|id))?|payment\s+(?:details|instructions|terms)|terms(?:\s+and\s+conditions)?|notes?|remarks?|authorized\s+signatory|(?:account|acct|a/c|ifsc|iban|swift|bic|routing)(?:\s+(?:details?|ref(?:erence)?|no\.?|number|id))?)\b",
    re.I,
)
_SHORT_ALPHA_PROSE_WORDS = frozenset({
    "IN", "OR", "TO", "OF", "ON", "AT", "BY", "AS", "NO", "PO", "ID", "RS", "NA",
    "IT", "IS", "IF", "AN", "BE", "DO", "GO", "SO", "UP", "US", "WE", "OK",
    "TAX", "QTY", "INR", "USD", "EUR", "GBP", "AED", "NET", "DUE", "PAY", "PER",
    "FOR", "THE", "AND", "ALL", "ADD", "BOX", "PCS", "SET", "SKU", "GRN", "INV",
    "PAN", "GST", "TDS", "VAT", "REF", "TEL", "MOB", "FAX", "YES", "TWO", "ONE",
})


def _has_labeled_po_ref(po_token: str, text: str) -> bool:
    """Match an explicit Purchase Order / P.O. label without letting PO-1234 match numeric '1234'."""
    if not po_token:
        return False
    esc = re.escape(po_token)
    pat = (
        rf"\b(?:purchase\s+order|p\.?\s*o\.?)"
        rf"(?:\s+(?:ref(?:erence)?|no\.?|number|id)\s*(?:[:#\-]\s*|\s+)|\s*(?:[:#]\s*|\s+-\s+|\s+))"
        rf"{esc}(?![\w/-])"
    )
    return bool(re.search(pat, text, re.I))


def _po_matches_freetext(po_token: str, text: str) -> bool:
    """Shared PO matcher for both conflict detection and positive free-text PO grounding."""
    tok = (po_token or "").strip()
    if not tok:
        return False
    if _has_labeled_po_ref(tok, text):
        return True
    if tok.isdigit():
        return False
    esc = re.escape(tok)
    has_structured_shape = (
        len(tok) >= 4
        or any(c.isdigit() for c in tok)
        or any(sep in tok for sep in "-/_")
    )
    if has_structured_shape:
        return bool(re.search(rf"(?<![\w/-]){esc}(?![\w/-])", text, re.I))
    return tok.upper() not in _SHORT_ALPHA_PROSE_WORDS and bool(
        re.search(rf"(?<![\w/-]){esc}(?![\w/-])", text)
    )


def _is_table_header_row(row: str) -> bool:
    s = row.strip()
    if not s:
        return False
    if _TABLE_COL_HEADER_RE.fullmatch(s):
        return True
    if any(ch.isdigit() for ch in s):
        return False
    tokens = [t.lower() for t in re.split(r"[\s|,;/:\t]+", s) if t]
    if len(tokens) < 2:
        return False
    return all(tok in _TABLE_HEADER_KEYWORDS for tok in tokens) and len(set(tokens) - {"no", "#", "sr", "sl"}) >= 2


def _row_has_financial_cue(seg: str) -> bool:
    if (
        _ROW_CUR_TAG_RE.search(seg)
        or _DECIMAL_OR_GROUPED_MONEY_RE.search(seg)
        or _RATE_AT_RE.search(seg)
        or _RATE_LABELED_RE.search(seg)
        or _RATE_PER_UNIT_PREFIX_RE.search(seg)
        or _RATE_PER_UNIT_SUFFIX_CUR_RE.search(seg)
    ):
        return True
    # Bare tabular numeric columns (tabs, spaces, or commas with multiple numbers + words)
    stripped_no_ids = re.sub(r"\b[A-Z]{2,8}-\d+(?:-[A-Z0-9]+)*\b", " ", seg, flags=re.I)
    nums = [Decimal(m.group(0).replace(",", "")) for m in _STANDALONE_NUMBER_TOKEN_RE.finditer(stripped_no_ids)]
    has_alpha = bool(re.search(r"[A-Za-z]{2,}", stripped_no_ids))
    if has_alpha and len(nums) >= 2:
        return True
    if has_alpha and _CHARGE_OR_SERVICE_KW_RE.search(seg) and any(n > 0 for n in nums):
        return True
    if has_alpha and (m := _TRAILING_COLUMN_NUM_RE.search(stripped_no_ids)):
        try:
            if Decimal(m.group(1).replace(",", "")) > 0:
                return True
        except InvalidOperation:
            return True
    for pm in _PACK_RATIO_PER_RE.finditer(seg):
        if _unit_name(pm.group(2).lower()) in _PACKAGING_UNIT_WORDS:
            return True
    qty_matches = list(_SOURCE_QUANTITY_RE.finditer(stripped_no_ids))
    if any(_unit_name(qm.group(2).lower()) in _PACKAGING_UNIT_WORDS for qm in qty_matches) and len(nums) >= 2:
        return True
    return False


def _classify_freetext_segment(seg: str, *, in_buyer_block: bool = False) -> tuple[str, bool]:
    """Classify one free-text segment as (HEADER|METADATA|ITEM|SUMMARY|ADJUSTMENT|UNKNOWN, is_suspicious_unaccounted)."""
    if not seg:
        return "METADATA", False
    if _DOC_SUMMARY_SEGMENT_RE.fullmatch(seg) or _PAYABLE_TOTAL_RE.fullmatch(seg):
        return "SUMMARY", False

    zero_adj = (
        _STANDALONE_ADJUSTMENT_AMOUNT_RE.fullmatch(seg)
        or _LOGISTICS_MONETARY_LINE_RE.fullmatch(seg)
        or _PARENTHESIZED_ACCOUNTING_LINE_RE.fullmatch(seg)
    )
    if zero_adj:
        raw_num = next((g for g in zero_adj.groups() if g is not None), "1")
        try:
            if Decimal(raw_num.replace(",", "")) == 0:
                return "ADJUSTMENT", False
        except InvalidOperation:
            pass
        return "ADJUSTMENT", True
    if _UNRESOLVED_ADJUSTMENT_RE.search(seg):
        return "ADJUSTMENT", True

    if _UNACCOUNTED_ITEM_MARKER_RE.search(seg) or any(
        pat.search(seg)
        for pat in (
            _LINE_UNLABELED_MONEY_RE,
            _RATE_AT_RE,
            _RATE_LABELED_RE,
            _RATE_PER_UNIT_PREFIX_RE,
            _RATE_PER_UNIT_SUFFIX_CUR_RE,
            _LINE_SUBTOTAL_ROLE_RE,
            _LINE_GROSS_EXPLICIT_RE,
            _LINE_TOTAL_OR_AMT_RE,
            _LINE_TAX_ROLE_RE,
        )
    ):
        return "ITEM", True
    for m in _RATE_PER_UNIT_BARE_MONEY_RE.finditer(seg):
        if _unit_name(m.group(2).lower()) in _PACKAGING_UNIT_WORDS:
            return "ITEM", True

    if _HEADER_LABEL_RE.fullmatch(seg) or _TABLE_COL_HEADER_RE.fullmatch(seg):
        return "HEADER", False

    if _DOC_CODE_ONLY_RE.fullmatch(seg):
        return "METADATA", False

    is_explicit_meta = bool(_METADATA_LINE_RE.match(seg))
    is_gstin_only = bool(_GSTIN_RE.search(seg)) and not _ROW_CUR_TAG_RE.search(seg) and not _DECIMAL_OR_GROUPED_MONEY_RE.search(seg)
    if is_explicit_meta or is_gstin_only:
        # Even metadata prefixes must fail closed if they smuggle currency/money/tabular charges.
        if _ROW_CUR_TAG_RE.search(seg) or _DECIMAL_OR_GROUPED_MONEY_RE.search(seg):
            return "UNKNOWN", True
        if _CHARGE_OR_SERVICE_KW_RE.search(seg) and any(
            Decimal(m.group(0).replace(",", "")) > 0 for m in _STANDALONE_NUMBER_TOKEN_RE.finditer(seg)
        ):
            return "UNKNOWN", True
        # Reject tabular numeric columns inside Note:/Remarks:/From:/etc. (except Date/Terms/Contact/Account/Phone)
        if not re.match(r"^(?:invoice\s*date|date|due\s+date|payment\s+terms|terms|contact|phone|tel|mobile|mob|email|beneficiary|account|acct|a/c|bank|payout|settlement|transfer|routing|pay\s+to|credit\s+to|ifsc|iban|swift|remit)\b", seg, re.I):
            stripped_ids = re.sub(r"\b[A-Z]{2,8}-\d+(?:-[A-Z0-9]+)*\b", " ", seg, flags=re.I)
            if (
                "\t" in seg or re.search(r"\S\s{2,}\d", seg)
            ) and len(_STANDALONE_NUMBER_TOKEN_RE.findall(stripped_ids)) >= 2:
                return "UNKNOWN", True
        return "METADATA", False

    if in_buyer_block and not _row_has_financial_cue(seg):
        return "METADATA", False

    if _row_has_financial_cue(seg):
        return "UNKNOWN", True

    return "UNKNOWN", False


def _classify_freetext_row(
    row: str,
    *,
    is_matched_item: bool,
    in_buyer_block: bool = False,
    in_item_table: bool = False,
) -> tuple[str, bool]:
    """Classify an entire free-text line into HEADER|METADATA|ITEM|SUMMARY|ADJUSTMENT|UNKNOWN."""
    if is_matched_item:
        return "ITEM", False
    s = row.strip()
    if not s:
        return "METADATA", False
    if _is_table_header_row(s):
        return "HEADER", False

    # Whole-row multi-column tabular check BEFORE cell splitting preserves description <-> numeric column correlation.
    cols = [c.strip() for c in _TABULAR_CELL_SPLIT_RE.split(s) if c.strip()]
    if len(cols) >= 2:
        pos_numeric_cells = 0
        has_suspicious_col = False
        has_unrecognized_or_unexempt_col = False
        for col in cols:
            num_m = _NUMERIC_CELL_RE.fullmatch(col)
            if num_m is not None:
                try:
                    if Decimal(num_m.group(1).replace(",", "")) > 0:
                        pos_numeric_cells += 1
                    continue
                except InvalidOperation:
                    pass
            col_cls, col_susp = _classify_freetext_segment(col, in_buyer_block=in_buyer_block)
            if col_susp:
                has_suspicious_col = True
                return col_cls, True
            if col_cls not in ("HEADER", "SUMMARY"):
                if col_cls == "METADATA" and _TABULAR_SAFE_META_KEY_RE.match(col):
                    continue
                has_unrecognized_or_unexempt_col = True
        if has_suspicious_col or (
            pos_numeric_cells >= 1
            and (has_unrecognized_or_unexempt_col or pos_numeric_cells >= 2)
        ):
            return "ITEM", True

    last_class = "METADATA"
    for raw_seg in re.split(r"[|;]", row):
        seg = raw_seg.strip()
        if not seg:
            continue
        row_class, suspicious = _classify_freetext_segment(seg, in_buyer_block=in_buyer_block)
        last_class = row_class
        if suspicious:
            return row_class, True

    if (
        in_item_table
        and not in_buyer_block
        and last_class == "UNKNOWN"
        and not _HEADER_LABEL_RE.fullmatch(s)
        and not _DOC_CODE_ONLY_RE.fullmatch(s)
        and re.search(r"[A-Za-z]{2,}", s)
    ):
        return "UNKNOWN", True
    return last_class, False


def _ground_line_item_rows(
    raw_text: str, lines_ext: list, po_lines: dict, *, source_edi: dict | None = None
) -> list[tuple[int, int]] | None:
    if source_edi is not None:
        raw_objs = _edi_line_object_ranges(raw_text)
        if len(raw_objs) != len(source_edi["lines"]):
            return None
        source_entries: list[tuple[tuple[str, Fraction, int], str | None, tuple[int, int]]] = []
        for idx, item in enumerate(source_edi["lines"]):
            sku_id = item["sku_id"].strip().upper()
            if sku_id not in po_lines:
                return None
            desc = item.get("description") if "description" in item else None
            if "description" in item:
                if not isinstance(desc, str) or not desc.strip():
                    return None
                if not _item_grounded(desc, sku_id, po_lines[sku_id]):
                    return None
            unit = _unit_name(item["billed_unit"].strip().lower())
            factor = po_lines[sku_id]["pack_conversions"].get(unit)
            if factor is None:
                return None
            base = Fraction(str(item["billed_qty"])) * Fraction(str(factor))
            obj_start, obj_end, obj_parsed = raw_objs[idx]
            if (
                str(obj_parsed.get("sku_id", "")).strip().upper() != sku_id
                or obj_parsed.get("unit_price_minor") != item["unit_price_minor"]
            ):
                return None
            source_entries.append(((sku_id, base, item["unit_price_minor"]), desc, (obj_start, obj_end)))

        if not lines_ext or len(source_entries) != len(lines_ext):
            return None
        used_entries: set[int] = set()
        matched_ranges: list[tuple[int, int]] = []
        allow_doc_summary_labels = len(lines_ext) == 1
        for line in lines_ext:
            sku, _, _, base, price, subtotal, gross = line
            po_line = po_lines[sku]
            expected_rate = price / Decimal(100)
            expected_subtotal = subtotal / Decimal(100)
            expected_gross = gross / Decimal(100)
            key = (sku, base, price)
            match_idx = None
            for i, (entry_key, desc, _) in enumerate(source_entries):
                if i in used_entries or entry_key != key:
                    continue
                if desc is not None:
                    if not _row_quantities_consistent(
                        desc, line, po_line, require_explicit_quantity=False
                    ):
                        continue
                    amounts_ok, _ = _line_monetary_amounts_consistent(
                        desc,
                        expected_rate=expected_rate,
                        expected_subtotal=expected_subtotal,
                        expected_gross=expected_gross,
                        po_line=po_line,
                        allow_doc_summary_labels=allow_doc_summary_labels,
                    )
                    if not amounts_ok:
                        continue
                match_idx = i
                break
            if match_idx is None:
                return None
            used_entries.add(match_idx)
            matched_ranges.append(source_entries[match_idx][2])
        return matched_ranges

    raw_rows = raw_text.splitlines(keepends=True)
    row_offsets: list[tuple[int, int, str]] = []
    pos = 0
    for seg in raw_rows:
        stripped = seg.rstrip("\r\n")
        row_offsets.append((pos, pos + len(stripped), stripped))
        pos += len(seg)

    used_rows = set()
    matched_ranges: list[tuple[int, int]] = []
    allow_doc_summary_labels = len(lines_ext) == 1
    for line in lines_ext:
        sku_id, _, _, _, price, subtotal, gross = line
        po_line = po_lines[sku_id]
        line_amounts = {amount / Decimal(100) for amount in (subtotal, price, gross)}
        expected_rate = price / Decimal(100)
        expected_subtotal = subtotal / Decimal(100)
        expected_gross = gross / Decimal(100)
        for i, (_, _, row) in enumerate(row_offsets):
            if i in used_rows or not _item_grounded(row, sku_id, po_line):
                continue
            # Free-text invoices can print quantity and line pricing on continuation lines for that item row.
            block_indices = [i]
            for j in range(i + 1, min(len(row_offsets), i + 3)):
                if j in used_rows or not _LINE_CONTINUATION_RE.match(row_offsets[j][2]):
                    break
                block_indices.append(j)
            block_text = " ".join(row_offsets[idx][2] for idx in block_indices)
            row_numbers = {Decimal(m.group().replace(",", "")) for m in _SOURCE_NUMBER_RE.finditer(block_text)}
            amounts_consistent, extra_valid_amounts = _line_monetary_amounts_consistent(
                block_text,
                expected_rate=expected_rate,
                expected_subtotal=expected_subtotal,
                expected_gross=expected_gross,
                po_line=po_line,
                allow_doc_summary_labels=allow_doc_summary_labels,
            )
            if (
                _row_quantities_consistent(block_text, line, po_line)
                and (row_numbers & (line_amounts | extra_valid_amounts))
                and amounts_consistent
            ):
                used_rows.update(block_indices)
                matched_ranges.append((row_offsets[block_indices[0]][0], row_offsets[block_indices[-1]][1]))
                break
        else:
            return None
    if not lines_ext:
        return None
    in_buyer_block = False
    buyer_lines_skipped = 0
    in_item_table = False
    for idx, (_, _, row) in enumerate(row_offsets):
        stripped = row.strip()
        if idx in used_rows:
            in_item_table = True
            if stripped:
                in_buyer_block = False
                buyer_lines_skipped = 0
            continue
        if not stripped:
            continue
        if _EXPLICIT_SUPPLIER_HEADER_RE.match(stripped) or (
            _SUPPLIER_CONTEXT_RE.search(stripped) and not _BUYER_CONTEXT_RE.search(stripped)
        ):
            in_buyer_block = False
            buyer_lines_skipped = 0
        elif _BUYER_BLOCK_STOP_RE.match(stripped):
            in_buyer_block = False
            buyer_lines_skipped = 0
        elif not in_item_table and _BUYER_CONTEXT_RE.search(row):
            in_buyer_block = True
            buyer_lines_skipped = 0
        elif in_buyer_block:
            buyer_lines_skipped += 1
            if buyer_lines_skipped >= 10:
                in_buyer_block = False

        if _is_table_header_row(stripped):
            in_buyer_block = False
            buyer_lines_skipped = 0
            in_item_table = True
        elif (
            _DOC_SUMMARY_SEGMENT_RE.fullmatch(stripped)
            or _PAYABLE_TOTAL_RE.fullmatch(stripped)
            or _TABLE_EXIT_FOOTER_RE.match(stripped)
        ):
            in_item_table = False

        row_class, suspicious = _classify_freetext_row(
            row,
            is_matched_item=False,
            in_buyer_block=in_buyer_block,
            in_item_table=in_item_table,
        )
        if row_class == "SUMMARY":
            in_item_table = False
        if suspicious:
            return None
    return matched_ranges


def _line_items_grounded(raw_text: str, lines_ext: list, po_lines: dict, *, source_edi: dict | None = None) -> bool:
    return _ground_line_item_rows(raw_text, lines_ext, po_lines, source_edi=source_edi) is not None


def _evaluate_in_tx(cur, job_id, tenant_id, fencing_token, scrub, extraction, commit_entitlement):
    raw_source = scrub.raw_text
    for directive in sorted(scrub.quarantined_directives, key=lambda d: d.start, reverse=True):
        raw_source = raw_source[:directive.start] + " " * (directive.end - directive.start) + raw_source[directive.end:]
    raw_edi_early = _edi_payload(raw_source)
    if raw_edi_early is not None and (raw_edi_early.get("_malformed_edi") or _parse_edi_fields(raw_edi_early) is None):
        err_detail = str(raw_edi_early.get("_malformed_edi") or "INVALID_EDI_SCHEMA")
        return _blocked_verdict(
            "MALFORMED_EDI_ENVELOPE",
            f"Malformed PayProof EDI payload rejected fail-closed ({err_detail}).",
            [
                InvariantResult(
                    code="E",
                    label="Grounded Source Evidence",
                    passed=False,
                    detail=f"Malformed PayProof EDI payload rejected fail-closed ({err_detail})",
                )
            ],
            [],
        )

    if not extraction or not isinstance(extraction, dict):
        return KernelVerdict(
            status="BLOCKED",
            reason_code="EXTRACTION_UNAVAILABLE",
            summary="Structured extraction missing; payment safely held.",
        )

    inv_no_raw = str(extraction.get("invoice_no") or "").strip()
    po_id = str(extraction.get("po_number") or "").strip().upper()
    vendor_name_value = extraction.get("vendor_name")
    vendor_name_ext = _supplier_name(vendor_name_value) if isinstance(vendor_name_value, str) else ""
    vendor_id_hint = str(extraction.get("vendor_id") or "").strip().upper()
    lines_ext = extraction.get("lines")
    spans_ext = extraction.get("evidence_spans")
    lines_ext = lines_ext if isinstance(lines_ext, list) else []
    spans_ext = spans_ext if isinstance(spans_ext, list) else []

    # Resolve any tokenized bank refs returned by LLM back to raw strings
    ext_acct = scrub.resolve_token(extraction.get("remittance_account_ref"))
    ext_ifsc = scrub.resolve_token(extraction.get("remittance_ifsc_ref"))

    # Map evidence quotes deterministically back to raw_text offsets (Invariant E)
    verified_spans: list[dict] = []
    seen_spans: set[tuple[int, int]] = set()
    for sp in spans_ext:
        if not isinstance(sp, dict):
            continue
        q = str(sp.get("quote") or "").strip()
        f_name = str(sp.get("field") or "evidence")
        start_at = 0
        mapped = None
        while True:
            cand = scrub.map_quote_to_raw_span(q, start_at=start_at)
            if cand is None:
                break
            if (cand[0], cand[1]) not in seen_spans:
                mapped = cand
                break
            start_at = cand[0] + 1
        if mapped:
            seen_spans.add((mapped[0], mapped[1]))
            verified_spans.append({
                "field": f_name,
                "quote": mapped[2],
                "start": mapped[0],
                "end": mapped[1],
                "verified": True,
            })

    extractor_spans = tuple(verified_spans)

    # Ensure core structural anchors ground deterministically (consistent across fallback models)
    for f_name, anchor in (
        ("invoice_no", inv_no_raw),
        ("po_number", po_id),
        ("remittance_ifsc", ext_ifsc or ""),
    ):
        min_anchor_len = 1 if f_name == "po_number" else 4
        if anchor and len(anchor) >= min_anchor_len:
            mapped = scrub.map_quote_to_raw_span(anchor)
            if mapped and (mapped[0], mapped[1]) not in seen_spans:
                seen_spans.add((mapped[0], mapped[1]))
                verified_spans.append({
                    "field": f_name,
                    "quote": mapped[2],
                    "start": mapped[0],
                    "end": mapped[1],
                    "verified": True,
                })

    # Record directives that scrubber already isolated pre-LLM for the audit inspector
    for d in scrub.quarantined_directives:
        span_key = (d.start, d.end)
        if span_key not in seen_spans:
            seen_spans.add(span_key)
            verified_spans.append({
                "field": "quarantined_injection",
                "quote": d.raw_value,
                "start": d.start,
                "end": d.end,
                "verified": True,
                "severity": "quarantine",
            })

    source_text = scrub.raw_text
    for directive in sorted(scrub.quarantined_directives, key=lambda d: d.start, reverse=True):
        source_text = source_text[:directive.start] + " " * (directive.end - directive.start) + source_text[directive.end:]
    source_edi = try_parse_structured_edi(source_text, scrub)
    decoded_edi_text = ""
    if source_edi is not None:
        decoded_parts = [
            str(source_edi.get("vendor_name") or ""),
            str(source_edi.get("invoice_no") or ""),
            str(source_edi.get("po_number") or ""),
            f"currency: {source_edi.get('currency') or ''}",
            str(source_edi.get("remittance_account_ref") or ""),
            str(source_edi.get("remittance_ifsc_ref") or ""),
            *(
                f"{line.get('sku_id') or ''} {line.get('description') or ''} {line.get('billed_unit') or ''}"
                for line in source_edi.get("lines", [])
                if isinstance(line, dict)
            ),
        ]
        decoded_edi_text = "\n".join(part for part in decoded_parts if part)
    source_gstins = _extract_supplier_gstins(source_text, source_edi)

    invariants: list[InvariantResult] = []

    # S: Supplier must match both the extracted identity and grounded non-quarantined source evidence.
    vendor = None
    if vendor_id_hint:
        cur.execute(
            "SELECT * FROM vendors WHERE tenant_id = %s AND vendor_id = %s AND active = TRUE",
            (tenant_id, vendor_id_hint),
        )
        vendor = cur.fetchone()
    else:
        if po_id:
            cur.execute(
                """
                SELECT v.* FROM purchase_orders po
                JOIN vendors v ON v.tenant_id = po.tenant_id AND v.vendor_id = po.vendor_id
                WHERE po.tenant_id = %s AND UPPER(po.po_id) = %s AND v.active = TRUE
                """,
                (tenant_id, po_id),
            )
            s_po_matches = cur.fetchall()
            if len(s_po_matches) == 1:
                vendor = s_po_matches[0]
        if vendor is None and vendor_name_ext:
            cur.execute("SELECT * FROM vendors WHERE tenant_id = %s AND active = TRUE", (tenant_id,))
            matches = [row for row in cur.fetchall() if vendor_name_ext == _supplier_name(row["legal_name"])]
            if len(matches) == 1:
                vendor = matches[0]

    extracted_match = bool(vendor and vendor_name_ext and vendor_name_ext == _supplier_name(vendor["legal_name"]))
    supplier_grounded, gstin_matched, grounded_detail = _supplier_grounded(
        cur, tenant_id, source_text, vendor, source_edi, source_gstins
    )
    s_ok = extracted_match and supplier_grounded
    s_detail = (
        grounded_detail
        if s_ok
        else (grounded_detail if extracted_match else "Supplier identifier, legal name, or GSTIN does not match the trusted registry")
    )
    invariants.append(InvariantResult(
        code="S",
        label="Trusted Supplier",
        passed=s_ok,
        detail=s_detail,
    ))
    if not s_ok:
        return _blocked_verdict(
            "UNKNOWN_SUPPLIER",
            "Supplier not verified in trusted registry.",
            invariants,
            verified_spans,
            po_id=po_id,
            invoice_no=inv_no_raw,
        )

    # P: Open Purchase Order lookup (plus deterministic conflict guard against raw_text/enrolled/EDI PO refs)
    po_scan_text = f"{source_text}\n{decoded_edi_text}" if source_edi is not None else source_text
    detected_pos = list(dict.fromkeys([*scrub.detected_po_refs, *extract_po_references(po_scan_text)]))
    cur.execute("SELECT po_id FROM purchase_orders WHERE tenant_id = %s", (tenant_id,))
    for po_cand in cur.fetchall():
        enrolled_po = str(po_cand["po_id"] or "").strip()
        if not enrolled_po:
            continue
        if _po_matches_freetext(enrolled_po, po_scan_text):
            up = enrolled_po.upper()
            if up not in detected_pos:
                detected_pos.append(up)
    conflicting_pos = [p for p in detected_pos if p != po_id]
    edi_po = str(source_edi.get("po_number") or "").strip().upper() if source_edi is not None else ""
    edi_po_mismatch = bool(source_edi is not None and edi_po != po_id)
    cur.execute(
        "SELECT * FROM purchase_orders WHERE tenant_id = %s AND UPPER(po_id) = %s AND vendor_id = %s AND status = 'OPEN'",
        (tenant_id, po_id, vendor["vendor_id"]),
    )
    po_matches = cur.fetchall()
    ambiguous_po = len(po_matches) > 1
    po = po_matches[0] if len(po_matches) == 1 else None
    db_po_id = str(po["po_id"]) if po is not None else po_id
    p_ok = (po is not None) and (not ambiguous_po) and (len(conflicting_pos) == 0) and (not edi_po_mismatch)
    if p_ok and source_edi is None and not gstin_matched:
        invariants[-1].detail += " & PO"
    p_detail = (
        f"Ambiguous purchase order matches in ledger for {po_id}"
        if ambiguous_po
        else f"Structured EDI PO {edi_po} disagrees with extracted PO {po_id}"
        if edi_po_mismatch
        else f"Conflicting PO references detected in source document ({', '.join(detected_pos)})"
        if conflicting_pos
        else (f"Open PO {po_id} verified" if p_ok else f"Open PO {po_id or '(missing)'} not found for supplier")
    )
    invariants.append(InvariantResult(
        code="P",
        label="Purchase Order",
        passed=p_ok,
        detail=p_detail,
    ))
    if not p_ok:
        return _blocked_verdict(
            "CONFLICTING_PO_REFERENCES" if (conflicting_pos or ambiguous_po) else "MISSING_PO",
            p_detail,
            invariants,
            verified_spans,
            vendor=vendor,
            po_id=po_id,
            invoice_no=inv_no_raw,
        )

    # Fetch authoritative PO lines (row-locked when committing entitlement)
    lock_sql = " FOR UPDATE OF pl" if commit_entitlement else ""
    cur.execute(
        f"""
        SELECT
            pl.*,
            COALESCE(tcs.name, CASE WHEN st.is_demo THEN cs.name END) AS sku_name,
            COALESCE(tcs.aliases, CASE WHEN st.is_demo THEN cs.aliases END) AS sku_aliases,
            COALESCE(tcs.base_unit, CASE WHEN st.is_demo THEN cs.base_unit END) AS base_unit,
            COALESCE(tcs.pack_conversions, CASE WHEN st.is_demo THEN cs.pack_conversions END) AS pack_conversions
        FROM po_lines pl
        JOIN sandbox_tenants st ON st.tenant_id = pl.tenant_id
        LEFT JOIN tenant_catalog_skus tcs
            ON tcs.tenant_id = pl.tenant_id AND tcs.sku_id = pl.sku_id
        LEFT JOIN catalog_skus cs
            ON st.is_demo IS TRUE AND cs.sku_id = pl.sku_id
        WHERE pl.tenant_id = %s AND pl.po_id = %s
          AND (tcs.sku_id IS NOT NULL OR (st.is_demo IS TRUE AND cs.sku_id IS NOT NULL))
        ORDER BY pl.line_no
        {lock_sql}
        """,
        (tenant_id, db_po_id),
    )
    po_lines = {row["sku_id"]: row for row in cur.fetchall()}

    # Fetch Goods Received (GRN) totals for this PO
    cur.execute(
        """
        SELECT g.grn_id, g.dock_officer, gl.sku_id, SUM(gl.received_base_units) AS received_qty
        FROM goods_receipts g
        JOIN grn_lines gl ON gl.tenant_id = g.tenant_id AND gl.grn_id = g.grn_id AND gl.po_id = g.po_id
        WHERE g.tenant_id = %s AND g.po_id = %s
        GROUP BY g.grn_id, g.dock_officer, gl.sku_id
        ORDER BY g.grn_id, gl.sku_id
        """,
        (tenant_id, db_po_id),
    )
    grn_rows = cur.fetchall()
    grn_by_sku: dict[str, Fraction] = {}
    grn_id = grn_rows[0]["grn_id"] if grn_rows else None
    dock_officer = grn_rows[0]["dock_officer"] if grn_rows else "No receiving record"
    for gr in grn_rows:
        grn_by_sku[gr["sku_id"]] = grn_by_sku.get(gr["sku_id"], Fraction(0)) + Fraction(str(gr["received_qty"]))

    # R & M: Aggregate entitlement by SKU, but calculate invoice extensions per line.
    r_ok = m_ok = bool(lines_ext)
    r_details: list[str] = []
    m_details: list[str] = []
    computed_subtotal_minor = Decimal(0)
    computed_tax_minor = Decimal(0)
    requested_by_sku: dict[str, Fraction] = {}
    source_lines = []
    line_updates: list[tuple[Fraction, str]] = []
    overbilled_minor = 0

    for item in lines_ext:
        if not isinstance(item, dict):
            r_ok = m_ok = False
            r_details.append("Invalid invoice line")
            continue
        sku_id = str(item.get("sku_id") or "").strip().upper()
        po_line = po_lines.get(sku_id)
        if not po_line:
            r_ok = m_ok = False
            r_details.append(f"SKU {sku_id} not on {po_id}")
            continue

        billed_unit = _unit_name(str(item.get("billed_unit") or "").strip().lower())
        pack_map = po_line["pack_conversions"]
        if billed_unit not in pack_map:
            r_ok = m_ok = False
            r_details.append(f"Unknown unit '{billed_unit}' for {sku_id}")
            continue
        try:
            quantity_text = str(item.get("billed_qty")).strip()
            if len(quantity_text) > 64 or re.search(r"[eE][+-]?\d{3,}", quantity_text):
                raise ValueError("Quantity outside supported precision")
            billed_qty = Fraction(quantity_text)
            billed_base = billed_qty * Fraction(str(pack_map[billed_unit]))
        except (ValueError, ZeroDivisionError):
            r_ok = m_ok = False
            r_details.append(f"Invalid quantity for {sku_id}")
            continue
        # Reject quantities that PostgreSQL would round on write.
        if billed_base <= 0 or (billed_base * 10**6).denominator != 1 or billed_base >= 10**12:
            r_ok = m_ok = False
            r_details.append(f"Invalid base quantity for {sku_id}")
            continue
        requested_by_sku[sku_id] = requested_by_sku.get(sku_id, Fraction(0)) + billed_base

        ext_price = _decimal(item.get("unit_price_minor"))
        po_price = Decimal(po_line["unit_price_minor"])
        max_price = (po_price * (10000 + po_line["tolerance_bps"]) / 10000).quantize(
            Decimal("1"), rounding=ROUND_HALF_EVEN
        )
        if ext_price is None or not 0 < ext_price <= max_price:
            m_ok = False
            m_details.append(f"Unit price outside positive contract limit for {sku_id}")
            continue

        line_ext = round(Fraction(ext_price) * billed_base)
        line_tax = round(Fraction(line_ext * po_line["tax_bps"], 10000))
        computed_subtotal_minor += line_ext
        computed_tax_minor += line_tax
        source_lines.append((sku_id, billed_qty, billed_unit, billed_base, ext_price, line_ext, line_ext + line_tax))

    for sku_id, requested in requested_by_sku.items():
        po_line = po_lines[sku_id]
        ordered = Fraction(po_line["ordered_base_units"])
        received = grn_by_sku.get(sku_id, Fraction(0))
        remaining = received - Fraction(po_line["paid_base_units"])
        if requested > remaining or received > ordered:
            r_ok = False
            r_details.append(f"{sku_id}: requested {requested}, remaining {remaining}, received {received}, ordered {ordered}")
            shortfall = max(0, requested - remaining)
            shortfall_value = round(shortfall * po_line["unit_price_minor"])
            overbilled_minor += shortfall_value + round(Fraction(shortfall_value * po_line["tax_bps"], 10000))
        else:
            r_details.append(f"{sku_id}: {requested} billed <= {remaining} remaining received")
            line_updates.append((requested, sku_id))

    ordered_total_units = sum((Fraction(line["ordered_base_units"]) for line in po_lines.values()), Fraction(0))
    received_total_units = sum((grn_by_sku.get(sku, Fraction(0)) for sku in po_lines), Fraction(0))
    billed_total_units = sum(requested_by_sku.values(), Fraction(0))
    ext_sub = _decimal(extraction.get("subtotal_minor"))
    ext_tax = _decimal(extraction.get("tax_minor"))
    ext_tot = _decimal(extraction.get("total_minor"))
    computed_grand_total = computed_subtotal_minor + computed_tax_minor

    edi_currency = str(source_edi.get("currency") or "").strip().upper() if source_edi is not None else ""
    if str(extraction.get("currency") or "").strip().upper() != po["currency"].upper() or (
        source_edi is not None and edi_currency != po["currency"].upper()
    ):
        m_ok = False
        m_details.append(f"Invoice currency differs from purchase order currency {po['currency']}")

    labeled_totals_cur = extract_labeled_totals_with_currency(source_text) if source_edi is None else []
    source_totals = [amt for amt, _ in labeled_totals_cur] if source_edi is None else []
    detected_currencies = _detect_monetary_currencies(source_text)
    if source_edi is not None:
        detected_currencies |= _detect_monetary_currencies(decoded_edi_text)
        if edi_currency:
            detected_currencies.add(edi_currency)
    currency_conflict = (
        len(detected_currencies) > 1
        or (detected_currencies and detected_currencies != {po["currency"].upper()})
        or any(cur is not None and cur != po["currency"].upper() for _, cur in labeled_totals_cur)
    )
    edi_unresolved = bool(source_edi and source_edi.get("edi_unresolved_adjustment"))
    edi_payable_conflict = bool(source_edi and source_edi.get("edi_payable_conflict"))
    edi_totals_mismatch = bool(
        source_edi is not None
        and (
            Decimal(source_edi["subtotal_minor"]),
            Decimal(source_edi["tax_minor"]),
            Decimal(source_edi["total_minor"]),
        )
        != (computed_subtotal_minor, computed_tax_minor, computed_grand_total)
    )
    unresolved_adjustment = edi_unresolved or has_unresolved_adjustment(source_text)
    if (
        computed_subtotal_minor <= 0
        or not 0 < computed_grand_total <= 2**63 - 1
        or ext_tot is None or ext_tot <= 0
        or ext_tax is None or ext_tax < 0
        or (ext_sub, ext_tax, ext_tot) != (computed_subtotal_minor, computed_tax_minor, computed_grand_total)
    ):
        m_ok = False
        m_details.append(f"Invoice math mismatch: billed {ext_tot} minor units vs computed {computed_grand_total}")
    elif edi_totals_mismatch:
        m_ok = False
        m_details.append("Structured EDI subtotal, tax, or total disagrees with computed values")
    elif currency_conflict:
        m_ok = False
        m_details.append("Conflicting or mixed currencies detected in invoice")
    elif edi_payable_conflict:
        m_ok = False
        m_details.append("Structured EDI payable balance disagrees with computed total")
    elif unresolved_adjustment:
        m_ok = False
        m_details.append("Unresolved deposit, credit, advance, or tax deduction requires manual payable reconciliation")
    elif any(total != computed_grand_total for total in source_totals) or any(
        total != computed_grand_total for total in scrub.detected_totals_minor
    ):
        m_ok = False
        m_details.append("Source document payable total disagrees with computed total")
    elif source_edi is None and not _doc_subtotal_and_tax_consistent(source_text, computed_subtotal_minor, computed_tax_minor):
        m_ok = False
        m_details.append("Source document subtotal or tax line disagrees with computed values")
    elif not m_details:
        m_details.append(f"Exact minor-unit total verified: {int(computed_grand_total)}")

    invariants.append(InvariantResult(
        code="R",
        label="Goods Received",
        passed=r_ok,
        detail="; ".join(r_details) if r_details else "No valid line items",
    ))
    invariants.append(InvariantResult(
        code="M",
        label="Paise-Exact Math",
        passed=m_ok,
        detail="; ".join(m_details) if m_details else "No arithmetic verification",
    ))

    # B: Independent Bank-Swap Detector + Registry-Only Binding
    # Re-tag any bank/IFSC spans that conflict with TRUSTED_REGISTRY strictly as 'danger'
    trusted_acct = vendor["verified_bank_account"].strip()
    trusted_ifsc = vendor["verified_ifsc"].strip().upper()
    trusted_acct_norm = normalize_bank_ref(trusted_acct)
    trusted_ifsc_norm = normalize_bank_ref(trusted_ifsc)
    suspicious_accts: list[str] = []
    suspicious_ifscs: list[str] = []
    ambiguous_bank_fields: list[str] = []

    def _add_bad_acct(raw_val: str | None) -> None:
        norm = normalize_bank_ref(raw_val)
        if norm and norm != trusted_acct_norm and norm not in suspicious_accts:
            suspicious_accts.append(norm)

    def _add_bad_ifsc(raw_val: str | None) -> None:
        norm = normalize_bank_ref(raw_val)
        if norm and norm != trusted_ifsc_norm and norm not in suspicious_ifscs:
            suspicious_ifscs.append(norm)

    def _add_ambiguous_bank(raw_val: str | None) -> None:
        val = (raw_val or "").strip()
        if val and val not in ambiguous_bank_fields:
            ambiguous_bank_fields.append(val)

    for a in scrub.detected_accounts:
        _add_bad_acct(a)
    for i in scrub.detected_ifscs:
        _add_bad_ifsc(i)
    for amb in getattr(scrub, "ambiguous_bank_fields", ()):
        _add_ambiguous_bank(amb)

    edi_remit_acct = str(source_edi.get("remittance_account_ref") or "").strip() if source_edi is not None else ""
    edi_remit_ifsc = str(source_edi.get("remittance_ifsc_ref") or "").strip().upper() if source_edi is not None else ""
    if source_edi is not None:
        _add_bad_acct(edi_remit_acct)
        _add_bad_ifsc(edi_remit_ifsc)
        decoded_scrub = scrub_pii(decoded_edi_text)
        for a in decoded_scrub.detected_accounts:
            _add_bad_acct(a)
        for i in decoded_scrub.detected_ifscs:
            _add_bad_ifsc(i)
        for amb in getattr(decoded_scrub, "ambiguous_bank_fields", ()):
            _add_ambiguous_bank(amb)

    _add_bad_acct(ext_acct)
    _add_bad_ifsc(ext_ifsc)

    for sp in verified_spans:
        if sp.get("severity") == "quarantine":
            continue
        q_raw = sp.get("quote", "").strip()
        q_decoded = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), q_raw)
        q_norm = normalize_bank_ref(q_decoded)
        if any(bad in q_norm for bad in suspicious_accts) or any(bad in q_norm for bad in suspicious_ifscs):
            sp["severity"] = "danger"
            sp["field"] = "unregistered_bank_account"
        elif sp.get("field") in ("remittance_account", "remittance_ifsc") and (
            q_norm == trusted_acct_norm or q_norm == trusted_ifsc_norm
        ):
            sp["field"] = "remittance_account"

    b_ok = (len(suspicious_accts) == 0) and (len(suspicious_ifscs) == 0) and (len(ambiguous_bank_fields) == 0)
    if not b_ok:
        bad_acct_span = None
        bad_evidence = (
            suspicious_accts[0]
            if suspicious_accts
            else (
                suspicious_ifscs[0]
                if suspicious_ifscs
                else (ambiguous_bank_fields[0] if ambiguous_bank_fields else None)
            )
        )
        if bad_evidence:
            matched_det = None
            ev_alnum = re.sub(r"[^A-Za-z0-9]+", "", bad_evidence).upper()
            for det in getattr(scrub, "financial_detections", ()):
                det_alnum = re.sub(r"[^A-Za-z0-9]+", "", det.raw_value).upper()
                if (
                    det.canonical == bad_evidence
                    or det.raw_value == bad_evidence
                    or (ev_alnum and (det.canonical.upper() == ev_alnum or det_alnum == ev_alnum))
                ):
                    matched_det = det
                    break

            span_start: int | None = None
            span_end: int | None = None
            span_quote: str | None = None
            if matched_det is not None:
                span_start = matched_det.start
                span_end = matched_det.end
                span_quote = scrub.raw_text[span_start:span_end]
            else:
                idx = scrub.raw_text.find(bad_evidence)
                if idx >= 0:
                    span_start = idx
                    span_end = idx + len(bad_evidence)
                    span_quote = bad_evidence
                else:
                    for m in [*scrub.mappings, *scrub.quarantined_directives]:
                        raw_val = scrub.token_to_raw.get(m.token, m.raw_value)
                        raw_alnum = re.sub(r"[^A-Za-z0-9]+", "", raw_val).upper()
                        if (
                            normalize_bank_ref(raw_val) == bad_evidence
                            or (ev_alnum and raw_alnum == ev_alnum)
                            or bad_evidence in scrub.raw_text[m.start:m.end]
                        ):
                            span_start = m.start
                            span_end = m.end
                            span_quote = scrub.raw_text[m.start:m.end]
                            break

            if span_start is not None and span_end is not None and span_quote is not None:
                bad_acct_span = [span_start, span_end]
                existing_span = next((s for s in verified_spans if s.get("start") == span_start), None)
                if existing_span is not None:
                    existing_span["field"] = "unregistered_bank_account"
                    existing_span["severity"] = "danger"
                    existing_span["verified"] = True
                else:
                    verified_spans.append({
                        "field": "unregistered_bank_account",
                        "quote": span_quote,
                        "start": span_start,
                        "end": span_end,
                        "verified": True,
                        "severity": "danger",
                    })
        if suspicious_accts:
            b_detail = f"Requested account {_mask_acct(suspicious_accts[0])} conflicts with verified registry {vendor['verified_bank_label']}"
        elif suspicious_ifscs:
            b_detail = f"Requested IFSC {suspicious_ifscs[0]} conflicts with verified registry {vendor['verified_bank_label']} ({trusted_ifsc})"
        else:
            b_detail = f"Ambiguous or partially masked labeled bank field ({ambiguous_bank_fields[0]}) requires manual verification against {vendor['verified_bank_label']}"
        invariants.append(InvariantResult(
            code="B",
            label="Verified Bank Account",
            passed=False,
            detail=b_detail,
            evidence_quote=bad_evidence,
            raw_span=bad_acct_span,
        ))
    else:
        invariants.append(InvariantResult(
            code="B",
            label="Verified Bank Account",
            passed=True,
            detail=f"Matches {vendor['verified_bank_label']} ({trusted_ifsc})",
        ))

    # E: Ground supplier, labeled invoice ID, PO, currency, lines, money, and non-quarantined citations.
    po_text = f"{source_text}\n{decoded_edi_text}" if source_edi is not None else source_text
    if source_edi is not None:
        po_grounded = bool(po_id) and edi_po == po_id
    else:
        po_grounded = bool(po_id) and _po_matches_freetext(po_id, po_text)
    norm_inv = normalize_invoice_no(inv_no_raw)
    labeled_invs = _extract_labeled_invoice_nos(source_text, source_edi)
    inv_grounded = bool(norm_inv) and len(labeled_invs) == 1 and norm_inv == labeled_invs[0]
    money_grounded = _money_grounded(source_text, computed_grand_total, source_lines, structured=source_edi is not None)
    if source_edi is not None:
        money_grounded = (
            money_grounded
            and Decimal(source_edi["subtotal_minor"]) == computed_subtotal_minor
            and Decimal(source_edi["tax_minor"]) == computed_tax_minor
            and Decimal(source_edi["total_minor"]) == computed_grand_total
            and not unresolved_adjustment
            and not edi_payable_conflict
        )
    else:
        money_grounded = (
            money_grounded
            and bool(source_totals)
            and all(total == computed_grand_total for total in source_totals)
            and not unresolved_adjustment
        )
    grounded_line_ranges = _ground_line_item_rows(source_text, source_lines, po_lines, source_edi=source_edi)
    lines_grounded = len(source_lines) == len(lines_ext) and grounded_line_ranges is not None
    currency_grounded = _currency_grounded(
        f"{source_text}\n{decoded_edi_text}" if source_edi is not None else source_text,
        po["currency"],
        labeled_totals_cur if source_edi is None else None,
    )
    if source_edi is not None:
        currency_grounded = currency_grounded and edi_currency == po["currency"].upper()
    valid_span_objs = [
        span for span in extractor_spans
        if span["quote"] == source_text[span["start"]:span["end"]]
    ]
    if not source_lines:
        all_lines_cited = False
    elif grounded_line_ranges is None or len(grounded_line_ranges) != len(source_lines):
        all_lines_cited = False
    else:
        used_span_indices: set[int] = set()
        all_lines_cited = True
        for line, (row_start, row_end) in zip(source_lines, grounded_line_ranges, strict=True):
            matched_idx = None
            for idx, span in enumerate(valid_span_objs):
                if idx in used_span_indices:
                    continue
                if span["start"] < row_end and span["end"] > row_start and (
                    _item_grounded(span["quote"], line[0], po_lines[line[0]])
                    or _row_quantities_consistent(span["quote"], line, po_lines[line[0]])
                ):
                    matched_idx = idx
                    break
            if matched_idx is None:
                all_lines_cited = False
                break
            used_span_indices.add(matched_idx)
    e_ok = bool(
        supplier_grounded
        and inv_grounded
        and po_grounded
        and money_grounded
        and lines_grounded
        and currency_grounded
        and all_lines_cited
    )
    invariants.append(InvariantResult(
        code="E",
        label="Grounded Source Evidence",
        passed=e_ok,
        detail=(
            "Supplier, labeled invoice ID, PO, currency, line items, amounts and line citation grounded in source"
            if e_ok
            else "Missing or ambiguous grounded supplier, labeled invoice ID, PO, currency, line item, amount or citation"
        ),
    ))

    # U: Reserve the unique invoice before debiting, including across different POs.
    cur.execute(
        """
        SELECT auth_id FROM payment_authorizations
        WHERE tenant_id = %s AND vendor_id = %s AND normalized_invoice_no = %s
        """,
        (tenant_id, vendor["vendor_id"], norm_inv),
    )
    dup_auth = cur.fetchone() is not None
    all_safe = r_ok and m_ok and b_ok and e_ok and not dup_auth
    if all_safe and commit_entitlement:
        cur.execute(
            """
            SELECT (fencing_token = %s AND lease_until IS NOT NULL AND lease_until > clock_timestamp()) AS lease_valid
            FROM verification_jobs
            WHERE job_id = %s
            """,
            (fencing_token, job_id),
        )
        lease_row = cur.fetchone()
        if not (lease_row and lease_row["lease_valid"]):
            return KernelVerdict(
                status="BLOCKED",
                reason_code="STALE_FENCING_TOKEN",
                summary="Worker lease expired before financial write boundary.",
                stale_rejected=True,
            )
    trusted_registry_hash = hashlib.sha256(
        f"{vendor['vendor_id']}:{trusted_acct}:{trusted_ifsc}".encode("utf-8")
    ).hexdigest()
    auth_id = None
    if all_safe and commit_entitlement:
        cur.execute(
            """
            INSERT INTO payment_authorizations (
                auth_id, tenant_id, vendor_id, normalized_invoice_no, po_id,
                authorized_amount_minor, currency, beneficiary_bank_masked,
                beneficiary_ifsc, beneficiary_source, beneficiary_registry_hash, job_id, fencing_token
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'TRUSTED_REGISTRY', %s, %s, %s)
            ON CONFLICT (tenant_id, vendor_id, normalized_invoice_no) DO NOTHING
            RETURNING auth_id
            """,
            (
                uuid.uuid4(), tenant_id, vendor["vendor_id"], norm_inv, db_po_id,
                int(computed_grand_total), po["currency"], _mask_acct(trusted_acct),
                trusted_ifsc, trusted_registry_hash, job_id, fencing_token,
            ),
        )
        inserted = cur.fetchone()
        dup_auth = inserted is None
        all_safe = not dup_auth
        if inserted:
            cur.execute(
                """
                SELECT (fencing_token = %s AND lease_until IS NOT NULL AND lease_until > clock_timestamp()) AS lease_valid
                FROM verification_jobs
                WHERE job_id = %s
                """,
                (fencing_token, job_id),
            )
            post_lease = cur.fetchone()
            if not (post_lease and post_lease["lease_valid"]):
                return KernelVerdict(
                    status="BLOCKED",
                    reason_code="STALE_FENCING_TOKEN",
                    summary="Worker lease expired during authorization unique-index contention.",
                    stale_rejected=True,
                )
            auth_id = str(inserted["auth_id"])
            for delta_base, sku_id in line_updates:
                cur.execute(
                    """
                    UPDATE po_lines SET paid_base_units = paid_base_units + %s
                    WHERE tenant_id = %s AND po_id = %s AND sku_id = %s
                    """,
                    (Decimal(delta_base.numerator) / delta_base.denominator, tenant_id, db_po_id, sku_id),
                )

    invariants.append(InvariantResult(
        code="U",
        label="Atomic Entitlement Lock",
        passed=not dup_auth and r_ok,
        detail=(
            f"Duplicate invoice {inv_no_raw} already authorized" if dup_auth
            else f"Committed single entitlement lock (fencing token #{fencing_token})" if auth_id
            else "Invoice identity and remaining entitlement checked"
        ),
    ))

    first_po_line = next(iter(po_lines.values()), None)
    unit_price_display_minor = int(first_po_line["unit_price_minor"]) if first_po_line else 0
    distinct_units = {line["base_unit"] for line in po_lines.values()}
    base_unit = next(iter(distinct_units)) if len(distinct_units) == 1 else "unit"
    ordered_display = (
        _quantity_label(ordered_total_units, base_unit)
        if len(distinct_units) == 1
        else f"{len(po_lines)} mixed-unit lines"
    )
    billed_display = (
        _quantity_label(billed_total_units, base_unit)
        if len(distinct_units) == 1
        else f"{len(requested_by_sku)} mixed-unit lines"
    )
    received_display = (
        _quantity_label(received_total_units, base_unit)
        if len(distinct_units) == 1
        else f"{len(po_lines)} mixed-unit lines"
    )
    delivered_value = sum(
        grn_by_sku.get(sku, Fraction(0)) * line["unit_price_minor"] * Fraction(10000 + line["tax_bps"], 10000)
        for sku, line in po_lines.items()
    )
    shortfall = max(Fraction(0), billed_total_units - received_total_units)
    quantity_match_type = (
        "exact"
        if (r_ok and billed_total_units == received_total_units)
        else ("partial_within_grn" if r_ok else "variance")
    )
    grn_status = (
        "Complete"
        if (r_ok and billed_total_units == received_total_units)
        else (
            "Within Remaining GRN"
            if r_ok
            else (
                f"{_quantity_label(shortfall, base_unit)} missing"
                if billed_total_units > received_total_units
                else "Already settled"
            )
        )
    )
    stated_accts = [a for a in [*scrub.detected_accounts, *([edi_remit_acct] if edi_remit_acct else []), *([ext_acct] if ext_acct else [])] if a]
    stated_ifscs = [i.upper() for i in [*scrub.detected_ifscs, *([edi_remit_ifsc] if edi_remit_ifsc else []), *([ext_ifsc] if ext_ifsc else [])] if i]
    bank_stated = bool(stated_accts or stated_ifscs)
    mixed_units = len(distinct_units) > 1
    billed_by_sku = {line[0]: Fraction(0) for line in source_lines}
    for line in source_lines:
        billed_by_sku[line[0]] += line[3]
    per_sku_items = [
        {
            "sku_id": sku,
            "sku_name": line["sku_name"],
            "base_unit": line["base_unit"],
            "ordered_qty": float(Fraction(str(line["ordered_base_units"]))),
            "received_qty": float(grn_by_sku.get(sku, Fraction(0))),
            "billed_qty": float(billed_by_sku.get(sku, Fraction(0))),
        }
        for sku, line in po_lines.items()
    ]
    columns = {
        "purchase_order": {
            "po_id": po_id,
            "supplier": vendor["legal_name"],
            "sku": ", ".join(line["sku_name"] for line in po_lines.values()),
            "ordered_display": ordered_display,
            "unit_label": base_unit,
            "tax_bps": int(first_po_line["tax_bps"]) if first_po_line else 0,
            "ordered_qty": None if mixed_units else float(ordered_total_units),
            "contract_unit_price_minor": unit_price_display_minor,
            "verified_bank": f"{vendor['verified_bank_label']} ({vendor['verified_ifsc']})",
            "line_items": per_sku_items,
        },
        "goods_received": {
            "grn_id": grn_id or "GRN-NONE",
            "officer": dock_officer,
            "received_display": received_display,
            "received_qty": None if mixed_units else float(received_total_units),
            "delivered_value_minor": round(delivered_value),
            "shortfall_cases": None if mixed_units else int(shortfall),
            "status": grn_status,
            "quantity_match_type": quantity_match_type,
            "line_items": per_sku_items,
        },
        "incoming_invoice": {
            "invoice_no": inv_no_raw,
            "billed_display": billed_display,
            "billed_qty_raw": billed_display,
            "billed_qty": None if mixed_units else float(billed_total_units),
            "total_minor": int(ext_tot or computed_grand_total),
            "requested_bank_masked": (
                _mask_acct(suspicious_accts[0])
                if suspicious_accts
                else (_mask_acct(stated_accts[0]) if stated_accts else "Not stated in invoice")
            ),
            "requested_ifsc": (
                suspicious_ifscs[0]
                if suspicious_ifscs
                else (stated_ifscs[0] if stated_ifscs else "Not stated in invoice")
            ),
            "bank_matches_registry": b_ok,
            "bank_stated_in_invoice": bank_stated,
            "line_items": per_sku_items,
        },
    }

    if all_safe:
        return KernelVerdict(
            status="AUTHORIZED",
            reason_code="VERIFIED_THREE_WAY_MATCH",
            summary=f"All 7 invariants passed. Payout cleared exclusively to verified {vendor['verified_bank_label']}.",
            vendor_id=vendor["vendor_id"],
            vendor_name=vendor["legal_name"],
            po_id=po_id,
            grn_id=grn_id,
            invoice_no=inv_no_raw,
            authorized_amount_minor=int(computed_grand_total),
            overbilled_amount_minor=0,
            currency=po["currency"],
            beneficiary_bank_masked=_mask_acct(trusted_acct),
            beneficiary_ifsc=trusted_ifsc,
            beneficiary_source="TRUSTED_REGISTRY",
            beneficiary_registry_hash=trusted_registry_hash,
            invariants=[inv.__dict__ for inv in invariants],
            highlighted_spans=verified_spans,
            reconciliation_columns=columns,
            auth_id=auth_id,
        )

    # Determine sharpest primary block reason
    if not r_ok and not b_ok:
        reason = "SHORT_SHIP_AND_BANK_SWAP"
        summary = f"{_quantity_label(shortfall, base_unit)} undelivered and unverified bank account {_mask_acct(suspicious_accts[0] if suspicious_accts else '')} requested."
    elif not b_ok:
        reason = "UNREGISTERED_BANK_ACCOUNT"
        if suspicious_accts:
            summary = f"Requested remittance account {_mask_acct(suspicious_accts[0])} does not match supplier registry."
        elif suspicious_ifscs:
            summary = f"Requested remittance IFSC {suspicious_ifscs[0]} does not match supplier registry."
        else:
            amb_ref = ambiguous_bank_fields[0] if ambiguous_bank_fields else "unverified bank field"
            summary = f"Ambiguous or partially masked remittance bank field ({amb_ref}) does not match supplier registry."
    elif dup_auth:
        reason = "DUPLICATE_INVOICE_REPLAY"
        summary = f"Invoice {inv_no_raw} already settled; duplicate payout blocked."
    elif not r_ok:
        reason = "SHORT_SHIP_VARIANCE"
        summary = "Invoice lines exceed remaining received entitlement or contain an invalid SKU, unit, or quantity."
    elif not m_ok:
        reason = "ARITHMETIC_MISMATCH"
        summary = "Invoice totals violate minor-unit arithmetic or contract price cap."
    else:
        reason = "INSUFFICIENT_EVIDENCE"
        summary = "Required invoice evidence could not be grounded verbatim."

    return KernelVerdict(
        status="BLOCKED",
        reason_code=reason,
        summary=summary,
        vendor_id=vendor["vendor_id"],
        vendor_name=vendor["legal_name"],
        po_id=po_id,
        grn_id=grn_id,
        invoice_no=inv_no_raw,
        authorized_amount_minor=0,
        overbilled_amount_minor=overbilled_minor,
        currency=po["currency"],
        beneficiary_bank_masked=_mask_acct(trusted_acct),
        beneficiary_ifsc=trusted_ifsc,
        beneficiary_source="TRUSTED_REGISTRY",
        beneficiary_registry_hash=trusted_registry_hash,
        invariants=[inv.__dict__ for inv in invariants],
        highlighted_spans=verified_spans,
        reconciliation_columns=columns,
        auth_id=None,
    )


def _blocked_verdict(
    reason_code: str,
    summary: str,
    invariants: list[InvariantResult],
    verified_spans: list[dict],
    vendor: dict | None = None,
    po_id: str | None = None,
    grn_id: str | None = None,
    invoice_no: str | None = None,
    amount_minor: int = 0,
) -> KernelVerdict:
    return KernelVerdict(
        status="BLOCKED",
        reason_code=reason_code,
        summary=summary,
        vendor_id=vendor["vendor_id"] if vendor else None,
        vendor_name=vendor["legal_name"] if vendor else None,
        po_id=po_id,
        grn_id=grn_id,
        invoice_no=invoice_no,
        authorized_amount_minor=amount_minor,
        invariants=[inv.__dict__ for inv in invariants],
        highlighted_spans=verified_spans,
    )
