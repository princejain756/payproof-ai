"""Sanitized OpenTelemetry trace dual-writer (Postgres ops_trace_spans + Infriqa OTLP JSON)."""

import os
import re
import time
import uuid
import httpx
from psycopg.types.json import Jsonb

from payproof.ledger.db import db_conn

_SENSITIVE_DIGIT_RE = re.compile(r"\b\d{9,18}\b")
_SENSITIVE_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_SENSITIVE_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def sanitize_value(val):
    if isinstance(val, str):
        s = _SENSITIVE_DIGIT_RE.sub("[REDACTED_ACCT]", val)
        s = _SENSITIVE_IFSC_RE.sub("[REDACTED_IFSC]", s)
        s = _SENSITIVE_EMAIL_RE.sub("[REDACTED_EMAIL]", s)
        return s
    if isinstance(val, dict):
        return {k: sanitize_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [sanitize_value(v) for v in val]
    return val


def record_local_span(
    *,
    trace_id: str,
    job_id: str,
    tenant_id: str,
    stage_name: str,
    status: str,
    duration_ms: float,
    attributes: dict | None = None,
    otlp_delivery_status: str = "recorded_local",
) -> dict:
    span_id = str(uuid.uuid4())
    clean_attrs = sanitize_value(attributes or {})
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO ops_trace_spans (
                    span_id, trace_id, job_id, tenant_id, stage_name,
                    status, duration_ms, attributes, otlp_delivery_status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    span_id,
                    trace_id,
                    job_id,
                    tenant_id,
                    stage_name,
                    status,
                    round(float(duration_ms), 3),
                    Jsonb(clean_attrs),
                    otlp_delivery_status,
                ),
            )
            conn.commit()
    return {
        "span_id": span_id,
        "trace_id": trace_id,
        "stage_name": stage_name,
        "status": status,
        "duration_ms": round(float(duration_ms), 3),
        "attributes": clean_attrs,
        "otlp_delivery_status": otlp_delivery_status,
    }


async def export_otlp_trace(trace_id: str, job_id: str, spans: list[dict]) -> str:
    """Ship sanitized OTLP JSON spans to Infriqa Agent Ops and return exact HTTP status."""
    endpoint = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    if not endpoint or os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true":
        return "local_only"

    now_ns = time.time_ns()
    otlp_spans = []
    for idx, sp in enumerate(spans):
        dur_ns = int(max(1.0, float(sp["duration_ms"])) * 1_000_000)
        start_ns = now_ns + (idx * 1_000_000)
        otlp_spans.append({
            "traceId": trace_id.replace("-", "")[:32].ljust(32, "0"),
            "spanId": sp["span_id"].replace("-", "")[:16].ljust(16, "0"),
            "name": f"payproof.{sp['stage_name']}",
            "kind": 1,
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(start_ns + dur_ns),
            "attributes": [
                {"key": str(k), "value": {"stringValue": str(v)}}
                for k, v in (sp.get("attributes") or {}).items()
            ],
            "status": {"code": 1 if sp["status"] in ("ok", "passed") else 2},
        })

    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "payproof-firewall"}},
                        {"key": "payproof.job_id", "value": {"stringValue": job_id}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "payproof.telemetry", "version": "1.0.0"},
                        "spans": otlp_spans,
                    }
                ],
            }
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.post(endpoint, json=payload)
            status_str = f"http_{r.status_code}"
    except Exception as exc:
        status_str = f"err_{type(exc).__name__}"

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE ops_trace_spans SET otlp_delivery_status = %s WHERE job_id = %s",
                (status_str, job_id),
            )
            conn.commit()
    return status_str
