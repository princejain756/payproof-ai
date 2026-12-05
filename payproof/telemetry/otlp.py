"""Sanitized OpenTelemetry trace dual-writer (Postgres ops_trace_spans + Infriqa OTLP JSON)."""

import asyncio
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
    start_time_ns: int | None = None,
    end_time_ns: int | None = None,
    cur=None,
) -> dict:
    duration_ms = max(0.0, float(duration_ms))
    if end_time_ns is None:
        end_time_ns = time.time_ns()
    if start_time_ns is None:
        start_time_ns = end_time_ns - int(duration_ms * 1_000_000)
    span = {
        "span_id": str(uuid.uuid4()),
        "trace_id": trace_id,
        "job_id": job_id,
        "tenant_id": tenant_id,
        "stage_name": stage_name,
        "status": status,
        "duration_ms": round(duration_ms, 3),
        "start_time_ns": start_time_ns,
        "end_time_ns": end_time_ns,
        "attributes": sanitize_value(attributes or {}),
        "otlp_delivery_status": otlp_delivery_status,
    }
    params = {**span, "attributes": Jsonb(span["attributes"])}
    sql = """
        INSERT INTO ops_trace_spans (
            span_id, trace_id, job_id, tenant_id, stage_name, status,
            duration_ms, start_time_ns, end_time_ns, attributes, otlp_delivery_status
        ) VALUES (
            %(span_id)s, %(trace_id)s, %(job_id)s, %(tenant_id)s, %(stage_name)s, %(status)s,
            %(duration_ms)s, %(start_time_ns)s, %(end_time_ns)s, %(attributes)s, %(otlp_delivery_status)s
        )
    """
    if cur is None:
        with db_conn() as conn:
            with conn.cursor() as span_cur:
                span_cur.execute(sql, params)
    else:
        cur.execute(sql, params)
    return span


def mark_job_spans_retry_pending(job_id: str) -> str:
    """Mark unsent job spans as retry_pending in DB so background drain ships them off the claim path."""
    endpoint = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    if not endpoint or os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true":
        return "local_only"
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE ops_trace_spans
                SET otlp_delivery_status = 'retry_pending'
                WHERE job_id = %s
                  AND otlp_delivery_status IN ('recorded_local', 'pending')
                """,
                (job_id,),
            )
            conn.commit()
    return "retry_pending"


async def export_otlp_trace(
    trace_id: str,
    job_id: str,
    spans: list[dict],
    *,
    max_attempts: int = 1,
    timeout_s: float = 1.5,
    keep_retry_pending: bool = True,
) -> str:
    """Ship sanitized OTLP JSON spans to Infriqa Agent Ops and return exact delivery status."""
    endpoint = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    if not endpoint or os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true":
        return "local_only"
    if not spans:
        return "local_only"

    otlp_spans = []
    for sp in spans:
        otlp_spans.append({
            "traceId": trace_id.replace("-", "")[:32].ljust(32, "0"),
            "spanId": str(sp["span_id"]).replace("-", "")[:16].ljust(16, "0"),
            "name": f"payproof.{sp['stage_name']}",
            "kind": 1,
            "startTimeUnixNano": str(sp["start_time_ns"]),
            "endTimeUnixNano": str(sp["end_time_ns"]),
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
    raw_status = "err_Unknown"
    async with httpx.AsyncClient(timeout=timeout_s) as client:
        for attempt in range(max_attempts):
            try:
                r = await client.post(endpoint, json=payload)
                raw_status = f"http_{r.status_code}"
                if r.status_code not in (429, 500, 502, 503, 504):
                    break
            except httpx.HTTPError as exc:
                raw_status = f"err_{type(exc).__name__}"
            if attempt + 1 < max_attempts:
                await asyncio.sleep(0.25 * (attempt + 1))

    transient_fail = raw_status.startswith("err_") or raw_status in ("http_429", "http_500", "http_502", "http_503", "http_504")
    stored_status = "retry_pending" if (transient_fail and keep_retry_pending) else raw_status

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE ops_trace_spans SET otlp_delivery_status = %s WHERE span_id = ANY(%s::uuid[])",
                (stored_status, [str(span["span_id"]) for span in spans]),
            )
            conn.commit()
    return stored_status


async def drain_pending_otlp_traces(limit: int = 5, target_job_id: str | None = None) -> int:
    """Retry unsent or retry_pending trace batches outside the critical claim path."""
    endpoint = os.getenv("INFRIQA_OTLP_ENDPOINT", "https://infriqa.ai/api/agent-ops/traces/ingest/otel-json").strip()
    if not endpoint or os.getenv("DISABLE_REMOTE_OTLP", "").lower() == "true":
        return 0
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT j.job_id, j.trace_id, j.updated_at,
                       (j.updated_at > NOW() - INTERVAL '23 hours 50 minutes') AS keep_retrying
                FROM verification_jobs j
                JOIN ops_trace_spans s ON s.job_id = j.job_id
                WHERE j.status IN ('AUTHORIZED', 'BLOCKED', 'HELD_UPSTREAM_DEGRADED')
                  AND s.otlp_delivery_status IN ('retry_pending', 'recorded_local', 'pending')
                  AND j.updated_at > NOW() - INTERVAL '24 hours'
                  AND (
                      s.otlp_delivery_status = 'retry_pending'
                      OR j.updated_at < NOW() - INTERVAL '2 seconds'
                  )
                  AND (%s::uuid IS NULL OR j.job_id = %s::uuid)
                ORDER BY j.updated_at ASC
                LIMIT %s
                """,
                (target_job_id, target_job_id, limit),
            )
            jobs = list(cur.fetchall())

    drained = 0
    for row in jobs:
        job_id = str(row["job_id"])
        trace_id = row["trace_id"] or uuid.uuid4().hex
        keep_retrying = bool(row["keep_retrying"])
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT * FROM ops_trace_spans
                    WHERE job_id = %s
                      AND otlp_delivery_status IN ('retry_pending', 'recorded_local', 'pending')
                    ORDER BY start_time_ns ASC, created_at ASC
                    """,
                    (job_id,),
                )
                spans = list(cur.fetchall())
        if spans:
            await export_otlp_trace(
                trace_id, job_id, spans, max_attempts=2, timeout_s=2.0, keep_retry_pending=keep_retrying
            )
            drained += 1
    return drained
