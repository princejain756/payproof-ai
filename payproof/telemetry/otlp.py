"""Sanitized OpenTelemetry trace dual-writer (Postgres ops_trace_spans + Infriqa OTLP JSON)."""

import asyncio
import logging
import os
import re
import time
import uuid
import httpx
from psycopg.types.json import Jsonb

from payproof.extraction.scrubber import redact_sensitive_text
from payproof.ledger.db import db_conn

logger = logging.getLogger(__name__)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:raw_text|tokenized_text|account|bank|ifsc|iban|gstin|email|phone|secret|password|authorization)",
    re.I,
)


def infriqa_otel_identity() -> dict[str, str]:
    """Return attested Infriqa application and agent telemetry identity from environment."""
    identity = {
        "application_id": os.getenv("INFRIQA_APPLICATION_ID", "payproof-ai").strip() or "payproof-ai",
        "service.name": os.getenv("INFRIQA_SERVICE_NAME", "payproof-firewall").strip() or "payproof-firewall",
        "ai.agent.workflow": (
            os.getenv("INFRIQA_WORKFLOW_NAME", "payproof-three-way-firewall").strip()
            or "payproof-three-way-firewall"
        ),
        "deployment.environment": os.getenv("INFRIQA_ENVIRONMENT", "prod").strip() or "prod",
        "environment": os.getenv("INFRIQA_ENVIRONMENT", "prod").strip() or "prod",
        "attribution_method": "tagged",
    }
    agent_id = os.getenv("INFRIQA_AGENT_ID", "").strip()
    if agent_id:
        identity["agent_id"] = agent_id
    return identity


def infriqa_otlp_headers() -> dict[str, str]:
    """Return optional Bearer auth headers when INFRIQA_OTLP_API_KEY is configured."""
    token = os.getenv("INFRIQA_OTLP_API_KEY", "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}


def _to_otlp_attrs(mapping: dict[str, object]) -> list[dict]:
    attrs = []
    for k, v in mapping.items():
        if isinstance(v, bool):
            attrs.append({"key": str(k), "value": {"boolValue": v}})
        elif isinstance(v, int):
            attrs.append({"key": str(k), "value": {"intValue": str(v)}})
        else:
            attrs.append({"key": str(k), "value": {"stringValue": str(v)}})
    return attrs


def _genai_span_attrs(raw_attrs: dict) -> dict[str, object]:
    """Add GenAI semantic convention attributes on inference spans for Infriqa token/cost attribution."""
    out: dict[str, object] = {}
    base_url = os.getenv("OPENAI_BASE_URL", "").lower()
    if "prompt_tokens" in raw_attrs or "completion_tokens" in raw_attrs or "models_tried" in raw_attrs:
        out["gen_ai.system"] = "mistral" if "mistral" in base_url else "openai"
        models = raw_attrs.get("models_tried")
        model_name = (
            str(models[0])
            if isinstance(models, list) and models and str(models[0]).strip()
            else os.getenv("OPENAI_MODEL", "ministral-14b-latest").strip()
        )
        if model_name:
            out["gen_ai.request.model"] = model_name
        if raw_attrs.get("prompt_tokens") is not None:
            out["gen_ai.usage.input_tokens"] = int(raw_attrs["prompt_tokens"])
        if raw_attrs.get("completion_tokens") is not None:
            out["gen_ai.usage.output_tokens"] = int(raw_attrs["completion_tokens"])
    return out


def sanitize_value(val, *, key_name: str | None = None):
    if key_name and _SENSITIVE_KEY_RE.search(key_name):
        return "[REDACTED]"
    if isinstance(val, str):
        return redact_sensitive_text(val)
    if isinstance(val, dict):
        return {k: sanitize_value(v, key_name=str(k)) for k, v in val.items()}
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
    fencing_token: int | None = None,
    cur=None,
) -> dict | None:
    duration_ms = max(0.0, float(duration_ms))
    if end_time_ns is None:
        end_time_ns = time.time_ns()
    if start_time_ns is None:
        start_time_ns = end_time_ns - int(duration_ms * 1_000_000)
    attrs = dict(attributes or {})
    if fencing_token is not None:
        attrs.setdefault("fencing_token", int(fencing_token))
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
        "attributes": sanitize_value(attrs),
        "otlp_delivery_status": otlp_delivery_status,
    }
    params = {**span, "attributes": Jsonb(span["attributes"])}
    insert_sql = """
        INSERT INTO ops_trace_spans (
            span_id, trace_id, job_id, tenant_id, stage_name, status,
            duration_ms, start_time_ns, end_time_ns, attributes, otlp_delivery_status
        ) VALUES (
            %(span_id)s, %(trace_id)s, %(job_id)s, %(tenant_id)s, %(stage_name)s, %(status)s,
            %(duration_ms)s, %(start_time_ns)s, %(end_time_ns)s, %(attributes)s, %(otlp_delivery_status)s
        )
    """
    lock_sql = """
        SELECT fencing_token, status, lease_until,
               (lease_until IS NOT NULL AND lease_until > clock_timestamp()) AS lease_active
        FROM verification_jobs
        WHERE job_id = %(job_id)s
        FOR UPDATE
    """

    def _write_locked(target_cur) -> bool:
        if fencing_token is not None:
            target_cur.execute(lock_sql, {"job_id": job_id})
            row = target_cur.fetchone()
            if (
                not row
                or int(row["fencing_token"]) != int(fencing_token)
                or row["status"] != "PROCESSING"
                or not row["lease_active"]
            ):
                return False
            target_cur.execute("SELECT (%s > clock_timestamp()) AS still_valid", (row["lease_until"],))
            check = target_cur.fetchone()
            if not check or not check["still_valid"]:
                return False
        target_cur.execute(insert_sql, params)
        return True

    if cur is None:
        with db_conn() as conn:
            with conn.cursor() as span_cur:
                if not _write_locked(span_cur):
                    conn.rollback()
                    return None
                conn.commit()
    else:
        if not _write_locked(cur):
            return None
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

    root_span_id = None
    for sp in spans:
        if sp.get("stage_name") == "request_validation_and_enqueue":
            root_span_id = str(sp["span_id"]).replace("-", "")[:16].ljust(16, "0")
            break
    if root_span_id is None:
        try:
            with db_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT span_id FROM ops_trace_spans
                        WHERE job_id = %s AND stage_name = 'request_validation_and_enqueue'
                        ORDER BY created_at ASC LIMIT 1
                        """,
                        (job_id,),
                    )
                    r_row = cur.fetchone()
                    if r_row and r_row.get("span_id"):
                        root_span_id = str(r_row["span_id"]).replace("-", "")[:16].ljust(16, "0")
        except Exception as exc:
            logger.warning("OTLP parent span lookup failed for job %s: %s", job_id, exc)

    identity = infriqa_otel_identity()
    otlp_spans = []
    for sp in spans:
        span_hex = str(sp["span_id"]).replace("-", "")[:16].ljust(16, "0")
        raw_attrs = sp.get("attributes") or {}
        sanitized_attrs = {
            str(k): sanitize_value(v, key_name=str(k))
            for k, v in raw_attrs.items()
        }
        merged_attrs: dict[str, object] = {
            **identity,
            "gateway.route": "/api/runs",
            **_genai_span_attrs(raw_attrs),
        }
        for k, v in sanitized_attrs.items():
            merged_attrs[k] = v if isinstance(v, (int, bool)) and k in ("prompt_tokens", "completion_tokens") else str(v)

        span_obj = {
            "traceId": trace_id.replace("-", "")[:32].ljust(32, "0"),
            "spanId": span_hex,
            "name": f"payproof.{sp['stage_name']}",
            "kind": 1,
            "startTimeUnixNano": str(sp["start_time_ns"]),
            "endTimeUnixNano": str(sp["end_time_ns"]),
            "attributes": _to_otlp_attrs(merged_attrs),
            "status": {"code": 1 if sp["status"] in ("ok", "passed") else 2},
        }
        if root_span_id and span_hex != root_span_id:
            span_obj["parentSpanId"] = root_span_id
        otlp_spans.append(span_obj)

    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": _to_otlp_attrs({**identity, "payproof.job_id": job_id})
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
    headers = infriqa_otlp_headers()
    async with httpx.AsyncClient(timeout=timeout_s) as client:
        for attempt in range(max_attempts):
            try:
                r = await client.post(endpoint, json=payload, headers=headers) if headers else await client.post(endpoint, json=payload)
                raw_status = f"http_{r.status_code}"
                if r.status_code in (200, 201, 202):
                    try:
                        body = r.json()
                        partial = body.get("partialSuccess") if isinstance(body, dict) else None
                        if isinstance(partial, dict) and int(partial.get("rejectedSpans") or 0) > 0:
                            raw_status = "err_partial_rejected"
                    except ValueError:
                        pass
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
                """
                UPDATE ops_trace_spans
                SET otlp_delivery_status = %s
                WHERE span_id = ANY(%s::uuid[])
                  AND otlp_delivery_status NOT IN ('http_200', 'http_201', 'http_202')
                """,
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
                cur.execute("SELECT pg_try_advisory_lock(hashtext('otlp:' || %s)) AS ok", (job_id,))
                lock_row = cur.fetchone()
                if not (lock_row and lock_row["ok"]):
                    continue
                try:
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
                finally:
                    cur.execute("SELECT pg_advisory_unlock(hashtext('otlp:' || %s))", (job_id,))
    return drained
