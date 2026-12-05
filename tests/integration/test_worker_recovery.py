import asyncio
import json
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from main import _enqueue_job, app
from payproof import worker
from payproof.extraction.extractor import try_parse_structured_edi
from payproof.extraction.scrubber import scrub_pii
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.verification.kernel import evaluate_and_commit


def enqueue(raw_text=STRUCTURED_EDI_JSON):
    tenant_id = f"integ-{uuid.uuid4().hex[:8]}"
    job_id = _enqueue_job(
        tenant_id=tenant_id, raw_text=raw_text, preset="structured_fastpath",
        mode="operated", simulate_upstream_timeout=False,
    )
    return job_id, tenant_id


def expire_lease(job_id):
    with db_conn() as conn:
        conn.execute(
            "UPDATE verification_jobs SET lease_until = NOW() - INTERVAL '1 second' WHERE job_id = %s",
            (job_id,),
        )


@pytest.mark.asyncio
async def test_worker_crash_recovery_and_stale_fencing_rejection(monkeypatch):
    monkeypatch.setenv("WORKER_MODE", "inline")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/runs/crash-recovery-test",
            headers={"X-Sandbox-Run-Id": f"integ-{uuid.uuid4().hex[:8]}"},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(json.dumps(data), str)
    assert data["passed"] is True
    assert data["recovered_fencing_token"] == 2
    assert data["stale_rejected"] is True
    assert data["stale_writer_rows_updated"] == 0
    assert data["committed_authorizations"] == 1
    assert data["paid_base_units"] == 48


@pytest.mark.asyncio
async def test_stale_kernel_cannot_mutate_a_recovered_receipt():
    job_id, tenant_id = enqueue()
    first = worker.claim_next_job("worker-1", target_job_id=job_id)
    assert first["fencing_token"] == 1
    expire_lease(job_id)
    second = worker.claim_next_job("worker-2", target_job_id=job_id)
    assert second["fencing_token"] == 2
    settled = await worker.execute_claimed_job(second)
    assert settled["status"] == "AUTHORIZED"

    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    stale = evaluate_and_commit(
        job_id=job_id, tenant_id=tenant_id, fencing_token=first["fencing_token"],
        scrub=scrub, extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
        job_update_fields={"policy_version": "stale-worker"},
    )
    assert stale.stale_rejected is True
    assert stale.reason_code == "STALE_FENCING_TOKEN"
    with db_conn() as conn:
        row = conn.execute(
            "SELECT status, verdict_json, policy_version FROM verification_jobs WHERE job_id = %s", (job_id,)
        ).fetchone()
        assert row["status"] == "AUTHORIZED"
        assert row["verdict_json"] == settled["verdict"]
        assert row["policy_version"] == worker.POLICY_VERSION
        assert conn.execute(
            "SELECT COUNT(*) AS count FROM payment_authorizations WHERE job_id = %s", (job_id,)
        ).fetchone()["count"] == 1
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tenant_id,)
        ).fetchone()["paid_base_units"] == 48


@pytest.mark.asyncio
async def test_malformed_edi_fails_closed_with_zero_provider_attempts():
    edi = json.loads(STRUCTURED_EDI_JSON)
    edi["lines"] = [None]
    job_id, _ = enqueue(json.dumps(edi))
    result = await worker.execute_claimed_job(worker.claim_next_job("edi-worker", target_job_id=job_id))

    assert result["status"] == "BLOCKED"
    assert worker.claim_next_job("edi-worker", target_job_id=job_id) is None
    with db_conn() as conn:
        job = conn.execute(
            "SELECT attempt_count, provider_attempts, status FROM verification_jobs WHERE job_id = %s", (job_id,)
        ).fetchone()
    assert job == {"attempt_count": 1, "provider_attempts": 0, "status": "BLOCKED"}


@pytest.mark.asyncio
async def test_unexpected_worker_error_is_terminal_on_third_attempt(monkeypatch):
    job_id, _ = enqueue("Poison invoice")

    async def raise_worker_error(**kwargs):
        raise TypeError("Poison payload")

    monkeypatch.setattr(worker, "extract_invoice", raise_worker_error)
    for attempt in (1, 2):
        job = worker.claim_next_job("poison-worker", target_job_id=job_id)
        assert job["attempt_count"] == job["fencing_token"] == attempt
        with pytest.raises(TypeError):
            await worker.execute_claimed_job(job)

    job = worker.claim_next_job("poison-worker", target_job_id=job_id)
    result = await worker.execute_claimed_job(job)
    assert result["status"] == "BLOCKED"
    assert result["verdict"]["reason_code"] == "MALFORMED_OR_WORKER_ERROR"
    assert worker.claim_next_job("poison-worker", target_job_id=job_id) is None
    with db_conn() as conn:
        assert conn.execute(
            "SELECT attempt_count, status FROM verification_jobs WHERE job_id = %s", (job_id,)
        ).fetchone() == {"attempt_count": 3, "status": "BLOCKED"}


def test_expired_third_claim_is_retired_after_a_hard_crash():
    job_id, _ = enqueue()
    for attempt in (1, 2, 3):
        job = worker.claim_next_job("abandoned-worker", target_job_id=job_id)
        assert job["attempt_count"] == attempt
        expire_lease(job_id)
    assert worker.claim_next_job("reaper-worker", target_job_id=job_id) is None
    with db_conn() as conn:
        row = conn.execute(
            "SELECT status, attempt_count, verdict_json FROM verification_jobs WHERE job_id = %s", (job_id,)
        ).fetchone()
    assert row["status"] == "BLOCKED"
    assert row["attempt_count"] == 3
    assert row["verdict_json"]["reason_code"] == "MALFORMED_OR_WORKER_ERROR"


@pytest.mark.asyncio
async def test_heartbeat_renews_active_lease_and_cannot_renew_reclaimed_job(monkeypatch):
    job_id, _ = enqueue()
    first = worker.claim_next_job("heartbeat-worker", lease_seconds=2, target_job_id=job_id)
    monkeypatch.setattr(worker, "HEARTBEAT_SECONDS", 0.02)
    heartbeat = asyncio.create_task(worker._heartbeat(first))
    try:
        async with asyncio.timeout(1):
            while True:
                with db_conn() as conn:
                    lease = conn.execute(
                        "SELECT lease_until FROM verification_jobs WHERE job_id = %s", (job_id,)
                    ).fetchone()["lease_until"]
                if lease > first["lease_until"]:
                    break
                await asyncio.sleep(0.01)
        assert worker.claim_next_job("contender", target_job_id=job_id) is None
        expire_lease(job_id)
        second = worker.claim_next_job("contender", target_job_id=job_id)
        assert second["fencing_token"] == 2
        await asyncio.wait_for(heartbeat, 1)
        assert worker._renew_lease(first) is False
    finally:
        if not heartbeat.done():
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)


@pytest.mark.asyncio
async def test_upstream_timeout_fails_safe_to_held_degraded(monkeypatch):
    monkeypatch.setenv("RUN_SYNC_IN_TEST", "true")
    tenant_id = f"deg-{uuid.uuid4().hex[:8]}"
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/runs",
            headers={"X-Sandbox-Run-Id": tenant_id},
            json={"preset": "degraded_timeout", "mode": "operated"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "HELD_UPSTREAM_DEGRADED"
    assert body["authorization"] is None
    assert body["provider_attempts"] == 0
    assert body["attempt_count"] == 1

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM payment_authorizations WHERE tenant_id = %s", (tenant_id,))
            assert int(cur.fetchone()["cnt"]) == 0


@pytest.mark.asyncio
async def test_natural_lease_expiry_without_sql_backdating():
    job_id, tenant_id = enqueue()
    first = worker.claim_next_job("natural-worker-1", lease_seconds=1, target_job_id=job_id)
    assert first is not None and first["fencing_token"] == 1
    assert worker.claim_next_job("contender-early", target_job_id=job_id) is None

    await asyncio.sleep(1.35)
    second = worker.claim_next_job("natural-worker-2", lease_seconds=30, target_job_id=job_id)
    assert second is not None
    assert int(second["fencing_token"]) == 2
    assert int(second["attempt_count"]) == 2

    settled = await worker.execute_claimed_job(second)
    assert settled["status"] == "AUTHORIZED"
    scrub = scrub_pii(STRUCTURED_EDI_JSON)
    stale = evaluate_and_commit(
        job_id=job_id, tenant_id=tenant_id, fencing_token=1,
        scrub=scrub, extraction=try_parse_structured_edi(STRUCTURED_EDI_JSON, scrub),
        job_update_fields={"policy_version": "stale-natural"},
    )
    assert stale.stale_rejected is True
    with db_conn() as conn:
        assert conn.execute(
            "SELECT paid_base_units FROM po_lines WHERE tenant_id = %s AND po_id = 'PO-7790'", (tenant_id,)
        ).fetchone()["paid_base_units"] == 48
