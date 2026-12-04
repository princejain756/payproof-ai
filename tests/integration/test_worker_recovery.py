import os
import uuid
import pytest
from httpx import ASGITransport, AsyncClient

from main import app
from payproof.fixtures_data import STRUCTURED_EDI_JSON
from payproof.ledger.db import db_conn
from payproof.ledger.seed import ensure_tenant_seeded
from payproof.worker import claim_next_job, execute_claimed_job


@pytest.mark.asyncio
async def test_worker_crash_recovery_and_stale_fencing_rejection():
    os.environ["RUN_SYNC_IN_TEST"] = "true"
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/api/runs/crash-recovery-test",
            headers={"X-Sandbox-Run-Id": f"integ-{uuid.uuid4().hex[:8]}"},
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["recovered_fencing_token"] == 2
    assert data["stale_writer_rows_updated"] == 0
    assert data["committed_authorizations"] == 1


@pytest.mark.asyncio
async def test_upstream_timeout_fails_safe_to_held_degraded():
    os.environ["RUN_SYNC_IN_TEST"] = "true"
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

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM payment_authorizations WHERE tenant_id = %s", (tenant_id,))
            assert int(cur.fetchone()["cnt"]) == 0
