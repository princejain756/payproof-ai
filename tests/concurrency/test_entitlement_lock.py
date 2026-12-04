import asyncio
import os
import uuid
import pytest
from httpx import ASGITransport, AsyncClient

from main import app
from payproof.ledger.db import db_conn


@pytest.mark.asyncio
async def test_50_concurrent_duplicate_submissions_commit_only_once():
    os.environ["RUN_SYNC_IN_TEST"] = "true"
    tenant_id = f"conc-{uuid.uuid4().hex[:8]}"

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        async def submit_one():
            return await client.post(
                "/api/runs",
                headers={"X-Sandbox-Run-Id": tenant_id},
                json={"preset": "structured_fastpath", "mode": "operated", "allow_cache": True},
            )

        responses = await asyncio.gather(*(submit_one() for _ in range(50)))

    assert all(r.status_code == 200 for r in responses)
    statuses = [r.json()["status"] for r in responses]
    assert statuses.count("AUTHORIZED") == 1
    assert statuses.count("BLOCKED") == 49

    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM payment_authorizations WHERE tenant_id = %s", (tenant_id,))
            assert int(cur.fetchone()["cnt"]) == 1
