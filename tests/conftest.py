import os
import pytest

from payproof.ledger.db import close_pool, init_db
from payproof.ledger.seed import ensure_catalog_seeded

os.environ.setdefault("DISABLE_REMOTE_OTLP", "true")
os.environ.setdefault("HEALTH_READY_CACHE_TTL_SECONDS", "0")


@pytest.fixture(scope="session", autouse=True)
def setup_database():
    init_db()
    ensure_catalog_seeded()
    yield
    close_pool()
