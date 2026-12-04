"""Database pool, schema initialization, and pg_trgm discovery."""

import os
from contextlib import contextmanager
import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from payproof.ledger.schema import SCHEMA_SQL

_pool: ConnectionPool | None = None
_pg_trgm_available: bool | None = None


def get_dsn() -> str:
    return os.getenv("DATABASE_URL", "postgresql://payproof:payproof_local@localhost:5432/payproof")


def get_pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            conninfo=get_dsn(),
            min_size=1,
            max_size=20,
            kwargs={"row_factory": dict_row, "autocommit": False},
        )
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def db_conn():
    with get_pool().connection() as conn:
        yield conn


def has_pg_trgm() -> bool:
    global _pg_trgm_available
    if _pg_trgm_available is not None:
        return _pg_trgm_available
    try:
        with db_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok")
                row = cur.fetchone()
                _pg_trgm_available = bool(row and row["ok"])
    except Exception:
        _pg_trgm_available = False
    return _pg_trgm_available


def init_db() -> bool:
    """Bootstrap schema, optional pg_trgm extension, and trigram GIN index."""
    global _pg_trgm_available
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(SCHEMA_SQL)
            conn.commit()
            try:
                cur.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_catalog_skus_name_trgm ON catalog_skus USING gin (name gin_trgm_ops)")
                conn.commit()
                _pg_trgm_available = True
            except Exception:
                conn.rollback()
                cur.execute("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') AS ok")
                row = cur.fetchone()
                _pg_trgm_available = bool(row and row["ok"])
    return bool(_pg_trgm_available)
