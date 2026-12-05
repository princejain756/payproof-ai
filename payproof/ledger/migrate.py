"""Dedicated schema and least-privilege role migration entrypoint."""

from payproof.ledger.db import close_pool, init_db
from payproof.ledger.seed import ensure_catalog_seeded


def main() -> None:
    try:
        pg_trgm_ok = init_db()
        sku_count = ensure_catalog_seeded()
        print(f"[payproof-migrate] ok pg_trgm={pg_trgm_ok} catalog_skus={sku_count}", flush=True)
    finally:
        close_pool()


if __name__ == "__main__":
    main()
