"""Dedicated schema and least-privilege role migration entrypoint."""

import argparse

from payproof.ledger.db import close_pool, init_db, validate_migrated_constraints
from payproof.ledger.seed import ensure_catalog_seeded


def main() -> None:
    parser = argparse.ArgumentParser(description="PayProof database migration entrypoint")
    parser.add_argument(
        "--validate-constraints",
        action="store_true",
        help="Strictly validate all NOT VALID constraints (fails on unremediated legacy rows)",
    )
    args = parser.parse_args()
    try:
        pg_trgm_ok = init_db()
        sku_count = ensure_catalog_seeded()
        remaining = validate_migrated_constraints(strict=True) if args.validate_constraints else []
        print(
            f"[payproof-migrate] ok pg_trgm={pg_trgm_ok} catalog_skus={sku_count} unvalidated={len(remaining)}",
            flush=True,
        )
    finally:
        close_pool()


if __name__ == "__main__":
    main()
