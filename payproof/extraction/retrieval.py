"""Candidate SKU retrieval using PostgreSQL pg_trgm with Python trigram fallback."""

import re
from payproof.ledger.db import db_conn, has_pg_trgm


def _extract_item_query_text(tokenized_text: str) -> str:
    """Extract clean item-description signals from tokenized invoice text."""
    lines = []
    for line in tokenized_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if re.search(r"item|sku|valve|flange|gasket|bearing|hose|elbow|fitting|gauge|cylinder|bolt|qty|pallet|case|box", s, re.I):
            lines.append(s)
    return " ".join(lines)[:400] if lines else tokenized_text[:400]


def _trigrams(text: str) -> set[str]:
    norm = f"  {re.sub(r'[^a-z0-9]+', ' ', text.lower()).strip()}  "
    if len(norm) < 3:
        return {norm}
    return {norm[i : i + 3] for i in range(len(norm) - 2)}


def _py_similarity(a: str, b: str) -> float:
    ta = _trigrams(a)
    tb = _trigrams(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _is_production_tenant(cur, tenant_id: str | None) -> bool:
    clean = (tenant_id or "").strip()
    if not clean:
        return False
    if clean.lower().startswith("org-"):
        return True
    cur.execute("SELECT is_demo FROM sandbox_tenants WHERE tenant_id = %s", (clean,))
    row = cur.fetchone()
    return row is not None and row["is_demo"] is False


def fetch_all_catalog_skus(tenant_id: str | None = None) -> list[dict]:
    """Return catalog SKUs (names, IDs, aliases only), strictly isolated for production tenants."""
    clean = (tenant_id or "").strip() or None
    with db_conn() as conn:
        with conn.cursor() as cur:
            if _is_production_tenant(cur, clean):
                cur.execute(
                    """
                    SELECT sku_id, vendor_id, name, aliases, base_unit
                    FROM tenant_catalog_skus
                    WHERE tenant_id = %s
                    ORDER BY sku_id
                    """,
                    (clean,),
                )
            else:
                cur.execute(
                    """
                    SELECT sku_id, vendor_id, name, aliases, base_unit
                    FROM catalog_skus
                    ORDER BY sku_id
                    """
                )
            return list(cur.fetchall())


def retrieve_top_k_skus(tokenized_text: str, k: int = 5, tenant_id: str | None = None) -> tuple[list[dict], str]:
    """Return top-k SKU candidates using pg_trgm similarity() or Python trigram fallback, tenant-isolated."""
    query = _extract_item_query_text(tokenized_text)
    clean = (tenant_id or "").strip() or None
    if has_pg_trgm():
        try:
            with db_conn() as conn:
                with conn.cursor() as cur:
                    is_prod = _is_production_tenant(cur, clean)
                    cur.execute("SET LOCAL pg_trgm.similarity_threshold = 0.05")
                    if is_prod:
                        cur.execute(
                            """
                            SELECT
                                sku_id,
                                vendor_id,
                                name,
                                aliases,
                                base_unit,
                                GREATEST(
                                    word_similarity(%s, name),
                                    similarity(%s, search_text)
                                ) AS score
                            FROM tenant_catalog_skus
                            WHERE tenant_id = %s
                              AND search_text %% %s
                            ORDER BY score DESC, sku_id ASC
                            LIMIT %s
                            """,
                            (query, query, clean, query, k),
                        )
                        rows = list(cur.fetchall())
                        if len(rows) < k:
                            seen = [r["sku_id"] for r in rows]
                            cur.execute(
                                """
                                SELECT sku_id, vendor_id, name, aliases, base_unit, 0.0 AS score
                                FROM tenant_catalog_skus
                                WHERE tenant_id = %s
                                  AND NOT (sku_id = ANY(%s))
                                ORDER BY sku_id ASC
                                LIMIT %s
                                """,
                                (clean, seen, k - len(rows)),
                            )
                            rows.extend(cur.fetchall())
                        return rows[:k], "pg_trgm"
                    cur.execute(
                        """
                        SELECT
                            sku_id,
                            vendor_id,
                            name,
                            aliases,
                            base_unit,
                            GREATEST(
                                word_similarity(%s, name),
                                similarity(%s, search_text)
                            ) AS score
                        FROM catalog_skus
                        WHERE search_text %% %s
                        ORDER BY score DESC, sku_id ASC
                        LIMIT %s
                        """,
                        (query, query, query, k),
                    )
                    rows = list(cur.fetchall())
                    if len(rows) < k:
                        seen = [r["sku_id"] for r in rows]
                        cur.execute(
                            """
                            SELECT sku_id, vendor_id, name, aliases, base_unit, 0.0 AS score
                            FROM catalog_skus
                            WHERE NOT (sku_id = ANY(%s))
                            ORDER BY sku_id ASC
                            LIMIT %s
                            """,
                            (seen, k - len(rows)),
                        )
                        rows.extend(cur.fetchall())
                    if rows:
                        return rows[:k], "pg_trgm"
        except Exception:
            pass

    all_skus = fetch_all_catalog_skus(tenant_id=clean)
    scored = []
    for row in all_skus:
        haystack = f"{row['sku_id']} {row['name']} {' '.join(row.get('aliases') or [])}"
        score = max(_py_similarity(query, row["name"]), _py_similarity(query, haystack))
        # Deterministic keyword overlap boost on SKU code or multi-word tokens
        q_words = set(re.findall(r"[a-z0-9]{3,}", query.lower()))
        h_words = set(re.findall(r"[a-z0-9]{3,}", haystack.lower()))
        overlap = len(q_words & h_words)
        combined = score + (0.15 * overlap)
        scored.append({**row, "score": round(combined, 4)})
    scored.sort(key=lambda r: (-r["score"], r["sku_id"]))
    return scored[:k], "python_trigram_fallback"
