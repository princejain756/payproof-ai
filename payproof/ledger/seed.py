"""Global 250-SKU industrial catalog and isolated per-tenant PO/GRN seeding."""

import json
from payproof.ledger.db import db_conn

_CORE_SKUS = [
    (
        "SKU-VALVE-204",
        "VND-SHARMA",
        "Industrial Brass Valve 2-inch",
        ["2-inch brass gate valve", "Brass Valve 2in", "IBV-204", "Heavy Duty Brass Valve"],
        "case",
        {"pallet": "24", "case": "1", "half_pallet": "12"},
        438750,
        1800,
        50,
    ),
    (
        "SKU-FLANGE-118",
        "VND-SHARMA",
        "Forged Steel Pipe Flange DN50",
        ["Steel Flange 50mm", "FSF-118", "PN16 Pipe Flange"],
        "case",
        {"pallet": "20", "case": "1"},
        312000,
        1800,
        50,
    ),
    (
        "SKU-GASKET-309",
        "VND-SHARMA",
        "PTFE Spiral Wound Gasket 2-inch",
        ["PTFE Gasket 2in", "Spiral Gasket 309"],
        "box",
        {"case": "12", "box": "1"},
        84500,
        1800,
        50,
    ),
    (
        "SKU-BEARING-412",
        "VND-APEX",
        "Deep Groove Ball Bearing 6208-2RS",
        ["Ball Bearing 6208", "6208-2RS Sealed"],
        "box",
        {"case": "10", "box": "1"},
        142000,
        1800,
        50,
    ),
    (
        "SKU-HOSE-505",
        "VND-APEX",
        "Hydraulic Braided Hose 3/4-inch",
        ["Hydraulic Hose 0.75in", "SAE 100R2 Hose"],
        "coil",
        {"pallet": "8", "coil": "1"},
        625000,
        1800,
        50,
    ),
]

_CATEGORIES = [
    ("Stainless Elbow", "SS-ELB", "case", {"pallet": "24", "case": "1"}),
    ("Hydraulic Fitting", "HYD-FIT", "box", {"case": "12", "box": "1"}),
    ("Pressure Gauge", "PRS-GAU", "case", {"pallet": "16", "case": "1"}),
    ("Pneumatic Cylinder", "PNE-CYL", "unit", {"case": "6", "unit": "1"}),
    ("Carbon Steel Bolt Pack", "CS-BLT", "box", {"case": "20", "box": "1"}),
    ("Check Valve Assembly", "CHK-VLV", "case", {"pallet": "24", "case": "1"}),
    ("Copper Compression Sleeve", "COP-SLV", "box", {"case": "24", "box": "1"}),
    ("Thermal Steam Trap", "STM-TRP", "unit", {"case": "4", "unit": "1"}),
    ("Industrial Solenoid Coil", "SOL-COIL", "box", {"case": "10", "box": "1"}),
    ("Cast Iron Butterfly Valve", "BF-VLV", "case", {"pallet": "12", "case": "1"}),
]


def ensure_catalog_seeded() -> int:
    """Seed 250 industrial SKUs once globally into catalog_skus."""
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM catalog_skus")
            existing = int(cur.fetchone()["cnt"])
            if existing >= 250:
                return existing

            rows = []
            for sku in _CORE_SKUS:
                search_text = f"{sku[0]} {sku[2]} {' '.join(sku[3])}"
                rows.append((
                    sku[0], sku[1], sku[2], sku[3], search_text, sku[4],
                    json.dumps(sku[5]), sku[6], sku[7], sku[8],
                ))

            idx = 1
            while len(rows) < 250:
                cat_name, prefix, base_unit, conv = _CATEGORIES[idx % len(_CATEGORIES)]
                size_mm = 15 + ((idx * 7) % 180)
                grade = ["PN16", "PN25", "ANSI-150", "SS304", "SS316"][idx % 5]
                sku_id = f"SKU-{prefix}-{1000 + idx}"
                name = f"{cat_name} {size_mm}mm {grade}"
                aliases = [f"{prefix}-{1000 + idx}", f"{cat_name} {size_mm} mm"]
                search_text = f"{sku_id} {name} {' '.join(aliases)}"
                price_minor = 45000 + ((idx * 17350) % 480000)
                vendor_id = "VND-SHARMA" if idx % 3 != 0 else "VND-APEX"
                rows.append((
                    sku_id, vendor_id, name, aliases, search_text, base_unit,
                    json.dumps(conv), price_minor, 1800, 50,
                ))
                idx += 1

            cur.executemany(
                """
                INSERT INTO catalog_skus (
                    sku_id, vendor_id, name, aliases, search_text, base_unit,
                    pack_conversions, contract_unit_price_minor, tax_bps, tolerance_bps
                ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                ON CONFLICT (sku_id) DO NOTHING
                """,
                rows,
            )
            conn.commit()
            cur.execute("SELECT COUNT(*) AS cnt FROM catalog_skus")
            return int(cur.fetchone()["cnt"])


def provision_production_tenant(tenant_id: str) -> None:
    """Explicit admin/CLI provisioning for permanent authenticated org-* tenants."""
    clean = (tenant_id or "").strip()
    if not clean.startswith("org-") or len(clean) > 64 or not all(c.isalnum() or c in "-_" for c in clean):
        raise ValueError("Production tenant_id must use the org-* prefix")
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO sandbox_tenants (tenant_id, is_demo, expires_at)
                VALUES (%s, FALSE, NULL)
                ON CONFLICT (tenant_id) DO NOTHING
                """,
                (clean,),
            )
            conn.commit()
    ensure_tenant_seeded(clean)


def ensure_tenant_seeded(tenant_id: str) -> None:
    """Ensure isolated sandbox tenant has vendors, POs, and Goods Received rows."""
    ensure_catalog_seeded()
    with db_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sandbox_tenants (tenant_id) VALUES (%s) ON CONFLICT (tenant_id) DO NOTHING",
                (tenant_id,),
            )
            cur.execute(
                """
                INSERT INTO vendors (tenant_id, vendor_id, legal_name, verified_bank_account, verified_ifsc, verified_bank_label, gstin, active)
                VALUES
                    (%s, 'VND-SHARMA', 'Sharma Industrial Supplies Pvt. Ltd.', '409281734201', 'HDFC0001428', 'HDFC Bank ·•4201', '27AABCS1429B1Z5', TRUE),
                    (%s, 'VND-APEX', 'Apex Precision Bearings LLP', '771900248810', 'SBIN0004412', 'SBI ·•8810', '29AABCA8810K1Z2', TRUE)
                ON CONFLICT (tenant_id, vendor_id) DO NOTHING
                """,
                (tenant_id, tenant_id),
            )
            cur.execute(
                """
                INSERT INTO purchase_orders (tenant_id, po_id, vendor_id, currency, status)
                VALUES
                    (%s, 'PO-7782', 'VND-SHARMA', 'INR', 'OPEN'),
                    (%s, 'PO-7781', 'VND-SHARMA', 'INR', 'OPEN'),
                    (%s, 'PO-7790', 'VND-SHARMA', 'INR', 'OPEN'),
                    (%s, 'PO-7791', 'VND-SHARMA', 'INR', 'OPEN'),
                    (%s, 'PO-7792', 'VND-APEX', 'INR', 'OPEN')
                ON CONFLICT (tenant_id, po_id) DO NOTHING
                """,
                (tenant_id,) * 5,
            )
            # PO-7782: Clean 48 cases (2 pallets) ordered & 48 cases received -> ₹2,48,508.00 total
            # PO-7781: 48 cases (2 pallets) ordered, ONLY 44 cases received on GRN-4092 -> Short-ship + bank-swap demo
            # PO-7790: Clean 48 cases (2 pallets) ordered & 48 cases received for structured fast-path / concurrency tests
            cur.execute(
                """
                INSERT INTO po_lines (tenant_id, po_id, line_no, sku_id, ordered_base_units, unit_price_minor, tax_bps, tolerance_bps)
                VALUES
                    (%s, 'PO-7782', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                    (%s, 'PO-7781', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                    (%s, 'PO-7790', 1, 'SKU-VALVE-204', 48, 438750, 1800, 50),
                    (%s, 'PO-7791', 1, 'SKU-FLANGE-118', 40, 312000, 1800, 50),
                    (%s, 'PO-7792', 1, 'SKU-BEARING-412', 30, 142000, 1800, 50)
                ON CONFLICT (tenant_id, po_id, line_no) DO NOTHING
                """,
                (tenant_id,) * 5,
            )
            cur.execute(
                """
                INSERT INTO goods_receipts (tenant_id, grn_id, po_id, dock_officer)
                VALUES
                    (%s, 'GRN-4095', 'PO-7782', 'R. Deshmukh (Receiving Bay 2)'),
                    (%s, 'GRN-4092', 'PO-7781', 'R. Deshmukh (Receiving Bay 2)'),
                    (%s, 'GRN-4099', 'PO-7790', 'K. Nair (Receiving Bay 1)'),
                    (%s, 'GRN-4100', 'PO-7791', 'A. Verma'),
                    (%s, 'GRN-4101', 'PO-7792', 'M. Iyer')
                ON CONFLICT (tenant_id, grn_id) DO NOTHING
                """,
                (tenant_id,) * 5,
            )
            cur.execute(
                """
                INSERT INTO grn_lines (tenant_id, grn_id, po_id, line_no, sku_id, received_base_units)
                VALUES
                    (%s, 'GRN-4095', 'PO-7782', 1, 'SKU-VALVE-204', 48),
                    (%s, 'GRN-4092', 'PO-7781', 1, 'SKU-VALVE-204', 44),
                    (%s, 'GRN-4099', 'PO-7790', 1, 'SKU-VALVE-204', 48),
                    (%s, 'GRN-4100', 'PO-7791', 1, 'SKU-FLANGE-118', 40),
                    (%s, 'GRN-4101', 'PO-7792', 1, 'SKU-BEARING-412', 30)
                ON CONFLICT (tenant_id, grn_id, line_no) DO NOTHING
                """,
                (tenant_id,) * 5,
            )
            conn.commit()
