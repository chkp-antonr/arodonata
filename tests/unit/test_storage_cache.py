"""Unit tests for IPv6 object persistence and in-place schema migration (`arodonata.adapters.storage`)."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import Column, DateTime, Integer, MetaData, String, Table, inspect, text
from sqlalchemy.dialects.sqlite import JSON as SQLITE_JSON

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.models.objects import CPObject


@pytest.mark.spec("SCN-CACHE-026-1")
@pytest.mark.asyncio
async def test_cpobject_ipv6_round_trip_and_inplace_migration(tmp_path: Path) -> None:
    """SCN-CACHE-026-1: CPObject hydrates/round-trips IPv6 fields and migrates pre-existing tables in place."""
    db_file = tmp_path / "ipv6_migration.sqlite"
    url = f"sqlite+aiosqlite:///{db_file}"

    # Create a legacy arodonata_objects and arodonata_assets schema without the new IPv6 columns/indexes
    legacy_meta = MetaData()
    Table(
        "arodonata_objects",
        legacy_meta,
        Column("id", String, primary_key=True),
        Column("object_id", String, nullable=False, index=True),
        Column("uid", String, nullable=False, index=True),
        Column("name", String, nullable=False, index=True),
        Column("type", String, nullable=False, index=True),
        Column("mgmt_name", String, nullable=False, index=True),
        Column("domain_name", String, nullable=False, index=True),
        Column("original_domain", String, nullable=True, index=True),
        Column("ipv4_address", String, nullable=True, index=True),
        Column("ipv6_address", String, nullable=True),
        Column("subnet4", String, nullable=True, index=True),
        Column("mask_length4", Integer, nullable=True),
        Column("subnet_mask", String, nullable=True),
        Column("ipv4_address_first", String, nullable=True),
        Column("ipv4_address_last", String, nullable=True),
        Column("fqdn", String, nullable=True, index=True),
        Column("is_sub_domain", Integer, nullable=True),
        Column("members", SQLITE_JSON, nullable=False),
        Column("comments", String, nullable=False),
        Column("color", String, nullable=True),
        Column("tags", SQLITE_JSON, nullable=False),
        Column("nat_settings", SQLITE_JSON, nullable=False),
        Column("raw_data", SQLITE_JSON, nullable=False),
        Column("updated_at", DateTime(timezone=False), nullable=False),
    )
    Table(
        "arodonata_assets",
        legacy_meta,
        Column("id", String, primary_key=True),
        Column("asset_id", String, nullable=False, index=True),
        Column("uid", String, nullable=False, index=True),
        Column("name", String, nullable=False, index=True),
        Column("type", String, nullable=False, index=True),
        Column("mgmt_name", String, nullable=False, index=True),
        Column("domain_name", String, nullable=False, index=True),
        Column("ipv4_address", String, nullable=True, index=True),
        Column("ipv6_address", String, nullable=True),
        Column("member_uids", SQLITE_JSON, nullable=False),
        Column("member_asset_ids", SQLITE_JSON, nullable=False),
        Column("virtual_system_uids", SQLITE_JSON, nullable=False),
        Column("virtual_system_asset_ids", SQLITE_JSON, nullable=False),
        Column("interfaces", SQLITE_JSON, nullable=False),
        Column("network_security_blades", SQLITE_JSON, nullable=False),
        Column("comments", String, nullable=False),
        Column("raw_data", SQLITE_JSON, nullable=False),
        Column("updated_at", DateTime(timezone=False), nullable=False),
    )

    legacy_db = DatabaseManager(engine=url, metadata=legacy_meta)
    await legacy_db.initialize()
    async with legacy_db.session() as session:
        await session.execute(
            text(
                "INSERT INTO arodonata_objects "
                "(id, object_id, uid, name, type, mgmt_name, domain_name, original_domain, ipv4_address, members, comments, tags, nat_settings, raw_data, updated_at) "
                "VALUES ('mds1:Corp:u-legacy', 'mds1:Corp:LegacyHost', 'u-legacy', 'LegacyHost', 'host', 'mds1', 'Corp', 'Corp', '10.0.0.99', '[]', '', '[]', '{}', '{}', '2026-10-01 00:00:00')"
            )
        )
        await session.commit()
    await legacy_db.close()

    # Initialize current DatabaseManager against the existing DB and verify in-place migration
    db = DatabaseManager(engine=url)
    await db.initialize()
    try:
        async with db.engine.connect() as conn:

            def _inspect_schema(sync_conn: object) -> tuple[set[str], set[str], set[str]]:
                insp = inspect(sync_conn)
                obj_cols = {c["name"] for c in insp.get_columns("arodonata_objects")}
                obj_idx_cols = {
                    col for idx in insp.get_indexes("arodonata_objects") for col in (idx.get("column_names") or [])
                }
                asset_idx_cols = {
                    col for idx in insp.get_indexes("arodonata_assets") for col in (idx.get("column_names") or [])
                }
                return obj_cols, obj_idx_cols, asset_idx_cols

            obj_cols, obj_idx_cols, asset_idx_cols = await conn.run_sync(_inspect_schema)

        assert {"subnet6", "mask_length6", "ipv6_address_first", "ipv6_address_last"} <= obj_cols
        assert {"ipv6_address", "subnet6"} <= obj_idx_cols
        assert "ipv6_address" in asset_idx_cols

        cache = SqlCacheAdapter(db)
        preserved = await cache.get_object_by_uid("mds1", "Corp", "u-legacy")
        assert preserved is not None
        assert preserved.ipv4_address == "10.0.0.99"

        host_ds = CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-host-ds",
                "name": "DualHost",
                "type": "host",
                "ipv4-address": "10.1.0.5",
                "ipv6-address": "2001:db8::5",
            },
        )
        net6 = CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-net6",
                "name": "Net6",
                "type": "network",
                "subnet6": "2001:db8::",
                "mask-length6": 32,
            },
        )
        rng6 = CPObject.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "u-rng6",
                "name": "Range6",
                "type": "address-range",
                "ipv6-address-first": "2001:db8::10",
                "ipv6-address-last": "2001:db8::20",
            },
        )
        await cache.replace_domain_objects(
            "mds1", "Corp", [host_ds, net6, rng6], types=["host", "network", "address-range"]
        )

        loaded_net6 = await cache.get_object_by_uid("mds1", "Corp", "u-net6")
        assert loaded_net6 is not None
        assert loaded_net6.subnet6 == "2001:db8::"
        assert loaded_net6.mask_length6 == 32

        loaded_rng6 = await cache.get_object_by_uid("mds1", "Corp", "u-rng6")
        assert loaded_rng6 is not None
        assert loaded_rng6.ipv6_address_first == "2001:db8::10"
        assert loaded_rng6.ipv6_address_last == "2001:db8::20"

        loaded_host = await cache.get_object_by_uid("mds1", "Corp", "u-host-ds")
        assert loaded_host is not None
        assert loaded_host.ipv4_address == "10.1.0.5"
        assert loaded_host.ipv6_address == "2001:db8::5"
    finally:
        await db.close()
