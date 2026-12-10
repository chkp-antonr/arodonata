"""Unit tests for IPv6 object persistence and in-place schema migration (`arodonata.adapters.storage`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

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


@pytest.mark.spec("SCN-TRANS-013-2")
def test_sqlite_hardening_validates_nearest_existing_ancestor_before_mkdir(tmp_path: Path) -> None:
    """SCN-TRANS-013-2: SQLite path hardening rejects symlink or non-sticky world-writable ancestor before mkdir."""
    import os

    if os.name == "nt":  # pragma: no cover
        pytest.skip("POSIX file modes and symlinks required")

    from arodonata.adapters.storage.database import _prepare_and_harden_sqlite_path
    from arodonata.core.errors import CacheError

    real_root = tmp_path / "real_sqlite_root"
    real_root.mkdir(mode=0o700)
    sym_root = tmp_path / "sym_sqlite_root"
    sym_root.symlink_to(real_root)
    with pytest.raises(CacheError, match="symlink"):
        _prepare_and_harden_sqlite_path(str(sym_root / "sub1" / "sub2" / "cache.db"))
    assert not (real_root / "sub1").exists()

    unsafe_root = tmp_path / "unsafe_sqlite_root"
    unsafe_root.mkdir()
    os.chmod(unsafe_root, 0o777)
    try:
        with pytest.raises(CacheError, match="non-sticky"):
            _prepare_and_harden_sqlite_path(str(unsafe_root / "sub" / "cache.db"))
        assert not (unsafe_root / "sub").exists()
    finally:
        os.chmod(unsafe_root, 0o700)


@pytest.mark.spec("SCN-CACHE-027-3")
async def test_legacy_null_asset_classification_matches_sql_pushdown_filters(tmp_path: Path) -> None:
    """SCN-CACHE-027-3: Legacy arodonata_assets rows with NULL classification columns still match filtered get_assets."""
    from sqlalchemy import update as sa_update

    from arodonata.adapters.storage.tables import AssetRecord
    from arodonata.core.models.assets import Asset

    db_url = f"sqlite+aiosqlite:///{tmp_path / 'legacy_asset_null_filter.db'}"
    db1 = DatabaseManager(db_url)
    await db1.initialize()
    cache1 = SqlCacheAdapter(db1)
    await cache1.upsert_assets(
        [
            Asset(
                id="mds1:Corp:gw-leg",
                asset_id="mds1:Corp:gw-leg",
                uid="gw-leg",
                name="GW_Legacy",
                type="simple-gateway",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.10.10.1",
                os_name="Gaia",
            ),
            Asset(
                id="mds1:Corp:log-leg",
                asset_id="mds1:Corp:log-leg",
                uid="log-leg",
                name="LOG_Legacy",
                type="CpmiHostCkp",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="10.10.10.2",
                os_name="Gaia",
                raw_data={"management-blades": {"logging-and-status": True}},
            ),
        ]
    )
    # Simulate an in-place ALTER TABLE ADD COLUMN migration leaving classification columns NULL
    async with db1.session() as session:
        await session.execute(
            sa_update(AssetRecord).values(
                management_blades=None,
                asset_role=None,
                platform_family=None,
                is_policy_target=None,
                is_execution_target=None,
            )
        )
        await session.commit()

    try:
        rows = await cache1.get_assets(
            mgmt_name="mds1",
            domain_name="Corp",
            roles=["gateway"],
            platforms=["gaia"],
            is_policy_target=True,
            is_execution_target=True,
            limit=10,
        )
        assert [a.uid for a in rows] == ["gw-leg"]
    finally:
        await db1.close()


@pytest.mark.spec("SCN-CONFIG-014-1", "SCN-CONFIG-014-2")
async def test_sid_cache_encryption_at_rest_and_non_persistent_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SCN-CONFIG-014-1 / SCN-CONFIG-014-2: AES-256-GCM SID encryption, fail-closed decrypt, and in-memory mode."""
    import builtins

    from sqlalchemy import select

    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
    from arodonata.adapters.storage.tables import SIDCacheRecord
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.errors import CacheError, ConfigurationError
    from arodonata.core.models.common import ApiCallResult, utc_now
    from arodonata.core.models.domains import SIDCacheEntry

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'enc_sid.db'}")
    await db.initialize()
    try:
        # 1. Missing cryptography fails closed with ConfigurationError
        real_import = builtins.__import__

        def _block_crypto(name: str, *args: Any, **kwargs: Any) -> Any:
            if name.startswith("cryptography"):
                raise ImportError("blocked cryptography")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _block_crypto)
        with pytest.raises(ConfigurationError, match="arodonata\\[crypto\\]"):
            SqlCacheAdapter(db, sid_cache_encryption_key="enc-key-1")
        monkeypatch.undo()

        # 2. Encrypted SID round-trip & fail-closed on wrong key / tamper
        cache = SqlCacheAdapter(db, sid_cache_encryption_key="enc-key-1")
        now = utc_now()
        entry = SIDCacheEntry(
            id="mds1:System Data:u1:abc",
            mgmt_name="mds1",
            domain_name="System Data",
            sid="plain-secret-sid-123",
            server_ip="10.0.0.1",
            auth_identity="u1:abc",
            created_at=now,
            last_used_at=now,
        )
        await cache.upsert_sid(entry)

        async with db.session() as session:
            raw_row = (await session.execute(select(SIDCacheRecord))).scalar_one()
            assert raw_row.sid.startswith("v1:")
            assert "plain-secret-sid-123" not in raw_row.sid

        fetched = await cache.get_sid("mds1", "System Data", auth_identity="u1:abc")
        assert fetched is not None and fetched.sid == "plain-secret-sid-123"
        listed = await cache.list_sids("mds1")
        assert [e.sid for e in listed] == ["plain-secret-sid-123"]

        wrong_cache = SqlCacheAdapter(db, sid_cache_encryption_key="wrong-key")
        with pytest.raises(CacheError, match="decrypt"):
            await wrong_cache.get_sid("mds1", "System Data", auth_identity="u1:abc")
    finally:
        await db.close()

    # 3. persist_sid_cache=False keeps SIDs in process memory only
    monkeypatch.setenv("ARODONATA_LAB", "1")
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        tls_trust="lab-memory",
        persist_sid_cache=False,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'mem_sid.db'}",
    )
    client = AMgmtClient(settings)
    await client.initialize(run_startup_cleanup=False)
    try:
        login_calls = 0

        async def _fake_exec(_host: str, cmd: str, _p: Any = None, **_kw: Any) -> ApiCallResult:
            nonlocal login_calls
            if cmd == "login":
                login_calls += 1
                return ApiCallResult(success=True, status_code=200, data={"sid": f"mem-sid-{login_calls}", "uid": "u1"})
            return ApiCallResult(success=True, status_code=200, data={"objects": []})

        monkeypatch.setattr(client.transport, "execute", _fake_exec)
        r1 = await client.api_call("mds1", "show-hosts")
        r2 = await client.api_call("mds1", "show-hosts")
        assert r1.success and r2.success
        assert login_calls == 1
        assert await client.cache.list_sids() == []
        assert len(await client.login_coordinator.list_cached_sids()) == 1
    finally:
        await client.close(logout=True)


@pytest.mark.spec("SCN-CACHE-028-3")
async def test_rulebase_reads_run_inside_snapshot_transaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-CACHE-028-3: get_domain_rulebase & get_domain_rulebase_packages execute inside a snapshot transaction."""
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        DomainRulebaseSnapshot,
        NatRuleEntry,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )

    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'rulebase_snap.db'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    try:
        await cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="Corp",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg-1",
                        package_name="Standard",
                        rulebase_type="access",
                        layer_uid="layer-1",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        uid="layer-1",
                        name="Network",
                        rulebase_type="access",
                        layer_type="access-layer",
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        layer_uid="layer-1",
                        layer_name="Network",
                        uid="rule-1",
                        rule_number="1",
                        position=1,
                        name="R1",
                    )
                ],
                nat_rules=[
                    NatRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg-1",
                        package_name="Standard",
                        uid="nat-1",
                        position=1,
                    )
                ],
            )
        )

        # Track executed snapshot statements during both rulebase read methods
        executed_sql: list[str] = []
        orig_begin = cache._begin_snapshot_read

        async def _spy_begin(session: Any) -> None:
            conn = await session.connection()
            pool_conn = await conn.get_raw_connection()
            driver_conn = getattr(pool_conn, "driver_connection", None)
            before_tx = getattr(driver_conn, "in_transaction", None)
            await orig_begin(session)
            after_tx = getattr(driver_conn, "in_transaction", None)
            executed_sql.append(f"in_tx={before_tx}->{after_tx}")

        monkeypatch.setattr(cache, "_begin_snapshot_read", _spy_begin)

        full_snap = await cache.get_domain_rulebase("mds1", "Corp")
        pkg_snap = await cache.get_domain_rulebase_packages("mds1", "Corp")
        assert len(full_snap.access_rules) == 1
        assert len(pkg_snap.package_layers) == 1
        assert executed_sql == ["in_tx=False->True", "in_tx=False->True"]

        # Also exercise the PostgreSQL branch logic cleanly
        class _FakePgDialect:
            name = "postgresql"

        class _FakePgEngine:
            dialect = _FakePgDialect()

        pg_calls: list[Any] = []

        class _FakeSession:
            async def connection(self, execution_options: Any = None) -> None:
                pg_calls.append(("connection", execution_options))

            async def execute(self, stmt: Any) -> None:
                pg_calls.append(("execute", str(stmt)))

        fake_cache = SqlCacheAdapter(db)
        monkeypatch.setattr(db, "_engine", _FakePgEngine())
        await fake_cache._begin_snapshot_read(_FakeSession())  # type: ignore[arg-type]
        assert pg_calls[0] == ("connection", {"isolation_level": "REPEATABLE READ"})
        assert "SET TRANSACTION READ ONLY" in pg_calls[1][1]
    finally:
        monkeypatch.undo()
        await db.close()
