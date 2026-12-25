"""Tests for persistent global & per-gateway topology network exclusions (REQ-TOPO-027)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from arodonata import (
    ArodonataClient,
    ArodonataSettings,
    Asset,
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyNetworkExclusion,
)
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.models.common import utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.primitives import parse_cidr_or_range_bounds


def _make_asset(
    *,
    mgmt_name: str = "mds1",
    domain_name: str = "Corp",
    uid: str,
    name: str,
) -> Asset:
    return Asset(
        id=f"{mgmt_name}:{domain_name}:{uid}",
        asset_id=f"{mgmt_name}:{domain_name}:{uid}",
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        uid=uid,
        name=name,
        type="simple-gateway",
        ipv4_address="10.0.0.1",
        updated_at=utc_now(),
    )


def _make_entry(
    *,
    mgmt_name: str = "mds1",
    domain_name: str = "Corp",
    gw_uid: str,
    gw_name: str,
    iface: str,
    cidr: str,
    source_type: str = "interface_connected",
    zone: str = "internal",
) -> GatewayTopologyEntry:
    bounds = parse_cidr_or_range_bounds(cidr)
    assert bounds is not None
    lo, hi, plen = bounds
    return GatewayTopologyEntry(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        gateway_id=f"{mgmt_name}:{domain_name}:{gw_uid}",
        gateway_asset_id=f"{mgmt_name}:{domain_name}:{gw_uid}",
        gateway_uid=gw_uid,
        gateway_name=gw_name,
        gateway_type="simple-gateway",
        interface_name=iface,
        topology_zone=zone,  # type: ignore[arg-type]
        source_type=source_type,  # type: ignore[arg-type]
        source_ref=f"{source_type}:{iface}",
        cidr_or_range=cidr,
        ip_first_int=lo,
        ip_last_int=hi,
        prefix_len=plen,
        updated_at=utc_now(),
    )


@pytest.mark.spec("SCN-TOPO-027-1")
@pytest.mark.asyncio
async def test_default_network_exclusion_seeded_once_and_crud_validation(tmp_path) -> None:
    """SCN-TOPO-027-1: Default 192.0.2.0/24 seeds once on creation and supports global/gateway CRUD."""
    db_file = tmp_path / "topo_excl.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    settings = ArodonataSettings(database_url=db_url)

    async with ArodonataClient(settings=settings, engine=db_url) as client:
        exclusions = await client.get_topology_network_exclusions()
        assert len(exclusions) == 1
        default_exc = exclusions[0]
        assert default_exc.scope == "global"
        assert default_exc.cidr_or_range == "192.0.2.0/24"
        assert default_exc.enabled is True
        assert default_exc.ip_first_int == 0xC0000200
        assert default_exc.ip_last_int == 0xC00002FF

        # Delete the default exclusion and verify re-initializing DB does NOT re-seed it.
        deleted = await client.delete_topology_network_exclusions([default_exc.id])
        assert deleted == 1
        assert await client.get_topology_network_exclusions() == []

    # Re-open same DB -> default remains deleted
    db2 = DatabaseManager(db_url)
    await db2.initialize()
    cache2 = SqlCacheAdapter(db2)
    assert await cache2.get_topology_network_exclusions() == []
    await db2.close()

    # Global and per-gateway CRUD
    async with ArodonataClient(settings=settings, engine=db_url) as client:
        created = await client.upsert_topology_network_exclusions(
            [
                TopologyNetworkExclusion(
                    scope="global",
                    cidr_or_range="198.51.100.5/24",  # host bits cleared -> 198.51.100.0/24
                    comment="Global range",
                ),
                TopologyNetworkExclusion(
                    scope="gateway",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-uid-1",
                    gateway_name="gw-1",
                    cidr_or_range="10.99.0.10-10.99.0.20",
                    comment="Per-gateway range",
                ),
            ]
        )
        assert len(created) == 2
        assert created[0].cidr_or_range == "198.51.100.0/24"
        assert created[1].cidr_or_range == "10.99.0.10-10.99.0.20"

        global_only = await client.get_topology_network_exclusions(scope="global")
        assert [e.cidr_or_range for e in global_only] == ["198.51.100.0/24"]

        gw_scoped = await client.get_topology_network_exclusions(
            mgmt_name="mds1",
            domain="Corp",
            gateway="gw-1",
            include_global=False,
        )
        assert [e.cidr_or_range for e in gw_scoped] == ["10.99.0.10-10.99.0.20"]

        both = await client.get_topology_network_exclusions(
            mgmt_name="mds1",
            domain="Corp",
            gateway="gw-1",
            include_global=True,
        )
        assert {e.cidr_or_range for e in both} == {"198.51.100.0/24", "10.99.0.10-10.99.0.20"}

    # Validation errors for invalid CIDRs, 0.0.0.0/0, ::/0, and missing gateway target
    assert TopologyNetworkExclusion(scope="global", cidr_or_range="2001:db8::/32").ip_version == 6
    for bad_cidr in ("", "*", "default", "0.0.0.0/0", "::/0", "not-a-cidr"):
        with pytest.raises((ValidationError, ValueError)):
            TopologyNetworkExclusion(scope="global", cidr_or_range=bad_cidr)

    with pytest.raises((ValidationError, ValueError)):
        TopologyNetworkExclusion(scope="gateway", domain_name="*", gateway_uid="gw-1", cidr_or_range="10.1.0.0/24")

    with pytest.raises((ValidationError, ValueError)):
        TopologyNetworkExclusion(
            scope="gateway", domain_name="Corp", gateway_uid="", gateway_name="", cidr_or_range="10.1.0.0/24"
        )


@pytest.mark.spec("SCN-TOPO-027-2")
@pytest.mark.asyncio
async def test_network_exclusions_filter_containment_across_all_topology_apis(tmp_path) -> None:
    """SCN-TOPO-027-2: Contained prefixes are excluded across query, reconcile, predict, and export."""
    db_file = tmp_path / "topo_filter.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    settings = ArodonataSettings(database_url=db_url)

    async with ArodonataClient(settings=settings, engine=db_url) as client:
        cache = client._cache
        await cache.upsert_domains(
            [
                DomainInfo(
                    id="mds1:Corp",
                    mgmt_name="mds1",
                    uid="dom-corp",
                    name="Corp",
                    domain_type="domain",
                    updated_at=utc_now(),
                )
            ]
        )
        await cache.upsert_assets(
            [
                _make_asset(uid="ua", name="gw-a"),
                _make_asset(uid="ub", name="gw-b"),
            ]
        )
        # Mark topology fresh so smart cache mode skips API calls
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="topology",
                item_type="topology",
                status="ok",
                last_synced_at=utc_now(),
            )
        )
        await cache.replace_domain_topology(
            "mds1",
            "Corp",
            [
                # Global default 192.0.2.0/24 should exclude both /24 and /32
                _make_entry(gw_uid="ua", gw_name="gw-a", iface="eth0", cidr="192.0.2.0/24"),
                _make_entry(
                    gw_uid="ub", gw_name="gw-b", iface="eth0", cidr="192.0.2.2/32", source_type="connected_route"
                ),
                # Per-gateway exclusion 10.99.0.0/16 on gw-a only
                _make_entry(gw_uid="ua", gw_name="gw-a", iface="eth1", cidr="10.99.10.0/24"),
                _make_entry(gw_uid="ub", gw_name="gw-b", iface="eth1", cidr="10.99.10.0/24"),
                # Legitimate internal + external entries
                _make_entry(gw_uid="ua", gw_name="gw-a", iface="eth2", cidr="10.10.0.0/24"),
                _make_entry(gw_uid="ub", gw_name="gw-b", iface="eth2", cidr="10.20.0.0/24"),
                _make_entry(
                    gw_uid="ua",
                    gw_name="gw-a",
                    iface="eth3",
                    cidr="0.0.0.0/0",
                    source_type="external_interface",
                    zone="external",
                ),
                _make_entry(
                    gw_uid="ub",
                    gw_name="gw-b",
                    iface="eth3",
                    cidr="0.0.0.0/0",
                    source_type="external_interface",
                    zone="external",
                ),
            ],
        )

        # Add per-gateway exclusion for gw-a on 10.99.0.0/16 and an explicit manual 192.0.2.0/24 override on gw-b
        await client.upsert_topology_network_exclusions(
            [
                TopologyNetworkExclusion(
                    scope="gateway",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="ua",
                    gateway_name="gw-a",
                    cidr_or_range="10.99.0.0/16",
                    comment="Ignore SGM sync range on gw-a",
                )
            ]
        )
        await client.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="ub",
                    gateway_name="gw-b",
                    interface_name="eth4",
                    cidr_or_range="192.0.2.0/24",
                    disposition="manual",
                    comment="Explicit manual override stays active",
                )
            ]
        )

        # 1. get_gateway_topology filters contained exclusions by default, keeps 0.0.0.0/0 and gw-b's 10.99.10.0/24
        filtered_entries = await client.get_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        pairs = {(e.gateway_name, e.cidr_or_range) for e in filtered_entries}
        assert ("gw-a", "192.0.2.0/24") not in pairs
        assert ("gw-b", "192.0.2.2/32") not in pairs
        assert ("gw-a", "10.99.10.0/24") not in pairs
        assert ("gw-b", "10.99.10.0/24") in pairs
        assert ("gw-a", "10.10.0.0/24") in pairs
        assert ("gw-a", "0.0.0.0/0") in pairs

        # include_excluded=True returns raw unexcluded entries
        raw_entries = await client.get_gateway_topology(
            mgmt_name="mds1",
            domain="Corp",
            include_excluded=True,
            cache_mode="cache",
        )
        raw_pairs = {(e.gateway_name, e.cidr_or_range) for e in raw_entries}
        assert ("gw-a", "192.0.2.0/24") in raw_pairs
        assert ("gw-b", "192.0.2.2/32") in raw_pairs
        assert ("gw-a", "10.99.10.0/24") in raw_pairs

        # 2. reconcile_gateway_topology omits discrepancies for excluded 192.0.2.2/32 on gw-b
        report = await client.reconcile_gateway_topology(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        disc_cidrs = {(d.gateway_name, d.cidr_or_range) for d in report.discrepancies}
        assert ("gw-b", "192.0.2.2/32") not in disc_cidrs
        assert ("gw-a", "10.99.10.0/24") not in disc_cidrs

        # 3. find_affected_gateways ignores excluded 192.0.2.0/24 on gw-a and 10.99.10.0/24 on gw-a,
        # while honoring explicit manual annotation on gw-b and unexcluded 10.99.10.0/24 on gw-b.
        cands_192 = await client.find_affected_gateways(
            sources=["192.0.2.2"],
            destinations=["8.8.8.8"],
            mgmt_name="mds1",
            domain="Corp",
            cache_mode="cache",
        )
        assert [c.gateway_name for c in cands_192] == ["gw-b"]  # gw-b via explicit manual annotation only

        cands_10_99 = await client.find_affected_gateways(
            sources=["10.99.10.5"],
            destinations=["8.8.8.8"],
            mgmt_name="mds1",
            domain="Corp",
            cache_mode="cache",
        )
        assert [c.gateway_name for c in cands_10_99] == ["gw-b"]

        # 4. export_topology_prefixes omits excluded prefixes (except manual), include_excluded=True restores them
        exported = await client.export_topology_prefixes(mgmt_name="mds1", domain="Corp", cache_mode="cache")
        exp_pairs = {(p.gateway_name, p.cidr_or_range) for p in exported}
        assert ("gw-a", "192.0.2.0/24") not in exp_pairs
        assert ("gw-a", "10.99.10.0/24") not in exp_pairs
        assert ("gw-b", "192.0.2.0/24") in exp_pairs  # explicit manual
        assert ("gw-b", "10.99.10.0/24") in exp_pairs

        exported_all = await client.export_topology_prefixes(
            mgmt_name="mds1",
            domain="Corp",
            include_excluded=True,
            cache_mode="cache",
        )
        exp_all_pairs = {(p.gateway_name, p.cidr_or_range) for p in exported_all}
        assert ("gw-a", "192.0.2.0/24") in exp_all_pairs
        assert ("gw-a", "10.99.10.0/24") in exp_all_pairs


@pytest.mark.spec("SCN-TOPO-028-1")
@pytest.mark.asyncio
async def test_exclusion_filtered_delete_scope_and_incompatible_recreate_reseed(tmp_path) -> None:
    """SCN-TOPO-028-1: Scoped delete preserves global & wildcard rows; incompatible table recreate re-seeds."""
    from sqlalchemy import inspect, text

    db_file = tmp_path / "topo_excl_wave16.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    settings = ArodonataSettings(database_url=db_url)

    async with ArodonataClient(settings=settings, engine=db_url) as client:
        await client.upsert_topology_network_exclusions(
            [
                TopologyNetworkExclusion(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    scope="gateway",
                    gateway_uid="gw-1",
                    cidr_or_range="10.50.0.0/24",
                    comment="mds1 gateway-specific exclusion",
                ),
                TopologyNetworkExclusion(
                    mgmt_name="*",
                    domain_name="Corp",
                    scope="gateway",
                    gateway_uid="gw-1",
                    cidr_or_range="10.51.0.0/24",
                    comment="wildcard-mgmt gateway exclusion",
                ),
                TopologyNetworkExclusion(
                    mgmt_name="mds2",
                    domain_name="Corp",
                    scope="gateway",
                    gateway_uid="gw-2",
                    cidr_or_range="10.52.0.0/24",
                    comment="mds2 gateway-specific exclusion",
                ),
            ]
        )

        # Delete filtered by mgmt_name='mds1' without explicit scope must only delete mds1 gateway rows
        deleted = await client.delete_topology_network_exclusions(mgmt_name="mds1")
        assert deleted == 1

        remaining = await client.get_topology_network_exclusions(include_global=True)
        remaining_cidrs = {(item.scope, item.mgmt_name, item.cidr_or_range) for item in remaining}
        assert ("global", "*", "192.0.2.0/24") in remaining_cidrs
        assert ("gateway", "*", "10.51.0.0/24") in remaining_cidrs
        assert ("gateway", "mds2", "10.52.0.0/24") in remaining_cidrs
        assert ("gateway", "mds1", "10.50.0.0/24") not in remaining_cidrs

    # Simulate pre-existing SQLite DB with an incompatible exclusion table schema
    incompat_file = tmp_path / "topo_excl_incompat.db"
    incompat_url = f"sqlite+aiosqlite:///{incompat_file}"
    db_seed = DatabaseManager(incompat_url)
    await db_seed.initialize()
    async with db_seed.engine.begin() as conn:
        await conn.execute(text("DROP TABLE arodonata_topology_network_exclusions"))
        await conn.execute(text("CREATE TABLE arodonata_topology_network_exclusions (id TEXT PRIMARY KEY)"))
        await conn.execute(text("UPDATE arodonata_schema_version SET schema_hash = 'stale_prev_hash'"))
    await db_seed.close()

    # Re-initialize DatabaseManager -> recreates incompatible table AND re-seeds default 192.0.2.0/24
    db_recreate = DatabaseManager(incompat_url)
    await db_recreate.initialize()
    try:
        async with db_recreate.engine.begin() as conn:
            col_names = await conn.run_sync(
                lambda sc: {c["name"] for c in inspect(sc).get_columns("arodonata_topology_network_exclusions")}
            )
            assert {"id", "scope", "mgmt_name", "cidr_or_range"} <= col_names
        cache = SqlCacheAdapter(db_recreate)
        exclusions = await cache.get_topology_network_exclusions()
        assert len(exclusions) == 1
        assert exclusions[0].scope == "global"
        assert exclusions[0].cidr_or_range == "192.0.2.0/24"
    finally:
        await db_recreate.close()


@pytest.mark.spec("SCN-TOPO-029-3")
async def test_unfiltered_delete_requires_all_true_or_scope_global(tmp_path: Path) -> None:
    """SCN-TOPO-029-3: Unfiltered delete_topology_network_exclusions/annotations rejects without all=True or scope='global'."""
    from arodonata.core.errors import ValidationError

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'del_guard.db'}",
    )
    client = ArodonataClient(settings)
    await client.initialize(run_startup_cleanup=False)
    try:
        with pytest.raises(ValidationError, match="all=True"):
            await client.delete_topology_network_exclusions()
        with pytest.raises(ValidationError, match="all=True"):
            await client.delete_topology_annotations()

        # scope="global" is accepted without all=True, and all=True is accepted
        deleted_glob = await client.delete_topology_network_exclusions(scope="global")
        assert deleted_glob >= 1
        assert await client.delete_topology_annotations(all=True) == 0
    finally:
        await client.close()


@pytest.mark.spec("SCN-TOPO-029-3")
async def test_delete_topology_guards_reject_empty_invalid_filters_and_non_bool_all(tmp_path: Path) -> None:
    """SCN-TOPO-029-3 (DA-003): empty/whitespace/invalid filters, scope, and non-bool all fail closed without wiping rows."""
    from arodonata.core.errors import ValidationError

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'del_guard_strict.db'}",
    )
    client = ArodonataClient(settings)
    await client.initialize(run_startup_cleanup=False)
    try:
        await client.upsert_topology_annotations(
            [
                TopologyAnnotation(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-1",
                    gateway_name="gw-1",
                    interface_name="eth0",
                    cidr_or_range="10.1.0.0/24",
                    disposition="manual",
                    comment="keep me",
                )
            ]
        )
        await client.upsert_topology_network_exclusions(
            [
                TopologyNetworkExclusion(
                    scope="gateway",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    gateway_uid="gw-1",
                    gateway_name="gw-1",
                    cidr_or_range="10.99.0.0/16",
                    comment="keep gw exclusion",
                )
            ]
        )

        # Annotations: empty/whitespace/non-str filters and non-bool all must raise ValidationError
        for bad_kwargs in (
            {"gateway_uid": ""},
            {"gateway_uid": "   "},
            {"mgmt_name": ""},
            {"domain": "   "},
            {"all": 1},
            {"all": "true"},
        ):
            with pytest.raises(ValidationError):
                await client.delete_topology_annotations(**bad_kwargs)  # type: ignore[arg-type]

        # Exclusions: empty/whitespace/miscased/bogus scope, empty gateway_uid, and non-bool all must raise ValidationError
        for bad_kwargs in (
            {"gateway_uid": ""},
            {"gateway_uid": "   "},
            {"scope": ""},
            {"scope": "Gateway"},
            {"scope": "GLOBAL"},
            {"scope": "bogus"},
            {"domain": "Corp", "scope": "bogus"},
            {"mgmt_name": ""},
            {"all": 1},
            {"all": "true"},
        ):
            with pytest.raises(ValidationError):
                await client.delete_topology_network_exclusions(**bad_kwargs)  # type: ignore[arg-type]

        # Defensive cache layer guard rejects invalid scope directly
        for bad_scope in ("", "Gateway", "bogus"):
            with pytest.raises(ValidationError):
                await client._cache.get_topology_network_exclusions(scope=bad_scope)

        # Verify zero rows were deleted (including seeded global 192.0.2.0/24)
        remaining_anns = await client.get_topology_annotations(mgmt_name="mds1", domain="Corp")
        assert len(remaining_anns) == 1
        remaining_excs = await client.get_topology_network_exclusions(include_global=True)
        assert any(e.scope == "global" and e.cidr_or_range == "192.0.2.0/24" for e in remaining_excs)
        assert any(e.scope == "gateway" and e.cidr_or_range == "10.99.0.0/16" for e in remaining_excs)
    finally:
        await client.close()
