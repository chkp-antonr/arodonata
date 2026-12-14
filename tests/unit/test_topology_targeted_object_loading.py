"""Post-incident Wave 4A barriers: targeted BFS object loading, singular-first API lookup, and scale/memory invariants."""

from __future__ import annotations

import asyncio
import logging
import tracemalloc
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata import ArodonataClient
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import SessionOverlay, WriteSession, write_session_context
from arodonata.core.errors import (
    AuthenticationError,
    ServerIdentityError,
    SessionError,
    TransportError,
    ValidationError,
)
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery
from arodonata.core.models.rulebase import AccessRuleEntry, DomainRulebaseSnapshot, NatRuleEntry
from arodonata.core.services.topology import _object_loader as loader_mod
from arodonata.core.services.topology._object_loader import (
    _TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES,
    _load_targeted_objects_from_cache,
)
from arodonata.core.services.topology.diagnostics import get_topology_diagnostics
from arodonata.core.services.topology.extractor import _extract_domain_topology_entries
from arodonata.core.services.topology.objects import _fetch_single_topology_object_raw
from arodonata.core.services.topology.policy_matcher import _load_fallback_topology_entries
from arodonata.core.services.topology.policy_rules import _DomainRulebaseContext
from arodonata.testing.replay_mock import FileReplayApiMock


def _assert_filtered_get_objects_spy(
    cache: SqlCacheAdapter,
) -> list[tuple[Sequence[str] | None, Sequence[str] | None, int]]:
    """Wrap `cache.get_objects` with a fail-closed assertion forbidding unfiltered `arodonata_objects` scans."""
    orig_get_objects = cache.get_objects
    recorded_calls: list[tuple[Sequence[str] | None, Sequence[str] | None, int]] = []

    async def _guarded_get_objects(
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        domains: Sequence[str] | None = None,
        types: Sequence[str] | None = None,
        names: Sequence[str] | None = None,
        uids: Sequence[str] | None = None,
        exclude_global: bool = False,
        limit: int | None = None,
        query: ObjectQuery | None = None,
    ) -> list[CPObject]:
        eff_names = query.names if query is not None else names
        eff_uids = query.uids if query is not None else uids
        has_name_filter = eff_names is not None and len(eff_names) > 0
        has_uid_filter = eff_uids is not None and len(eff_uids) > 0
        if not (has_name_filter or has_uid_filter):
            raise AssertionError(
                f"Unfiltered cache.get_objects() call is forbidden in topology/: "
                f"mgmt={mgmt_name!r}, domain={domain_name!r}, query={query!r}"
            )
        rows = await orig_get_objects(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=limit,
            query=query,
        )
        recorded_calls.append((eff_uids, eff_names, len(rows)))
        return rows

    cache.get_objects = _guarded_get_objects  # type: ignore[method-assign]
    return recorded_calls


@pytest.mark.spec("SCN-TOPO-042-1")
@pytest.mark.invariant("INV-TOPO-006")
@pytest.mark.asyncio
async def test_all_five_topology_entry_points_forbid_unfiltered_get_objects_and_force_skips_cache(
    tmp_path: Any,
) -> None:
    """All five `topology/` entry points reject unfiltered `get_objects()`, and `mode='force'` skips `arodonata_objects`."""
    api_mock = FileReplayApiMock()
    api_mock._domain_data["Branch"]["show-networks"]["objects"].append(
        {
            "uid": "uid-br-spec-1",
            "name": "Br_Spec_Net",
            "type": "network",
            "subnet4": "10.71.0.0",
            "mask-length4": 16,
        }
    )
    api_mock._domain_data["Branch"]["show-groups"]["objects"].append(
        {
            "uid": "uid-br-vpn-grp",
            "name": "Br_VPN_Domain",
            "type": "group",
            "members": ["uid-br-spec-1"],
        }
    )
    api_mock.update_gateway_interfaces(
        "Branch",
        "br-spb-gw-01",
        [
            {
                "name": "eth0",
                "ipv4-address": "198.51.100.1",
                "ipv4-mask-length": 24,
                "topology": {"leads-to-internet": True},
            },
            {
                "name": "eth2",
                "ipv4-address": "10.71.0.1",
                "ipv4-mask-length": 24,
                "topology": "internal",
                "topology-settings": {
                    "ip-address-behind-this-interface": "specific",
                    "specific-network": "Br_Spec_Net",
                },
            },
        ],
    )
    for gw_item in api_mock._domain_data["Branch"].get("show-simple-gateway", {}).values():
        if isinstance(gw_item, dict):
            gw_item["vpn-settings"] = {"vpn-domain": {"uid": "uid-br-vpn-grp", "name": "Br_VPN_Domain"}}

    settings = ArodonataSettings(
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'spy_5_sites.sqlite'}",
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="mock-key",
        cache_ttl=0,
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        await client.get_domains(mgmt_name="mds", include_global=True, cache_mode="force")
        # Install the fail-closed spy on cache.get_objects before exercising all 5 entry points.
        recorded_calls = _assert_filtered_get_objects_spy(client.cache)

        # 1a. Site 1 (`_sync_domain_topology`) in mode="force" executes ZERO get_objects() reads.
        recorded_calls.clear()
        events_force = [
            ev
            async for ev in client.topology_service.stream_refresh_topology(
                mgmt_name="mds",
                domains=["Branch"],
                mode="force",
            )
        ]
        assert not any(getattr(ev, "error", None) for ev in events_force)
        assert recorded_calls == [], "mode='force' must execute 0 reads against arodonata_objects"

        # 1b. Site 1 (`_sync_domain_topology`) in mode="smart" after publish performs filtered reads only.
        api_mock.bump_published_session(
            "Branch",
            new_session_uid="sess-br-spy-2",
            new_iso_time="2026-12-14T10:00:00Z",
            new_posix_time=1797242400000,
        )
        recorded_calls.clear()
        async for _ in client.topology_service.stream_refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            mode="smart",
        ):
            pass
        assert len(recorded_calls) >= 1

        # 2. Site 2 (`_stream_targeted_gateway_refresh`) in smart and force modes.
        recorded_calls.clear()
        await client.topology_service.refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            gateways=["br-spb-gw-01"],
            mode="smart",
        )
        recorded_calls.clear()
        await client.topology_service.refresh_topology(
            mgmt_name="mds",
            domains=["Branch"],
            gateways=["br-spb-gw-01"],
            mode="force",
        )
        assert recorded_calls == []

        # 3. Site 3 (`_DomainRulebaseContext.get_domain_index`) directly & via policy matching.
        assets = await client.cache.get_assets(mgmt_name="mds", domain_name="Branch")
        ctx = _DomainRulebaseContext(
            cache=client.cache,
            rulebase_refresh=None,
            assets_by_dom={("mds", "Branch"): assets},
            global_obj_cache={},
        )
        by_uid, by_name = await ctx.get_domain_index("mds", "Branch", seed_terms=["Br_Spec_Net", "10.0.0.1", "Any"])
        assert "br_spec_net" in by_name

        # 4. Site 4 (`get_topology_diagnostics`).
        recorded_calls.clear()
        diags = await client.topology_service.get_topology_diagnostics(
            mgmt_name="mds",
            domain="Branch",
            cache_mode="cache",
        )
        assert isinstance(diags, list)
        assert len(recorded_calls) >= 1

        # 5. Site 5 (`_load_fallback_topology_entries`) directly and via cold `find_affected_gateways`.
        recorded_calls.clear()
        fb_entries = await _load_fallback_topology_entries(
            api=api_mock,
            cache=client.cache,
            rulebase_refresh=None,
            now_fn=lambda: datetime.now(UTC),
            all_assets=assets,
            allowed_source_types=None,
            global_obj_cache={},
            global_obj_lock=asyncio.Lock(),
        )
        assert any(e.cidr_or_range == "10.71.0.0/16" for e in fb_entries)
        assert len(recorded_calls) >= 1

        await client.cache.replace_domain_topology(
            "mds",
            "Branch",
            [],
            source_types=["interface_connected", "interface_specific", "vpn_domain"],
        )
        matches = await client.topology_service.find_affected_gateways(
            sources=["10.71.5.5"],
            destinations=["198.51.100.5"],
            mgmt_name="mds",
            domain="Branch",
            cache_mode="cache",
        )
        assert matches

        # Fail-closed guard on contradictory force_object_refresh=True + allow_live_detail=False with objects=None.
        with pytest.raises(ValidationError, match="Contradictory topology extraction flags"):
            await _extract_domain_topology_entries(
                api=api_mock,
                cache=client.cache,
                rulebase_refresh=None,
                now_fn=lambda: datetime.now(UTC),
                mgmt_name="mds",
                domain_name="Branch",
                assets=assets,
                objects=None,
                allow_live_detail=False,
                force_object_refresh=True,
            )


@pytest.mark.spec("SCN-TOPO-042-2")
@pytest.mark.invariant("INV-TOPO-006")
@pytest.mark.asyncio
async def test_scale_20000_hosts_bounds_hydrated_objects_and_tracemalloc_below_25mb(tmp_path: Any) -> None:
    """Domains with 20,000+ hosts hydrate only O(referenced) objects with < 25 MB peak `tracemalloc` allocation."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'scale_20k.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        noise_hosts = [
            CPObject(
                uid=f"noise-host-{i:05d}",
                name=f"Noise_Host_{i:05d}",
                type="host",
                mgmt_name="mds",
                domain_name="Branch",
                ipv4_address=f"172.{(i // 65536) % 256}.{(i // 256) % 256}.{i % 256 or 1}",
                raw_data={"uid": f"noise-host-{i:05d}", "name": f"Noise_Host_{i:05d}", "type": "host"},
            )
            for i in range(20500)
        ]
        referenced_objs = [
            CPObject(
                uid="u-spec-net-1",
                name="Spec_Net_1",
                type="network",
                mgmt_name="mds",
                domain_name="Branch",
                subnet4="10.90.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-vpn-inc",
                name="VPN_Include_Net",
                type="network",
                mgmt_name="mds",
                domain_name="Branch",
                subnet4="10.91.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-vpn-exc",
                name="VPN_Exclude_Net",
                type="network",
                mgmt_name="mds",
                domain_name="Branch",
                subnet4="10.91.1.0",
                mask_length4=24,
            ),
            CPObject(
                uid="u-vpn-excl-grp",
                name="VPN_Excl_Group",
                type="group-with-exclusion",
                mgmt_name="mds",
                domain_name="Branch",
                members=["u-vpn-inc"],
                raw_data={
                    "uid": "u-vpn-excl-grp",
                    "name": "VPN_Excl_Group",
                    "type": "group-with-exclusion",
                    "include": {"uid": "u-vpn-inc", "name": "VPN_Include_Net"},
                    "except": {"uid": "u-vpn-exc", "name": "VPN_Exclude_Net"},
                },
            ),
        ]
        await cache.upsert_objects([*noise_hosts, *referenced_objs])

        gw_asset = Asset(
            id="mds:Branch:gw-scale-1",
            asset_id="mds:Branch:gw-scale-1",
            mgmt_name="mds",
            domain_name="Branch",
            uid="gw-scale-1",
            name="gw-scale-1",
            type="simple-gateway",
            is_policy_target=True,
            interfaces=[
                {
                    "name": "eth0",
                    "ipv4-address": "198.51.100.2",
                    "ipv4-mask-length": 24,
                    "topology": {"leads-to-internet": True},
                },
                {
                    "name": "eth1",
                    "ipv4-address": "10.90.0.1",
                    "ipv4-mask-length": 24,
                    "topology": "internal",
                    "topology-settings": {
                        "ip-address-behind-this-interface": "specific",
                        "specific-network": {"uid": "u-spec-net-1", "name": "Spec_Net_1"},
                    },
                },
            ],
            raw_data={"vpn-settings": {"vpn-domain": {"uid": "u-vpn-excl-grp", "name": "VPN_Excl_Group"}}},
        )
        await cache.replace_domain_assets("mds", "Branch", [gw_asset])

        recorded_calls = _assert_filtered_get_objects_spy(cache)
        api_mock = FileReplayApiMock()

        async def _noop_refresh(**_kw: Any) -> Any:
            return None

        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            entries, _ = await _extract_domain_topology_entries(
                api=api_mock,
                cache=cache,
                rulebase_refresh=None,
                now_fn=lambda: datetime.now(UTC),
                mgmt_name="mds",
                domain_name="Branch",
                assets=[gw_asset],
                objects=None,
                allow_live_detail=False,
                force_object_refresh=False,
            )
            diags = await get_topology_diagnostics(
                cache,
                refresh_topology_fn=_noop_refresh,  # type: ignore[arg-type]
                mgmt_name="mds",
                domain="Branch",
                cache_mode="cache",
            )
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        total_hydrated = sum(cnt for _, _, cnt in recorded_calls)
        assert total_hydrated <= 25, f"Expected O(referenced) hydration <= 25, got {total_hydrated}"
        assert peak_bytes < 25 * 1024 * 1024, f"tracemalloc peak {peak_bytes} exceeded 25 MB"
        assert isinstance(diags, list)
        cidrs = {e.cidr_or_range for e in entries}
        assert "10.90.0.0/16" in cidrs
        assert "10.91.0.0/24" in cidrs
        assert "10.91.1.0/24" not in cidrs
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-042-3")
@pytest.mark.asyncio
async def test_targeted_loader_case_insensitive_unicode_overlays_composite_ids_and_chunking_gt_500(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Targeted BFS resolves Unicode, >500-ref SQLite chunks, `:` composite IDs, and `WriteSession` rename shadowing."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'loader_edge.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        # 620 members in one group forces > 500 chunking on SQLite (under SQLite 999-bind limit).
        huge_members = [
            CPObject(
                uid=f"m-{i:04d}",
                name=f"Member_{i:04d}",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                ipv4_address=f"10.10.{i // 250}.{(i % 250) + 1}",
            )
            for i in range(620)
        ]
        db_objs = [
            *huge_members,
            CPObject(
                uid="u-huge-grp",
                name="G_Huge_620",
                type="group",
                mgmt_name="mds",
                domain_name="DomA",
                members=[m.uid for m in huge_members],
            ),
            # Same-named object in both Global and DomA -> DomA wins.
            CPObject(
                uid="u-glob-edge",
                name="Edge_Net",
                type="network",
                mgmt_name="mds",
                domain_name="Global",
                subnet4="192.168.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-local-edge",
                name="Edge_Net",
                type="network",
                mgmt_name="mds",
                domain_name="DomA",
                subnet4="10.20.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-glob-only",
                name="G_Global_Only",
                type="network",
                mgmt_name="mds",
                domain_name="Global",
                subnet4="172.16.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-uni",
                name="Привет_Сеть",
                type="network",
                mgmt_name="mds",
                domain_name="DomA",
                subnet4="10.30.0.0",
                mask_length4=16,
            ),
            CPObject(
                uid="u-colon",
                name="VPN:Custom:Zone",
                type="network",
                mgmt_name="mds",
                domain_name="DomA",
                subnet4="10.40.0.0",
                mask_length4=24,
            ),
            CPObject(uid="cyc-a", name="Cyc_A", type="group", mgmt_name="mds", domain_name="DomA", members=["cyc-b"]),
            CPObject(uid="cyc-b", name="Cyc_B", type="group", mgmt_name="mds", domain_name="DomA", members=["cyc-a"]),
            # Targets for WriteSession overlay rename / edit / delete tests.
            CPObject(
                uid="u-rename",
                name="OldName",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                ipv4_address="10.50.0.1",
            ),
            CPObject(
                uid="u-del",
                name="Deleted_Host",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                ipv4_address="10.50.0.2",
            ),
            CPObject(
                uid="97aeb369-9aea-11d5-bd16-0090272ccb30",
                name="UUID_Indexed_Net",
                type="network",
                mgmt_name="mds",
                domain_name="DomA",
                subnet4="10.60.0.0",
                mask_length4=24,
            ),
        ]
        await cache.upsert_objects(db_objs)

        overlay = SessionOverlay(mgmt_name="mds", domain_name="DomA")
        overlay.record_object_upsert(
            CPObject(
                uid="u-ws-new",
                name="WS_New_Host",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                ipv4_address="10.50.0.99",
            )
        )
        overlay.record_object_upsert(
            CPObject(
                uid="u-rename",
                name="NewName",
                type="host",
                mgmt_name="mds",
                domain_name="DomA",
                ipv4_address="10.50.0.11",
            )
        )
        overlay.record_object_delete(uid="u-del")

        ws = WriteSession(
            mgmt_name="mds",
            domain_name="DomA",
            sid="ws-secret-sid",
            server_ip="10.0.0.1",
            overlay=overlay,
        )

        # Lower soft warning threshold and spy on ObjectQuery.case_insensitive usage.
        monkeypatch.setattr(loader_mod, "_TOPOLOGY_HYDRATED_WARNING_THRESHOLD", 100)
        caplog.set_level(logging.WARNING)
        seen_queries: list[ObjectQuery] = []
        orig_get_objects = cache.get_objects

        async def _spy_get_objects(*args: Any, **kwargs: Any) -> list[CPObject]:
            q = kwargs.get("query")
            if isinstance(q, ObjectQuery):
                seen_queries.append(q)
            return await orig_get_objects(*args, **kwargs)

        cache.get_objects = _spy_get_objects  # type: ignore[method-assign]

        with write_session_context(ws):
            loaded = await _load_targeted_objects_from_cache(
                cache,
                "mds",
                "DomA",
                seed_refs=[
                    ("u-huge-grp", "G_Huge_620"),
                    ("97AEB369-9AEA-11D5-BD16-0090272CCB30", None),
                    (None, "edge_net"),
                    (None, "mds:DomA:VPN:Custom:Zone"),
                    (None, "mds:Global:G_Global_Only"),
                    (None, "привет_сеть"),
                    ("cyc-a", None),
                    (None, "OldName"),  # Must NOT return stale DB OldName after overlay rename -> NewName!
                    (None, "newname"),
                    ("u-del", "Deleted_Host"),
                    (None, "ws_new_host"),
                ],
                apply_overlay=True,
            )

        uids = {o.uid for o in loaded}
        names = {o.name for o in loaded}
        assert "u-huge-grp" in uids
        assert "97aeb369-9aea-11d5-bd16-0090272ccb30" in uids
        assert sum(1 for u in uids if u.startswith("m-")) == 620
        assert "u-uni" in uids
        assert "u-colon" in uids
        assert "u-glob-only" in uids
        assert "cyc-a" in uids and "cyc-b" in uids
        assert "u-ws-new" in uids
        assert "u-del" not in uids
        assert "NewName" in names
        assert "OldName" not in names
        # UUID-shaped uids query with case_insensitive=False for index usage; non-UUIDs and names keep case_insensitive=True.
        uuid_queries = [q for q in seen_queries if q.uids and "97aeb369-9aea-11d5-bd16-0090272ccb30" in q.uids]
        assert uuid_queries and all(q.case_insensitive is False for q in uuid_queries)
        name_queries = [q for q in seen_queries if q.names]
        assert name_queries and all(q.case_insensitive is True for q in name_queries)
        # Global comes before local so _index_objects prefers local u-local-edge over u-glob-edge.
        edge_domains = [o.domain_name for o in loaded if o.name == "Edge_Net"]
        assert edge_domains == ["Global", "DomA"]
        assert any("large object closure" in r.message for r in caplog.records)
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-042-4")
@pytest.mark.asyncio
async def test_domain_rulebase_context_extracts_rule_terms_and_hydrates_seed_deltas_incrementally(
    tmp_path: Any,
) -> None:
    """`_DomainRulebaseContext.get_domain_index()` filters sentinels/IPs and loads only incremental term deltas."""
    db = DatabaseManager(f"sqlite+aiosqlite:///{tmp_path / 'rulebase_ctx.sqlite'}")
    await db.initialize()
    cache = SqlCacheAdapter(db)

    try:
        await cache.upsert_objects(
            [
                CPObject(uid="u-seed-ep", name="Seed_Ep_A", type="host", mgmt_name="mds", domain_name="DomA"),
                CPObject(uid="u-rule-src", name="Rule_Src_Net", type="network", mgmt_name="mds", domain_name="DomA"),
                CPObject(uid="u-inst-grp", name="Gw_Install_Grp", type="group", mgmt_name="mds", domain_name="DomA"),
                CPObject(uid="u-nat-orig", name="Nat_Orig_Host", type="host", mgmt_name="mds", domain_name="DomA"),
                CPObject(
                    uid="u-disabled",
                    name="Disabled_Only_Net",
                    type="network",
                    mgmt_name="mds",
                    domain_name="DomA",
                ),
            ]
        )
        gw_asset = Asset(
            id="mds:DomA:gw-1",
            asset_id="mds:DomA:gw-1",
            mgmt_name="mds",
            domain_name="DomA",
            uid="gw-1",
            name="gw-1",
            type="simple-gateway",
            is_policy_target=True,
        )
        snap = DomainRulebaseSnapshot(
            mgmt_name="mds",
            domain_name="DomA",
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds",
                    domain_name="DomA",
                    uid="ar-1",
                    layer_uid="l1",
                    layer_name="Network",
                    rule_number="1",
                    enabled=True,
                    source=["Rule_Src_Net", "10.1.0.0/24", "Any"],
                    destination=["10.2.0.5", "2001:db8::/64"],
                    install_on=["gw-1", "Gw_Install_Grp", "Policy Targets"],
                    action="Accept",
                ),
                AccessRuleEntry(
                    mgmt_name="mds",
                    domain_name="DomA",
                    uid="ar-dis",
                    layer_uid="l1",
                    layer_name="Network",
                    rule_number="2",
                    enabled=False,
                    source=["Disabled_Only_Net"],
                    destination=["Any"],
                    action="Accept",
                ),
            ],
            nat_rules=[
                NatRuleEntry(
                    mgmt_name="mds",
                    domain_name="DomA",
                    uid="nr-1",
                    package_uid="pkg-1",
                    package_name="Std",
                    rule_number="1",
                    enabled=True,
                    original_source="Nat_Orig_Host",
                    original_destination="Any",
                    translated_source="Original",
                    translated_destination="10.9.9.1-10.9.9.10",
                )
            ],
        )

        recorded_calls = _assert_filtered_get_objects_spy(cache)
        ctx = _DomainRulebaseContext(
            cache=cache,
            rulebase_refresh=None,
            assets_by_dom={("mds", "DomA"): [gw_asset]},
            global_obj_cache={},
        )

        # Call 1: only inline IPs and sentinels -> ZERO DB queries.
        await ctx.get_domain_index("mds", "DomA", seed_terms=["10.1.1.1", "Any", "Original"])
        assert recorded_calls == []

        # Call 2: adds Seed_Ep_A -> queries only Seed_Ep_A.
        by_uid, by_name = await ctx.get_domain_index("mds", "DomA", seed_terms=["Seed_Ep_A", "10.1.1.1"])
        assert "seed_ep_a" in by_name
        assert len(recorded_calls) == 2  # uids + names chunk for Seed_Ep_A

        # Repeat with same term -> ZERO extra DB queries.
        before_repeat = len(recorded_calls)
        await ctx.get_domain_index("mds", "DomA", seed_terms=["seed_ep_a"])
        assert len(recorded_calls) == before_repeat

        # Call 3: hydrate rulebase snapshot terms -> queries Rule_Src_Net, Gw_Install_Grp, Nat_Orig_Host (not Disabled).
        _, by_name2 = await ctx.get_domain_index("mds", "DomA", dom_snapshot=snap)
        assert "rule_src_net" in by_name2
        assert "gw_install_grp" in by_name2
        assert "nat_orig_host" in by_name2
        assert "disabled_only_net" not in by_name2
    finally:
        await db.close()


@pytest.mark.spec("SCN-TOPO-043-1", "SCN-TOPO-043-2")
@pytest.mark.asyncio
async def test_singular_first_name_lookup_and_bounded_show_objects_fallback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """O(1) typed commands precede `show-objects`, `show-objects` caps at 5 pages + 1 `show-object`, and fatal errors propagate."""
    api_mock = FileReplayApiMock()
    api_mock._domain_data["Branch"]["show-networks"]["objects"].append(
        {"uid": "uid-n1", "name": "Typed_Net", "type": "network", "subnet4": "10.11.0.0", "mask-length4": 16}
    )
    api_mock._domain_data["Branch"]["show-hosts"]["objects"].append(
        {"uid": "uid-h1", "name": "Typed_Host", "type": "host", "ipv4-address": "10.11.0.5"}
    )

    # SCN-TOPO-043-1: Typed objects resolve without touching show-objects.
    net_res = await _fetch_single_topology_object_raw(api_mock, "mds", "Branch", None, "Typed_Net")
    host_res = await _fetch_single_topology_object_raw(api_mock, "mds", "Branch", None, "Typed_Host")
    assert net_res is not None and net_res[1]["uid"] == "uid-n1"
    assert host_res is not None and host_res[1]["uid"] == "uid-h1"
    assert api_mock.command_counts["show-objects"] == 0
    assert api_mock.command_counts["show-network"] >= 1
    assert api_mock.command_counts["show-host"] >= 1

    # SCN-TOPO-043-2 (Case A): Rare type / case mismatch stops early on page 2 with details_level='standard' + 1 full show-object.
    api_mock.reset_counters()
    seen_details: list[str] = []
    seen_offsets: list[int] = []
    rare_pages = [
        {"uid": "u-miss-1", "name": "Rare_Other_1", "type": "dns-domain"},
        {"uid": "u-miss-2", "name": "Rare_Other_2", "type": "dns-domain"},
        {"uid": "u-rare-hit", "name": "Rare_Target", "type": "dns-domain"},
        {"uid": "u-miss-4", "name": "Rare_Other_4", "type": "dns-domain"},
    ]

    def _rare_show_objects(ctx: Any) -> dict[str, Any]:
        payload = ctx.payload
        seen_details.append(str(payload.get("details-level") or ""))
        off = int(payload.get("offset", 0))
        seen_offsets.append(off)
        page = rare_pages[off : off + 2]
        return {
            "objects": page,
            "from": off + 1 if page else 0,
            "to": off + len(page),
            "total": len(rare_pages),
        }

    api_mock.register_command_override("show-objects", _rare_show_objects)
    api_mock.register_command_override(
        "show-object",
        lambda ctx: {
            "object": {
                "uid": ctx.payload["uid"],
                "name": "Rare_Target",
                "type": "dns-domain",
                "is-sub-domain": True,
            }
        },
    )
    rare_res = await _fetch_single_topology_object_raw(api_mock, "mds", "Branch", None, "rare_target")
    assert rare_res is not None and rare_res[1]["uid"] == "u-rare-hit"
    assert seen_details and all(d == "standard" for d in seen_details)
    assert api_mock.command_counts["show-objects"] == 2
    assert api_mock.command_counts["show-object"] == 1

    # SCN-TOPO-043-2 (Case B): Missing match across >5 pages stops at cap=5 and logs paging_limit_exceeded warning.
    api_mock.reset_counters()
    caplog.clear()
    caplog.set_level(logging.WARNING)
    many_pages = [{"uid": f"u-sub-{i}", "name": f"SubMatch_{i}", "type": "dns-domain"} for i in range(14)]

    def _paged_show_objects(ctx: Any) -> dict[str, Any]:
        payload = ctx.payload
        off = int(payload.get("offset", 0))
        page = many_pages[off : off + 2]
        return {
            "objects": page,
            "from": off + 1 if page else 0,
            "to": off + len(page),
            "total": len(many_pages),
        }

    api_mock.register_command_override("show-objects", _paged_show_objects)
    cap_res = await _fetch_single_topology_object_raw(api_mock, "mds", "Branch", None, "SubMatch")
    assert cap_res is None
    assert api_mock.command_counts["show-objects"] == _TOPOLOGY_SHOW_OBJECTS_FALLBACK_MAX_PAGES
    assert any("page cap" in r.message for r in caplog.records)

    # Case B2: Explicit ApiQueryResult(code='paging_limit_exceeded') emits warning without erroring.
    caplog.clear()
    mock_api = MagicMock()
    mock_api.api_call = AsyncMock(
        return_value=ApiCallResult(success=False, status_code=404, error_code="generic_err_object_not_found")
    )
    mock_api.api_query = AsyncMock(return_value=ApiQueryResult(success=False, code="paging_limit_exceeded", total=5000))
    assert await _fetch_single_topology_object_raw(mock_api, "mds", "Branch", None, "TooManyMatches") is None
    assert any("exceeded page cap" in r.message for r in caplog.records)

    # Case C: Per-command 403 RBAC or 400 invalid-parameter on show-group warns and continues typed cascade.
    api_mock.clear_command_overrides()
    for err_status, err_code in (
        (403, "generic_err_permissions_denied"),
        (400, "generic_err_invalid_parameter"),
    ):
        api_mock.reset_counters()
        caplog.clear()
        caplog.set_level(logging.WARNING)
        api_mock.register_command_override(
            "show-group",
            lambda _ctx, st=err_status, ec=err_code: ApiCallResult(
                success=False, status_code=st, error_code=ec, error_message="denied or unsupported"
            ),
        )
        res_after_skip = await _fetch_single_topology_object_raw(api_mock, "mds", "Branch", None, "Typed_Net")
        assert res_after_skip is not None and res_after_skip[1]["uid"] == "uid-n1"
        assert api_mock.command_counts["show-objects"] == 0
        assert any("continuing cascade" in r.message for r in caplog.records)

    # Case D: Non-recoverable 500 error aborts typed cascade fail-closed without calling show-objects.
    err500_api = MagicMock()
    err500_api.api_call = AsyncMock(
        return_value=ApiCallResult(success=False, status_code=500, error_code="generic_server_error")
    )
    err500_api.api_query = AsyncMock()
    caplog.clear()
    caplog.set_level(logging.WARNING)
    assert await _fetch_single_topology_object_raw(err500_api, "mds", "Branch", None, "ServerErrObj") is None
    assert err500_api.api_call.await_count == 1
    assert err500_api.api_query.await_count == 0
    assert any("aborted on non-recoverable API error" in r.message for r in caplog.records)

    for fatal_exc in (
        ServerIdentityError("cert mismatch"),
        AuthenticationError("bad creds"),
        TransportError("socket drop"),
        SessionError("sid expired"),
    ):
        err_api = MagicMock()
        err_api.api_call = AsyncMock(side_effect=fatal_exc)
        with pytest.raises(type(fatal_exc)):
            await _fetch_single_topology_object_raw(err_api, "mds", "Branch", None, "AnyName")
