"""Branch coverage tests for rulebase refresh, client facade, typed cache sync, and topology internals."""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.client.rulebase_reports import ClientRulebaseReportsMixin
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import WriteSession, write_session_context
from arodonata.core.events import DomainSyncProgressEvent, DomainSyncSkippedEvent, SyncCompletedEvent, SyncStartedEvent
from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import DomainInfo, DomainSyncState, RefreshOutcome
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebasePackageLayerEntry,
    ThreatRuleEntry,
)
from arodonata.core.ports import ApiCallResult
from arodonata.core.services._typed_cache_sync import (
    _extract_show_changes_pagination,
    apply_typed_context_overlay,
    can_try_incremental,
    extract_changes_from_show_changes,
    try_incremental_sync,
    unwrap_change_item,
)
from arodonata.core.services.sync_coordinator import DomainProbeResult
from arodonata.core.services.topology.extractor import (
    _compute_trusted_object_domains,
    _extract_vs_static_route_entries,
    _NormalizedInterface,
)
from arodonata.core.services.topology.normalizer import (
    _extract_policy_candidates_from_raw,
    _extract_timestamp_posix,
    _parse_route_destination,
    _parse_route_nexthop_and_interface,
)
from arodonata.core.services.topology.policy_rules import (
    _is_explicit_rule_terms,
    _normalize_install_on_tokens,
    _resolve_gateway_policy_metadata,
)
from arodonata.rulebase.refresh import RulebaseRefreshService


class _FakeRulebaseClient(ClientRulebaseReportsMixin):
    def __init__(self) -> None:
        self._settings = ArodonataSettings(
            mgmt_names=["mds1"], mgmt_servers=["10.0.0.1"], api_keys=["k1"], api_version="2.0"
        )
        self._cache = MagicMock()
        self._rulebase_refresh = MagicMock()
        self._rulebase_source = MagicMock()
        self._api = MagicMock()
        self._api_reference = None
        self._now = lambda: datetime(2026, 1, 1)

    async def _ensure_initialized(self) -> None:
        return None


@pytest.mark.asyncio
async def test_rulebase_refresh_and_client_facade_branches() -> None:
    """Cover `RulebaseRefreshService` fresh/partial-fresh splits and `ClientRulebaseReportsMixin` filter branches."""
    settings = ArodonataSettings(mgmt_names=["mds1"], mgmt_servers=["10.0.0.1"], api_keys=["k1"])
    dom_fresh = DomainInfo(mgmt_name="mds1", uid="d1", name="FreshDom")
    dom_stale = DomainInfo(mgmt_name="mds1", uid="d2", name="StaleDom")

    cache = MagicMock()
    cache.get_sync_state = AsyncMock(
        side_effect=lambda _m, d, _s, _t: (
            DomainSyncState(mgmt_name="mds1", domain_name=d, scope="rulebase", item_type="*", status="ok")
            if d == "FreshDom"
            else None
        )
    )
    cache.get_domain_rulebase_packages = AsyncMock(
        return_value=DomainRulebaseSnapshot(mgmt_name="mds1", domain_name="StaleDom")
    )
    cache.upsert_domain_rulebase_layers = AsyncMock()

    coordinator = MagicMock()
    coordinator.resolve_target_domains = AsyncMock(return_value=[dom_fresh, dom_stale])
    coordinator.probe_domain_staleness = AsyncMock(
        return_value=DomainProbeResult(
            mgmt_name="mds1",
            domain=dom_fresh,
            stale_types=[],
            fresh_types=["*"],
            existing_states={},
        )
    )
    coordinator.is_domain_invalidated = MagicMock(return_value=False)
    coordinator.collect_discovery_failures = AsyncMock(return_value=({}, []))

    async def _fake_stream_ensure(**_kw: Any) -> Any:
        yield SyncStartedEvent(scope="rulebase", mgmt_name="mds1", message="start", total=1)
        yield DomainSyncProgressEvent(
            scope="rulebase", mgmt_name="mds1", domain="StaleDom", item_type="packages", message="prog"
        )
        yield SyncCompletedEvent(
            scope="rulebase",
            mgmt_name="mds1",
            processed=3,
            total=3,
            message="done",
            details={
                "refreshed_domains": ["mds1:StaleDom"],
                "skipped_domains": [],
                "failed_domains": {},
                "total_items": 3,
            },
        )

    coordinator.stream_ensure = _fake_stream_ensure

    async def _fake_ensure(**kw: Any) -> RefreshOutcome:
        handler = kw["handler"]
        probe = DomainProbeResult(
            mgmt_name="mds1",
            domain=dom_stale,
            stale_types=["package:access:MissingPkg"],
            fresh_types=[],
            existing_states={},
        )
        await handler(probe, AsyncMock())
        return RefreshOutcome(scope="rulebase", refreshed_domains=["mds1:StaleDom"])

    coordinator.ensure = _fake_ensure

    svc = RulebaseRefreshService(settings=settings, api=MagicMock(), cache=cache, coordinator=coordinator)
    events = [ev async for ev in svc.stream_refresh_policy_packages(mode="smart")]
    assert any(isinstance(e, DomainSyncSkippedEvent) for e in events)
    assert isinstance(events[-1], SyncCompletedEvent) and events[-1].details["total_items"] == 3

    # Also exercise refresh_package_rulebase cache, fresh skip, and missing-pkg empty state branches
    out_cache = await svc.refresh_package_rulebase("mds1", "FreshDom", "Std", mode="cache")
    assert out_cache.skipped_domains == ["mds1:FreshDom"]

    coordinator.resolve_target_domains = AsyncMock(return_value=[dom_fresh])
    out_smart_fresh = await svc.refresh_package_rulebase("mds1", "FreshDom", "Std", mode="smart")
    assert out_smart_fresh.skipped_domains == ["mds1:FreshDom"]

    svc.refresh_policy_packages = AsyncMock(
        return_value=RefreshOutcome(scope="rulebase", refreshed_domains=["mds1:StaleDom"])
    )  # type: ignore[method-assign]
    out_missing_pkg = await svc.refresh_package_rulebase("mds1", "StaleDom", "MissingPkg", mode="refresh")
    assert out_missing_pkg.refreshed_domains == []
    assert "mds1:StaleDom" in out_missing_pkg.failed_domains
    assert "MissingPkg" in out_missing_pkg.failed_domains["mds1:StaleDom"]
    cache.upsert_domain_rulebase_layers.assert_not_awaited()

    # ClientRulebaseReportsMixin rule filters & warm helper & api version fallback
    client = _FakeRulebaseClient()
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1", domain_name="Corp", uid="ar1", name="R1", layer_uid="lu1", layer_name="Net"
            )
        ],
        nat_rules=[
            NatRuleEntry(
                mgmt_name="mds1", domain_name="Corp", uid="nr1", name="N1", package_uid="pu1", package_name="Std"
            )
        ],
        https_rules=[
            HttpsRuleEntry(
                mgmt_name="mds1", domain_name="Corp", uid="hr1", name="H1", layer_uid="hl1", layer_name="HTTPS"
            )
        ],
        threat_rules=[
            ThreatRuleEntry(
                mgmt_name="mds1", domain_name="Corp", uid="tr1", name="T1", layer_uid="tl1", layer_name="Threat"
            )
        ],
    )
    client._cache.get_domain_rulebase = AsyncMock(return_value=snap)
    assert len(await client.get_access_rules("mds1", "Corp", layer_uid="lu1", layer_name="Net")) == 1
    assert len(await client.get_nat_rules("mds1", "Corp", package_uid="pu1", package_name="Std")) == 1
    assert len(await client.get_https_rules("mds1", "Corp", layer_uid="hl1", layer_name="HTTPS")) == 1
    assert len(await client.get_threat_rules("mds1", "Corp", layer_uid="tl1", layer_name="Threat")) == 1
    assert await client._warm_rulebase_for_report("mds1", "System Data") is None
    assert client.resolve_api_version(None, None) == "v2"


@pytest.mark.asyncio
async def test_typed_cache_sync_edge_branches() -> None:
    """Cover `unwrap_change_item`, `extract_changes_from_show_changes`, pagination, incremental fallback, and overlay."""
    assert unwrap_change_item({"old-object": {"uid": "u1"}}) == {"uid": "u1"}
    assert unwrap_change_item("raw") == "raw"

    upserts, deleted = extract_changes_from_show_changes(
        {
            "tasks": [
                {
                    "task-details": [
                        "skip",
                        {"changes": ["skip", {"added-objects": ["bad", {"uid": "u1", "type": "host"}]}]},
                        {"modified-objects": [{"new-object": {"uid": "u2", "type": "other"}}]},
                    ]
                }
            ],
            "changes": [
                "skip",
                {"deleted-objects": ["uid-str", {"uid": "u3", "type": "other"}, {"uid": "u4", "type": "host"}]},
            ],
            "operations": {"added-objects": [{"uid": "u5", "type": "host"}]},
        },
        tracked_types={"host"},
    )
    assert dict(upserts) == {"u1": "host", "u5": "host"}
    assert set(deleted) == {"uid-str", "u4"}

    assert _extract_show_changes_pagination(
        {"tasks": [{"task-details": ["skip", {"total": 10, "to": 5, "from": 1}]}]}
    ) == (1, 5, 10)
    assert _extract_show_changes_pagination({}) == (None, None, None)

    dom = DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")
    assert (
        can_try_incremental(
            DomainProbeResult(mgmt_name="mds1", domain=dom, stale_types=[], fresh_types=[], existing_states={})
        )
        is False
    )
    st_bad = DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="host", status="failed")
    assert (
        can_try_incremental(
            DomainProbeResult(
                mgmt_name="mds1", domain=dom, stale_types=["host"], fresh_types=[], existing_states={"host": st_bad}
            )
        )
        is False
    )
    st_no_ref = DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="host", status="ok")
    assert (
        can_try_incremental(
            DomainProbeResult(
                mgmt_name="mds1", domain=dom, stale_types=["host"], fresh_types=[], existing_states={"host": st_no_ref}
            )
        )
        is False
    )

    # Empty baseline_states & from-date API failure path in try_incremental_sync
    assert (
        await try_incremental_sync(
            scope="objects",
            probe=DomainProbeResult(
                mgmt_name="mds1", domain=dom, stale_types=["host"], fresh_types=[], existing_states={}
            ),
            emit=AsyncMock(),
            api=MagicMock(),
            settings=ArodonataSettings(mgmt_names=["mds1"], mgmt_servers=["10.0.0.1"], api_keys=["k1"]),
            now_fn=lambda: datetime(2026, 1, 1),
            model_from_cp_dict=CPObject.from_cp_dict,
            get_cached_by_type=AsyncMock(),
            apply_diff_fn=AsyncMock(),
        )
        is None
    )
    api = MagicMock()
    api.api_call = AsyncMock(return_value=ApiCallResult(success=False, status_code=500, error_message="err"))
    st_date = DomainSyncState(
        mgmt_name="mds1",
        domain_name="Corp",
        scope="objects",
        item_type="host",
        status="ok",
        last_published_at=datetime(2026, 1, 1),
    )
    assert (
        await try_incremental_sync(
            scope="objects",
            probe=DomainProbeResult(
                mgmt_name="mds1", domain=dom, stale_types=["host"], fresh_types=[], existing_states={"host": st_date}
            ),
            emit=AsyncMock(),
            api=api,
            settings=ArodonataSettings(mgmt_names=["mds1"], mgmt_servers=["10.0.0.1"], api_keys=["k1"]),
            now_fn=lambda: datetime(2026, 1, 1),
            model_from_cp_dict=CPObject.from_cp_dict,
            get_cached_by_type=AsyncMock(),
            apply_diff_fn=AsyncMock(),
        )
        is None
    )

    h1 = CPObject(mgmt_name="mds1", domain_name="Global", uid="u1", name="H1", type="host")
    h2 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="u2", name="H2", type="host")
    with write_session_context(WriteSession(mgmt_name="mds1", domain_name="Global", sid="s1", server_ip="10.0.0.1")):
        assert len(apply_typed_context_overlay([h1], overlay_apply_fn=lambda _o, x, _t: x, mgmt_name="other")) == 1
        assert (
            len(apply_typed_context_overlay([h1], overlay_apply_fn=lambda _o, x, _t: x, allowed_domains=["Corp"])) == 1
        )
        assert len(apply_typed_context_overlay([h1], overlay_apply_fn=lambda _o, x, _t: x, domain_name="Corp")) == 1
        assert len(apply_typed_context_overlay([h1], overlay_apply_fn=lambda _o, x, _t: x, include_global=False)) == 1
        filtered = apply_typed_context_overlay(
            [h1, h2],
            overlay_apply_fn=lambda _o, x, _t: x,
            names=["H1"],
            uids=["u1"],
        )
        assert [i.uid for i in filtered] == ["u2", "u1"]


@pytest.mark.asyncio
async def test_topology_normalizer_policy_rules_and_extractor_branches() -> None:
    """Cover missed branches across `topology/normalizer.py`, `policy_rules.py`, and `extractor.py`."""
    # normalizer helpers
    assert (
        str(_parse_route_destination({"dest": {"ipaddr": "10.0.0.0", "subnet-mask": "255.255.255.0"}})) == "10.0.0.0/24"
    )
    assert str(_parse_route_destination({"dest": "", "default": True})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"dest": "default"})) == "0.0.0.0/0"
    assert _parse_route_destination({"dest": "bad/cidr"}) is None
    assert str(_parse_route_destination({"dest": "0.0.0.0"})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"dest": "10.1.2.3", "mask": "bad"})) == "10.1.2.3/32"
    assert _parse_route_destination({"dest": "999.999.999.999"}) is None

    nh_ip, nh_if = _parse_route_nexthop_and_interface(
        {"nexthop": [{"ipv4-address": "10.0.0.1", "interface-name": "eth0"}]}
    )
    assert str(nh_ip) == "10.0.0.1" and nh_if == "eth0"
    assert _parse_route_nexthop_and_interface({"nexthop": "not-an-ip"}) == (None, None)

    assert _extract_timestamp_posix(123.0) == 123
    assert _extract_timestamp_posix({"posix": "456"}) == 456
    assert _extract_timestamp_posix({"iso-8601": "bad"}) == 0
    assert _extract_timestamp_posix({"iso-8601": "2026-01-01T00:00:00"}) > 0
    assert _extract_timestamp_posix("789") == 789
    assert _extract_timestamp_posix("2026-01-01T00:00:00") > 0
    assert _extract_timestamp_posix("not-a-date") == 0

    cands = _extract_policy_candidates_from_raw(
        {
            "policy": {
                "cluster-members-access-policy-revision": [
                    "skip",
                    {"policy-name": "PolA", "revision": {"publish-time": {"posix": 10}}},
                ]
            },
            "access-policy-name": "PolAlt",
        }
    )
    assert len(cands) == 2
    assert _extract_policy_candidates_from_raw({"policy": "PolStr"})[0][2] == "PolStr"

    # policy_rules helpers
    assert _is_explicit_rule_terms(["Any"]) == []
    assert _is_explicit_rule_terms(["", "h1"]) == ["h1"]
    a1 = Asset(mgmt_name="mds1", domain_name="Corp", uid="gw-1", name="GW1", type="gateway", id="id1", asset_id="a1")
    o1 = CPObject(mgmt_name="mds1", domain_name="Corp", uid="o-1", name="Obj1", type="host")
    toks, is_spec = _normalize_install_on_tokens(
        ["", "gw-1", "o-1", "All"], assets_by_uid={"gw-1": a1}, obj_by_uid={"o-1": o1}
    )
    assert "gw1" in toks and "obj1" in toks and is_spec is False
    assert _normalize_install_on_tokens([], assets_by_uid={}, obj_by_uid={}) == (frozenset(), False)

    snap = DomainRulebaseSnapshot(mgmt_name="mds1", domain_name="Corp")
    snap_with_pkgs = snap.model_copy(
        update={
            "package_layers": [
                RulebasePackageLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    package_uid="pkg-1",
                    package_name="PolMember",
                    rulebase_type="access",
                    layer_uid="layer-1",
                    layer_name="Network",
                    position=0,
                )
            ]
        }
    )
    # Explicit resolution matching member candidate & empty package list
    m1 = Asset(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="m-1",
        name="M1",
        type="cluster-member",
        parent_uid="gw-1",
        raw_data={"policy": "PolMember"},
    )
    pol, pkgs, layers = await _resolve_gateway_policy_metadata(
        MagicMock(),
        MagicMock(),
        "mds1",
        "Corp",
        asset=a1,
        gateway_uid="gw-1",
        gateway_name="GW1",
        all_assets=[a1, m1],
        snapshot=snap,
    )
    assert pol == "PolMember" and pkgs == ["PolMember"] and layers == []
    pol_pkg, pkgs_pkg, layers_pkg = await _resolve_gateway_policy_metadata(
        MagicMock(),
        MagicMock(),
        "mds1",
        "Corp",
        asset=a1,
        gateway_uid="gw-1",
        gateway_name="GW1",
        all_assets=[a1, m1],
        snapshot=snap_with_pkgs,
    )
    assert pol_pkg == "PolMember" and pkgs_pkg == ["PolMember"] and layers_pkg == ["Network"]

    # extractor helpers
    cache = MagicMock()
    cache.get_sync_state = AsyncMock(
        return_value=DomainSyncState(
            mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="host", status="ok", last_session_uid="su1"
        )
    )
    cache.get_domain = AsyncMock(return_value=None)
    coord = MagicMock()
    coord.is_slice_invalidated = MagicMock(return_value=False)
    global_cache: dict[str, bool] = {}
    trusted = await _compute_trusted_object_domains(
        cache,
        coord,
        "mds1",
        "Corp",
        probe=DomainProbeResult(
            mgmt_name="mds1",
            domain=DomainInfo(mgmt_name="mds1", uid="d", name="Corp"),
            stale_types=[],
            fresh_types=["host"],
            existing_states={},
            remote_session_uid="su1",
        ),
        global_trusted_cache=global_cache,
        global_lock=asyncio.Lock(),
    )
    assert "Corp" in trusted and global_cache["mds1"] is False

    nif0 = _NormalizedInterface(
        interface_name="eth0",
        ipv4_address="10.0.0.1",
        mask_length=24,
        is_external=False,
        leads_to_dmz=False,
        behind_mode="network-defined-by-interface-ip-and-net-mask",
        specific_network_ref=None,
        specific_network_uid=None,
        specific_inline_cidr=None,
        has_explicit_topology=True,
        anti_spoofing_mode="detect",
    )
    vs_asset = Asset(mgmt_name="mds1", domain_name="Corp", uid="vs-1", name="VS1", type="virtual-system")
    entries, routed, ext_routed = _extract_vs_static_route_entries(
        mgmt_name="mds1",
        domain_name="Corp",
        asset=vs_asset,
        raw_routes=[
            {"dest": "invalid"},
            {"dest": "10.9.0.0/16", "nexthop": "10.0.0.2"},
            {"dest": "0.0.0.0/0", "interface": "eth0"},
            {"dest": "192.168.1.0/24"},
        ],
        norm_ifs=[nif0],
        connected_by_if={"eth0": (nif0, ipaddress.IPv4Network("10.0.0.0/24"))},
        installed_pol="Pol",
        pkg_names=["Pol"],
        now=datetime(2026, 1, 1),
    )
    assert len(entries) == 2 and "eth0" in routed and "eth0" in ext_routed
