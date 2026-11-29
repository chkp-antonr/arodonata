"""Targeted branch coverage unit tests for `topology` (`extractor`, `objects`, `normalizer`)."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.services.sync_coordinator import DomainProbeResult
from arodonata.core.services.topology.extractor import (
    _compute_trusted_object_domains,
    _does_sync_state_match_head,
)
from arodonata.core.services.topology.normalizer import (
    _extract_raw_routes,
    _normalize_gateway_interfaces,
    _normalize_interface,
    _parse_route_destination,
    _parse_route_nexthop_and_interface,
)
from arodonata.core.services.topology.objects import (
    _enrich_group_raw_if_needed,
    _extract_clause_refs,
    _fetch_single_topology_object_raw,
)


@pytest.mark.asyncio
async def test_topology_extractor_sync_state_and_trusted_domains() -> None:
    """Cover `extractor.py` head-match permutations and `_compute_trusted_object_domains` branches."""
    dt = datetime(2026, 11, 28, 12, 0, 0)
    assert _does_sync_state_match_head(None, dt, "s1") is False
    st_err = DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", status="failed")
    assert _does_sync_state_match_head(st_err, dt, "s1") is False

    st_ok = DomainSyncState(
        mgmt_name="mds1",
        domain_name="Corp",
        scope="objects",
        status="ok",
        last_published_at=dt,
        last_session_uid="s1",
        synced_at=dt,
    )
    assert _does_sync_state_match_head(st_ok, None, "s1") is True
    assert _does_sync_state_match_head(st_ok, None, "s2") is False
    assert _does_sync_state_match_head(st_ok, None, None) is False

    st_no_meta = DomainSyncState(
        mgmt_name="mds1",
        domain_name="Corp",
        scope="objects",
        status="ok",
        synced_at=dt,
    )
    assert _does_sync_state_match_head(st_no_meta, None, None) is True

    # force_object_refresh short-circuit
    cache = MagicMock()
    coord = MagicMock()
    assert await _compute_trusted_object_domains(cache, coord, "mds1", "Corp", force_object_refresh=True) == set()

    # Non-Global complete cache with probe + missing Global domain + global_lock + global_trusted_cache hit
    cache.get_sync_state = AsyncMock(return_value=st_ok)
    cache.get_domain = AsyncMock(return_value=None)
    coord.is_slice_invalidated.return_value = False
    g_cache: dict[str, bool] = {}
    trusted = await _compute_trusted_object_domains(
        cache,
        coord,
        "mds1",
        "Corp",
        probe=DomainProbeResult(
            mgmt_name="mds1",
            domain=DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp"),
            stale_types=[],
            fresh_types=[],
            existing_states={},
            remote_published_at=dt,
            remote_session_uid="s1",
        ),
        global_trusted_cache=g_cache,
        global_lock=asyncio.Lock(),
    )
    assert trusted == {"Corp"} and g_cache["mds1"] is False

    # Second call hits cached global_trusted_cache without calling cache.get_domain again, using dom_info probe path
    coord.probe_domain_staleness = AsyncMock(return_value=MagicMock(is_stale=False))
    trusted2 = await _compute_trusted_object_domains(
        cache,
        coord,
        "mds1",
        "Corp",
        dom_info=DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp"),
        global_trusted_cache={"mds1": True},
    )
    assert trusted2 == {"Corp", "Global"}


@pytest.mark.asyncio
async def test_topology_objects_enrichment_and_single_fetch_fallbacks() -> None:
    """Cover `objects.py` `_enrich_group_raw_if_needed`, `_fetch_single_topology_object_raw`, and `_extract_clause_refs`."""
    api = MagicMock()

    async def _api_call(_mgmt: str, cmd: str, payload: dict[str, Any], **_kw: Any) -> ApiCallResult:
        if cmd == "show-group" and payload.get("uid") == "g-1":
            return ApiCallResult(success=True, status_code=200, data={"uid": "g-1", "members": ["h1"]})
        if cmd == "show-group-with-exclusion" and payload.get("uid") == "ge-1":
            return ApiCallResult(success=True, status_code=200, data={"uid": "ge-1", "include": [{"uid": "h1"}]})
        if cmd == "show-object":
            return ApiCallResult(success=False, status_code=404, data={})
        if cmd == "show-host" and payload.get("name") == "FallbackHost":
            return ApiCallResult(success=True, status_code=200, data={"uid": "fh-1", "name": "FallbackHost"})
        return ApiCallResult(success=False, status_code=404, data={})

    api.api_call = AsyncMock(side_effect=_api_call)

    g_enr = await _enrich_group_raw_if_needed(api, "mds1", "Corp", {"uid": "g-1", "type": "group"})
    assert g_enr["members"] == ["h1"]
    ge_enr = await _enrich_group_raw_if_needed(api, "mds1", "Corp", {"uid": "ge-1", "type": "group-with-exclusion"})
    assert ge_enr["include"] == [{"uid": "h1"}]

    # ServerIdentityError must propagate from _enrich_group_raw_if_needed
    api_id_err = MagicMock()
    api_id_err.api_call = AsyncMock(side_effect=ServerIdentityError("bad pin"))
    with pytest.raises(ServerIdentityError):
        await _enrich_group_raw_if_needed(api_id_err, "mds1", "Corp", {"uid": "g-1", "type": "group"})

    # Case-insensitive match via api_query show-objects
    api.api_query = AsyncMock(
        return_value=ApiQueryResult(success=True, objects=[{"uid": "obj-ci", "name": "TargetNet", "type": "network"}])
    )
    res_ci = await _fetch_single_topology_object_raw(api, "mds1", "Corp", None, "targetnet")
    assert res_ci is not None and res_ci[1]["uid"] == "obj-ci"

    # Empty name/uid returns None immediately
    assert await _fetch_single_topology_object_raw(api, "mds1", "Corp", None, None) is None

    # Failed api_query falls back to typed show-* command loop (hits show-host)
    api.api_query = AsyncMock(return_value=ApiQueryResult(success=False, objects=[]))
    res_fb = await _fetch_single_topology_object_raw(api, "mds1", "Corp", None, "FallbackHost")
    assert res_fb is not None and res_fb[1]["uid"] == "fh-1"

    # _extract_clause_refs strings, dicts, and blanks
    assert _extract_clause_refs(["u-raw", {"uid": "u-d", "name": "N"}, {"name": ""}, ""]) == [
        ("u-raw", None),
        ("u-d", "N"),
    ]


def test_topology_normalizer_interfaces_routes_and_nexthop() -> None:
    """Cover `normalizer.py` interface topology string/dict formats, VSX defaults, routes wrappers, and nexthop shapes."""
    if_auto = _normalize_interface(
        {
            "name": "eth0",
            "ipv4-address": "203.0.113.1",
            "ipv4-mask-length": 24,
            "topology": "automatic",
            "topology-automatic-calculation": "external",
        }
    )
    assert if_auto is not None and if_auto.is_external is True

    if_spec = _normalize_interface(
        {
            "name": "eth1",
            "ipv4-address": "10.1.0.1",
            "ipv4-mask-length": 24,
            "topology": {
                "specific-network": {"subnet4": "10.1.0.0", "mask-length4": 24},
            },
            "topology-settings": {
                "ip-address-behind-this-interface": "network defined by specific network",
                "specific-network": {"ipv4-address": "10.9.9.9"},
            },
        }
    )
    assert if_spec is not None and if_spec.specific_inline_cidr in ("10.1.0.0/24", "10.9.9.9/32")

    vsx_asset = Asset(
        mgmt_name="mds1",
        domain_name="Corp",
        uid="vs-1",
        name="vsx-vfw-1",
        type="virtual-system",
        interfaces=[{"name": "eth2", "ipaddr": "10.2.0.1", "netmask": "255.255.255.0"}],
    )
    vs_ifs = _normalize_gateway_interfaces(vsx_asset)
    assert len(vs_ifs) == 1 and vs_ifs[0].behind_mode == "network defined by the interface ip and net mask"

    raw_routes = _extract_raw_routes(
        {
            "routes_installed": {
                "objects": [
                    {
                        "owned-object": {
                            "dest": {"ipaddr": "10.5.0.0", "netmask": "255.255.0.0"},
                            "nexthop": [{"gateway": "10.1.0.254", "interface-name": "eth1"}],
                        }
                    }
                ]
            }
        }
    )
    assert len(raw_routes) == 1
    assert str(_parse_route_destination(raw_routes[0])) == "10.5.0.0/16"
    nh_ip, nh_if = _parse_route_nexthop_and_interface(raw_routes[0])
    assert str(nh_ip) == "10.1.0.254" and nh_if == "eth1"

    assert str(_parse_route_destination({"type": "default"})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"dest": "default"})) == "0.0.0.0/0"
    assert str(_parse_route_destination({"dest": "0.0.0.0"})) == "0.0.0.0/0"
    assert _parse_route_destination({"dest": "not-an-ip/99"}) is None
    assert _parse_route_destination({}) is None
    nh_bad_ip, expl_if = _parse_route_nexthop_and_interface(
        {"interface": {"officialname": "bond1.10"}, "nexthop": "not-ip"}
    )
    assert nh_bad_ip is None and expl_if == "bond1.10"
