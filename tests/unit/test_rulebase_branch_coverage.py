"""Targeted branch coverage unit tests for `rulebase` (`filter`, `pager`, `source`)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.core.errors import AmbiguousLayerName, DomainNotFoundError
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    DomainRulebaseSnapshot,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
)
from arodonata.core.models.services import CPService
from arodonata.rulebase.filter import (
    _build_matching_object_identifiers,
    _parse_filter_tokens,
    _port_matches_str,
    _rule_ref_values,
    _service_matches_term,
    filter_numbered_rulebase,
    format_rules_markdown,
    rule_matches_filter,
)
from arodonata.rulebase.models import NumberedLayerRulebase, NumberedRule, NumberedSection
from arodonata.rulebase.pager import (
    _enrich_rule_raw_data,
    _extract_track_name,
    _resolve_ref_list,
    _resolve_ref_name,
    _resolve_ref_uid,
)
from arodonata.rulebase.source import CachedRulebaseSource


def test_rulebase_filter_port_service_ip_tokens_and_markdown() -> None:
    """Cover `rulebase.filter` token parsing, range matching, NAT/service refs, and negated markdown formatting."""
    assert _port_matches_str("8000-8090", "8050") is True
    assert _port_matches_str("8000-8090", "9000") is False
    assert _port_matches_str("bad-range", "80") is False

    svc_range = CPService(
        mgmt_name="mds1", domain_name="Corp", uid="s-rng", name="HighPorts", type="service-tcp", port="8000-8090"
    )
    assert _service_matches_term(svc_range, "tcp") is True
    assert _service_matches_term(svc_range, "tcp/8050") is True
    assert _service_matches_term(svc_range, "8050") is True
    assert _service_matches_term(svc_range, "udp/8050") is False
    assert _service_matches_term(svc_range, "unknown-term") is False

    # Unmatched quote falls back cleanly to whitespace split
    toks = _parse_filter_tokens('name:"unterminated src:10.0.0.1 enabled:false rule:2 track:Log install:gw1')
    assert ("enabled", "false") in toks
    assert ("rule", "2") in toks
    assert _parse_filter_tokens("   ") == []

    # Group hierarchy reverse expansion & blank term handling
    host_a = CPObject(
        mgmt_name="mds1", domain_name="Corp", uid="h-1", name="hWeb", type="host", ipv4_address="10.1.1.10"
    )
    grp_a = CPObject(mgmt_name="mds1", domain_name="Corp", uid="g-1", name="GrpWeb", type="group", members=["hWeb"])
    assert _build_matching_object_identifiers("   ", [host_a, grp_a]) == set()
    ids = _build_matching_object_identifiers("10.1.1.0/24", [host_a, grp_a])
    assert {"hweb", "h-1", "grpweb", "g-1"}.issubset(ids)

    acc_rule = NumberedRule(
        uid="r-acc",
        name="WebAccess",
        rule_number="2",
        rulebase_type="access",
        enabled=False,
        action="Accept",
        track="Log",
        install_on=["gw1"],
        source=["GrpWeb"],
        destination=["10.9.9.9"],
        service=["HighPorts"],
        source_negate=True,
        destination_negate=True,
        service_negate=True,
        comments="prod web",
        raw_data={"source": ["h-1", {"uid": "h-raw", "name": "RawName"}]},
    )
    assert "h-raw" in _rule_ref_values(acc_rule, "source")

    nat_rule = NumberedRule(
        uid="r-nat",
        name="NatHide",
        rule_number="1",
        rulebase_type="nat",
        method="hide",
        original_source="hWeb",
        original_destination="Any",
        original_service="8050",
        translated_source="NatIP",
        translated_destination="Original",
        translated_service="Original",
    )
    assert "natip" in _rule_ref_values(nat_rule, "source")
    assert "original" in _rule_ref_values(nat_rule, "destination")
    assert "8050" in _rule_ref_values(nat_rule, "service")

    assert rule_matches_filter(acc_rule, [], objects=[host_a, grp_a], services=[svc_range]) is True
    assert rule_matches_filter(acc_rule, _parse_filter_tokens("enabled:true"), objects=[host_a, grp_a]) is False
    assert (
        rule_matches_filter(
            acc_rule,
            _parse_filter_tokens(
                "uid:r-acc number:2 name:web action:accept track:log install:gw1 comment:prod src:10.1.1.10 svc:tcp/8050"
            ),
            objects=[host_a, grp_a],
            services=[svc_range],
        )
        is True
    )
    assert rule_matches_filter(acc_rule, _parse_filter_tokens("dst:nonexistent"), objects=[host_a, grp_a]) is False
    assert (
        rule_matches_filter(acc_rule, _parse_filter_tokens("notpresent"), objects=[host_a, grp_a], services=[svc_range])
        is False
    )

    # Precomputed index path via filter_numbered_rulebase + negated markdown + NAT markdown
    sec = NumberedSection(uid="sec-1", name="EdgeSec", range_label="1-2", rules=[acc_rule])
    md_acc = format_rules_markdown("Network", "access", [acc_rule], sections=[sec])
    assert "NOT (GrpWeb)" in md_acc and "EdgeSec" in md_acc
    md_nat = format_rules_markdown("Standard", "nat", [nat_rule])
    assert "NatHide" in md_nat and "| # | Name |" in md_nat
    lyr_rb = NumberedLayerRulebase(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        rulebase_type="access",
        sections=[sec],
        flat_rules=[acc_rule],
    )
    filtered = filter_numbered_rulebase(
        lyr_rb,
        filter_query="10.1.1.0/24",
        output_format="cpcrud",
        objects=[host_a, grp_a],
        services=[svc_range],
    )
    assert [r.uid for r in filtered.rules] == ["r-acc"]
    assert filter_numbered_rulebase(lyr_rb, output_format="raw").rendered_text == ""
    assert "NOT (GrpWeb)" in filter_numbered_rulebase(lyr_rb, output_format="markdown").rendered_text


def test_rulebase_pager_ref_resolution_and_enrichment() -> None:
    """Cover `rulebase.pager` reference name/uid/list/track resolution and `_enrich_rule_raw_data`."""
    obj_dict: dict[str, dict[str, Any]] = {
        "u-host": {"uid": "u-host", "name": "HostA"},
        "u-nameless": {"uid": "u-nameless"},
    }
    assert _resolve_ref_name(None, obj_dict) is None
    assert _resolve_ref_name({"name": "Direct"}, obj_dict) == "Direct"
    assert _resolve_ref_name({"uid": "u-host"}, obj_dict) == "HostA"
    assert _resolve_ref_name({"uid": "u-nameless"}, obj_dict) == "u-nameless"
    assert _resolve_ref_name({}, obj_dict) is None
    assert _resolve_ref_name("   ", obj_dict) is None
    assert _resolve_ref_name("u-host", obj_dict) == "HostA"
    assert _resolve_ref_name("Literal", obj_dict) == "Literal"
    assert _resolve_ref_name(42, obj_dict) == "42"

    assert _resolve_ref_uid(None, obj_dict) is None
    assert _resolve_ref_uid({"uid": "u-1"}, obj_dict) == "u-1"
    assert _resolve_ref_uid({"name": "HostA"}, obj_dict) == "u-host"
    assert _resolve_ref_uid({"name": "Unknown"}, obj_dict) == "Unknown"
    assert _resolve_ref_uid({}, obj_dict) is None
    assert _resolve_ref_uid("   ", obj_dict) is None
    assert _resolve_ref_uid("u-host", obj_dict) == "u-host"
    assert _resolve_ref_uid("HostA", obj_dict) == "u-host"
    assert _resolve_ref_uid("Missing", obj_dict) == "Missing"
    assert _resolve_ref_uid(99, obj_dict) is None

    assert _resolve_ref_list(None, obj_dict) == []
    assert _resolve_ref_list("u-host", obj_dict) == ["HostA"]
    assert _resolve_ref_list(["u-host", {"uid": "u-nameless"}], obj_dict) == ["HostA", "u-nameless"]

    assert _extract_track_name(None, obj_dict) is None
    assert _extract_track_name({"type": "u-host"}, obj_dict) == "HostA"
    assert _extract_track_name({"name": "None"}, obj_dict) == "None"
    assert _extract_track_name("u-host", obj_dict) == "HostA"

    enriched = _enrich_rule_raw_data(
        {
            "source": ["u-host", {"uid": "u-nameless"}],
            "action": "u-host",
            "inline-layer": {"uid": "u-nameless"},
            "track": {"type": "u-host"},
        },
        obj_dict,
    )
    assert set(enriched["_resolved_objects"]) == {"u-host", "u-nameless"}


@pytest.mark.asyncio
async def test_cached_rulebase_source_domain_resolution_and_refresh_paths() -> None:
    """Cover `CachedRulebaseSource` domain auto-resolution, ambiguity, not-found, sync-age, and package catalog paths."""
    now_dt = datetime(2026, 11, 28, 12, 5, 0)
    pkg_link = RulebasePackageLayerEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        rulebase_type="access",
        layer_uid="lyr-1",
        layer_name="Network",
    )
    lyr = RulebaseLayerEntry(mgmt_name="mds1", domain_name="Corp", uid="lyr-1", name="Network", rulebase_type="access")
    pl = RulebasePackageLayerEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        layer_uid="lyr-2",
        layer_name="AppLyr",
        rulebase_type="threat",
    )

    cache = MagicMock()
    cache.get_domains = AsyncMock(
        return_value=[
            DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp"),
            DomainInfo(mgmt_name="mds1", uid="d-dmz", name="DMZ"),
            DomainInfo(mgmt_name="mds1", uid="d-glob", name="Global"),
        ]
    )
    cache.list_sync_states = AsyncMock(
        return_value=[DomainSyncState(mgmt_name="mds1", domain_name="ExtraDom", scope="rulebase", status="ok")]
    )
    cache.get_domain_rulebase_packages = AsyncMock(
        side_effect=lambda _m, d: DomainRulebaseSnapshot(
            mgmt_name="mds1", domain_name=d, package_layers=[pkg_link] if d in ("Corp", "DMZ") else []
        )
    )
    cache.get_domain_rulebase = AsyncMock(
        side_effect=lambda _m, d: DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name=d,
            layers=[lyr] if d == "Corp" else [],
            package_layers=[pl] if d == "Corp" else [],
        )
    )

    def _get_sync_state(_m: str, d: str, _s: str, item_type: str) -> DomainSyncState | None:
        if d == "Corp" and item_type == "*":
            return DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="rulebase", item_type="*", synced_at=now_dt, status="ok"
            )
        if d == "Corp":
            return DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type=item_type,
                synced_at=now_dt - timedelta(seconds=10),
                status="ok",
            )
        return None

    cache.get_sync_state = AsyncMock(side_effect=_get_sync_state)

    from arodonata.core.models.domains import RefreshOutcome

    refresh_svc = MagicMock()
    refresh_svc.refresh_policy_packages = AsyncMock(return_value=RefreshOutcome(scope="rulebase"))
    refresh_svc.refresh_rulebases = AsyncMock(return_value=RefreshOutcome(scope="rulebase"))

    src = CachedRulebaseSource(cache=cache, refresh_service=refresh_svc, now_fn=lambda: now_dt)

    # Ambiguous package across Corp and DMZ
    with pytest.raises(AmbiguousLayerName):
        await src.resolve_domain_for_target("mds1", None, "Standard", kind="package", cache_mode="cache")

    # Layer case-insensitive & package_layers lookup
    assert await src.resolve_domain_for_target("mds1", None, "network", kind="layer") == "Corp"
    assert await src.resolve_domain_for_target("mds1", None, "applyr", kind="layer", rulebase_type="threat") == "Corp"

    # Unmatched in cache triggers smart refresh fallback then raises DomainNotFoundError across 3 domains
    with pytest.raises(DomainNotFoundError):
        await src.resolve_domain_for_target("mds1", None, "NoSuchLayer", kind="layer", cache_mode="smart")
    refresh_svc.refresh_policy_packages.assert_awaited()
    refresh_svc.refresh_rulebases.assert_awaited()

    # Global domain get_policy_packages forwards include_global=True
    pkgs = await src.get_policy_packages("mds1", "Global", cache_mode="smart")
    assert pkgs == []
    # Domain=None aggregates packages across non-global domains
    all_pkgs = await src.get_policy_packages("mds1", None, cache_mode="cache")
    assert len(all_pkgs) == 2

    # _ensure_and_load_package_snapshot prefers fresher st_full
    snap, _sid, _pat, st_status, age = await src._ensure_and_load_package_snapshot(
        "mds1", "Corp", "pkg-1", rulebase_type="access", cache_mode="cache"
    )
    assert st_status == "ok" and age == 0.0 and snap is not None

    # resolve_domain_for_target fails closed on RefreshOutcome.failed_domains instead of DomainNotFoundError
    # Also non-RefreshOutcome outcomes are treated as fail-closed contract violations.
    assert "mds1:Corp" in src._extract_relevant_failures("unexpected", mgmt_name="mds1", domains=["Corp"])  # type: ignore[arg-type]

    refresh_svc.refresh_policy_packages = AsyncMock(
        return_value=RefreshOutcome(scope="rulebase", failed_domains={"mds1:System Data": "discovery error sid=leak_1"})
    )
    refresh_svc.refresh_rulebases = AsyncMock(
        return_value=RefreshOutcome(scope="rulebase", failed_domains={"mds1:Corp": "session error"})
    )
    with pytest.raises(RuntimeError, match="Rulebase refresh failed"):
        await src.resolve_domain_for_target("mds1", None, "MissingLayer", kind="layer", cache_mode="smart")
    with pytest.raises(RuntimeError, match="Rulebase refresh failed"):
        await src.get_policy_packages("mds1", "NewColdDom", cache_mode="smart")
