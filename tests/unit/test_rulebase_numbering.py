"""Unit tests for `arodonata.rulebase.numbering`, `CachedRulebaseSource`, and `arodonata.rulebase.filter`."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.core.errors import AmbiguousLayerName
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
)
from arodonata.core.models.services import CPService
from arodonata.cpcrud import (
    NAT_ANY_OBJECT_UID,
    NAT_ORIGINAL_OBJECT_UID,
    validate_template,
)
from arodonata.rulebase import CachedRulebaseSource, rule_to_cpcrud_operation


def _build_hierarchical_snapshot(mgmt_name: str = "mds1", domain_name: str = "Corp") -> DomainRulebaseSnapshot:
    """Build a domain rulebase snapshot with a Global layer containing a `place-holder`, a domain layer, and an inline layer."""
    return DomainRulebaseSnapshot(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                package_uid="pkg-1",
                package_name="Corp_Policy",
                rulebase_type="access",
                layer_uid="layer-global",
                layer_name="Global Access",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                package_uid="pkg-1",
                package_name="Corp_Policy",
                rulebase_type="access",
                layer_uid="layer-domain",
                layer_name="Corp Network",
                position=2,
            ),
        ],
        layers=[
            RulebaseLayerEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                uid="layer-global",
                name="Global Access",
                rulebase_type="access",
                is_global=True,
            ),
            RulebaseLayerEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                uid="layer-domain",
                name="Corp Network",
                rulebase_type="access",
                parent_layer_uid="layer-global",
                parent_rule_uid="r-global-ph",
            ),
            RulebaseLayerEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                uid="layer-inline",
                name="Web Inline",
                rulebase_type="access",
                parent_layer_uid="layer-domain",
                parent_rule_uid="r-dom-2",
            ),
        ],
        sections=[
            RulebaseSectionEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-domain",
                layer_name="Corp Network",
                rulebase_type="access",
                uid="sec-dom-main",
                name="Domain Main Rules",
                position=1,
                from_rule=1,
                to_rule=2,
                rule_uids=["r-dom-1", "r-dom-2"],
            ),
            RulebaseSectionEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-domain",
                layer_name="Corp Network",
                rulebase_type="access",
                uid="sec-dom-empty",
                name="Reserved Empty Section",
                position=2,
                rule_uids=[],
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-global",
                layer_name="Global Access",
                uid="r-global-1",
                name="Global Stealth",
                rule_type="access-rule",
                position=1,
                action="Drop",
            ),
            AccessRuleEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-global",
                layer_name="Global Access",
                uid="r-global-ph",
                name="Domain Placeholder",
                rule_type="place-holder",
                position=2,
                placeholder_domain_layer_uid="layer-domain",
            ),
            AccessRuleEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-domain",
                layer_name="Corp Network",
                section_uid="sec-dom-main",
                section_name="Domain Main Rules",
                uid="r-dom-1",
                name="Allow Internal DNS",
                rule_type="access-rule",
                position=1,
                source=["net-corp"],
                destination=["dns-srv"],
                service=["domain-udp"],
                action="Accept",
            ),
            AccessRuleEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-domain",
                layer_name="Corp Network",
                section_uid="sec-dom-main",
                section_name="Domain Main Rules",
                uid="r-dom-2",
                name="Web Tier Gate",
                rule_type="access-rule",
                position=2,
                inline_layer_uid="layer-inline",
                inline_layer_name="Web Inline",
                action="Apply Layer",
            ),
            AccessRuleEntry(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid="layer-inline",
                layer_name="Web Inline",
                uid="r-inl-1",
                name="Allow App HTTPS",
                rule_type="access-rule",
                position=1,
                source=["grp-clients"],
                destination=["web-vip"],
                service=["https"],
                action="Accept",
            ),
        ],
    )


@pytest.mark.spec("SCN-RULE-004-1", "SCN-RULE-004-2")
@pytest.mark.asyncio
async def test_package_and_layer_numbering_and_locate_rules() -> None:
    """`get_package_rulebase` expands Global placeholders (`2.1`, `2.2`) and inline layers (`2.2.1`), `get_layer_rulebase` numbers standalone layers (`1`, `2`, `2.1`), and `locate_rules` returns positions and prefixes."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    pub_time = datetime(2026, 10, 24, 5, 0, 0)
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp")])
    await cache.replace_domain_rulebase(_build_hierarchical_snapshot("mds1", "Corp"))
    await cache.upsert_sync_state(
        DomainSyncState(
            mgmt_name="mds1",
            domain_name="Corp",
            scope="rulebase",
            item_type="*",
            last_published_at=pub_time,
            last_session_uid="sess-abc",
            synced_at=pub_time,
            status="ok",
            object_count=5,
        )
    )

    source = CachedRulebaseSource(cache=cache)

    # 1. Package view: top-level rules 1, 2; domain rules under placeholder 2.1, 2.2; inline rule 2.2.1
    pkg_rb = await source.get_package_rulebase("mds1", "Corp", "Corp_Policy", rulebase_type="access")
    numbers_by_uid = {r.uid: r.rule_number for r in pkg_rb.flat_rules}
    assert numbers_by_uid == {
        "r-global-1": "1",
        "r-global-ph": "2",
        "r-dom-1": "2.1",
        "r-dom-2": "2.2",
        "r-inl-1": "2.2.1",
    }

    # Check nested sections under placeholder rule #2
    ph_rule = pkg_rb.rules[1]
    assert ph_rule.uid == "r-global-ph"
    assert [s.range_label for s in ph_rule.nested_sections] == ["2.1-2.2", "No Rules"]

    # 2. Standalone layer view for "Corp Network": rules are 1, 2, and inline is 2.1
    layer_rb = await source.get_layer_rulebase("mds1", "Corp", "Corp Network")
    standalone_nums = {r.uid: r.rule_number for r in layer_rb.flat_rules}
    assert standalone_nums == {
        "r-dom-1": "1",
        "r-dom-2": "2",
        "r-inl-1": "2.1",
    }
    assert [s.range_label for s in layer_rb.sections] == ["1-2", "No Rules"]

    # 3. locate_rules across domain
    locs = await source.locate_rules(
        "mds1",
        "Corp",
        rule_uids=["r-global-1", "r-dom-1", "r-inl-1"],
        layer_uids=["layer-global", "layer-domain", "layer-inline"],
    )
    assert locs.snapshot_session_uid == "sess-abc"
    assert locs.snapshot_published_at == pub_time
    assert locs.sync_status == "ok"

    assert locs.rule_locations["r-global-1"][0].rule_number == "1"
    assert locs.rule_locations["r-dom-1"][0].rule_number == "2.1"
    assert locs.rule_locations["r-dom-1"][0].section_range == "2.1-2.2"
    assert locs.rule_locations["r-inl-1"][0].rule_number == "2.2.1"

    assert locs.layer_prefixes["layer-global"][0].prefix == ""
    assert locs.layer_prefixes["layer-domain"][0].prefix == "2."
    assert locs.layer_prefixes["layer-inline"][0].prefix == "2.2."

    await db.close()


@pytest.mark.asyncio
async def test_automatic_domain_resolution_and_ambiguous_layer_name_error() -> None:
    """When `domain_name` is `None` or `''`, `CachedRulebaseSource` resolves the unique matching domain or raises `AmbiguousLayerName` listing all `(domain, uid)` candidates."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    await cache.upsert_domains(
        [
            DomainInfo(mgmt_name="mds1", uid="d1", name="Corp"),
            DomainInfo(mgmt_name="mds1", uid="d2", name="Retail"),
        ]
    )
    await cache.replace_domain_rulebase(_build_hierarchical_snapshot("mds1", "Corp"))
    await cache.replace_domain_rulebase(
        DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Retail",
            layers=[
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Retail",
                    uid="layer-retail-only",
                    name="Retail Security",
                    rulebase_type="access",
                ),
                # Duplicate layer name "Corp Network" in Retail!
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Retail",
                    uid="layer-dup-retail",
                    name="Corp Network",
                    rulebase_type="access",
                ),
            ],
        )
    )

    source = CachedRulebaseSource(cache=cache)

    # Unique layer in Retail resolves automatically with domain_name=None
    retail_rb = await source.get_layer_rulebase("mds1", None, "Retail Security")
    assert retail_rb.domain_name == "Retail"
    assert retail_rb.layer_uid == "layer-retail-only"

    # Ambiguous layer name "Corp Network" present in both Corp and Retail raises AmbiguousLayerName
    with pytest.raises(AmbiguousLayerName) as exc_info:
        await source.get_layer_rulebase("mds1", "", "Corp Network")

    assert exc_info.value.layer_or_package == "Corp Network"
    assert set(exc_info.value.candidates) == {("Corp", "layer-domain"), ("Retail", "layer-dup-retail")}

    await db.close()


@pytest.mark.asyncio
async def test_local_rulebase_filtering_with_cached_objects_and_services() -> None:
    """`filter_rulebase` evaluates IP/CIDR, group membership, and service port filters locally against the cached snapshot and cached objects/services."""
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp")])
    await cache.replace_domain_rulebase(_build_hierarchical_snapshot("mds1", "Corp"))
    await cache.replace_domain_objects(
        "mds1",
        "Corp",
        [
            CPObject(
                uid="h-client-1",
                name="client-pc-1",
                type="host",
                mgmt_name="mds1",
                domain_name="Corp",
                ipv4_address="192.168.50.10",
            ),
            CPObject(
                uid="g-clients",
                name="grp-clients",
                type="group",
                mgmt_name="mds1",
                domain_name="Corp",
                members=["h-client-1"],
            ),
        ],
        types=["host", "group"],
    )
    await cache.replace_domain_services(
        "mds1",
        "Corp",
        [
            CPService(
                uid="svc-https",
                name="https",
                type="service-tcp",
                mgmt_name="mds1",
                domain_name="Corp",
                port="443",
                protocol="tcp",
            )
        ],
        types=["service-tcp"],
    )

    source = CachedRulebaseSource(cache=cache)

    # Filter by IP 192.168.50.10 (which is a member of grp-clients in rule 2.2.1!) and port 443
    res = await source.filter_rulebase(
        "mds1",
        "Corp",
        package="Corp_Policy",
        filter_query="src:192.168.50.10 svc:443",
        output_format="markdown",
    )
    assert res.matched_count == 1
    assert res.rules[0].rule_number == "2.2.1"
    assert "Allow App HTTPS" in res.rendered_text

    await db.close()


@pytest.mark.asyncio
async def test_rule_to_cpcrud_operation_and_filter_rulebase_cpcrud_format() -> None:
    """`rule_to_cpcrud_operation` and `filter_rulebase(..., output_format='cpcrud')` emit schema-valid CPCRUD rule operations and normalize Check Point NAT 'Original' / 'Any' sentinel UIDs."""
    access_entry = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="layer-domain",
        layer_name="Corp Network",
        uid="r-acc-1",
        name="Allow Internal DNS",
        rule_type="access-rule",
        position=1,
        rule_number="2.1",
        source=[NAT_ANY_OBJECT_UID],
        destination=["dns-srv"],
        service=["domain-udp"],
        action="Accept",
        track="Log",
        install_on=["gw-cluster-1"],
        comments="Core DNS access",
    )
    nat_entry = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Corp_Policy",
        uid="r-nat-1",
        name="Hide Outbound",
        rule_type="nat-rule",
        position=1,
        rule_number="1",
        method="hide",
        original_source="net-corp",
        original_destination=NAT_ANY_OBJECT_UID,
        original_service=NAT_ANY_OBJECT_UID,
        translated_source="gw-ext-vip",
        translated_destination=NAT_ORIGINAL_OBJECT_UID,
        translated_service=NAT_ORIGINAL_OBJECT_UID,
        install_on=["gw-cluster-1"],
        comments="Outbound NAT",
    )

    acc_op = rule_to_cpcrud_operation(access_entry, package="Corp_Policy")
    assert acc_op["operation"] == "set"
    assert acc_op["type"] == "access-rule"
    assert acc_op["layer"] == "Corp Network"
    assert acc_op["package"] == "Corp_Policy"
    assert acc_op["source"] == ["Any"]
    assert acc_op["destination"] == ["dns-srv"]
    assert acc_op["rule_action"] == "Accept"

    nat_op = rule_to_cpcrud_operation(nat_entry)
    assert nat_op["operation"] == "set"
    assert nat_op["type"] == "nat-rule"
    assert nat_op["package"] == "Corp_Policy"
    assert nat_op["original-source"] == "net-corp"
    assert nat_op["original-destination"] == "Any"
    assert nat_op["original-service"] == "Any"
    assert nat_op["translated-source"] == "gw-ext-vip"
    assert nat_op["translated-destination"] == "Original"
    assert nat_op["translated-service"] == "Original"

    errors = validate_template(
        {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "rules": [acc_op, nat_op],
        }
    )
    assert errors == []

    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)

    snap = _build_hierarchical_snapshot("mds1", "Corp")
    snap.nat_rules.append(nat_entry)
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp")])
    await cache.replace_domain_rulebase(snap)

    source = CachedRulebaseSource(cache=cache)
    cpcrud_res = await source.filter_rulebase(
        "mds1",
        "Corp",
        package="Corp_Policy",
        filter_query="DNS",
        output_format="cpcrud",
    )
    assert cpcrud_res.format == "cpcrud"
    assert cpcrud_res.matched_count == 1
    assert len(cpcrud_res.raw_items) == 1
    assert cpcrud_res.raw_items[0]["type"] == "access-rule"
    assert cpcrud_res.raw_items[0]["name"] == "Allow Internal DNS"
    assert (
        validate_template(
            {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Corp",
                "rules": cpcrud_res.raw_items,
            }
        )
        == []
    )

    await db.close()


@pytest.mark.spec("SCN-RULE-002-1", "SCN-RULE-002-2", "SCN-RULE-003-1", "SCN-RULE-003-2")
@pytest.mark.asyncio
async def test_cached_rulebase_source_cold_package_catalog_targeted_package_and_locate_rules_gate() -> None:
    """`get_policy_packages` and `get_package_rulebase` perform lightweight/targeted syncs without NAT/HTTPS/Threat/sibling queries, while `locate_rules` still gates on `item_type='*'`."""
    from arodonata.adapters.storage import SqlLockAdapter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.services import DomainService, DomainSyncCoordinator
    from arodonata.rulebase.refresh import RulebaseRefreshService
    from tests.unit.test_rulebase_refresh import RulebaseRefreshFakeApi

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        api = RulebaseRefreshFakeApi()
        api.include_branch_package = True

        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=0)
        domain_service = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        domain_service.tracker.mark_refreshed("mds1")
        await cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1", active_mds_ip="10.0.0.1")]
        )
        coordinator = DomainSyncCoordinator(
            settings=settings,
            api=api,
            cache=cache,
            lock_port=lock_port,
            domain_service=domain_service,
        )
        refresh_svc = RulebaseRefreshService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coordinator,
        )
        source = CachedRulebaseSource(cache=cache, refresh_service=refresh_svc)

        # 1. Cold get_policy_packages(cache_mode="smart") queries show-packages only
        pkgs = await source.get_policy_packages("mds1", "Corp", cache_mode="smart")
        assert sorted(p.name for p in pkgs) == ["Branch_Pkg", "Corp_Standard"]
        called_cmds = [cmd for cmd, _ in api.calls]
        assert not any(
            cmd in called_cmds
            for cmd in (
                "show-access-rulebase",
                "show-nat-rulebase",
                "show-https-rulebase",
                "show-threat-rulebase",
                "show-access-layers",
                "show-https-layers",
                "show-threat-layers",
            )
        )
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None

        # 2. Cold get_package_rulebase for Branch_Pkg fetches only Branch_Pkg's access layers
        api.calls.clear()
        api.query_calls.clear()
        branch_rb = await source.get_package_rulebase(
            "mds1",
            "Corp",
            "Branch_Pkg",
            rulebase_type="access",
            cache_mode="smart",
        )
        # No extra `show-packages`; DA-012 slice enrichment adds exactly one
        # target-type `show-access-layers` metadata listing.
        assert [cmd for cmd, _ in api.query_calls] == ["show-access-layers"]
        rb_calls = [(cmd, req) for cmd, req in api.calls if cmd.endswith("-rulebase") or cmd.endswith("-layers")]
        assert all(cmd == "show-access-rulebase" for cmd, _ in rb_calls)
        fetched_layers = {req.get("uid") or req.get("name") for _, req in rb_calls}
        assert fetched_layers == {"layer-global-acc", "layer-branch-net", "layer-branch-inline"}
        assert "layer-corp-net" not in fetched_layers

        assert {r.uid: r.rule_number for r in branch_rb.flat_rules} == {
            "r-global-1": "1",
            "r-global-ph": "2",
            "r-branch-1": "2.1",
            "r-branch-inline-1": "2.1.1",
        }
        assert branch_rb.sync_status == "ok"
        assert branch_rb.snapshot_session_uid == "sess-rb-100"
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is None

        # 3. locate_rules(cache_mode="smart") still requires item_type="*" and triggers full snapshot so Corp_Standard is not omitted!
        locs = await source.locate_rules(
            "mds1",
            "Corp",
            rule_uids=["r-corp-1", "r-branch-inline-1"],
            cache_mode="smart",
        )
        assert await cache.get_sync_state("mds1", "Corp", "rulebase", "*") is not None
        assert locs.rule_locations["r-corp-1"][0].package_name == "Corp_Standard"
        assert locs.rule_locations["r-corp-1"][0].rule_number == "2.1"
        assert locs.rule_locations["r-branch-inline-1"][0].package_name == "Branch_Pkg"
        assert locs.rule_locations["r-branch-inline-1"][0].rule_number == "2.1.1"

        # 4. Subsequent get_policy_packages(cache_mode="smart") reuses fresh item_type="*" with zero show-packages calls
        api.calls.clear()
        api.query_calls.clear()
        pkgs_cached = await source.get_policy_packages("mds1", "Corp", cache_mode="smart")
        assert len(pkgs_cached) == 2
        assert api.query_calls == []
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-007-2")
def test_empty_inline_layer_and_name_keyed_prefix_lookup() -> None:
    """SCN-RULE-007-2: Empty inline layers record LayerPrefixLocation and name-keyed lookups return prefixes."""
    from arodonata.core.models.rulebase import AccessRuleEntry, RulebaseLayerEntry, RulebasePackageLayerEntry
    from arodonata.rulebase.numbering import locate_rules_in_snapshot

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-parent",
                layer_name="Parent",
                position=1,
            )
        ],
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-parent", name="Parent", rulebase_type="access"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-empty-inline", name="EmptyInline", rulebase_type="access"
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-parent",
                layer_name="Parent",
                uid="r-parent",
                name="InlineAnchor",
                position=1,
                inline_layer_uid="l-empty-inline",
                inline_layer_name="EmptyInline",
            )
        ],
    )
    locs = locate_rules_in_snapshot(snap, layer_uids=["EmptyInline"])
    assert len(locs.layer_prefixes["EmptyInline"]) == 1
    assert locs.layer_prefixes["EmptyInline"][0].context == "package"
    assert locs.layer_prefixes["EmptyInline"][0].prefix == "1."


@pytest.mark.spec("SCN-RULE-008-1")
def test_filter_numbered_rulebase_precomputes_group_graphs_with_exact_parity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `filter_numbered_rulebase()` builds reverse-parent group graphs once across all rules and matches direct `rule_matches_filter`."""
    from arodonata.core.models.objects import CPObject
    from arodonata.core.models.services import CPService
    from arodonata.rulebase import filter as filter_mod
    from arodonata.rulebase.filter import _parse_filter_tokens, filter_numbered_rulebase, rule_matches_filter
    from arodonata.rulebase.models import NumberedRule, PackageRulebase

    objects = [
        CPObject(mgmt_name="m", domain_name="d", uid="h1", name="Web_Host", type="host", ipv4_address="10.1.2.3"),
        CPObject(mgmt_name="m", domain_name="d", uid="g1", name="Web_Group", type="group", members=["h1"]),
        CPObject(mgmt_name="m", domain_name="d", uid="g2", name="Parent_Group", type="group", members=["g1"]),
    ]
    services = [
        CPService(
            mgmt_name="m", domain_name="d", uid="s1", name="https", type="service-tcp", port="443", protocol="TCP"
        ),
        CPService(mgmt_name="m", domain_name="d", uid="sg1", name="Web_Svcs", type="service-group", members=["s1"]),
    ]
    rules = [
        NumberedRule(
            uid=f"r-{i}",
            rule_number=str(i),
            name=f"Rule_{i}",
            layer_uid="l1",
            layer_name="Network",
            rulebase_type="access",
            source=["Parent_Group"] if i == 2 else ["Any"],
            destination=["Any"],
            service=["Web_Svcs"] if i == 2 else ["Any"],
            action="Accept",
        )
        for i in range(1, 15)
    ]
    pkg = PackageRulebase(
        mgmt_name="m",
        domain_name="d",
        package_uid="p1",
        package_name="Std",
        rulebase_type="access",
        flat_rules=rules,
    )

    build_calls = 0
    orig_rev = filter_mod._build_reverse_parents

    def _counting_rev(items: Any) -> Any:
        nonlocal build_calls
        build_calls += 1
        return orig_rev(items)

    monkeypatch.setattr(filter_mod, "_build_reverse_parents", _counting_rev)
    res = filter_numbered_rulebase(pkg, filter_query="src:10.1.2.3 svc:443", objects=objects, services=services)
    assert [r.uid for r in res.rules] == ["r-2"]
    # Built once for objects + once for services regardless of 14 rules
    assert build_calls == 2

    # Direct `rule_matches_filter` parity without precomputed index
    tokens = _parse_filter_tokens("src:10.1.2.3 svc:443")
    direct = [r.uid for r in rules if rule_matches_filter(r, tokens, objects=objects, services=services)]
    assert direct == ["r-2"]


def test_service_matching_cycles_and_markdown_cell_escaping() -> None:
    """DA-004/DA-015: Prevent `proto/port` substring collisions, terminate group cycles, and escape MD cells."""
    from arodonata.core.models.services import CPService
    from arodonata.rulebase.filter import (
        _expand_parent_identifiers,
        _service_matches_term,
        format_rules_markdown,
    )
    from arodonata.rulebase.models import NumberedRule

    svc_8080 = CPService(
        id="m:d:s8080",
        service_id="m:d:s8080",
        uid="s8080",
        name="tcp_8080",
        type="service-tcp",
        mgmt_name="m",
        domain_name="d",
        port="8080",
        protocol="TCP",
    )
    svc_icmp = CPService(
        id="m:d:sicmp",
        service_id="m:d:sicmp",
        uid="sicmp",
        name="echo_req",
        type="service-icmp",
        mgmt_name="m",
        domain_name="d",
    )
    assert _service_matches_term(svc_8080, "tcp/80") is False
    assert _service_matches_term(svc_8080, "tcp/8080") is True
    assert _service_matches_term(svc_icmp, "service-icmp") is True

    # Cyclic service group expansion (>5 deep + cycle) terminates cleanly and visits all nodes
    cycle_parents = {
        "a": ["b"],
        "b": ["c"],
        "c": ["d"],
        "d": ["e"],
        "e": ["f"],
        "f": ["g", "a"],
    }
    by_uid = {
        k: CPService(id=k, service_id=k, uid=k, name=k, type="service-group", mgmt_name="m", domain_name="d")
        for k in ("a", "b", "c", "d", "e", "f", "g")
    }
    expanded = _expand_parent_identifiers({"a"}, by_uid, cycle_parents, {"a"})
    assert {"a", "b", "c", "d", "e", "f", "g"}.issubset(expanded)

    rule = NumberedRule(
        uid="r-pipe",
        mgmt_name="m",
        domain_name="d",
        package_uid="p1",
        package_name="Std",
        rulebase_type="access",
        layer_uid="l1",
        layer_name="Network",
        rule_number="1",
        name="allow | pipe\nnewline",
        action="Accept",
        source=["H1 | evil"],
        destination=["Any"],
        service=["Any"],
        comments="note | with `tick`\nbreak",
    )
    md = format_rules_markdown("Std", "access", [rule])
    assert r"allow \| pipe newline" in md
    assert r"H1 \| evil" in md


@pytest.mark.spec("SCN-RULE-009-2")
def test_locate_rules_preserves_package_prefix_for_empty_global_placeholder_and_unnamed_inline() -> None:
    """SCN-RULE-009-2 (DA-033): Preserve package prefix for empty Global-placeholder & unnamed empty inline layers."""
    from arodonata.core.models.rulebase import AccessRuleEntry, RulebaseLayerEntry, RulebasePackageLayerEntry
    from arodonata.rulebase.numbering import locate_rules_in_snapshot

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-global",
                layer_name="Global",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-dom-empty",
                layer_name="Corp Network",
                position=2,
            ),
        ],
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-global",
                name="Global",
                rulebase_type="access",
                is_global=True,
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-dom-empty", name="Corp Network", rulebase_type="access"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-inline-unnamed",
                name="UnnamedInline",
                rulebase_type="access",
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-global",
                layer_name="Global",
                uid="r-g1",
                name="UnnamedInlineAnchor",
                position=1,
                inline_layer_uid="l-inline-unnamed",
                inline_layer_name=None,
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-global",
                layer_name="Global",
                uid="r-ph",
                name="Placeholder",
                rule_type="place-holder",
                position=2,
                placeholder_domain_layer_uid=None,
            ),
        ],
    )
    locs = locate_rules_in_snapshot(snap, layer_uids=["Corp Network", "UnnamedInline"])
    assert len(locs.layer_prefixes["Corp Network"]) == 1
    assert locs.layer_prefixes["Corp Network"][0].context == "package"
    assert locs.layer_prefixes["Corp Network"][0].prefix == "2."

    assert len(locs.layer_prefixes["UnnamedInline"]) == 1
    assert locs.layer_prefixes["UnnamedInline"][0].context == "package"
    assert locs.layer_prefixes["UnnamedInline"][0].prefix == "1."


@pytest.mark.spec("SCN-RULE-010-1")
@pytest.mark.asyncio
async def test_scn_rule_010_1_case_insensitive_lookup_placeholder_precedence_and_decomposed_pager() -> None:
    """SCN-RULE-010-1: exact-first + CI fallback, placeholder_domain_layer_uid precedence, and decomposed fetch_paged_rulebase."""
    from arodonata.core.models.common import ApiCallResult
    from arodonata.core.models.rulebase import DomainRulebaseSnapshot
    from arodonata.rulebase.numbering import locate_rules_in_snapshot, number_package_rulebase
    from arodonata.rulebase.pager import (
        _build_rulebase_page_payload,
        _materialize_paged_rulebase,
        _RulebasePageAccumulator,
        fetch_paged_rulebase,
    )
    from arodonata.rulebase.source import CachedRulebaseSource

    # 1. Placeholder rule with both inline_layer_uid and distinct target placeholder_domain_layer_uid
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-a",
                package_name="Pkg_A",
                rulebase_type="access",
                layer_uid="l-global",
                layer_name="Global",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-a",
                package_name="Pkg_A",
                rulebase_type="access",
                layer_uid="l-dom-a",
                layer_name="Dom_A",
                position=2,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-b",
                package_name="Pkg_B",
                rulebase_type="access",
                layer_uid="l-global",
                layer_name="Global",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-b",
                package_name="Pkg_B",
                rulebase_type="access",
                layer_uid="l-dom-b",
                layer_name="Dom_B",
                position=2,
            ),
        ],
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-global",
                name="Global",
                rulebase_type="access",
                is_global=True,
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-dom-a", name="Dom_A", rulebase_type="access"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-dom-b", name="Dom_B", rulebase_type="access"
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-global",
                layer_name="Global",
                uid="r-ph-multi",
                name="PlaceholderMulti",
                rule_type="place-holder",
                position=1,
                inline_layer_uid="l-dom-a",
                inline_layer_name="Dom_A",
                placeholder_domain_layer_uid="l-dom-a",
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-dom-a",
                layer_name="Dom_A",
                uid="r-dom-a-1",
                name="DomARule1",
                position=1,
            ),
        ],
    )

    # Case-insensitive package lookup works for number_package_rulebase and locate_rules_in_snapshot
    pkg_b = number_package_rulebase(snap, "pkg_b", rulebase_type="access")
    assert pkg_b.package_uid == "pkg-b"
    assert pkg_b.package_name == "Pkg_B"

    locs = locate_rules_in_snapshot(snap, layer_uids=["l-dom-b", "l-dom-a"])
    assert "l-dom-b" in locs.layer_prefixes
    assert any(
        p.context == "package" and p.package_uid == "pkg-b" and p.prefix == "1." for p in locs.layer_prefixes["l-dom-b"]
    )
    # l-dom-a must NOT be falsely attributed to pkg-b!
    assert all(p.package_uid != "pkg-b" for p in locs.layer_prefixes.get("l-dom-a", []))

    # 2. CachedRulebaseSource._resolve_domain_for_target prefers exact match over CI fallback
    class _CiCache:
        async def get_domains(self, mgmt_name: str, **_kw: Any) -> list[Any]:
            from arodonata.core.models.domains import DomainInfo

            return [
                DomainInfo(mgmt_name=mgmt_name, uid="d1", name="DomLower", active_ip="10.0.0.1"),
                DomainInfo(mgmt_name=mgmt_name, uid="d2", name="DomExact", active_ip="10.0.0.2"),
            ]

        async def list_sync_states(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        async def get_domain_rulebase_packages(self, _m: str, dom: str, **_kw: Any) -> DomainRulebaseSnapshot:
            pkg_name = "branch_pkg" if dom == "DomLower" else "Branch_Pkg"
            return DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name=dom,
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name=dom,
                        package_uid=f"uid-{dom}",
                        package_name=pkg_name,
                        rulebase_type="access",
                        layer_uid=f"l-{dom}",
                        layer_name="Network",
                        position=1,
                    )
                ],
            )

        async def get_domain_rulebase(self, _m: str, dom: str, **_kw: Any) -> DomainRulebaseSnapshot:
            return await self.get_domain_rulebase_packages(_m, dom)

    src = CachedRulebaseSource(cache=_CiCache())  # type: ignore[arg-type]
    assert await src._resolve_domain_for_target("mds1", None, "Branch_Pkg", kind="package") == "DomExact"

    # 3. Decomposed fetch_paged_rulebase helpers handle mid-fetch total drift restart cleanly
    payload = _build_rulebase_page_payload(
        rulebase_type="access",
        page_limit=50,
        offset=0,
        details_level="standard",
        use_object_dictionary=True,
        target_layer_uid="l-1",
        target_layer_name="Net",
        package_uid="p-1",
        package_name="Pkg",
        extra_payload={"filter": "test"},
    )
    assert payload["limit"] == 50
    assert payload["uid"] == "l-1"
    assert payload["filter"] == "test"

    calls = {"n": 0}

    class _DriftPagerApi:
        async def api_call(self, _m: str, _c: str, p: dict[str, Any], **_kw: Any) -> ApiCallResult:
            calls["n"] += 1
            if calls["n"] == 1:
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "l-1",
                        "name": "Net",
                        "total": 2,
                        "to": 1,
                        "rulebase": [{"uid": "r-stale", "name": "Stale", "type": "access-rule"}],
                    },
                )
            if calls["n"] == 2:
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "l-1",
                        "name": "Net",
                        "total": 1,
                        "to": 1,
                        "rulebase": [],
                    },
                )
            if calls["n"] == 3:
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "l-1",
                        "name": "Net",
                        "total": 1,
                        "to": 1,
                        "rulebase": [
                            {
                                "uid": "sec-1",
                                "name": "Main",
                                "type": "access-section",
                                "from": 1,
                                "to": 1,
                                "rulebase": [{"uid": "r-fresh", "name": "Fresh", "type": "access-rule"}],
                            }
                        ],
                    },
                )
            return ApiCallResult(
                success=True,
                data={"uid": "l-1", "name": "Net", "total": 1, "to": 1, "rulebase": []},
            )

    paged = await fetch_paged_rulebase(
        _DriftPagerApi(),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="l-1",
        layer_name="Net",
        limit=1,
    )
    assert [r.uid for r in paged.access_rules] == ["r-fresh"]
    assert len(paged.sections) == 1
    assert paged.sections[0].rule_uids == ["r-fresh"]
    assert callable(_RulebasePageAccumulator.reset) and callable(_materialize_paged_rulebase)


@pytest.mark.spec("SCN-RULE-011-1")
def test_guarded_uid_name_fallbacks_and_shared_resolve_package_identity() -> None:
    """SCN-RULE-011-1: Conflicting UIDs with identical or empty names never cross-match; resolve_package_identity is shared."""
    from arodonata.rulebase.numbering import number_layer_rulebase, number_package_rulebase, resolve_package_identity

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-a", name="SharedNet", rulebase_type="access"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-b", name="SharedNet", rulebase_type="access"
            ),
        ],
        sections=[
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-a",
                layer_name="SharedNet",
                rulebase_type="access",
                uid="sec-a",
                name="SecA",
                position=1,
            ),
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-b",
                layer_name="SharedNet",
                rulebase_type="access",
                uid="sec-b",
                name="SecB",
                position=1,
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-a",
                layer_name="SharedNet",
                uid="r-a",
                name="RuleA",
                position=1,
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-b",
                layer_name="SharedNet",
                uid="r-b",
                name="RuleB",
                position=1,
            ),
            # Empty UID + empty name must never match a valid layer or empty target
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="",
                layer_name="",
                uid="r-orphan",
                name="Orphan",
                position=2,
            ),
        ],
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-a",
                package_name="SharedPkg",
                rulebase_type="access",
                layer_uid="l-a",
                layer_name="SharedNet",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-b",
                package_name="SharedPkg",
                rulebase_type="access",
                layer_uid="l-b",
                layer_name="SharedNet",
                position=1,
            ),
        ],
        nat_rules=[
            NatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-a",
                package_name="SharedPkg",
                uid="nat-a",
                name="NatA",
                position=1,
            ),
            NatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-b",
                package_name="SharedPkg",
                uid="nat-b",
                name="NatB",
                position=1,
            ),
        ],
    )

    rb_a = number_layer_rulebase(snap, "l-a")
    assert [r.uid for r in rb_a.rules] == ["r-a"]
    assert [s.uid for s in rb_a.sections] == ["sec-a"]

    nat_a = number_package_rulebase(snap, "pkg-a", rulebase_type="nat")
    assert [r.uid for r in nat_a.rules] == ["nat-a"]

    assert resolve_package_identity(snap, "   ") is None
    assert resolve_package_identity(snap, "pkg-b") == ("pkg-b", "SharedPkg")
    assert number_layer_rulebase(snap, "").rules == []


@pytest.mark.spec("SCN-RULE-013-1")
def test_indexed_rulebase_location_preserves_parity_and_skips_irrelevant_packages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-RULE-013-1: locate_rules_in_snapshot builds single-pass index, prunes unrelated packages, and preserves parity."""
    from arodonata.core.models.rulebase import HttpsRuleEntry, ThreatRuleEntry
    from arodonata.rulebase import numbering as num_mod

    snap = _build_hierarchical_snapshot("mds1", "Corp")
    # Add HTTPS, Threat, NAT rules to Corp_Policy plus two unrelated packages that should be pruned
    snap.layers.extend(
        [
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="layer-https", name="Corp HTTPS", rulebase_type="https"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="layer-threat", name="Corp Threat", rulebase_type="threat"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="layer-other-1", name="OtherNet1", rulebase_type="access"
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="layer-other-2", name="OtherNet2", rulebase_type="access"
            ),
        ]
    )
    snap.package_layers.extend(
        [
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Corp_Policy",
                rulebase_type="https",
                layer_uid="layer-https",
                layer_name="Corp HTTPS",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Corp_Policy",
                rulebase_type="threat",
                layer_uid="layer-threat",
                layer_name="Corp Threat",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-other-1",
                package_name="Other_Pkg_1",
                rulebase_type="access",
                layer_uid="layer-other-1",
                layer_name="OtherNet1",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-other-2",
                package_name="Other_Pkg_2",
                rulebase_type="access",
                layer_uid="layer-other-2",
                layer_name="OtherNet2",
                position=1,
            ),
        ]
    )
    snap.https_rules.append(
        HttpsRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="layer-https",
            layer_name="Corp HTTPS",
            uid="r-https-1",
            name="Bypass Bank",
            position=1,
        )
    )
    snap.threat_rules.append(
        ThreatRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid="layer-threat",
            layer_name="Corp Threat",
            uid="r-threat-1",
            name="Threat Base",
            position=1,
        )
    )
    snap.nat_rules.append(
        NatRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-1",
            package_name="Corp_Policy",
            uid="r-nat-1",
            name="Hide Corp",
            position=1,
        )
    )
    snap.access_rules.extend(
        [
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="layer-other-1",
                layer_name="OtherNet1",
                uid="r-other-1",
                name="Other1",
                position=1,
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="layer-other-2",
                layer_name="OtherNet2",
                uid="r-other-2",
                name="Other2",
                position=1,
            ),
        ]
    )

    index_builds = 0
    numbered_pkgs: list[tuple[str, str]] = []
    orig_from_snapshot = num_mod._SnapshotNumberingIndex.from_snapshot
    orig_number_pkg = num_mod.number_package_rulebase

    def _spy_from_snapshot(s: DomainRulebaseSnapshot) -> Any:
        nonlocal index_builds
        index_builds += 1
        return orig_from_snapshot(s)

    def _spy_number_pkg(s: DomainRulebaseSnapshot, pkg: str, *, rulebase_type: str = "access", **kw: Any) -> Any:
        numbered_pkgs.append((pkg, rulebase_type))
        return orig_number_pkg(s, pkg, rulebase_type=rulebase_type, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(num_mod._SnapshotNumberingIndex, "from_snapshot", staticmethod(_spy_from_snapshot))
    monkeypatch.setattr(num_mod, "number_package_rulebase", _spy_number_pkg)

    locs = num_mod.locate_rules_in_snapshot(snap, rule_uids=["r-inl-1", "r-https-1", "r-threat-1", "r-nat-1"])
    assert index_builds == 1
    # Unrelated packages pkg-other-1 and pkg-other-2 were NOT numbered
    assert all(pkg == "pkg-1" for pkg, _rt in numbered_pkgs)
    # Parity with full number_package_rulebase numbering
    assert locs.rule_locations["r-inl-1"][0].rule_number == "2.2.1"
    assert locs.rule_locations["r-https-1"][0].rule_number == "1"
    assert locs.rule_locations["r-threat-1"][0].rule_number == "1"
    assert locs.rule_locations["r-nat-1"][0].rule_number == "1"


def test_snapshot_numbering_index_uidless_entries_and_layer_lookup_branches() -> None:
    """Cover UID-less package-layer, section, access/https/threat/nat, placeholder, and find_layer index branches."""
    from arodonata.core.models.rulebase import HttpsRuleEntry, ThreatRuleEntry
    from arodonata.rulebase import numbering as num_mod

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="",
                package_name="LegacyPkg",
                rulebase_type="access",
                layer_uid="",
                layer_name="LegacyAccess",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="",
                package_name="LegacyPkg",
                rulebase_type="https",
                layer_uid="",
                layer_name="LegacyHttps",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="",
                package_name="LegacyPkg",
                rulebase_type="threat",
                layer_uid="",
                layer_name="LegacyThreat",
                position=1,
            ),
        ],
        sections=[
            RulebaseSectionEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                rulebase_type="access",
                layer_uid="",
                layer_name="LegacyAccess",
                uid="sec-u1",
                name="LegacySec",
                position=1,
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="",
                layer_name="LegacyAccess",
                uid="ar-u1",
                name="LegacyAccessRule",
                position=1,
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="",
                layer_name="LegacyAccess",
                uid="ar-ph1",
                name="LegacyPlaceholder",
                rule_type="place-holder",
                position=2,
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-unreg-access",
                layer_name="UnregAccess",
                uid="ar-unreg",
                name="UnregAccessRule",
                position=1,
            ),
        ],
        https_rules=[
            HttpsRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="",
                layer_name="LegacyHttps",
                uid="hr-u1",
                name="LegacyHttpsRule",
                position=1,
            ),
            HttpsRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-unreg-https",
                layer_name="UnregHttps",
                uid="hr-unreg",
                name="UnregHttpsRule",
                inline_layer_uid="l-https-child",
                position=1,
            ),
        ],
        threat_rules=[
            ThreatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="",
                layer_name="LegacyThreat",
                uid="tr-u1",
                name="LegacyThreatRule",
                position=1,
            ),
            ThreatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-unreg-threat",
                layer_name="UnregThreat",
                uid="tr-unreg",
                name="UnregThreatRule",
                position=1,
            ),
        ],
        nat_rules=[
            NatRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="",
                package_name="LegacyPkg",
                uid="nr-u1",
                name="LegacyNatRule",
                position=1,
            ),
        ],
    )

    idx = num_mod._SnapshotNumberingIndex.from_snapshot(snap)
    assert idx.has_uidless_rules is True
    assert idx.find_layer("   ") is None
    assert idx.find_layer("legacyaccess") is not None
    assert idx.find_layer("legacyaccess", "access") is not None
    assert idx.find_layer("l-unreg-https", "https") is not None
    assert idx.find_layer("l-unreg-threat", "threat") is not None
    assert idx.sections_for_layer("access", "", "LegacyAccess")
    assert idx.access_for_layer("", "LegacyAccess")
    assert idx.https_for_layer("", "LegacyHttps")
    assert idx.threat_for_layer("", "LegacyThreat")
    assert idx.nat_for_package("", "LegacyPkg")
    assert idx.package_layers_for("access", "", "LegacyPkg")
    assert idx.placeholders_for_layer("", "LegacyAccess")
    assert num_mod._uid_or_name_matches("u1", "N1", "u1", "N1") is True
    assert num_mod._uid_or_name_matches("", "N1", "", "N1") is True

    # Direct numbering on UID-less layers and packages plus locate_rules_in_snapshot on UID-less snapshot
    acc_rb = num_mod.number_layer_rulebase(snap, "LegacyAccess", rulebase_type="access")
    assert [r.uid for r in acc_rb.rules] == ["ar-u1", "ar-ph1"]
    https_rb = num_mod.number_layer_rulebase(snap, "LegacyHttps", rulebase_type="https")
    assert [r.uid for r in https_rb.rules] == ["hr-u1"]
    threat_rb = num_mod.number_layer_rulebase(snap, "LegacyThreat", rulebase_type="threat")
    assert [r.uid for r in threat_rb.rules] == ["tr-u1"]
    nat_rb = num_mod.number_package_rulebase(snap, "LegacyPkg", rulebase_type="nat")
    assert [r.uid for r in nat_rb.flat_rules] == ["nr-u1"]
    locs = num_mod.locate_rules_in_snapshot(snap, rule_uids=["ar-u1", "hr-u1", "tr-u1", "nr-u1"])
    assert isinstance(locs.rule_locations, dict)


@pytest.mark.spec("SCN-RULE-015-1")
def test_same_name_distinct_uid_layers_synthetic_registration_and_location_pruning() -> None:
    """SCN-RULE-015-1: Same-name distinct-UID layers register synthetically and are all visited on name pruning."""
    from arodonata.rulebase import numbering as num_mod

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-net-1",
                name="Network",
                rulebase_type="access",
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-net-4",
                name="Network",
                rulebase_type="access",
            ),
        ],
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Pkg1",
                rulebase_type="access",
                layer_uid="l-net-1",
                layer_name="Network",
                position=1,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-2",
                package_name="Pkg2",
                rulebase_type="access",
                layer_uid="l-net-2",
                layer_name="Network",
                position=1,
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-net-1",
                layer_name="Network",
                uid="r-1",
                position=1,
                rule_number="1",
                name="allow-1",
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-net-2",
                layer_name="Network",
                uid="r-2",
                position=1,
                rule_number="1",
                name="allow-2",
            ),
            # Standalone synthetic layer sharing the same name "Network" with distinct UID
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-net-3",
                layer_name="Network",
                uid="r-3",
                position=1,
                rule_number="1",
                name="allow-synthetic",
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-net-4",
                layer_name="Network",
                uid="r-4",
                position=1,
                rule_number="1",
                name="allow-standalone",
            ),
        ],
    )

    idx = num_mod._SnapshotNumberingIndex.from_snapshot(snap)
    all_net_layers = idx.find_all_layers("Network", "access")
    assert {layer.uid for layer in all_net_layers} == {"l-net-1", "l-net-2", "l-net-3", "l-net-4"}

    locs = num_mod.locate_rules_in_snapshot(snap, layer_uids=["Network"])
    found_layer_uids = {loc.layer_uid for loc in locs.layer_prefixes["Network"]}
    assert found_layer_uids == {"l-net-1", "l-net-2", "l-net-4"}


@pytest.mark.spec("SCN-RULE-016-2")
def test_placeholder_domain_layer_helper_and_retired_test_wrappers() -> None:
    """SCN-RULE-016-2: _resolve_placeholder_domain_layer helper & retired test-only numbering/source wrappers."""
    import arodonata.rulebase.numbering as num_mod
    import arodonata.rulebase.source as src_mod

    assert (
        num_mod._resolve_placeholder_domain_layer(
            "dom-foreign",
            fallback_uid="dom-local",
            allowed_uids={"dom-local"},
            is_placeholder=True,
        )
        == "dom-local"
    )
    assert (
        num_mod._resolve_placeholder_domain_layer(
            "dom-local",
            fallback_uid="dom-other",
            allowed_uids={"dom-local"},
            is_placeholder=True,
        )
        == "dom-local"
    )
    assert (
        num_mod._resolve_placeholder_domain_layer(
            "dom-local",
            fallback_uid="dom-other",
            allowed_uids={"dom-local"},
            is_placeholder=False,
        )
        is None
    )
    assert not hasattr(num_mod, "_find_layer_entry")
    assert not hasattr(src_mod.CachedRulebaseSource, "_ensure_and_load_snapshot")


@pytest.mark.spec("SCN-RULE-017-1")
@pytest.mark.asyncio
async def test_placeholder_with_inline_layer_metadata_stays_unexpanded_when_expand_placeholders_false() -> None:
    """SCN-RULE-017-1 (DA-016): place-holder rules never fall back to inline-layer expansion when expand_placeholders=False."""
    from arodonata.core.models.common import ApiCallResult
    from arodonata.rulebase.numbering import number_layer_rulebase
    from arodonata.rulebase.pager import fetch_paged_rulebase

    # 1. Even if a DomainRulebaseSnapshot has inline_layer_uid set on a place-holder rule,
    # expand_placeholders=False leaves it unexpanded.
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        layers=[
            RulebaseLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                uid="l-global",
                name="Global",
                rulebase_type="access",
                is_global=True,
            ),
            RulebaseLayerEntry(
                mgmt_name="mds1", domain_name="Corp", uid="l-dom", name="CorpNet", rulebase_type="access"
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-global",
                layer_name="Global",
                uid="r-ph-inline",
                name="DomainRulesPlaceholder",
                rule_type="place-holder",
                position=1,
                inline_layer_uid="l-dom",
                inline_layer_name="CorpNet",
                placeholder_domain_layer_uid="l-dom",
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-dom",
                layer_name="CorpNet",
                uid="r-dom-1",
                name="CorpRule1",
                position=1,
            ),
        ],
    )
    unexpanded = number_layer_rulebase(snap, "l-global", expand_inline_layers=True, expand_placeholders=False)
    assert [r.uid for r in unexpanded.flat_rules] == ["r-ph-inline"]
    assert unexpanded.flat_rules[0].children == []

    # 2. Pager strips inline-layer references from place-holder rules so inline_layer_uid/name stay None
    class _PhPagerApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            return ApiCallResult(
                success=True,
                data={
                    "uid": "l-global",
                    "name": "Global",
                    "total": 1,
                    "to": 1,
                    "rulebase": [
                        {
                            "uid": "r-ph-1",
                            "name": "DomainPlaceholder",
                            "type": "place-holder",
                            "inline-layer": {"uid": "l-dom", "name": "CorpNet"},
                        }
                    ],
                },
            )

    paged = await fetch_paged_rulebase(
        _PhPagerApi(),  # type: ignore[arg-type]
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="l-global",
        layer_name="Global",
    )
    assert len(paged.access_rules) == 1
    assert paged.access_rules[0].inline_layer_uid is None
    assert paged.access_rules[0].inline_layer_name is None


@pytest.mark.spec("SCN-RULE-018-1")
def test_rulebase_algebraic_enums_preserve_str_literal_and_pydantic_validation() -> None:
    """SCN-RULE-018-1: RulebaseKind, RuleFormatKind, and LocationContext preserve str/Literal parity and reject invalid values."""
    from pydantic import ValidationError as PydanticValidationError

    import arodonata
    from arodonata.core.models import RulebaseKind as CoreRulebaseKind
    from arodonata.rulebase import LocationContext, RulebaseKind, RuleFormatKind
    from arodonata.rulebase.models import FilteredRulebaseResult, LayerPrefixLocation, RuleLocation

    assert RulebaseKind is CoreRulebaseKind is arodonata.RulebaseKind
    assert arodonata.RuleFormatKind is RuleFormatKind
    assert arodonata.LocationContext is LocationContext

    assert RulebaseKind.ACCESS == "access"
    assert RuleFormatKind.MODEL_FRIENDLY == "model_friendly"
    assert LocationContext.PACKAGE == "package"
    assert LocationContext.LAYER == "layer"

    loc = RuleLocation(
        mgmt_name="mds1",
        domain_name="Corp",
        rule_uid="r-1",
        rule_number="1",
        rulebase_type=RulebaseKind.NAT,
        layer_uid="l-1",
        layer_name="Nat",
        context="layer",  # type: ignore[arg-type]  # runtime string literal coercion
    )
    assert loc.context is LocationContext.LAYER
    assert loc.rulebase_type == "nat"
    assert loc.model_dump(mode="json")["context"] == "layer"

    pref = LayerPrefixLocation(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-1",
        layer_name="Network",
        context=LocationContext.PACKAGE,
    )
    assert pref.context == "package"

    filtered = FilteredRulebaseResult(
        mgmt_name="mds1",
        domain_name="Corp",
        target_name="Pkg",
        target_uid="pkg-1",
        rulebase_type="access",
        format=RuleFormatKind.CPCRUD,
    )
    assert filtered.format == "cpcrud"
    assert filtered.model_dump(mode="json")["format"] == "cpcrud"

    with pytest.raises(PydanticValidationError):
        FilteredRulebaseResult(
            mgmt_name="mds1",
            domain_name="Corp",
            target_name="Pkg",
            target_uid="pkg-1",
            rulebase_type="access",
            format="invalid-format",  # type: ignore[arg-type]
        )
    with pytest.raises(PydanticValidationError):
        RuleLocation(
            mgmt_name="mds1",
            domain_name="Corp",
            rule_uid="r-1",
            rule_number="1",
            rulebase_type="unknown-kind",  # type: ignore[arg-type]
            layer_uid="l-1",
            layer_name="Net",
        )


@pytest.mark.spec("SCN-RULE-019-2")
def test_synthetic_package_layer_and_package_numbering_agree_on_global_classification() -> None:
    """SCN-RULE-019-2 (EA-022): _ensure_synthetic_layer and number_package_rulebase classify same-named Global/Local layers identically."""
    from arodonata.core.models.rulebase import AccessRuleEntry, RulebasePackageLayerEntry
    from arodonata.rulebase.numbering import number_package_rulebase

    # Only package_layers (no explicit snapshot.layers) with colliding "Network" name and raw_data metadata
    pkg_raw = {
        "uid": "pkg-1",
        "name": "Standard",
        "access-layers": [
            {"uid": "l-glob-net", "name": "Network", "is-global": True},
            {"uid": "l-loc-net", "name": "Network", "is-global": False},
        ],
    }
    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=[
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-glob-net",
                layer_name="Network",
                position=1,
                raw_data=pkg_raw,
            ),
            RulebasePackageLayerEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                package_uid="pkg-1",
                package_name="Standard",
                rulebase_type="access",
                layer_uid="l-loc-net",
                layer_name="Network",
                position=2,
                raw_data=pkg_raw,
            ),
        ],
        access_rules=[
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-glob-net",
                layer_name="Network",
                uid="r-ph",
                name="DomainPlaceholder",
                rule_type="place-holder",
                position=1,
                placeholder_domain_layer_uid="l-loc-net",
            ),
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid="l-loc-net",
                layer_name="Network",
                uid="r-loc-1",
                name="LocalRule",
                position=1,
            ),
        ],
    )
    pkg_rb = number_package_rulebase(snap, "Standard")
    assert len(pkg_rb.layers) == 1
    assert pkg_rb.layers[0].layer_uid == "l-glob-net"
    assert pkg_rb.layers[0].is_global is True
    assert [(r.uid, r.rule_number) for r in pkg_rb.flat_rules] == [("r-ph", "1"), ("r-loc-1", "1.1")]


@pytest.mark.spec("SCN-RULE-020-1")
@pytest.mark.asyncio
async def test_cached_rulebase_source_variant_a_fail_closed_and_warm_fallback() -> None:
    """SCN-RULE-020-1: force & cold-cache smart raise SID-redacted RuntimeError; warm smart falls back with sync_status='failed'."""
    import asyncio
    from datetime import datetime

    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
    from arodonata.core.config import ArodonataSettings
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.core.models.domains import DomainInfo, DomainSyncState, RefreshOutcome, SIDCacheEntry
    from arodonata.core.models.rulebase import AccessRuleEntry, RulebaseLayerEntry, RulebasePackageLayerEntry
    from arodonata.core.services.domain_service import DomainService
    from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
    from arodonata.rulebase.refresh import RulebaseRefreshService
    from arodonata.rulebase.source import CachedRulebaseSource

    class _ControllableApi:
        def __init__(self) -> None:
            self.fail_session = True
            self.dirty_sid = "sid-dirty-secret-42"
            self.published_uid = "pub-1"

        async def api_call(self, _m: str, cmd: str, payload: dict[str, Any] | None = None, **_kw: Any) -> ApiCallResult:
            if cmd == "show-session":
                if self.fail_session:
                    return ApiCallResult(
                        success=False,
                        error_code="err_session",
                        error_message=f"dirty session {self.dirty_sid}",
                    )
                return ApiCallResult(success=True, data={"locks": 0, "changes": 0})
            if cmd == "show-last-published-session":
                return ApiCallResult(
                    success=True, data={"uid": self.published_uid, "publish-time": {"posix": 1700000000000}}
                )
            if cmd == "show-access-rulebase":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "l-net",
                        "name": "Network",
                        "total": 1,
                        "to": 1,
                        "rulebase": [{"uid": "r-1", "name": "Allow", "type": "access-rule", "rule-number": 1}],
                    },
                )
            return ApiCallResult(success=True, data={})

        async def api_query(self, _m: str, cmd: str, **_kw: Any) -> ApiQueryResult:
            if cmd == "show-packages":
                return ApiQueryResult(
                    success=True,
                    total=1,
                    objects=[
                        {
                            "uid": "pkg-1",
                            "name": "Standard",
                            "access-layers": [{"uid": "l-net", "name": "Network", "position": 1}],
                        }
                    ],
                )
            return ApiQueryResult(success=True, objects=[], total=0)

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
    api = _ControllableApi()
    ds = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)  # type: ignore[arg-type]
    ds.tracker.mark_refreshed("mds1")
    await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1")])
    await cache.upsert_sid(
        SIDCacheEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=api.dirty_sid,
            server_ip="10.1.0.1",
            is_readonly=True,
        )
    )
    coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=ds)  # type: ignore[arg-type]
    refresh_svc = RulebaseRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
    src = CachedRulebaseSource(cache=cache, refresh_service=refresh_svc)

    try:
        # 1. Concurrent cold-cache smart calls must BOTH fail closed (no silent empty follower)
        results = await asyncio.gather(
            src.get_layer_rulebase("mds1", "Corp", "Network", cache_mode="smart"),
            src.get_layer_rulebase("mds1", "Corp", "Network", cache_mode="smart"),
            return_exceptions=True,
        )
        assert all(isinstance(r, RuntimeError) for r in results)
        for err in results:
            assert api.dirty_sid not in str(err)

        # 2. Cold-cache partial write before failure still counts as cold (pre-refresh warmth check)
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
                        layer_uid="l-net",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1", domain_name="Corp", uid="l-net", name="Network", rulebase_type="access"
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        layer_uid="l-net",
                        layer_name="Network",
                        uid="r-partial",
                        name="Partial",
                        position=1,
                    )
                ],
            ),
            sync_state=DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="*",
                synced_at=None,
                status="failed",
                last_error="prior failed",
            ),
        )
        with pytest.raises(RuntimeError, match="Rulebase refresh failed"):
            await src.get_package_rulebase("mds1", "Corp", "Standard", cache_mode="smart")

        # 3. Clean refresh warms cache -> subsequent failed smart falls back with sync_status='failed', while force raises!
        api.fail_session = False
        warm_pkg = await src.get_package_rulebase("mds1", "Corp", "Standard", cache_mode="smart")
        assert warm_pkg.sync_status == "ok"
        assert [r.uid for r in warm_pkg.flat_rules] == ["r-1"]

        # Nonexistent package still raises on cold slice, wait: full snapshot is not stamped, package slice fails
        with pytest.raises(RuntimeError, match="MissingPkg"):
            await src.get_package_rulebase("mds1", "Corp", "MissingPkg", cache_mode="smart")

        # Warm full snapshot fallback on smart error returns cached data with sync_status="failed"
        await src.locate_rules("mds1", "Corp", cache_mode="smart")
        api.published_uid = "pub-2"
        api.fail_session = True
        degraded_layer = await src.get_layer_rulebase("mds1", "Corp", "Network", cache_mode="smart", cache_ttl=0)
        assert degraded_layer.sync_status == "failed"
        assert [r.uid for r in degraded_layer.flat_rules] == ["r-1"]

        # force ALWAYS fails closed even on warm cache
        with pytest.raises(RuntimeError, match="Rulebase refresh failed"):
            await src.get_layer_rulebase("mds1", "Corp", "Network", cache_mode="force")

        # System Data discovery failure key also triggers fail-closed on cold smart
        assert src._extract_relevant_failures(
            RefreshOutcome(scope="rulebase", failed_domains={"mds1:System Data": "show-domains failed"}),
            mgmt_name="mds1",
            domains=["Corp"],
        ) == {"mds1:System Data": "show-domains failed"}
        assert datetime.now().year >= 2026
    finally:
        await db.close()


@pytest.mark.spec("SCN-RULE-020-1")
@pytest.mark.asyncio
async def test_failed_package_refresh_never_hides_behind_skip_outcome_or_warm_full_state() -> None:
    """SCN-RULE-020-1 (DA-019): Persisted `failed` package states fail closed even when the caller's `RefreshOutcome` reports only skips or a newer warm `*` row masks the slice."""
    from datetime import timedelta

    from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState, RefreshOutcome, SIDCacheEntry
    from arodonata.core.models.rulebase import (
        AccessRuleEntry,
        DomainRulebaseSnapshot,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )
    from arodonata.rulebase.source import CachedRulebaseSource

    class _SkippingRefreshStub:
        """Duck-typed refresh service whose caller sees only `skipped_domains` while a lock-holding worker's persisted failure stands."""

        def __init__(self, cache: SqlCacheAdapter, *, persist_domain_failure: bool = False) -> None:
            self._cache = cache
            self._persist_domain_failure = persist_domain_failure

        async def refresh_policy_packages(self, **_kwargs: Any) -> RefreshOutcome:
            if self._persist_domain_failure:
                await self._cache.upsert_sync_state(
                    DomainSyncState(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        scope="rulebase",
                        item_type="packages",
                        synced_at=utc_now(),
                        status="failed",
                        last_error="dirty session sid-secret-77",
                    )
                )
            return RefreshOutcome(scope="rulebase", skipped_domains=["mds1:Corp"])

        async def refresh_package_rulebase(self, *_args: Any, **_kwargs: Any) -> RefreshOutcome:
            return RefreshOutcome(scope="rulebase", skipped_domains=["mds1:Corp"])

    db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    try:
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1")])
        await cache.upsert_sid(
            SIDCacheEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                sid="sid-secret-77",
                server_ip="10.1.0.1",
                is_readonly=True,
            )
        )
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
                        layer_uid="l-net",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1", domain_name="Corp", uid="l-net", name="Network", rulebase_type="access"
                    )
                ],
                access_rules=[
                    AccessRuleEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        layer_uid="l-net",
                        layer_name="Network",
                        uid="r-1",
                        name="Allow",
                        position=1,
                    )
                ],
            )
        )

        # Phase 1 (Scenario A): domainless force read with a persisted per-domain `packages`
        # failure raised by a lock-holding worker must fail closed despite a skip-only outcome.
        src_failing = CachedRulebaseSource(  # type: ignore[arg-type]
            cache=cache, refresh_service=_SkippingRefreshStub(cache, persist_domain_failure=True)
        )
        with pytest.raises(RuntimeError, match="dirty session") as exc_info:
            await src_failing.get_policy_packages("mds1", cache_mode="force")
        assert "sid-secret-77" not in str(exc_info.value)

        # Healthy counterpart: once the persisted failure is cleared, a skip-only outcome
        # returns the cached catalog instead of failing closed.
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="packages",
                synced_at=utc_now(),
                status="ok",
            )
        )
        src_healthy = CachedRulebaseSource(cache=cache, refresh_service=_SkippingRefreshStub(cache))  # type: ignore[arg-type]
        pkgs = await src_healthy.get_policy_packages("mds1", cache_mode="force")
        assert [p.name for p in pkgs] == ["Standard"]

        # Phase 2 (Scenario B): a `failed` targeted slice behind a NEWER warm `*` row must
        # outrank the full state on live paths instead of silently serving cached data.
        now = utc_now()
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="*",
                synced_at=now,
                status="ok",
                last_session_uid="pub-1",
            )
        )
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="package:access:pkg-1",
                synced_at=now - timedelta(minutes=5),
                status="failed",
                last_error="slice boom sid-secret-77",
            )
        )
        with pytest.raises(RuntimeError, match="slice boom") as exc_info2:
            await src_healthy.get_package_rulebase("mds1", "Corp", "Standard", cache_mode="force")
        assert "sid-secret-77" not in str(exc_info2.value)

        # Smart-mode skip with a fresh warm `*` keeps masking the older failed slice as before.
        pkg_rb = await src_healthy.get_package_rulebase("mds1", "Corp", "Standard", cache_mode="smart")
        assert pkg_rb.sync_status == "ok"
        assert [r.uid for r in pkg_rb.flat_rules] == ["r-1"]
    finally:
        await db.close()
