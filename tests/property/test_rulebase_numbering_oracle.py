"""Hypothesis property oracle for SmartConsole rulebase numbering, cycles, placeholders, and EA-022 (`INV-RULE-002`)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
)
from arodonata.rulebase.numbering import (
    locate_rules_in_snapshot,
    number_layer_rulebase,
    number_package_rulebase,
)


def _rule_num_key(rule_number: str) -> tuple[int, ...]:
    parts: list[int] = []
    for p in rule_number.split("."):
        parts.append(int(p))
    return tuple(parts)


@pytest.mark.property
@pytest.mark.invariant("INV-RULE-002")
@pytest.mark.spec("SCN-RULE-019-2", "SCN-RULE-020-2")
@given(
    shared_layer_name=st.sampled_from(("Network", "Corp_Net", "GlobalAccess")),
    use_domain_metadata_only=st.booleans(),
    create_cycle=st.booleans(),
    n_global_rules=st.integers(min_value=1, max_value=3),
    n_local_rules=st.integers(min_value=1, max_value=4),
    n_inline_rules=st.integers(min_value=0, max_value=3),
    expand_placeholders=st.booleans(),
)
def test_numbering_oracle_global_cycles_placeholders_and_locate_parity(
    shared_layer_name: str,
    use_domain_metadata_only: bool,
    create_cycle: bool,
    n_global_rules: int,
    n_local_rules: int,
    n_inline_rules: int,
    expand_placeholders: bool,
) -> None:
    """INV-RULE-002: Cycles terminate cleanly, EA-022 Global/Local synthetic parity holds, and locate matches numbering."""
    glob_uid = "l-glob-1"
    loc_uid = "l-loc-1"
    inl_a_uid = "l-inl-a"
    inl_b_uid = "l-inl-b"
    empty_sub_uid = "l-empty-sub"
    ph_uid = "r-glob-ph"

    layers: list[RulebaseLayerEntry] = [
        RulebaseLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            uid=inl_a_uid,
            name="InlineA",
            rulebase_type="access",
            is_global=False,
        ),
        RulebaseLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            uid=inl_b_uid,
            name="InlineB",
            rulebase_type="access",
            is_global=False,
        ),
        RulebaseLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            uid=empty_sub_uid,
            name="EmptySub",
            rulebase_type="access",
            is_global=False,
        ),
    ]
    if not use_domain_metadata_only:
        layers.extend(
            [
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid=glob_uid,
                    name=shared_layer_name,
                    rulebase_type="access",
                    is_global=True,
                ),
                RulebaseLayerEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid=loc_uid,
                    name=shared_layer_name,
                    rulebase_type="access",
                    is_global=False,
                ),
            ]
        )

    pkg_raw = {
        "uid": "pkg-1",
        "name": "Standard",
        "access-layers": [
            {
                "uid": glob_uid,
                "name": shared_layer_name,
                "domain": {"name": "Global", "domain-type": "global domain"},
                "position": 1,
            },
            {
                "uid": loc_uid,
                "name": shared_layer_name,
                "domain": {"name": "Corp", "domain-type": "domain"},
                "position": 2,
            },
        ],
    }

    pkg_layers = [
        RulebasePackageLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-1",
            package_name="Standard",
            rulebase_type="access",
            layer_uid=glob_uid,
            layer_name=shared_layer_name,
            position=1,
            raw_data=pkg_raw,
        ),
        RulebasePackageLayerEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            package_uid="pkg-1",
            package_name="Standard",
            rulebase_type="access",
            layer_uid=loc_uid,
            layer_name=shared_layer_name,
            position=2,
            raw_data=pkg_raw,
        ),
    ]

    access_rules: list[AccessRuleEntry] = []
    # Global layer rules ending with place-holder embedding loc_uid
    for idx in range(1, n_global_rules):
        access_rules.append(
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid=glob_uid,
                layer_name=shared_layer_name,
                uid=f"r-glob-{idx}",
                name=f"GlobRule {idx}",
                position=idx,
                section_uid="sec-glob",
                section_name="GlobalHeader",
            )
        )
    access_rules.append(
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid=glob_uid,
            layer_name=shared_layer_name,
            uid=ph_uid,
            name="Domain Placeholder",
            rule_type="place-holder",
            placeholder_domain_layer_uid=loc_uid,
            placeholder_domain_layer_name=shared_layer_name,
            position=n_global_rules,
            section_uid="sec-glob",
            section_name="GlobalHeader",
        )
    )

    # Local layer rules: rule 1 embeds InlineA, rule 2 (if present) embeds EmptySub
    for idx in range(1, n_local_rules + 1):
        inl_uid = None
        inl_name = None
        if idx == 1:
            inl_uid = inl_a_uid
            inl_name = "InlineA"
        elif idx == 2:
            inl_uid = empty_sub_uid
            inl_name = "EmptySub"
        access_rules.append(
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid=loc_uid,
                layer_name=shared_layer_name,
                uid=f"r-loc-{idx}",
                name=f"LocalRule {idx}",
                position=idx,
                inline_layer_uid=inl_uid,
                inline_layer_name=inl_name,
                section_uid="sec-loc-1",
                section_name="LocalRules",
            )
        )

    # InlineA -> InlineB -> (optionally cycle back to InlineA)
    for idx in range(1, max(1, n_inline_rules) + 1):
        access_rules.append(
            AccessRuleEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                layer_uid=inl_a_uid,
                layer_name="InlineA",
                uid=f"r-inla-{idx}",
                name=f"InlineA {idx}",
                position=idx,
                inline_layer_uid=inl_b_uid if idx == 1 else None,
                inline_layer_name="InlineB" if idx == 1 else None,
            )
        )
    access_rules.append(
        AccessRuleEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid=inl_b_uid,
            layer_name="InlineB",
            uid="r-inlb-1",
            name="InlineB 1",
            position=1,
            inline_layer_uid=inl_a_uid if create_cycle else None,
            inline_layer_name="InlineA" if create_cycle else None,
        )
    )

    sections = [
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid=glob_uid,
            layer_name=shared_layer_name,
            rulebase_type="access",
            uid="sec-glob",
            name="GlobalHeader",
            position=1,
            rule_uids=[f"r-glob-{i}" for i in range(1, n_global_rules)] + [ph_uid],
        ),
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid=loc_uid,
            layer_name=shared_layer_name,
            rulebase_type="access",
            uid="sec-loc-empty",
            name="EmptyLocal",
            position=1,
            rule_uids=[],
        ),
        RulebaseSectionEntry(
            mgmt_name="mds1",
            domain_name="Corp",
            layer_uid=loc_uid,
            layer_name=shared_layer_name,
            rulebase_type="access",
            uid="sec-loc-1",
            name="LocalRules",
            position=2,
            rule_uids=[f"r-loc-{i}" for i in range(1, n_local_rules + 1)],
        ),
    ]

    snap = DomainRulebaseSnapshot(
        mgmt_name="mds1",
        domain_name="Corp",
        package_layers=pkg_layers,
        layers=layers,
        sections=sections,
        access_rules=access_rules,
    )

    # 1. Layer numbering terminates cleanly even on inline cycles and respects expand_placeholders
    ph_layer_rb = number_layer_rulebase(
        snap,
        glob_uid,
        rulebase_type="access",
        fallback_domain_layer_uid=loc_uid,
        allowed_domain_layer_uids={loc_uid},
        expand_placeholders=expand_placeholders,
    )
    ph_rule = next(r for r in ph_layer_rb.rules if r.uid == ph_uid)
    assert ph_rule.rule_type == "place-holder"
    if not expand_placeholders:
        assert [r.uid for r in ph_layer_rb.flat_rules if r.uid.startswith("r-loc-")] == []
    else:
        assert any(r.uid == "r-loc-1" for r in ph_layer_rb.flat_rules)

    # 2. Package numbering preserves EA-022 global classification even with absent layer table rows
    pkg_rb = number_package_rulebase(snap, "Standard", rulebase_type="access")
    assert pkg_rb.layers[0].layer_uid == glob_uid
    assert pkg_rb.layers[0].is_global is True

    # Monotonic rule numbers across top-level flat traversal and range_label within populated sections
    flat_nums = [_rule_num_key(r.rule_number) for r in pkg_rb.flat_rules]
    assert flat_nums == sorted(flat_nums)
    for sec in pkg_rb.sections:
        if sec.rules:
            assert sec.range_label != ""
        else:
            assert sec.range_label == ""

    # 3. locate_rules_in_snapshot parity vs full package numbering for all rule UIDs
    all_uids = [r.uid for r in pkg_rb.flat_rules]
    located = locate_rules_in_snapshot(snap, rule_uids=all_uids, layer_uids=[loc_uid, inl_a_uid])
    num_by_uid = {r.uid: r.rule_number for r in pkg_rb.flat_rules}
    for uid in all_uids:
        locs = located.rule_locations.get(uid, [])
        pkg_locs = [loc for loc in locs if loc.context == "package" and loc.package_name == "Standard"]
        assert len(pkg_locs) == 1
        assert pkg_locs[0].rule_number == num_by_uid[uid]
