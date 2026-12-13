"""SmartConsole-identical hierarchical rule and section numbering (`rulebase/numbering.py`).

Computes hierarchical rule numbers (`1`, `2`, `2.1`, `2.2.1`) and section range labels
(`1-3`, `2.1-2.2`, or `"No Rules"`) dynamically from a `DomainRulebaseSnapshot` both in
standalone layer context (`number_layer_rulebase`) and policy package context
(`number_package_rulebase`), and locates rules and layer prefixes across a domain
(`locate_rules_in_snapshot`).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from arodonata.core.models.common import SyncStatus
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    DomainRulebaseSnapshot,
    HttpsRuleEntry,
    NatRuleEntry,
    RulebaseLayerEntry,
    RulebasePackageLayerEntry,
    RulebaseSectionEntry,
    RulebaseType,
    ThreatRuleEntry,
    extract_policy_packages,
)
from arodonata.rulebase._helpers import _find_layer_dict_in_package_raw, _is_global_layer
from arodonata.rulebase.models import (
    LayerPrefixLocation,
    LocationContext,
    NumberedLayerRulebase,
    NumberedRule,
    NumberedSection,
    PackageRulebase,
    RuleLocation,
    RuleLocations,
)


def _uid_or_name_matches(
    entry_uid: str | None,
    entry_name: str | None,
    target_uid: str | None,
    target_name: str | None,
) -> bool:
    """Match by UID, falling back to non-empty name only when UIDs do not conflict."""
    if entry_uid and target_uid:
        return entry_uid == target_uid
    return bool(entry_name and target_name and entry_name == target_name)


@dataclass(slots=True)
class _UidOrNameBucket[BucketKeyT, BucketValT]:
    """UID-first / non-empty-name fallback index bucket matching `_uid_or_name_matches` semantics."""

    by_uid: dict[BucketKeyT, list[BucketValT]] = field(default_factory=dict)
    no_uid_by_name: dict[BucketKeyT, list[BucketValT]] = field(default_factory=dict)
    all_by_name: dict[BucketKeyT, list[BucketValT]] = field(default_factory=dict)

    def add(self, uid_key: BucketKeyT | None, name_key: BucketKeyT | None, item: BucketValT) -> bool:
        """Index `item` by UID when present or name fallback; return `True` if `uid_key` was empty."""
        is_uidless = not bool(uid_key)
        if uid_key:
            self.by_uid.setdefault(uid_key, []).append(item)
        elif name_key:
            self.no_uid_by_name.setdefault(name_key, []).append(item)
        if name_key:
            self.all_by_name.setdefault(name_key, []).append(item)
        return is_uidless

    def get(self, uid_key: BucketKeyT | None, name_key: BucketKeyT | None) -> list[BucketValT]:
        """Return items matching `uid_key` plus UID-less items for `name_key`, or all name items if UID empty."""
        if uid_key:
            out = list(self.by_uid.get(uid_key, ()))
            if name_key:
                out.extend(self.no_uid_by_name.get(name_key, ()))
            return out
        return list(self.all_by_name.get(name_key, ())) if name_key else []


@dataclass(frozen=True, slots=True)
class _SnapshotNumberingIndex:
    """Single-pass per-call index over a `DomainRulebaseSnapshot` avoiding `O(P x L x R)` rescans."""

    layers_by_uid: dict[tuple[RulebaseType, str], RulebaseLayerEntry]
    layers_by_uid_any: dict[str, RulebaseLayerEntry]
    layers_by_uid_lower: dict[tuple[RulebaseType, str], RulebaseLayerEntry]
    layers_by_uid_lower_any: dict[str, RulebaseLayerEntry]
    layers_by_name: dict[tuple[RulebaseType, str], RulebaseLayerEntry]
    layers_by_name_any: dict[str, RulebaseLayerEntry]
    layers_by_name_lower: dict[tuple[RulebaseType, str], RulebaseLayerEntry]
    layers_by_name_lower_any: dict[str, RulebaseLayerEntry]
    layers_by_name_all: dict[tuple[RulebaseType, str], list[RulebaseLayerEntry]]
    layers_by_name_any_all: dict[str, list[RulebaseLayerEntry]]
    layers_by_name_lower_all: dict[tuple[RulebaseType, str], list[RulebaseLayerEntry]]
    layers_by_name_lower_any_all: dict[str, list[RulebaseLayerEntry]]
    layer_name_by_uid: dict[str, str]

    sections: _UidOrNameBucket[tuple[RulebaseType, str], RulebaseSectionEntry]
    access: _UidOrNameBucket[str, AccessRuleEntry]
    https: _UidOrNameBucket[str, HttpsRuleEntry]
    threat: _UidOrNameBucket[str, ThreatRuleEntry]
    nat: _UidOrNameBucket[str, NatRuleEntry]
    package_layers: _UidOrNameBucket[tuple[RulebaseType, str], RulebasePackageLayerEntry]
    placeholders: _UidOrNameBucket[str, AccessRuleEntry]

    rule_layer_uids_by_rule_uid: dict[str, set[str]]
    nat_pkg_uids_by_rule_uid: dict[str, set[str]]
    parent_layer_uids_by_child_uid: dict[str, set[str]]
    has_uidless_rules: bool

    @classmethod
    def from_snapshot(cls, snapshot: DomainRulebaseSnapshot) -> _SnapshotNumberingIndex:
        """Build all numbering and location lookup tables in a single linear pass over `snapshot`."""
        layers_by_uid: dict[tuple[RulebaseType, str], RulebaseLayerEntry] = {}
        layers_by_uid_any: dict[str, RulebaseLayerEntry] = {}
        layers_by_uid_lower: dict[tuple[RulebaseType, str], RulebaseLayerEntry] = {}
        layers_by_uid_lower_any: dict[str, RulebaseLayerEntry] = {}
        layers_by_name: dict[tuple[RulebaseType, str], RulebaseLayerEntry] = {}
        layers_by_name_any: dict[str, RulebaseLayerEntry] = {}
        layers_by_name_lower: dict[tuple[RulebaseType, str], RulebaseLayerEntry] = {}
        layers_by_name_lower_any: dict[str, RulebaseLayerEntry] = {}
        layers_by_name_all: dict[tuple[RulebaseType, str], list[RulebaseLayerEntry]] = {}
        layers_by_name_any_all: dict[str, list[RulebaseLayerEntry]] = {}
        layers_by_name_lower_all: dict[tuple[RulebaseType, str], list[RulebaseLayerEntry]] = {}
        layers_by_name_lower_any_all: dict[str, list[RulebaseLayerEntry]] = {}
        layer_name_by_uid: dict[str, str] = {}

        def _register_layer(entry: RulebaseLayerEntry) -> None:
            rt = entry.rulebase_type
            if entry.uid:
                layers_by_uid.setdefault((rt, entry.uid), entry)
                layers_by_uid_any.setdefault(entry.uid, entry)
                uid_low = entry.uid.lower()
                layers_by_uid_lower.setdefault((rt, uid_low), entry)
                layers_by_uid_lower_any.setdefault(uid_low, entry)
                if entry.name:
                    layer_name_by_uid.setdefault(entry.uid, entry.name)
            if entry.name:
                layers_by_name.setdefault((rt, entry.name), entry)
                layers_by_name_any.setdefault(entry.name, entry)
                layers_by_name_all.setdefault((rt, entry.name), []).append(entry)
                layers_by_name_any_all.setdefault(entry.name, []).append(entry)
                name_low = entry.name.lower()
                layers_by_name_lower.setdefault((rt, name_low), entry)
                layers_by_name_lower_any.setdefault(name_low, entry)
                layers_by_name_lower_all.setdefault((rt, name_low), []).append(entry)
                layers_by_name_lower_any_all.setdefault(name_low, []).append(entry)

        def _ensure_synthetic_layer(
            rt: RulebaseType,
            uid: str,
            name: str,
            *,
            is_global: bool = False,
        ) -> None:
            if uid:
                if (rt, uid) in layers_by_uid:
                    return
            elif not name or (rt, name) in layers_by_name:
                return
            _register_layer(
                RulebaseLayerEntry(
                    mgmt_name=snapshot.mgmt_name,
                    domain_name=snapshot.domain_name,
                    uid=uid,
                    name=name,
                    rulebase_type=rt,
                    is_global=is_global,
                )
            )

        for layer in snapshot.layers:
            _register_layer(layer)

        package_layers: _UidOrNameBucket[tuple[RulebaseType, str], RulebasePackageLayerEntry] = _UidOrNameBucket()
        for pl in snapshot.package_layers:
            rt = pl.rulebase_type
            package_layers.add(
                (rt, pl.package_uid) if pl.package_uid else None,
                (rt, pl.package_name) if pl.package_name else None,
                pl,
            )
            l_meta = _find_layer_dict_in_package_raw(pl.raw_data, rt, pl.layer_uid, pl.layer_name)
            _ensure_synthetic_layer(
                rt,
                pl.layer_uid,
                pl.layer_name,
                is_global=_is_global_layer(l_meta, snapshot.domain_name),
            )

        sections: _UidOrNameBucket[tuple[RulebaseType, str], RulebaseSectionEntry] = _UidOrNameBucket()
        for sec in snapshot.sections:
            rt = sec.rulebase_type
            sections.add(
                (rt, sec.layer_uid) if sec.layer_uid else None,
                (rt, sec.layer_name) if sec.layer_name else None,
                sec,
            )

        access: _UidOrNameBucket[str, AccessRuleEntry] = _UidOrNameBucket()
        placeholders: _UidOrNameBucket[str, AccessRuleEntry] = _UidOrNameBucket()
        rule_layer_uids_by_rule_uid: dict[str, set[str]] = {}
        parent_layer_uids_by_child_uid: dict[str, set[str]] = {}
        has_uidless_rules = False

        for ar in snapshot.access_rules:
            if access.add(ar.layer_uid or None, ar.layer_name or None, ar):
                has_uidless_rules = True
            else:
                rule_layer_uids_by_rule_uid.setdefault(ar.uid, set()).add(ar.layer_uid)
                if ar.inline_layer_uid:
                    parent_layer_uids_by_child_uid.setdefault(ar.inline_layer_uid, set()).add(ar.layer_uid)
                if ar.placeholder_domain_layer_uid:
                    parent_layer_uids_by_child_uid.setdefault(ar.placeholder_domain_layer_uid, set()).add(ar.layer_uid)
            if ar.rule_type == "place-holder":
                placeholders.add(ar.layer_uid or None, ar.layer_name or None, ar)
            _ensure_synthetic_layer("access", ar.layer_uid, ar.layer_name)

        https: _UidOrNameBucket[str, HttpsRuleEntry] = _UidOrNameBucket()
        for hr in snapshot.https_rules:
            if https.add(hr.layer_uid or None, hr.layer_name or None, hr):
                has_uidless_rules = True
            else:
                rule_layer_uids_by_rule_uid.setdefault(hr.uid, set()).add(hr.layer_uid)
                if hr.inline_layer_uid:
                    parent_layer_uids_by_child_uid.setdefault(hr.inline_layer_uid, set()).add(hr.layer_uid)
            _ensure_synthetic_layer("https", hr.layer_uid, hr.layer_name)

        threat: _UidOrNameBucket[str, ThreatRuleEntry] = _UidOrNameBucket()
        for tr in snapshot.threat_rules:
            if threat.add(tr.layer_uid or None, tr.layer_name or None, tr):
                has_uidless_rules = True
            else:
                rule_layer_uids_by_rule_uid.setdefault(tr.uid, set()).add(tr.layer_uid)
            _ensure_synthetic_layer("threat", tr.layer_uid, tr.layer_name)

        nat: _UidOrNameBucket[str, NatRuleEntry] = _UidOrNameBucket()
        nat_pkg_uids_by_rule_uid: dict[str, set[str]] = {}
        for nr in snapshot.nat_rules:
            if nat.add(nr.package_uid or None, nr.package_name or None, nr):
                has_uidless_rules = True
            else:
                nat_pkg_uids_by_rule_uid.setdefault(nr.uid, set()).add(nr.package_uid)

        return cls(
            layers_by_uid=layers_by_uid,
            layers_by_uid_any=layers_by_uid_any,
            layers_by_uid_lower=layers_by_uid_lower,
            layers_by_uid_lower_any=layers_by_uid_lower_any,
            layers_by_name=layers_by_name,
            layers_by_name_any=layers_by_name_any,
            layers_by_name_lower=layers_by_name_lower,
            layers_by_name_lower_any=layers_by_name_lower_any,
            layers_by_name_all=layers_by_name_all,
            layers_by_name_any_all=layers_by_name_any_all,
            layers_by_name_lower_all=layers_by_name_lower_all,
            layers_by_name_lower_any_all=layers_by_name_lower_any_all,
            layer_name_by_uid=layer_name_by_uid,
            sections=sections,
            access=access,
            https=https,
            threat=threat,
            nat=nat,
            package_layers=package_layers,
            placeholders=placeholders,
            rule_layer_uids_by_rule_uid=rule_layer_uids_by_rule_uid,
            nat_pkg_uids_by_rule_uid=nat_pkg_uids_by_rule_uid,
            parent_layer_uids_by_child_uid=parent_layer_uids_by_child_uid,
            has_uidless_rules=has_uidless_rules,
        )

    def find_layer(
        self,
        layer_name_or_uid: str,
        rulebase_type: RulebaseType | None = None,
    ) -> RulebaseLayerEntry | None:
        target = layer_name_or_uid.strip()
        if not target:
            return None
        target_low = target.lower()
        if rulebase_type is not None:
            return (
                self.layers_by_uid.get((rulebase_type, target))
                or self.layers_by_name.get((rulebase_type, target))
                or self.layers_by_uid_lower.get((rulebase_type, target_low))
                or self.layers_by_name_lower.get((rulebase_type, target_low))
            )
        return (
            self.layers_by_uid_any.get(target)
            or self.layers_by_name_any.get(target)
            or self.layers_by_uid_lower_any.get(target_low)
            or self.layers_by_name_lower_any.get(target_low)
        )

    def find_all_layers(
        self,
        layer_name_or_uid: str,
        rulebase_type: RulebaseType | None = None,
    ) -> list[RulebaseLayerEntry]:
        """Return every layer matching `layer_name_or_uid` (exact/lower UID or all same-name layers)."""
        target = layer_name_or_uid.strip()
        if not target:
            return []
        target_low = target.lower()
        if rulebase_type is not None:
            if (found := self.layers_by_uid.get((rulebase_type, target))) is not None:
                return [found]
            if exact_name := self.layers_by_name_all.get((rulebase_type, target)):
                return list(exact_name)
            if (found_low := self.layers_by_uid_lower.get((rulebase_type, target_low))) is not None:
                return [found_low]
            return list(self.layers_by_name_lower_all.get((rulebase_type, target_low), ()))
        if (found_any := self.layers_by_uid_any.get(target)) is not None:
            return [found_any]
        if exact_name_any := self.layers_by_name_any_all.get(target):
            return list(exact_name_any)
        if (found_low_any := self.layers_by_uid_lower_any.get(target_low)) is not None:
            return [found_low_any]
        return list(self.layers_by_name_lower_any_all.get(target_low, ()))

    def sections_for_layer(
        self,
        rulebase_type: RulebaseType,
        layer_uid: str,
        layer_name: str,
    ) -> list[RulebaseSectionEntry]:
        return self.sections.get(
            (rulebase_type, layer_uid) if layer_uid else None,
            (rulebase_type, layer_name) if layer_name else None,
        )

    def access_for_layer(self, layer_uid: str, layer_name: str) -> list[AccessRuleEntry]:
        return self.access.get(layer_uid or None, layer_name or None)

    def https_for_layer(self, layer_uid: str, layer_name: str) -> list[HttpsRuleEntry]:
        return self.https.get(layer_uid or None, layer_name or None)

    def threat_for_layer(self, layer_uid: str, layer_name: str) -> list[ThreatRuleEntry]:
        return self.threat.get(layer_uid or None, layer_name or None)

    def nat_for_package(self, pkg_uid: str, pkg_name: str) -> list[NatRuleEntry]:
        return self.nat.get(pkg_uid or None, pkg_name or None)

    def package_layers_for(
        self,
        rulebase_type: RulebaseType,
        pkg_uid: str,
        pkg_name: str,
    ) -> list[RulebasePackageLayerEntry]:
        return self.package_layers.get(
            (rulebase_type, pkg_uid) if pkg_uid else None,
            (rulebase_type, pkg_name) if pkg_name else None,
        )

    def placeholders_for_layer(self, layer_uid: str, layer_name: str) -> list[AccessRuleEntry]:
        return self.placeholders.get(layer_uid or None, layer_name or None)

    def expand_ancestor_layers(self, seed_layer_uids: set[str]) -> set[str]:
        """Expand `seed_layer_uids` upward through inline/placeholder parent edges."""
        expanded = set(seed_layer_uids)
        queue: deque[str] = deque(seed_layer_uids)
        while queue:
            cur = queue.popleft()
            for parent_uid in self.parent_layer_uids_by_child_uid.get(cur, ()):
                if parent_uid not in expanded:
                    expanded.add(parent_uid)
                    queue.append(parent_uid)
        return expanded


def resolve_package_identity(
    snapshot: DomainRulebaseSnapshot,
    package_name_or_uid: str,
    *,
    rulebase_type: RulebaseType | None = None,
    case_insensitive: bool = True,
) -> tuple[str, str] | None:
    """Resolve `(package_uid, package_name)` from `snapshot` with exact-first, guarded name matching."""
    target = package_name_or_uid.strip()
    if not target:
        return None
    target_low = target.lower()

    def _matches(uid_val: str, name_val: str, *, ci: bool) -> bool:
        if not ci:
            return bool((uid_val and uid_val == target) or (name_val and name_val == target))
        return bool((uid_val and uid_val.lower() == target_low) or (name_val and name_val.lower() == target_low))

    passes = (False, True) if case_insensitive else (False,)
    if rulebase_type is not None:
        for ci in passes:
            for pl in snapshot.package_layers:
                if pl.rulebase_type == rulebase_type and _matches(pl.package_uid, pl.package_name, ci=ci):
                    return pl.package_uid, pl.package_name

    for ci in passes:
        for pl in snapshot.package_layers:
            if _matches(pl.package_uid, pl.package_name, ci=ci):
                return pl.package_uid, pl.package_name
        for nr in snapshot.nat_rules:
            if _matches(nr.package_uid, nr.package_name, ci=ci):
                return nr.package_uid, nr.package_name

    return None


def _resolve_placeholder_domain_layer(
    raw_ph_uid: str | None,
    *,
    fallback_uid: str | None,
    allowed_uids: set[str] | None,
    is_placeholder: bool = True,
) -> str | None:
    """Resolve the target domain layer UID for a Global `place-holder` rule."""
    if not is_placeholder:
        return None
    if raw_ph_uid and allowed_uids and raw_ph_uid not in allowed_uids and fallback_uid:
        return fallback_uid
    return raw_ph_uid or fallback_uid


def _expand_sub_layer_entries(
    snapshot: DomainRulebaseSnapshot,
    sub_layer_uid: str,
    *,
    rulebase_type: RulebaseType,
    rule_num: str,
    package_uid: str | None,
    package_name: str | None,
    parent_rule_uid: str,
    allowed_domain_layer_uids: set[str] | None,
    expand_placeholders: bool,
    expand_inline_layers: bool,
    snapshot_session_uid: str | None,
    snapshot_published_at: datetime | None,
    sync_status: SyncStatus,
    visited: set[str],
    index: _SnapshotNumberingIndex,
) -> tuple[list[NumberedRule], list[NumberedSection]]:
    """Expand a nested inline or placeholder layer into `(children, nested_sections)`."""
    sub_rb = number_layer_rulebase(
        snapshot,
        sub_layer_uid,
        rulebase_type=rulebase_type,
        prefix=f"{rule_num}.",
        package_uid=package_uid,
        package_name=package_name,
        parent_rule_uid=parent_rule_uid,
        allowed_domain_layer_uids=allowed_domain_layer_uids,
        expand_placeholders=expand_placeholders,
        expand_inline_layers=expand_inline_layers,
        snapshot_session_uid=snapshot_session_uid,
        snapshot_published_at=snapshot_published_at,
        sync_status=sync_status,
        _visited_layers=visited,
        _index=index,
    )
    return list(sub_rb.rules), list(sub_rb.sections)


def _build_sections_for_layer(
    layer_sections: list[RulebaseSectionEntry],
    top_rules: list[NumberedRule],
) -> list[NumberedSection]:
    """Attach numbered rules to their section entries and compute SmartConsole section ranges."""
    sorted_secs = sorted(layer_sections, key=lambda s: s.position)
    rules_by_uid = {r.uid: r for r in top_rules}
    rules_by_sec_uid: dict[str, list[NumberedRule]] = {}
    for r in top_rules:
        if r.section_uid:
            rules_by_sec_uid.setdefault(r.section_uid, []).append(r)

    numbered_secs: list[NumberedSection] = []
    for sec in sorted_secs:
        sec_rules: list[NumberedRule] = []
        if sec.rule_uids:
            for r_uid in sec.rule_uids:
                if r_uid in rules_by_uid:
                    sec_rules.append(rules_by_uid[r_uid])
        if not sec_rules and sec.uid in rules_by_sec_uid:
            sec_rules = list(rules_by_sec_uid[sec.uid])
        if not sec_rules and sec.from_rule is not None and sec.to_rule is not None:
            for r in top_rules:
                if sec.from_rule <= r.position <= sec.to_rule:
                    sec_rules.append(r)
        numbered_secs.append(NumberedSection.from_section_entry(sec, sec_rules))
    return numbered_secs


def number_layer_rulebase(
    snapshot: DomainRulebaseSnapshot,
    layer_name_or_uid: str,
    *,
    rulebase_type: RulebaseType | None = None,
    prefix: str = "",
    package_uid: str | None = None,
    package_name: str | None = None,
    parent_rule_uid: str | None = None,
    fallback_domain_layer_uid: str | None = None,
    allowed_domain_layer_uids: set[str] | None = None,
    expand_placeholders: bool = False,
    expand_inline_layers: bool = True,
    snapshot_session_uid: str | None = None,
    snapshot_published_at: datetime | None = None,
    sync_status: SyncStatus = "idle",
    _visited_layers: set[str] | None = None,
    _index: _SnapshotNumberingIndex | None = None,
) -> NumberedLayerRulebase:
    """Compute SmartConsole hierarchical numbering for a layer (and its inline / placeholder sub-layers)."""
    visited = set(_visited_layers) if _visited_layers is not None else set()
    index = _index if _index is not None else _SnapshotNumberingIndex.from_snapshot(snapshot)
    layer_entry = index.find_layer(layer_name_or_uid, rulebase_type=rulebase_type)

    if layer_entry is None:
        eff_type: RulebaseType = rulebase_type or "access"
        return NumberedLayerRulebase(
            mgmt_name=snapshot.mgmt_name,
            domain_name=snapshot.domain_name,
            layer_uid=layer_name_or_uid,
            layer_name=layer_name_or_uid,
            rulebase_type=eff_type,
            package_uid=package_uid,
            package_name=package_name,
            prefix=prefix,
            snapshot_session_uid=snapshot_session_uid,
            snapshot_published_at=snapshot_published_at,
            sync_status=sync_status,
        )

    eff_uid = layer_entry.uid
    eff_name = layer_entry.name
    eff_type = layer_entry.rulebase_type
    visited.add(eff_uid)

    layer_sections = index.sections_for_layer(eff_type, eff_uid, eff_name)

    top_rules: list[NumberedRule] = []
    flat_rules: list[NumberedRule] = []

    if eff_type == "access":
        raw_access = sorted(
            index.access_for_layer(eff_uid, eff_name),
            key=lambda r: r.position,
        )
        for idx, entry in enumerate(raw_access, start=1):
            rule_num = f"{prefix}{idx}"
            children: list[NumberedRule] = []
            nested_sections: list[NumberedSection] = []

            # 1. Global placeholder expansion in package context
            target_dom_layer_uid = _resolve_placeholder_domain_layer(
                entry.placeholder_domain_layer_uid,
                fallback_uid=fallback_domain_layer_uid,
                allowed_uids=allowed_domain_layer_uids,
                is_placeholder=(entry.rule_type == "place-holder"),
            )
            if expand_placeholders and entry.rule_type == "place-holder" and target_dom_layer_uid:
                if target_dom_layer_uid not in visited:
                    children, nested_sections = _expand_sub_layer_entries(
                        snapshot,
                        target_dom_layer_uid,
                        rulebase_type="access",
                        rule_num=rule_num,
                        package_uid=package_uid,
                        package_name=package_name,
                        parent_rule_uid=entry.uid,
                        allowed_domain_layer_uids=allowed_domain_layer_uids,
                        expand_placeholders=True,
                        expand_inline_layers=expand_inline_layers,
                        snapshot_session_uid=snapshot_session_uid,
                        snapshot_published_at=snapshot_published_at,
                        sync_status=sync_status,
                        visited=visited,
                        index=index,
                    )

            # 2. Inline layer expansion (place-holder rules expand solely via expand_placeholders=True)
            elif (
                expand_inline_layers
                and entry.rule_type != "place-holder"
                and entry.inline_layer_uid
                and entry.inline_layer_uid not in visited
            ):
                children, nested_sections = _expand_sub_layer_entries(
                    snapshot,
                    entry.inline_layer_uid,
                    rulebase_type="access",
                    rule_num=rule_num,
                    package_uid=package_uid,
                    package_name=package_name,
                    parent_rule_uid=entry.uid,
                    allowed_domain_layer_uids=None,
                    expand_placeholders=expand_placeholders,
                    expand_inline_layers=True,
                    snapshot_session_uid=snapshot_session_uid,
                    snapshot_published_at=snapshot_published_at,
                    sync_status=sync_status,
                    visited=visited,
                    index=index,
                )

            numbered = NumberedRule.from_access_entry(
                entry,
                rule_number=rule_num,
                package_uid=package_uid,
                package_name=package_name,
                parent_rule_uid=parent_rule_uid,
                children=children,
                nested_sections=nested_sections,
            )
            if (
                entry.rule_type == "place-holder"
                and target_dom_layer_uid
                and numbered.placeholder_domain_layer_uid != target_dom_layer_uid
            ):
                upd: dict[str, Any] = {"placeholder_domain_layer_uid": target_dom_layer_uid}
                if numbered.inline_layer_uid:
                    upd["inline_layer_uid"] = None
                    upd["inline_layer_name"] = None
                numbered = numbered.model_copy(update=upd)
            top_rules.append(numbered)
            flat_rules.append(numbered)
            _collect_flat_children(children, flat_rules)

    elif eff_type == "https":
        raw_https = sorted(
            index.https_for_layer(eff_uid, eff_name),
            key=lambda r: r.position,
        )
        for idx, h_entry in enumerate(raw_https, start=1):
            rule_num = f"{prefix}{idx}"
            children = []
            nested_sections = []
            if expand_inline_layers and h_entry.inline_layer_uid and h_entry.inline_layer_uid not in visited:
                children, nested_sections = _expand_sub_layer_entries(
                    snapshot,
                    h_entry.inline_layer_uid,
                    rulebase_type="https",
                    rule_num=rule_num,
                    package_uid=package_uid,
                    package_name=package_name,
                    parent_rule_uid=h_entry.uid,
                    allowed_domain_layer_uids=None,
                    expand_placeholders=expand_placeholders,
                    expand_inline_layers=True,
                    snapshot_session_uid=snapshot_session_uid,
                    snapshot_published_at=snapshot_published_at,
                    sync_status=sync_status,
                    visited=visited,
                    index=index,
                )

            numbered = NumberedRule.from_https_entry(
                h_entry,
                rule_number=rule_num,
                package_uid=package_uid,
                package_name=package_name,
                parent_rule_uid=parent_rule_uid,
                children=children,
                nested_sections=nested_sections,
            )
            top_rules.append(numbered)
            flat_rules.append(numbered)
            _collect_flat_children(children, flat_rules)

    elif eff_type == "threat":
        raw_threat = sorted(
            index.threat_for_layer(eff_uid, eff_name),
            key=lambda r: r.position,
        )
        for idx, t_entry in enumerate(raw_threat, start=1):
            rule_num = f"{prefix}{idx}"
            numbered = NumberedRule.from_threat_entry(
                t_entry,
                rule_number=rule_num,
                package_uid=package_uid,
                package_name=package_name,
                parent_rule_uid=parent_rule_uid,
            )
            top_rules.append(numbered)
            flat_rules.append(numbered)

    numbered_sections = _build_sections_for_layer(layer_sections, top_rules)

    return NumberedLayerRulebase(
        mgmt_name=snapshot.mgmt_name,
        domain_name=snapshot.domain_name,
        layer_uid=eff_uid,
        layer_name=eff_name,
        rulebase_type=eff_type,
        package_uid=package_uid,
        package_name=package_name,
        prefix=prefix,
        is_global=layer_entry.is_global,
        implicit_cleanup_action=layer_entry.implicit_cleanup_action,
        sections=numbered_sections,
        rules=top_rules,
        flat_rules=flat_rules,
        snapshot_session_uid=snapshot_session_uid,
        snapshot_published_at=snapshot_published_at,
        sync_status=sync_status,
        layer_metadata=layer_entry,
    )


def _collect_flat_children(children: Sequence[NumberedRule], acc: list[NumberedRule]) -> None:
    for ch in children:
        acc.append(ch)
        if ch.children:
            _collect_flat_children(ch.children, acc)


def number_package_rulebase(
    snapshot: DomainRulebaseSnapshot,
    package_name_or_uid: str,
    *,
    rulebase_type: RulebaseType = "access",
    snapshot_session_uid: str | None = None,
    snapshot_published_at: datetime | None = None,
    sync_status: SyncStatus = "idle",
    _index: _SnapshotNumberingIndex | None = None,
) -> PackageRulebase:
    """Compute SmartConsole-accurate hierarchical numbering for a policy package."""
    index = _index if _index is not None else _SnapshotNumberingIndex.from_snapshot(snapshot)
    target = package_name_or_uid.strip()
    resolved = resolve_package_identity(snapshot, target, rulebase_type=rulebase_type)
    pkg_uid, pkg_name = resolved if resolved is not None else (target, target)
    pkg_layers = sorted(
        index.package_layers_for(rulebase_type, pkg_uid, pkg_name),
        key=lambda pl: pl.position,
    )

    if rulebase_type == "nat":
        nat_entries = sorted(
            index.nat_for_package(pkg_uid, pkg_name),
            key=lambda r: r.position,
        )
        nat_rules: list[NumberedRule] = []
        for idx, nr in enumerate(nat_entries, start=1):
            nat_rules.append(NumberedRule.from_nat_entry(nr, rule_number=str(idx)))

        nat_layer_uids = [u for u in (f"nat:{pkg_uid}", pkg_uid) if u]
        nat_layer_names = [n for n in (pkg_name, f"{pkg_name} NAT") if n] if pkg_name else []
        nat_sec_entries: list[RulebaseSectionEntry] = []
        seen_nat_sec_ids: set[int] = set()
        if pkg_uid:
            for l_uid in nat_layer_uids:
                for sec in index.sections.by_uid.get(("nat", l_uid), ()):
                    if id(sec) not in seen_nat_sec_ids:
                        seen_nat_sec_ids.add(id(sec))
                        nat_sec_entries.append(sec)
            for l_name in nat_layer_names:
                for sec in index.sections.no_uid_by_name.get(("nat", l_name), ()):
                    if id(sec) not in seen_nat_sec_ids:
                        seen_nat_sec_ids.add(id(sec))
                        nat_sec_entries.append(sec)
        else:
            for l_name in nat_layer_names:
                for sec in index.sections.all_by_name.get(("nat", l_name), ()):
                    if id(sec) not in seen_nat_sec_ids:
                        seen_nat_sec_ids.add(id(sec))
                        nat_sec_entries.append(sec)
        numbered_nat_secs = _build_sections_for_layer(nat_sec_entries, nat_rules)

        nat_layer_rb = NumberedLayerRulebase(
            mgmt_name=snapshot.mgmt_name,
            domain_name=snapshot.domain_name,
            layer_uid=f"nat:{pkg_uid}",
            layer_name=f"{pkg_name} NAT",
            rulebase_type="nat",
            package_uid=pkg_uid,
            package_name=pkg_name,
            prefix="",
            sections=numbered_nat_secs,
            rules=nat_rules,
            flat_rules=list(nat_rules),
            snapshot_session_uid=snapshot_session_uid,
            snapshot_published_at=snapshot_published_at,
            sync_status=sync_status,
        )
        return PackageRulebase(
            mgmt_name=snapshot.mgmt_name,
            domain_name=snapshot.domain_name,
            package_uid=pkg_uid,
            package_name=pkg_name,
            rulebase_type="nat",
            layers=[nat_layer_rb],
            sections=numbered_nat_secs,
            rules=nat_rules,
            flat_rules=list(nat_rules),
            snapshot_session_uid=snapshot_session_uid,
            snapshot_published_at=snapshot_published_at,
            sync_status=sync_status,
        )

    # Identify if a Global layer in this package contains a `place-holder` that embeds a domain layer
    embedded_domain_layer_uids: set[str] = set()
    candidate_domain_layers: list[RulebasePackageLayerEntry] = []
    for pl in pkg_layers:
        l_entry = index.find_layer(pl.layer_uid or pl.layer_name, rulebase_type=rulebase_type)
        if l_entry is not None:
            is_glob = l_entry.is_global
        else:
            l_meta = _find_layer_dict_in_package_raw(pl.raw_data, rulebase_type, pl.layer_uid, pl.layer_name)
            is_glob = _is_global_layer(l_meta, snapshot.domain_name)
        if not is_glob:
            candidate_domain_layers.append(pl)

    fallback_dom_layer_uid = candidate_domain_layers[0].layer_uid if candidate_domain_layers else None
    allowed_dom_uids = {pl.layer_uid for pl in candidate_domain_layers}

    for pl in pkg_layers:
        for ar in index.placeholders_for_layer(pl.layer_uid, pl.layer_name):
            resolved_dom_uid = _resolve_placeholder_domain_layer(
                ar.placeholder_domain_layer_uid,
                fallback_uid=fallback_dom_layer_uid,
                allowed_uids=allowed_dom_uids,
            )
            if resolved_dom_uid and resolved_dom_uid != pl.layer_uid:
                embedded_domain_layer_uids.add(resolved_dom_uid)

    numbered_layers: list[NumberedLayerRulebase] = []
    all_sections: list[NumberedSection] = []
    all_top_rules: list[NumberedRule] = []
    all_flat_rules: list[NumberedRule] = []

    for pl in pkg_layers:
        if pl.layer_uid in embedded_domain_layer_uids:
            # This domain layer is already expanded under the Global layer's place-holder rule
            continue
        layer_rb = number_layer_rulebase(
            snapshot,
            pl.layer_uid,
            rulebase_type=rulebase_type,
            prefix="",
            package_uid=pkg_uid,
            package_name=pkg_name,
            fallback_domain_layer_uid=fallback_dom_layer_uid,
            allowed_domain_layer_uids=allowed_dom_uids or None,
            expand_placeholders=True,
            expand_inline_layers=True,
            snapshot_session_uid=snapshot_session_uid,
            snapshot_published_at=snapshot_published_at,
            sync_status=sync_status,
            _index=index,
        )
        numbered_layers.append(layer_rb)
        all_sections.extend(layer_rb.sections)
        all_top_rules.extend(layer_rb.rules)
        all_flat_rules.extend(layer_rb.flat_rules)

    return PackageRulebase(
        mgmt_name=snapshot.mgmt_name,
        domain_name=snapshot.domain_name,
        package_uid=pkg_uid,
        package_name=pkg_name,
        rulebase_type=rulebase_type,
        layers=numbered_layers,
        sections=all_sections,
        rules=all_top_rules,
        flat_rules=all_flat_rules,
        snapshot_session_uid=snapshot_session_uid,
        snapshot_published_at=snapshot_published_at,
        sync_status=sync_status,
    )


def _index_section_ranges(sections: Sequence[NumberedSection], out: dict[tuple[str, str], str]) -> None:
    for sec in sections:
        out[(sec.layer_uid, sec.uid)] = sec.range_label
        for r in sec.rules:
            if r.nested_sections:
                _index_section_ranges(r.nested_sections, out)


def _record_layer_prefixes_from_rules(
    rules: Sequence[NumberedRule],
    *,
    mgmt_name: str,
    domain_name: str,
    package_uid: str | None,
    package_name: str | None,
    context: LocationContext,
    layer_prefixes: dict[str, list[LayerPrefixLocation]],
    seen_layer_uids: set[str] | None = None,
    layer_name_by_uid: dict[str, str] | None = None,
) -> None:
    for r in rules:
        child_layer_uid: str | None = None
        child_layer_name: str = ""
        if r.children:
            child_layer_uid = r.children[0].layer_uid
            child_layer_name = r.children[0].layer_name
        elif r.placeholder_domain_layer_uid:
            child_layer_uid = r.placeholder_domain_layer_uid
            child_layer_name = (layer_name_by_uid or {}).get(child_layer_uid, "")
        elif r.inline_layer_uid:
            child_layer_uid = r.inline_layer_uid
            child_layer_name = r.inline_layer_name or ""
        if child_layer_uid and not child_layer_name and layer_name_by_uid:
            child_layer_name = layer_name_by_uid.get(child_layer_uid, "")
        if child_layer_uid:
            if seen_layer_uids is not None:
                seen_layer_uids.add(child_layer_uid)
            child_prefix = f"{r.rule_number}."
            loc = LayerPrefixLocation(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                layer_uid=child_layer_uid,
                layer_name=child_layer_name,
                rulebase_type=r.rulebase_type,
                prefix=child_prefix,
                package_uid=package_uid,
                package_name=package_name,
                parent_layer_uid=r.layer_uid,
                parent_rule_uid=r.uid,
                context=context,
            )
            existing = layer_prefixes.setdefault(child_layer_uid, [])
            if loc not in existing:
                existing.append(loc)
        if r.children:
            _record_layer_prefixes_from_rules(
                r.children,
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                package_uid=package_uid,
                package_name=package_name,
                context=context,
                layer_prefixes=layer_prefixes,
                seen_layer_uids=seen_layer_uids,
                layer_name_by_uid=layer_name_by_uid,
            )


def _compute_pruned_layer_targets(
    index: _SnapshotNumberingIndex,
    wanted_rules: set[str],
    wanted_layers: set[str],
) -> tuple[set[str] | None, set[str]]:
    """Compute expanded relevant layer UIDs and target NAT package UIDs for pruned traversal."""
    can_prune = bool(wanted_rules or wanted_layers) and not index.has_uidless_rules
    if not can_prune:
        return None, set()
    seed_layers: set[str] = set()
    target_nat_pkg_uids: set[str] = set()
    for r_uid in wanted_rules:
        seed_layers.update(index.rule_layer_uids_by_rule_uid.get(r_uid, ()))
        target_nat_pkg_uids.update(index.nat_pkg_uids_by_rule_uid.get(r_uid, ()))
    for l_key in wanted_layers:
        found_layers = index.find_all_layers(l_key)
        if found_layers:
            for found_l in found_layers:
                seed_layers.add(found_l.uid or l_key)
        else:
            seed_layers.add(l_key)
    return index.expand_ancestor_layers(seed_layers), target_nat_pkg_uids


def _record_rulebase_locations(
    rb: NumberedLayerRulebase | PackageRulebase,
    *,
    snapshot: DomainRulebaseSnapshot,
    pkg_uid: str | None,
    pkg_name: str | None,
    context: LocationContext,
    wanted_rules: set[str],
    rule_locations: dict[str, list[RuleLocation]],
    sec_ranges: dict[tuple[str, str], str],
    seen_package_layer_uids: set[str],
    skip_if_seen: bool,
) -> None:
    """Append deduplicated `RuleLocation` entries for every matching rule in `rb`."""
    for r in rb.flat_rules:
        if (
            skip_if_seen
            and r.layer_uid in seen_package_layer_uids
            and r.uid in rule_locations
            and rule_locations[r.uid]
        ):
            continue
        if context == "package":
            seen_package_layer_uids.add(r.layer_uid)
        if wanted_rules and r.uid not in wanted_rules:
            continue
        sec_range = sec_ranges.get((r.layer_uid, r.section_uid or "")) if r.section_uid else None
        r_loc = RuleLocation(
            mgmt_name=snapshot.mgmt_name,
            domain_name=snapshot.domain_name,
            rule_uid=r.uid,
            rule_name=r.name,
            rule_number=r.rule_number,
            position=r.position,
            rulebase_type=r.rulebase_type,
            package_uid=pkg_uid,
            package_name=pkg_name,
            layer_uid=r.layer_uid,
            layer_name=r.layer_name,
            section_uid=r.section_uid,
            section_name=r.section_name,
            section_range=sec_range,
            parent_rule_uid=r.parent_rule_uid,
            context=context,
        )
        existing_r = rule_locations.setdefault(r.uid, [])
        if r_loc not in existing_r:
            existing_r.append(r_loc)


def locate_rules_in_snapshot(
    snapshot: DomainRulebaseSnapshot,
    *,
    rule_uids: Sequence[str] | None = None,
    layer_uids: Sequence[str] | None = None,
    snapshot_session_uid: str | None = None,
    snapshot_published_at: datetime | None = None,
    sync_status: SyncStatus = "idle",
) -> RuleLocations:
    """Locate rules and layer numbering prefixes across all packages and layers in `snapshot`."""
    wanted_rules = {u.strip() for u in (rule_uids or []) if u and u.strip()}
    wanted_layers = {u.strip() for u in (layer_uids or []) if u and u.strip()}

    index = _SnapshotNumberingIndex.from_snapshot(snapshot)
    rule_locations: dict[str, list[RuleLocation]] = {u: [] for u in wanted_rules}
    layer_prefixes: dict[str, list[LayerPrefixLocation]] = {u: [] for u in wanted_layers}
    layer_name_by_uid: dict[str, str] = dict(index.layer_name_by_uid)

    packages = extract_policy_packages(snapshot)
    seen_package_layer_uids: set[str] = set()

    relevant_layer_uids, target_nat_pkg_uids = _compute_pruned_layer_targets(index, wanted_rules, wanted_layers)

    # 1. Traverse packages across access, nat, https, threat
    all_rb_types: tuple[RulebaseType, ...] = ("access", "nat", "https", "threat")
    for pkg in packages:
        for r_type in all_rb_types:
            if r_type == "nat" and not pkg.has_nat_policy:
                continue
            if r_type == "access" and not pkg.access_layers:
                continue
            if r_type == "https" and not pkg.https_layers:
                continue
            if r_type == "threat" and not pkg.threat_layers:
                continue

            if relevant_layer_uids is not None:
                if r_type == "nat":
                    if (
                        pkg.uid not in target_nat_pkg_uids
                        and f"nat:{pkg.uid}" not in wanted_layers
                        and f"{pkg.name} NAT" not in wanted_layers
                    ):
                        continue
                else:
                    pkg_type_layers = (
                        pkg.access_layers
                        if r_type == "access"
                        else (pkg.https_layers if r_type == "https" else pkg.threat_layers)
                    )
                    if not any(
                        pl.layer_uid in relevant_layer_uids or pl.layer_name in wanted_layers for pl in pkg_type_layers
                    ):
                        continue

            pkg_rb = number_package_rulebase(
                snapshot,
                pkg.uid or pkg.name,
                rulebase_type=r_type,
                snapshot_session_uid=snapshot_session_uid,
                snapshot_published_at=snapshot_published_at,
                sync_status=sync_status,
                _index=index,
            )

            sec_ranges: dict[tuple[str, str], str] = {}
            _index_section_ranges(pkg_rb.sections, sec_ranges)
            for r in pkg_rb.flat_rules:
                if r.nested_sections:
                    _index_section_ranges(r.nested_sections, sec_ranges)

            for l_rb in pkg_rb.layers:
                seen_package_layer_uids.add(l_rb.layer_uid)
                top_loc = LayerPrefixLocation(
                    mgmt_name=snapshot.mgmt_name,
                    domain_name=snapshot.domain_name,
                    layer_uid=l_rb.layer_uid,
                    layer_name=l_rb.layer_name,
                    rulebase_type=l_rb.rulebase_type,
                    prefix=l_rb.prefix,
                    package_uid=pkg.uid,
                    package_name=pkg.name,
                    context=LocationContext.PACKAGE,
                )
                if not wanted_layers or l_rb.layer_uid in wanted_layers or l_rb.layer_name in wanted_layers:
                    existing_l = layer_prefixes.setdefault(l_rb.layer_uid, [])
                    if top_loc not in existing_l:
                        existing_l.append(top_loc)

                _record_layer_prefixes_from_rules(
                    l_rb.rules,
                    mgmt_name=snapshot.mgmt_name,
                    domain_name=snapshot.domain_name,
                    package_uid=pkg.uid,
                    package_name=pkg.name,
                    context=LocationContext.PACKAGE,
                    layer_prefixes=layer_prefixes,
                    seen_layer_uids=seen_package_layer_uids,
                    layer_name_by_uid=layer_name_by_uid,
                )

            _record_rulebase_locations(
                pkg_rb,
                snapshot=snapshot,
                pkg_uid=pkg.uid,
                pkg_name=pkg.name,
                context=LocationContext.PACKAGE,
                wanted_rules=wanted_rules,
                rule_locations=rule_locations,
                sec_ranges=sec_ranges,
                seen_package_layer_uids=seen_package_layer_uids,
                skip_if_seen=False,
            )

    # 2. Traverse standalone layers (or any layer when no package covered it)
    for layer in snapshot.layers:
        if relevant_layer_uids is not None and layer.uid not in relevant_layer_uids:
            continue
        layer_rb = number_layer_rulebase(
            snapshot,
            layer.uid,
            rulebase_type=layer.rulebase_type,
            prefix="",
            expand_placeholders=False,
            expand_inline_layers=True,
            snapshot_session_uid=snapshot_session_uid,
            snapshot_published_at=snapshot_published_at,
            sync_status=sync_status,
            _index=index,
        )
        sec_ranges = {}
        _index_section_ranges(layer_rb.sections, sec_ranges)
        for r in layer_rb.flat_rules:
            if r.nested_sections:
                _index_section_ranges(r.nested_sections, sec_ranges)

        if layer.uid not in seen_package_layer_uids:
            top_loc = LayerPrefixLocation(
                mgmt_name=snapshot.mgmt_name,
                domain_name=snapshot.domain_name,
                layer_uid=layer.uid,
                layer_name=layer.name,
                rulebase_type=layer.rulebase_type,
                prefix="",
                parent_layer_uid=layer.parent_layer_uid,
                parent_rule_uid=layer.parent_rule_uid,
                context=LocationContext.LAYER,
            )
            if not wanted_layers or layer.uid in wanted_layers or layer.name in wanted_layers:
                existing_l = layer_prefixes.setdefault(layer.uid, [])
                if top_loc not in existing_l:
                    existing_l.append(top_loc)

            _record_layer_prefixes_from_rules(
                layer_rb.rules,
                mgmt_name=snapshot.mgmt_name,
                domain_name=snapshot.domain_name,
                package_uid=None,
                package_name=None,
                context=LocationContext.LAYER,
                layer_prefixes=layer_prefixes,
                layer_name_by_uid=layer_name_by_uid,
            )

        _record_rulebase_locations(
            layer_rb,
            snapshot=snapshot,
            pkg_uid=None,
            pkg_name=None,
            context=LocationContext.LAYER,
            wanted_rules=wanted_rules,
            rule_locations=rule_locations,
            sec_ranges=sec_ranges,
            seen_package_layer_uids=seen_package_layer_uids,
            skip_if_seen=True,
        )

    # Filter layer_prefixes if caller specified explicit layer_uids
    if wanted_layers:
        filtered_lp: dict[str, list[LayerPrefixLocation]] = {}
        for k, locs in layer_prefixes.items():
            if k in wanted_layers:
                filtered_lp[k] = locs
            for loc in locs:
                if loc.layer_name in wanted_layers:
                    bucket = filtered_lp.setdefault(loc.layer_name, [])
                    if loc not in bucket:
                        bucket.append(loc)
        for u in wanted_layers:
            filtered_lp.setdefault(u, [])
        layer_prefixes = filtered_lp

    return RuleLocations(
        mgmt_name=snapshot.mgmt_name,
        domain_name=snapshot.domain_name,
        rule_locations=rule_locations,
        layer_prefixes=layer_prefixes,
        snapshot_session_uid=snapshot_session_uid,
        snapshot_published_at=snapshot_published_at,
        sync_status=sync_status,
    )


__all__ = [
    "extract_policy_packages",
    "locate_rules_in_snapshot",
    "number_layer_rulebase",
    "number_package_rulebase",
    "resolve_package_identity",
]
