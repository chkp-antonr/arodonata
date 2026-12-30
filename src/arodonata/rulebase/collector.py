"""Raw Check Point rulebase collection and shared BFS layer traversal (`arodonata.rulebase.collector`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from arodonata.core.events import DomainSyncProgressEvent, SyncProgressEvent
from arodonata.core.models.common import utc_now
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
)
from arodonata.core.ports import ApiPort
from arodonata.core.primitives import parse_bool_flag
from arodonata.rulebase._helpers import (
    _extract_ordered_layers_from_package,
    _find_layer_dict_in_package_raw,
    _has_nat_policy,
    _is_global_layer,
    _parse_layer_position,
)
from arodonata.rulebase.models import PolicyPackageInfo
from arodonata.rulebase.pager import (
    MAX_RULEBASE_PAGE_LIMIT,
    PagedRulebaseResult,
    fetch_paged_rulebase,
    list_collection_with_fallback,
)


async def _fetch_domain_packages_raw(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    sid: str | None = None,
    server_ip: str | None = None,
    strict: bool = True,
    rbac_denied_out: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Fetch policy packages (`show-packages`, `details-level='full'`) for `(mgmt_name, domain_name)`."""
    return await list_collection_with_fallback(
        api,
        mgmt_name,
        domain_name,
        "show-packages",
        sid=sid,
        server_ip=server_ip,
        strict=strict,
        rbac_denied_out=rbac_denied_out,
    )


def _merge_layer_meta(target: dict[str, Any], incoming: Mapping[str, Any]) -> None:
    """Merge non-empty metadata fields from `incoming` into `target` without discarding existing non-empty values."""
    for key, val in incoming.items():
        if val is None or val == "" or val == {} or val == []:
            continue
        existing = target.get(key)
        if key not in target or existing is None or existing == "" or existing == {} or existing == []:
            target[key] = dict(val) if isinstance(val, Mapping) else val


def _extract_package_layers_and_seeds(
    mgmt_name: str,
    domain_name: str,
    packages: Sequence[dict[str, Any]],
    *,
    now: datetime,
    layer_meta_by_uid: Mapping[tuple[RulebaseType, str], Mapping[str, Any]] | None = None,
) -> tuple[
    list[RulebasePackageLayerEntry],
    list[tuple[str, str]],
    list[_QueuedLayer],
    dict[str, list[tuple[str, str]]],
]:
    """Single-pass extraction of `RulebasePackageLayerEntry` rows, NAT package pairs, and initial BFS seeds."""
    package_layers: list[RulebasePackageLayerEntry] = []
    nat_packages: list[tuple[str, str]] = []
    initial_layers: list[_QueuedLayer] = []
    pkg_domain_layers: dict[str, list[tuple[str, str]]] = {}

    for pkg in packages:
        pkg_uid = str(pkg.get("uid") or pkg.get("name") or "")
        pkg_name = str(pkg.get("name") or pkg_uid)
        if not pkg_uid:
            continue

        if _has_nat_policy(pkg):
            nat_packages.append((pkg_uid, pkg_name))
            package_layers.append(
                RulebasePackageLayerEntry(
                    mgmt_name=mgmt_name,
                    domain_name=domain_name,
                    package_uid=pkg_uid,
                    package_name=pkg_name,
                    rulebase_type="nat",
                    layer_uid=f"nat:{pkg_uid}",
                    layer_name=f"{pkg_name} NAT",
                    position=1,
                    raw_data=dict(pkg),
                    updated_at=now,
                )
            )

        pkg_layer_specs: tuple[tuple[RulebaseType, str], ...] = (
            ("access", "access-layers"),
            ("https", "https-layers"),
            ("threat", "threat-layers"),
        )
        for r_type, pkg_field in pkg_layer_specs:
            for idx, l_dict in enumerate(_extract_ordered_layers_from_package(pkg, pkg_field), start=1):
                l_uid = str(l_dict.get("uid") or l_dict.get("name") or "")
                l_name = str(l_dict.get("name") or l_uid)
                if not l_uid:
                    continue
                pos = _parse_layer_position(l_dict.get("position"), idx)
                package_layers.append(
                    RulebasePackageLayerEntry(
                        mgmt_name=mgmt_name,
                        domain_name=domain_name,
                        package_uid=pkg_uid,
                        package_name=pkg_name,
                        rulebase_type=r_type,
                        layer_uid=l_uid,
                        layer_name=l_name,
                        position=pos,
                        raw_data=dict(pkg),
                        updated_at=now,
                    )
                )
                enriched_meta = dict(l_dict)
                if layer_meta_by_uid is not None:
                    full_meta = layer_meta_by_uid.get((r_type, l_uid))
                    if full_meta is not None:
                        _merge_layer_meta(enriched_meta, full_meta)
                if r_type == "access" and not _is_global_layer(enriched_meta, domain_name):
                    pkg_domain_layers.setdefault(pkg_name, []).append((l_uid, l_name))
                initial_layers.append(
                    _QueuedLayer(
                        rulebase_type=r_type,
                        layer_uid=l_uid,
                        layer_name=l_name,
                        raw_meta=enriched_meta,
                        package_uid=pkg_uid,
                        package_name=pkg_name,
                    )
                )
    return package_layers, nat_packages, initial_layers, pkg_domain_layers


def extract_package_layer_entries(
    mgmt_name: str,
    domain_name: str,
    packages: Sequence[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> list[RulebasePackageLayerEntry]:
    """Build `RulebasePackageLayerEntry` catalog rows from raw `show-packages` dictionaries."""
    package_layers, _, _, _ = _extract_package_layers_and_seeds(
        mgmt_name,
        domain_name,
        packages,
        now=now or utc_now(),
    )
    return package_layers


@dataclass(slots=True)
class _QueuedLayer:
    """Layer traversal work item queued for BFS rulebase collection."""

    rulebase_type: RulebaseType
    layer_uid: str
    layer_name: str
    parent_layer_uid: str | None = None
    parent_rule_uid: str | None = None
    raw_meta: dict[str, Any] = field(default_factory=dict)
    package_uid: str | None = None
    package_name: str | None = None


@dataclass(slots=True)
class _LayerTraversalResult:
    """Aggregated layers, sections, typed rules, and visited UIDs from BFS traversal."""

    layers: list[RulebaseLayerEntry]
    sections: list[RulebaseSectionEntry]
    access_rules: list[AccessRuleEntry]
    https_rules: list[HttpsRuleEntry]
    threat_rules: list[ThreatRuleEntry]
    visited_layer_uids: set[str]


async def _fetch_nat_package_rules(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    pkg_uid: str,
    pkg_name: str,
    page_limit: int,
    sid: str | None,
    server_ip: str | None,
    emit: Callable[[SyncProgressEvent], Awaitable[None]] | None,
) -> PagedRulebaseResult:
    """Fetch NAT rulebase for a single policy package and emit `DomainSyncProgressEvent`."""
    nat_paged = await fetch_paged_rulebase(
        api,
        mgmt_name,
        domain_name,
        rulebase_type="nat",
        layer_uid=f"nat:{pkg_uid}",
        layer_name=pkg_name,
        package_uid=pkg_uid,
        package_name=pkg_name,
        limit=page_limit,
        sid=sid,
        server_ip=server_ip,
    )
    if emit is not None:
        await emit(
            DomainSyncProgressEvent(
                scope="rulebase",
                mgmt_name=mgmt_name,
                domain=domain_name,
                item_type="nat",
                processed=len(nat_paged.nat_rules),
                total=len(nat_paged.nat_rules),
                message=f"Fetched {len(nat_paged.nat_rules)} NAT rule(s) for package {pkg_name!r}.",
            )
        )
    return nat_paged


async def _traverse_rulebase_layers(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    initial_layers: Sequence[_QueuedLayer],
    pkg_domain_layers: dict[str, list[tuple[str, str]]],
    now: datetime,
    sid: str | None = None,
    server_ip: str | None = None,
    page_limit: int = MAX_RULEBASE_PAGE_LIMIT,
    emit: Callable[[SyncProgressEvent], Awaitable[None]] | None = None,
) -> _LayerTraversalResult:
    """BFS-traverse rulebase layers, Global placeholders, and inline sub-layers."""
    layers_by_key: dict[tuple[RulebaseType, str], RulebaseLayerEntry] = {}
    sections_by_key: dict[tuple[str, str], RulebaseSectionEntry] = {}
    access_rules_by_key: dict[tuple[str, str], AccessRuleEntry] = {}
    https_rules_by_key: dict[tuple[str, str], HttpsRuleEntry] = {}
    threat_rules_by_key: dict[tuple[str, str], ThreatRuleEntry] = {}

    layer_queue: list[_QueuedLayer] = []
    queued_by_key: dict[tuple[RulebaseType, str], _QueuedLayer] = {}
    visited_layer_uids: set[str] = set()

    def _enqueue_layer(item: _QueuedLayer) -> None:
        key_id = item.layer_uid or item.layer_name
        if not key_id:
            return
        visited_layer_uids.add(key_id)
        q_key = (item.rulebase_type, key_id)
        if q_key in queued_by_key:
            queued_item = queued_by_key[q_key]
            if item.raw_meta:
                _merge_layer_meta(queued_item.raw_meta, item.raw_meta)
            existing_entry = layers_by_key.get(q_key)
            if existing_entry is not None:
                if item.raw_meta:
                    _merge_layer_meta(existing_entry.raw_data, item.raw_meta)
                    has_explicit_global_meta = any(
                        k in existing_entry.raw_data for k in ("is-global", "is_global", "domain")
                    )
                    existing_entry.is_global = (
                        _is_global_layer(existing_entry.raw_data, domain_name)
                        if has_explicit_global_meta
                        else (existing_entry.is_global or _is_global_layer(existing_entry.raw_data, domain_name))
                    )
                    existing_entry.shared = parse_bool_flag(existing_entry.raw_data.get("shared", False), default=False)
                    if existing_entry.raw_data.get("implicit-cleanup-action"):
                        existing_entry.implicit_cleanup_action = str(existing_entry.raw_data["implicit-cleanup-action"])
                    if not existing_entry.parent_layer_uid and existing_entry.raw_data.get("parent-layer"):
                        raw_parent = str(existing_entry.raw_data["parent-layer"])
                        if raw_parent != existing_entry.uid:
                            existing_entry.parent_layer_uid = raw_parent
                if (
                    item.parent_rule_uid
                    and not existing_entry.parent_rule_uid
                    and item.parent_layer_uid != existing_entry.uid
                ):
                    existing_entry.parent_layer_uid = item.parent_layer_uid
                    existing_entry.parent_rule_uid = item.parent_rule_uid
            elif item.parent_rule_uid and not queued_item.parent_rule_uid and item.parent_layer_uid != key_id:
                queued_item.parent_layer_uid = item.parent_layer_uid
                queued_item.parent_rule_uid = item.parent_rule_uid
            return
        queued_item = _QueuedLayer(
            rulebase_type=item.rulebase_type,
            layer_uid=item.layer_uid,
            layer_name=item.layer_name,
            parent_layer_uid=item.parent_layer_uid,
            parent_rule_uid=item.parent_rule_uid,
            raw_meta=dict(item.raw_meta),
            package_uid=item.package_uid,
            package_name=item.package_name,
        )
        queued_by_key[q_key] = queued_item
        layer_queue.append(queued_item)

    for seed in initial_layers:
        _enqueue_layer(seed)

    cursor = 0
    while cursor < len(layer_queue):
        q = layer_queue[cursor]
        cursor += 1

        is_global = _is_global_layer(q.raw_meta, domain_name)
        paged = await fetch_paged_rulebase(
            api,
            mgmt_name,
            domain_name,
            rulebase_type=q.rulebase_type,
            layer_uid=q.layer_uid,
            layer_name=q.layer_name,
            package_uid=q.package_uid if is_global else None,
            package_name=q.package_name if is_global else None,
            limit=page_limit,
            sid=sid,
            server_ip=server_ip,
        )

        eff_uid = paged.layer_uid or q.layer_uid or q.layer_name
        eff_name = paged.layer_name or q.layer_name or eff_uid
        visited_layer_uids.add(eff_uid)

        # Re-fetch unresolved Global placeholder layers in package context when metadata omitted is-global.
        has_unresolved_placeholder = any(
            r.rule_type == "place-holder" and not r.placeholder_domain_layer_uid for r in paged.access_rules
        )
        if has_unresolved_placeholder and q.package_name and not is_global:
            pkg_paged = await fetch_paged_rulebase(
                api,
                mgmt_name,
                domain_name,
                rulebase_type=q.rulebase_type,
                layer_uid=eff_uid,
                layer_name=eff_name,
                package_uid=q.package_uid,
                package_name=q.package_name,
                limit=page_limit,
                sid=sid,
                server_ip=server_ip,
            )
            if pkg_paged.access_rules:
                paged = pkg_paged
                is_global = True

        raw_parent = str(q.raw_meta["parent-layer"]) if q.raw_meta.get("parent-layer") else None
        eff_parent_layer = q.parent_layer_uid if q.parent_layer_uid != eff_uid else None
        if eff_parent_layer is None and raw_parent != eff_uid:
            eff_parent_layer = raw_parent

        layers_by_key[(q.rulebase_type, eff_uid)] = RulebaseLayerEntry(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            uid=eff_uid,
            name=eff_name,
            rulebase_type=q.rulebase_type,
            parent_layer_uid=eff_parent_layer,
            parent_rule_uid=q.parent_rule_uid if eff_parent_layer is not None else None,
            is_global=is_global,
            shared=parse_bool_flag(q.raw_meta.get("shared", False), default=False),
            implicit_cleanup_action=(
                str(q.raw_meta["implicit-cleanup-action"]) if q.raw_meta.get("implicit-cleanup-action") else None
            ),
            raw_data=dict(q.raw_meta),
            updated_at=now,
        )

        for sec in paged.sections:
            sections_by_key[(sec.layer_uid, sec.uid)] = sec

        pkg_lookup_key = q.package_name or q.package_uid or ""
        for ar in paged.access_rules:
            if ar.rule_type == "place-holder":
                dom_layer_uid = ar.placeholder_domain_layer_uid
                dom_layer_name: str | None = None
                if dom_layer_uid and dom_layer_uid in paged.objects_dictionary:
                    dom_layer_name = str(paged.objects_dictionary[dom_layer_uid].get("name") or dom_layer_uid)
                elif not dom_layer_uid and pkg_lookup_key and pkg_domain_layers.get(pkg_lookup_key):
                    candidates = [
                        (cand_uid, cand_name)
                        for cand_uid, cand_name in pkg_domain_layers[pkg_lookup_key]
                        if cand_uid != eff_uid
                    ]
                    if candidates:
                        dom_layer_uid, dom_layer_name = candidates[0]
                        ar = ar.model_copy(update={"placeholder_domain_layer_uid": dom_layer_uid})

                if dom_layer_uid and dom_layer_uid != eff_uid:
                    _enqueue_layer(
                        _QueuedLayer(
                            rulebase_type="access",
                            layer_uid=dom_layer_uid,
                            layer_name=dom_layer_name or dom_layer_uid,
                            parent_layer_uid=eff_uid,
                            parent_rule_uid=ar.uid,
                            package_uid=q.package_uid,
                            package_name=q.package_name,
                        )
                    )

            # DA-030 (SCN-RULE-012-3): `!= eff_uid` blocks self-cycles; `_enqueue_layer()` keeps the first parent.
            if ar.inline_layer_uid and ar.inline_layer_uid != eff_uid and ar.rule_type != "place-holder":
                inline_meta = paged.objects_dictionary.get(ar.inline_layer_uid, {})
                inline_name = ar.inline_layer_name or str(inline_meta.get("name") or ar.inline_layer_uid)
                _enqueue_layer(
                    _QueuedLayer(
                        rulebase_type="access",
                        layer_uid=ar.inline_layer_uid,
                        layer_name=inline_name,
                        parent_layer_uid=eff_uid,
                        parent_rule_uid=ar.uid,
                        raw_meta=dict(inline_meta) if isinstance(inline_meta, dict) else {},
                        package_uid=q.package_uid,
                        package_name=q.package_name,
                    )
                )

            access_rules_by_key[(ar.layer_uid, ar.uid)] = ar

        for hr in paged.https_rules:
            if hr.inline_layer_uid:
                inline_meta = paged.objects_dictionary.get(hr.inline_layer_uid, {})
                _enqueue_layer(
                    _QueuedLayer(
                        rulebase_type="https",
                        layer_uid=hr.inline_layer_uid,
                        layer_name=str(inline_meta.get("name") or hr.inline_layer_uid),
                        parent_layer_uid=eff_uid,
                        parent_rule_uid=hr.uid,
                        raw_meta=dict(inline_meta) if isinstance(inline_meta, dict) else {},
                        package_uid=q.package_uid,
                        package_name=q.package_name,
                    )
                )
            https_rules_by_key[(hr.layer_uid, hr.uid)] = hr

        for tr in paged.threat_rules:
            threat_rules_by_key[(tr.layer_uid, tr.uid)] = tr

        if emit is not None:
            rule_count = len(paged.access_rules) + len(paged.https_rules) + len(paged.threat_rules)
            await emit(
                DomainSyncProgressEvent(
                    scope="rulebase",
                    mgmt_name=mgmt_name,
                    domain=domain_name,
                    item_type=q.rulebase_type,
                    processed=rule_count,
                    total=rule_count,
                    message=f"Fetched {rule_count} {q.rulebase_type} rule(s) from layer {eff_name!r}.",
                )
            )

    return _LayerTraversalResult(
        layers=list(layers_by_key.values()),
        sections=list(sections_by_key.values()),
        access_rules=list(access_rules_by_key.values()),
        https_rules=list(https_rules_by_key.values()),
        threat_rules=list(threat_rules_by_key.values()),
        visited_layer_uids=visited_layer_uids,
    )


async def collect_package_rulebase_slice(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    package_info: PolicyPackageInfo,
    *,
    rulebase_type: RulebaseType = "access",
    sid: str | None = None,
    server_ip: str | None = None,
    page_limit: int = MAX_RULEBASE_PAGE_LIMIT,
    emit: Callable[[SyncProgressEvent], Awaitable[None]] | None = None,
) -> tuple[DomainRulebaseSnapshot, list[str], list[str]]:
    """Fetch only the layers reachable for `(package_info, rulebase_type)`, skipping unrelated packages and types."""
    now = utc_now()
    pkg_uid = package_info.uid
    pkg_name = package_info.name

    if rulebase_type == "nat":
        nat_layer_uid = f"nat:{pkg_uid}"
        if not package_info.has_nat_policy:
            return DomainRulebaseSnapshot(mgmt_name=mgmt_name, domain_name=domain_name), [nat_layer_uid], [pkg_uid]
        nat_paged = await _fetch_nat_package_rules(
            api,
            mgmt_name,
            domain_name,
            pkg_uid=pkg_uid,
            pkg_name=pkg_name,
            page_limit=page_limit,
            sid=sid,
            server_ip=server_ip,
            emit=emit,
        )
        return (
            DomainRulebaseSnapshot(
                mgmt_name=mgmt_name,
                domain_name=domain_name,
                sections=list({(s.layer_uid, s.uid): s for s in nat_paged.sections}.values()),
                nat_rules=list({(nr.package_uid, nr.uid): nr for nr in nat_paged.nat_rules}.values()),
            ),
            [nat_layer_uid],
            [pkg_uid],
        )

    ordered_links = (
        package_info.access_layers
        if rulebase_type == "access"
        else (package_info.https_layers if rulebase_type == "https" else package_info.threat_layers)
    )
    pkg_domain_layers: dict[str, list[tuple[str, str]]] = {}
    pkg_key = pkg_name or pkg_uid
    # DA-012 (SCN-RULE-012-4): Enrich compact EA-052 `show-packages` stubs with full layer metadata (by UID).
    layer_meta_by_uid: dict[str, dict[str, Any]] = {
        str(ld["uid"]): dict(ld)
        for ld in await list_collection_with_fallback(
            api, mgmt_name, domain_name, f"show-{rulebase_type}-layers", sid=sid, server_ip=server_ip, strict=False
        )
        if ld.get("uid")
    }
    initial_layers: list[_QueuedLayer] = []
    for link in sorted(ordered_links, key=lambda e: e.position):
        l_meta = _find_layer_dict_in_package_raw(
            link.raw_data or package_info.raw_data, rulebase_type, link.layer_uid, link.layer_name
        )
        if (full_layer_meta := layer_meta_by_uid.get(link.layer_uid)) is not None:
            _merge_layer_meta(l_meta, full_layer_meta)
        if rulebase_type == "access" and not _is_global_layer(l_meta, domain_name):
            pkg_domain_layers.setdefault(pkg_key, []).append((link.layer_uid, link.layer_name))
        initial_layers.append(
            _QueuedLayer(
                rulebase_type=rulebase_type,
                layer_uid=link.layer_uid,
                layer_name=link.layer_name,
                raw_meta=l_meta,
                package_uid=pkg_uid,
                package_name=pkg_name,
            )
        )

    traversed = await _traverse_rulebase_layers(
        api,
        mgmt_name,
        domain_name,
        initial_layers=initial_layers,
        pkg_domain_layers=pkg_domain_layers,
        now=now,
        sid=sid,
        server_ip=server_ip,
        page_limit=page_limit,
        emit=emit,
    )
    return (
        DomainRulebaseSnapshot(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            layers=traversed.layers,
            sections=traversed.sections,
            access_rules=traversed.access_rules,
            https_rules=traversed.https_rules,
            threat_rules=traversed.threat_rules,
        ),
        sorted(traversed.visited_layer_uids),
        [],
    )


async def collect_domain_rulebase_snapshot(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    sid: str | None = None,
    server_ip: str | None = None,
    page_limit: int = MAX_RULEBASE_PAGE_LIMIT,
    emit: Callable[[SyncProgressEvent], Awaitable[None]] | None = None,
) -> DomainRulebaseSnapshot:
    """Traverse all packages, NAT policies, ordered/standalone/inline layers, and Global placeholders for a domain."""
    now = utc_now()
    rbac_denied: list[str] = []
    packages = await _fetch_domain_packages_raw(
        api,
        mgmt_name,
        domain_name,
        sid=sid,
        server_ip=server_ip,
        strict=False,
        rbac_denied_out=rbac_denied,
    )

    layer_list_specs: tuple[tuple[RulebaseType, str], ...] = (
        ("access", "show-access-layers"),
        ("https", "show-https-layers"),
        ("threat", "show-threat-layers"),
    )
    layer_meta_by_uid: dict[tuple[RulebaseType, str], dict[str, Any]] = {}
    standalone_layer_seeds: list[_QueuedLayer] = []
    for r_type, list_cmd in layer_list_specs:
        raw_list = await list_collection_with_fallback(
            api,
            mgmt_name,
            domain_name,
            list_cmd,
            sid=sid,
            server_ip=server_ip,
            strict=False,
            rbac_denied_out=rbac_denied,
        )
        for l_dict in raw_list:
            if l_uid := str(l_dict.get("uid") or l_dict.get("name") or ""):
                meta_copy = dict(l_dict)
                if l_dict.get("uid"):
                    layer_meta_by_uid[(r_type, str(l_dict["uid"]))] = meta_copy
                standalone_layer_seeds.append(
                    _QueuedLayer(r_type, l_uid, str(l_dict.get("name") or l_uid), raw_meta=meta_copy)
                )

    package_layers, nat_packages, initial_layers, pkg_domain_layers = _extract_package_layers_and_seeds(
        mgmt_name,
        domain_name,
        packages,
        now=now,
        layer_meta_by_uid=layer_meta_by_uid,
    )
    initial_layers.extend(standalone_layer_seeds)

    sections_by_key: dict[tuple[str, str], RulebaseSectionEntry] = {}
    nat_rules_by_key: dict[tuple[str, str], NatRuleEntry] = {}

    for pkg_uid, pkg_name in nat_packages:
        nat_paged = await _fetch_nat_package_rules(
            api,
            mgmt_name,
            domain_name,
            pkg_uid=pkg_uid,
            pkg_name=pkg_name,
            page_limit=page_limit,
            sid=sid,
            server_ip=server_ip,
            emit=emit,
        )
        for sec in nat_paged.sections:
            sections_by_key[(sec.layer_uid, sec.uid)] = sec
        for nr in nat_paged.nat_rules:
            nat_rules_by_key[(nr.package_uid, nr.uid)] = nr

    traversed = await _traverse_rulebase_layers(
        api,
        mgmt_name,
        domain_name,
        initial_layers=initial_layers,
        pkg_domain_layers=pkg_domain_layers,
        now=now,
        sid=sid,
        server_ip=server_ip,
        page_limit=page_limit,
        emit=emit,
    )
    for sec in traversed.sections:
        sections_by_key[(sec.layer_uid, sec.uid)] = sec

    return DomainRulebaseSnapshot(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        package_layers=package_layers,
        layers=traversed.layers,
        sections=list(sections_by_key.values()),
        access_rules=traversed.access_rules,
        nat_rules=list(nat_rules_by_key.values()),
        https_rules=traversed.https_rules,
        threat_rules=traversed.threat_rules,
        rbac_denied_commands=rbac_denied,
    )
