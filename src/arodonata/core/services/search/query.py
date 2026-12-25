"""Structured cross-domain object/service/asset filtering, aggregation, and cache-status helpers."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any, Literal

from arodonata.core.errors import ValidationError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import (
    CANONICAL_ASSET_TYPES,
    QUERY_GROUP_BY_ALIASES,
    CacheMode,
    SyncScope,
    partition_entity_types,
)
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import ObjectQuery, RawFilter, ServiceQuery, matches_raw_filter
from arodonata.core.models.services import CPService
from arodonata.core.services.object_service import ObjectService
from arodonata.core.services.search.terms import (
    _enforce_scan_cap,
    _resolve_max_cache_scan_rows,
    asset_matches_classified_term,
    classify_search_term,
    matches_classified_term,
)
from arodonata.core.services.service_cache import ServiceCacheService

if TYPE_CHECKING:
    from arodonata.core.services.search.service import SearchService

_CANONICAL_ASSET_TYPES_LOWER: frozenset[str] = frozenset(t.lower() for t in CANONICAL_ASSET_TYPES)

_POST_FILTER_SCAN_FACTOR: int = 50


def _name_pattern_for_pushdown(name_pattern: str | None) -> str | None:
    """Return the `name_pattern` in a form safe to push down, or `None` to keep it Python-only (DA-017).

    Pushdown must never under-fetch the Python `_apply_query_filters` predicate:

    - Empty after `strip()`: the Python filter matches everything, so pushing would drop rows.
    - Non-ASCII pattern: Python `str.lower()` folds codepoints that SQLite/PostgreSQL `LOWER()`
      may leave intact (e.g. Kelvin sign, dotted capital I), so SQL and Python could diverge.
    - Wildcard plus `[` or backslash: `fnmatchcase` interprets `[...]` classes and backslash
      escapes while SQL `LIKE` and the cache evaluator treat them literally.
    """
    if not name_pattern:
        return None
    pat = name_pattern.strip()
    if not pat or not pat.isascii():
        return None
    if ("*" in pat or "?" in pat) and ("[" in pat or "\\" in pat):
        return None
    return pat


ALLOWED_QUERY_GROUP_BY_FIELDS: frozenset[str] = frozenset(
    {
        "mgmt_name",
        "domain_name",
        "original_domain",
        "type",
        "color",
        "protocol",
        "name",
        "uid",
        "id",
        "object_id",
        "service_id",
        "asset_id",
        "asset_role",
        "platform_family",
        "is_policy_target",
        "is_execution_target",
        "port",
        "ipv4_address",
        "ipv6_address",
        "subnet4",
        "mask_length4",
        "subnet6",
        "mask_length6",
        "fqdn",
        "parent_id",
        "parent_uid",
        "parent_name",
        "parent_asset_id",
        "version",
        "os_name",
        "hardware",
        "sic_status",
        "is_sub_domain",
        "primary_category",
    }
)


def resolve_query_scopes(
    types: Sequence[str] | None,
    *,
    port: str | None = None,
    protocol: str | None = None,
    parent_id: str | None = None,
    parent_asset_id: str | None = None,
    roles: Sequence[str] | None = None,
    platforms: Sequence[str] | None = None,
    is_policy_target: bool | None = None,
    is_execution_target: bool | None = None,
    group_by_attrs: Sequence[str] | None = None,
) -> tuple[list[str] | None, bool, bool, bool]:
    """Normalize `types` filters and compute `(requested_types, want_objects, want_services, want_assets)`."""
    if types is not None:
        part = partition_entity_types(types)
        if part.is_explicit_empty:
            return [], False, False, False
        requested_types = [
            *part.object_types,
            *part.service_types,
            *(t.lower() for t in part.asset_types),
        ]
        return requested_types, bool(part.object_types), bool(part.service_types), bool(part.asset_types)

    has_service_filter = port is not None or protocol is not None
    has_asset_filter = (
        parent_id is not None
        or parent_asset_id is not None
        or roles is not None
        or platforms is not None
        or is_policy_target is not None
        or is_execution_target is not None
        or bool(
            set(group_by_attrs or ()) & {"asset_role", "platform_family", "is_policy_target", "is_execution_target"}
        )
    )
    if has_service_filter or has_asset_filter:
        return None, False, has_service_filter, has_asset_filter
    return None, True, False, False


def _parse_and_validate_group_by(group_by: Sequence[str] | None) -> list[tuple[str, list[str]]]:
    """Validate `group_by` fields against `ALLOWED_QUERY_GROUP_BY_FIELDS` and collapse aliases."""
    if group_by is None or len(group_by) == 0:
        return []
    raw_group_fields = [g.strip() for g in group_by if g and g.strip()]
    if not raw_group_fields:
        raise ValidationError("group_by must contain at least one valid field name")

    group_specs: list[tuple[str, list[str]]] = []
    canonical_idx: dict[str, int] = {}
    for req_field in raw_group_fields:
        lowered = req_field.lower()
        canonical_attr = QUERY_GROUP_BY_ALIASES.get(lowered, lowered)
        if canonical_attr not in ALLOWED_QUERY_GROUP_BY_FIELDS:
            raise ValidationError(
                f"Unsupported group_by field {req_field!r}. Allowed fields: {sorted(ALLOWED_QUERY_GROUP_BY_FIELDS)}"
            )
        if canonical_attr not in canonical_idx:
            canonical_idx[canonical_attr] = len(group_specs)
            group_specs.append((canonical_attr, [req_field]))
        elif req_field not in group_specs[canonical_idx[canonical_attr]][1]:
            group_specs[canonical_idx[canonical_attr]][1].append(req_field)
    return group_specs


def _apply_query_filters(
    items: list[CPObject | CPService | Asset],
    *,
    target_domains: Sequence[str] | None,
    want_global_dom: bool,
    requested_types: Sequence[str] | None,
    roles: Sequence[str] | None,
    platforms: Sequence[str] | None,
    is_policy_target: bool | None,
    is_execution_target: bool | None,
    scope_origin: Literal["all", "local", "global"],
    name_pattern: str | None,
    ip_subnet: str | None,
    port: str | None,
    protocol: str | None,
    tags: Sequence[str] | None,
    raw_filters: Sequence[RawFilter] | None = None,
    parent_id: str | None,
    parent_asset_id: str | None,
) -> list[CPObject | CPService | Asset]:
    """Filter combined cached entities according to structured `query_objects` predicates."""
    combined_items = items
    if target_domains is not None:
        dom_set = set(target_domains)
        combined_items = [item for item in combined_items if item.domain_name in dom_set]
    elif not want_global_dom:
        combined_items = [item for item in combined_items if item.domain_name != "Global"]

    if requested_types is not None:
        t_set = set(requested_types)
        combined_items = [item for item in combined_items if item.type.lower() in t_set]

    if roles is not None:
        role_items = [roles] if isinstance(roles, str) else list(roles)
        role_set = {str(r).strip().lower().replace("-", "_") for r in role_items if str(r or "").strip()}
        combined_items = [
            item for item in combined_items if isinstance(item, Asset) and item.asset_role.lower() in role_set
        ]

    if platforms is not None:
        plat_items = [platforms] if isinstance(platforms, str) else list(platforms)
        plat_set = {str(p).strip().lower().replace("-", "_") for p in plat_items if str(p or "").strip()}
        combined_items = [
            item for item in combined_items if isinstance(item, Asset) and item.platform_family.lower() in plat_set
        ]

    if is_policy_target is not None:
        combined_items = [
            item
            for item in combined_items
            if isinstance(item, Asset) and bool(item.is_policy_target) is bool(is_policy_target)
        ]

    if is_execution_target is not None:
        combined_items = [
            item
            for item in combined_items
            if isinstance(item, Asset) and bool(item.is_execution_target) is bool(is_execution_target)
        ]

    if scope_origin == "local":
        combined_items = [
            item
            for item in combined_items
            if (getattr(item, "original_domain", None) or item.domain_name) == item.domain_name
            and getattr(item, "original_domain", None) != "Global"
        ]
    elif scope_origin == "global":
        combined_items = [
            item
            for item in combined_items
            if getattr(item, "original_domain", None) == "Global"
            or (
                getattr(item, "original_domain", None) is not None
                and getattr(item, "original_domain", None) != item.domain_name
            )
        ]

    if name_pattern:
        pat = name_pattern.strip().lower()
        has_wild = "*" in pat or "?" in pat

        def _matches_pattern(item: CPObject | CPService | Asset) -> bool:
            comp_id = (
                getattr(item, "object_id", None)
                or getattr(item, "service_id", None)
                or getattr(item, "asset_id", None)
                or ""
            )
            candidates = [item.name.lower(), item.id.lower()]
            if comp_id:
                candidates.append(str(comp_id).lower())
            return any(fnmatchcase(c, pat) for c in candidates) if has_wild else any(pat in c for c in candidates)

        combined_items = [item for item in combined_items if _matches_pattern(item)]

    if ip_subnet:
        ip_term = classify_search_term(ip_subnet)
        combined_items = [
            item
            for item in combined_items
            if (isinstance(item, CPObject) and matches_classified_term(item, ip_term))
            or (isinstance(item, Asset) and asset_matches_classified_term(item, ip_term))
        ]

    if port is not None:
        p_clean = str(port).strip()
        combined_items = [item for item in combined_items if isinstance(item, CPService) and item.port == p_clean]

    if protocol is not None:
        proto_clean = str(protocol).strip().lower()
        combined_items = [
            item
            for item in combined_items
            if isinstance(item, CPService) and (item.protocol or "").lower() == proto_clean
        ]

    if tags:
        tag_set = {t.lower() for t in tags}
        combined_items = [
            item for item in combined_items if any(t.lower() in tag_set for t in getattr(item, "tags", ()))
        ]

    if raw_filters:
        combined_items = [
            item
            for item in combined_items
            if all(matches_raw_filter(getattr(item, "raw_data", {}), rf) for rf in raw_filters)
        ]

    for attr_name, raw_filter in (("parent_id", parent_id), ("parent_asset_id", parent_asset_id)):
        if raw_filter:
            pat = raw_filter.strip().lower()
            wild = "*" in pat or "?" in pat
            combined_items = [
                item
                for item in combined_items
                if (val := getattr(item, attr_name, None)) is not None
                and (fnmatchcase(str(val).lower(), pat) if wild else str(val).lower() == pat)
            ]

    return combined_items


def _group_query_items(
    combined_items: Sequence[CPObject | CPService | Asset],
    group_specs: Sequence[tuple[str, list[str]]],
    *,
    eff_limit: int,
    eff_offset: int,
) -> dict[str, Any]:
    """Group and aggregate filtered items by validated `(canonical_attr, requested_fields)` specs."""
    grouped_counts: dict[tuple[Any, ...], int] = defaultdict(int)
    for item in combined_items:
        grouped_counts[tuple(getattr(item, ca, None) for ca, _ in group_specs)] += 1

    groups_out: list[dict[str, Any]] = []
    for key_tuple, count_val in sorted(grouped_counts.items(), key=lambda kv: [str(x) for x in kv[0]]):
        row_dict: dict[str, Any] = {}
        for idx, (canonical_attr, req_fields) in enumerate(group_specs):
            val = key_tuple[idx]
            for req_field in req_fields:
                row_dict[req_field] = val
            if canonical_attr not in row_dict:
                row_dict[canonical_attr] = val
        row_dict["count"] = count_val
        groups_out.append(row_dict)

    return {
        "total": len(combined_items),
        "total_groups": len(groups_out),
        "group_by": [ca for ca, _ in group_specs],
        "groups": groups_out[eff_offset : eff_offset + eff_limit],
    }


async def describe_objects_impl(
    svc: SearchService,
    *,
    mgmt_name: str | None = None,
    domain_name: str | None = None,
    domains: Sequence[str] | None = None,
    include_global: bool = True,
) -> dict[str, Any]:
    """Return progressive-disclosure schema and summary counts for cached objects, services, and assets."""
    target_domains = list(domains) if domains is not None else ([domain_name] if domain_name else None)
    want_global_dom = (
        include_global or domain_name == "Global" or (target_domains is not None and "Global" in target_domains)
    )
    cache_domain_filter = target_domains[0] if target_domains and len(target_domains) == 1 else None
    cache_domains_filter = target_domains if (target_domains is not None and len(target_domains) != 1) else None
    eff_exclude_global = not want_global_dom and target_domains is None
    scan_cap = _resolve_max_cache_scan_rows(svc)

    objects = await svc._cache.get_objects(
        mgmt_name=mgmt_name,
        domain_name=cache_domain_filter,
        domains=cache_domains_filter,
        exclude_global=eff_exclude_global,
        limit=scan_cap + 1,
    )
    _enforce_scan_cap(objects, scan_cap, entity_label="objects")
    services = await svc._cache.get_services(
        mgmt_name=mgmt_name,
        domain_name=cache_domain_filter,
        domains=cache_domains_filter,
        exclude_global=eff_exclude_global,
        limit=scan_cap + 1,
    )
    _enforce_scan_cap(services, scan_cap, entity_label="services")
    assets = await svc._cache.get_assets(
        mgmt_name=mgmt_name,
        domain_name=cache_domain_filter,
        domains=cache_domains_filter,
        exclude_global=eff_exclude_global,
        limit=scan_cap + 1,
    )
    _enforce_scan_cap(assets, scan_cap, entity_label="assets")
    if target_domains is not None:
        allowed_set = set(target_domains)
        objects = [o for o in objects if o.domain_name in allowed_set]
        services = [s for s in services if s.domain_name in allowed_set]
        assets = [a for a in assets if a.domain_name in allowed_set]
    elif not want_global_dom:
        objects = [o for o in objects if o.domain_name != "Global"]
        services = [s for s in services if s.domain_name != "Global"]
        assets = [a for a in assets if a.domain_name != "Global"]

    objects = ObjectService.apply_context_overlay(
        objects,
        mgmt_name=mgmt_name,
        domain_name=cache_domain_filter,
        allowed_domains=target_domains,
        include_global=want_global_dom,
    )
    services = ServiceCacheService.apply_context_overlay(
        services,
        mgmt_name=mgmt_name,
        domain_name=cache_domain_filter,
        allowed_domains=target_domains,
        include_global=want_global_dom,
    )

    obj_type_counts: dict[str, int] = defaultdict(int)
    svc_type_counts: dict[str, int] = defaultdict(int)
    asset_type_counts: dict[str, int] = defaultdict(int)
    asset_role_counts: dict[str, int] = defaultdict(int)
    asset_platform_counts: dict[str, int] = defaultdict(int)
    domains_seen: set[str] = set()
    mgmts_seen: set[str] = set()

    for o in objects:
        obj_type_counts[o.type] += 1
        domains_seen.add(o.domain_name)
        mgmts_seen.add(o.mgmt_name)
    for s in services:
        svc_type_counts[s.type] += 1
        domains_seen.add(s.domain_name)
        mgmts_seen.add(s.mgmt_name)
    for a in assets:
        asset_type_counts[a.type] += 1
        asset_role_counts[a.asset_role] += 1
        asset_platform_counts[a.platform_family] += 1
        domains_seen.add(a.domain_name)
        mgmts_seen.add(a.mgmt_name)

    return {
        "total_objects": len(objects),
        "total_services": len(services),
        "total_assets": len(assets),
        "mgmt_names": sorted(mgmts_seen),
        "domains": sorted(domains_seen),
        "object_types": dict(sorted(obj_type_counts.items())),
        "service_types": dict(sorted(svc_type_counts.items())),
        "asset_types": dict(sorted(asset_type_counts.items())),
        "asset_roles": dict(sorted(asset_role_counts.items())),
        "asset_platforms": dict(sorted(asset_platform_counts.items())),
        "filterable_fields": [
            "id",
            "object_id",
            "service_id",
            "asset_id",
            "parent_id",
            "parent_asset_id",
            "mgmt_name",
            "domain_name",
            "original_domain",
            "type",
            "asset_role",
            "platform_family",
            "is_policy_target",
            "is_execution_target",
            "name",
            "uid",
            "ipv4_address",
            "ipv6_address",
            "subnet4",
            "subnet6",
            "mask_length6",
            "fqdn",
            "port",
            "protocol",
            "tags",
        ],
        "groupable_fields": [
            "mgmt_name",
            "domain_name",
            "original_domain",
            "type",
            "asset_role",
            "platform_family",
            "is_policy_target",
            "is_execution_target",
            "color",
            "protocol",
        ],
    }


async def query_objects_impl(
    svc: SearchService,
    *,
    mgmt_name: str | None = None,
    domain_name: str | None = None,
    domains: Sequence[str] | None = None,
    types: Sequence[str] | None = None,
    roles: Sequence[str] | None = None,
    platforms: Sequence[str] | None = None,
    is_policy_target: bool | None = None,
    is_execution_target: bool | None = None,
    scope_origin: Literal["all", "local", "global"] = "all",
    name_pattern: str | None = None,
    ip_subnet: str | None = None,
    port: str | None = None,
    protocol: str | None = None,
    tags: Sequence[str] | None = None,
    raw_filters: Sequence[RawFilter] | None = None,
    parent_id: str | None = None,
    parent_asset_id: str | None = None,
    include_global: bool = False,
    group_by: Sequence[str] | None = None,
    aggregate: Literal["count", "list", "describe"] = "list",
    limit: int = 100,
    offset: int = 0,
    cache_mode: CacheMode = "cache",
    cache_ttl: float | None = None,
) -> dict[str, Any]:
    """Execute structured cross-domain filtering, grouping, counting, or schema description."""
    target_domains = list(domains) if domains is not None else ([domain_name] if domain_name else None)
    want_global_dom = (
        include_global or domain_name == "Global" or (target_domains is not None and "Global" in target_domains)
    )
    cache_domain_filter = target_domains[0] if target_domains and len(target_domains) == 1 else None
    cache_domains_filter = target_domains if (target_domains is not None and len(target_domains) != 1) else None
    scan_cap = _resolve_max_cache_scan_rows(svc)

    if aggregate == "describe":
        if cache_mode != "cache":
            obj_states = await svc._cache.list_sync_states(
                mgmt_name=mgmt_name, domain_name=cache_domain_filter, scope="objects"
            )
            needs_refresh = False
            if target_domains is not None:
                synced_doms = {st.domain_name for st in obj_states}
                missing_doms = [d for d in target_domains if d not in synced_doms]
                if missing_doms:
                    topo_states = await svc._cache.list_sync_states(
                        mgmt_name=mgmt_name, domain_name=cache_domain_filter, scope="topology"
                    )
                    topo_doms = {st.domain_name for st in topo_states}
                    for dom_name in missing_doms:
                        if dom_name in topo_doms or not await svc._cache.has_cached_objects(
                            mgmt_name=mgmt_name,
                            domain_name=dom_name,
                        ):
                            needs_refresh = True
                            break
            elif not obj_states and (
                bool(await svc._cache.list_sync_states(mgmt_name=mgmt_name, domain_name=None, scope="topology"))
                or not await svc._cache.has_cached_objects(mgmt_name=mgmt_name, domain_name=None)
            ):
                needs_refresh = True
            if needs_refresh:
                await svc._object_service.refresh_objects(
                    mgmt_name=mgmt_name,
                    domains=target_domains,
                    include_global=want_global_dom,
                    mode=cache_mode,
                    cache_ttl=cache_ttl,
                )
        return await svc.describe_objects(
            mgmt_name=mgmt_name,
            domain_name=cache_domain_filter,
            domains=target_domains,
            include_global=want_global_dom,
        )

    group_specs = _parse_and_validate_group_by(group_by)
    requested_types, want_objects, want_services, want_assets = resolve_query_scopes(
        types,
        port=port,
        protocol=protocol,
        parent_id=parent_id,
        parent_asset_id=parent_asset_id,
        roles=roles,
        platforms=platforms,
        is_policy_target=is_policy_target,
        is_execution_target=is_execution_target,
        group_by_attrs=[ca for ca, _ in group_specs],
    )

    part = partition_entity_types(types) if types is not None else None
    if cache_mode != "cache":
        if want_objects:
            obj_types = part.object_types if part is not None else None
            await svc._object_service.refresh_objects(
                mgmt_name=mgmt_name,
                domains=target_domains,
                types=obj_types,
                include_global=want_global_dom,
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )
        if want_services and svc._service_cache is not None:
            svc_types = part.service_types if part is not None else None
            await svc._service_cache.refresh_services(
                mgmt_name=mgmt_name,
                domains=target_domains,
                types=svc_types,
                include_global=want_global_dom,
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )
        if want_assets and svc._asset_service is not None:
            await svc._asset_service.refresh_assets(
                mgmt_name=mgmt_name,
                domains=target_domains,
                include_global=want_global_dom,
                mode=cache_mode,
                cache_ttl=cache_ttl,
            )

    norm_raw_filters: tuple[RawFilter, ...] = (
        tuple(ObjectQuery(raw_filters=raw_filters).raw_filters) if raw_filters is not None else ()
    )
    # DA-017: always push structured predicates into the typed cache queries so the
    # `max_cache_scan_rows + 1` fetch counts only rows that survive the pushed predicates,
    # instead of failing closed on non-matching rows before `_apply_query_filters()` runs.
    # Every pushed predicate is a superset of (or identical to) the Python predicate below;
    # `_apply_query_filters()` stays authoritative. WriteSession overlays merge after the
    # cache read, so staged items stay visible and are filtered by the Python predicates.
    push_name_pattern = _name_pattern_for_pushdown(name_pattern)
    push_port = str(port).strip() if port is not None else None
    push_protocol = str(protocol).strip().lower() if protocol is not None else None
    if push_protocol == "":
        # An empty protocol matches rows whose protocol is NULL/empty in Python; SQL
        # `LOWER(protocol) = ''` never matches NULL, so keep the predicate Python-only.
        push_protocol = None
    elif push_protocol is not None and not push_protocol.isascii():
        # SQLite's `LOWER()` does not fold non-ASCII codepoints and PostgreSQL's folding is
        # collation-dependent; keep such protocols Python-only (authoritative filter).
        push_protocol = None
    push_tags: tuple[str, ...] | None = tuple(str(t) for t in tags) if tags else None
    push_scan_budget = (scan_cap + 1) * _POST_FILTER_SCAN_FACTOR
    eff_exclude_global = not want_global_dom and target_domains is None
    combined_items: list[CPObject | CPService | Asset] = []
    if want_objects:
        obj_query = ObjectQuery(
            mgmt_name=mgmt_name,
            domain_name=cache_domain_filter,
            domains=cache_domains_filter,
            types=part.object_types if part is not None else None,
            tags=push_tags,
            name_pattern=push_name_pattern,
            match_identifiers=True,
            raw_filters=norm_raw_filters,
            exclude_global=eff_exclude_global,
            limit=scan_cap + 1,
            max_scanned_rows=push_scan_budget,
        )
        objs = await svc._cache.get_objects(query=obj_query)
        _enforce_scan_cap(objs, scan_cap, entity_label="objects")
        combined_items.extend(
            ObjectService.apply_context_overlay(
                objs,
                mgmt_name=mgmt_name,
                domain_name=cache_domain_filter,
                allowed_domains=target_domains,
                include_global=want_global_dom,
            )
        )
    if want_services:
        svc_query = ServiceQuery(
            mgmt_name=mgmt_name,
            domain_name=cache_domain_filter,
            domains=cache_domains_filter,
            types=part.service_types if part is not None else None,
            tags=push_tags,
            name_pattern=push_name_pattern,
            match_identifiers=True,
            port=push_port,
            protocol=push_protocol,
            raw_filters=norm_raw_filters,
            exclude_global=eff_exclude_global,
            limit=scan_cap + 1,
            max_scanned_rows=push_scan_budget,
        )
        svcs = await svc._cache.get_services(query=svc_query)
        _enforce_scan_cap(svcs, scan_cap, entity_label="services")
        combined_items.extend(
            ServiceCacheService.apply_context_overlay(
                svcs,
                mgmt_name=mgmt_name,
                domain_name=cache_domain_filter,
                allowed_domains=target_domains,
                include_global=want_global_dom,
            )
        )
    if want_assets:
        assets = await svc._cache.get_assets(
            mgmt_name=mgmt_name,
            domain_name=cache_domain_filter,
            domains=cache_domains_filter,
            types=part.asset_types if part is not None else None,
            roles=roles,
            platforms=platforms,
            is_policy_target=is_policy_target,
            is_execution_target=is_execution_target,
            exclude_global=eff_exclude_global,
            limit=scan_cap + 1,
        )
        _enforce_scan_cap(assets, scan_cap, entity_label="assets")
        combined_items.extend(assets)

    filtered_items = _apply_query_filters(
        combined_items,
        target_domains=target_domains,
        want_global_dom=want_global_dom,
        requested_types=requested_types,
        roles=roles,
        platforms=platforms,
        is_policy_target=is_policy_target,
        is_execution_target=is_execution_target,
        scope_origin=scope_origin,
        name_pattern=name_pattern,
        ip_subnet=ip_subnet,
        port=port,
        protocol=protocol,
        tags=tags,
        raw_filters=norm_raw_filters,
        parent_id=parent_id,
        parent_asset_id=parent_asset_id,
    )

    eff_limit = max(1, min(int(limit), 1000))
    eff_offset = max(0, int(offset))

    if group_specs:
        return _group_query_items(filtered_items, group_specs, eff_limit=eff_limit, eff_offset=eff_offset)

    if aggregate == "count":
        return {"total": len(filtered_items), "count": len(filtered_items)}

    sliced = filtered_items[eff_offset : eff_offset + eff_limit]
    return {
        "total": len(filtered_items),
        "from": (eff_offset + 1) if sliced else 0,
        "to": eff_offset + len(sliced),
        "objects": [item.model_dump(mode="json") for item in sliced],
    }


async def get_cache_status_impl(
    svc: SearchService,
    *,
    mgmt_name: str | None = None,
    domain_name: str | None = None,
    scope: SyncScope | None = None,
) -> dict[str, Any]:
    """Inspect `domain_sync_state` across scopes and return per-domain/per-type freshness."""
    states = await svc._cache.list_sync_states(mgmt_name=mgmt_name, domain_name=domain_name, scope=scope)
    now = svc._now()
    entries: list[dict[str, Any]] = []
    by_scope: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for st in states:
        age_seconds = max(0.0, round((now - st.synced_at).total_seconds(), 3)) if st.synced_at is not None else None
        item = {
            "id": st.id,
            "mgmt_name": st.mgmt_name,
            "domain_name": st.domain_name,
            "scope": st.scope,
            "item_type": st.item_type,
            "status": st.status,
            "object_count": st.object_count,
            "last_published_at": st.last_published_at.isoformat() if st.last_published_at else None,
            "last_session_uid": st.last_session_uid,
            "synced_at": st.synced_at.isoformat() if st.synced_at else None,
            "cache_age_seconds": age_seconds,
            "last_error": st.last_error,
        }
        entries.append(item)
        by_scope[st.scope].append(item)

    return {
        "total_entries": len(entries),
        "supported_scopes": ["domains", "objects", "services", "assets", "rulebase", "topology"],
        "entries": entries,
        "by_scope": dict(by_scope),
    }
