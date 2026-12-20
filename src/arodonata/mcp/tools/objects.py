"""MCP tools for listing, searching, and structured querying of objects, services, and assets."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from arodonata.client import ArodonataClient
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import (
    DEFAULT_OBJECT_TYPES,
    DEFAULT_SERVICE_TYPES,
    CacheMode,
    SyncScope,
    expand_asset_types,
    normalize_object_type,
    normalize_service_type,
    partition_entity_types,
)
from arodonata.core.services.asset_service import ClusterRelationshipManager, _normalize_classification_filter
from arodonata.core.services.object_service import resolve_object_query_command
from arodonata.core.services.search.query import _parse_and_validate_group_by, resolve_query_scopes
from arodonata.core.services.service_cache import resolve_service_query_command
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.mcp.errors import (
    ToolFailure,
    collect_known_sids,
    consume_live_quota_if_needed,
    json_tool_result,
    mcp_tool_guard,
    resolve_mgmt_name,
    rollback_active_quota_if_needed,
    validate_domain_or_fail,
)
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.mcp.tools._common import (
    _build_page_envelope,
    _charge_force_fanout_quota,
    _compute_cache_age,
    _enforce_live_quota_if_sync_required,
    _fetch_live_collection,
    _filter_assets,
    _filter_cp_objects,
    _filter_cp_services,
    _is_live_cache_mode,
    _normalize_cache_mode,
    _raise_if_sync_failed,
    _serialize_asset,
    _serialize_object,
    _serialize_service,
    _upgrade_uninitialized_cache_mode,
    _validate_explicit_fanout_caps,
    resolve_and_validate_scope,
)


def _filter_assets_by_parent(
    all_assets: Sequence[Asset],
    parent: str,
    expanded_types: Sequence[str] | None,
) -> list[Asset]:
    """Filter cached assets matching a parent cluster or VSX container by UID, ID, or name."""
    parent_clean = parent.strip()
    parent_lower = parent_clean.lower()
    parent_child_uids: set[str] = set()
    parent_child_asset_ids: set[str] = set()
    matched_parent_uids: set[str] = set()
    matched_parent_ids: set[str] = set()
    matched_parent_asset_ids: set[str] = set()
    for a in all_assets:
        if (
            a.uid == parent_clean
            or a.id == parent_clean
            or a.asset_id.lower() == parent_lower
            or a.name.lower() == parent_lower
        ):
            matched_parent_uids.add(a.uid)
            matched_parent_ids.add(a.id)
            matched_parent_asset_ids.add(a.asset_id.lower())
            parent_child_uids.update(a.member_uids)
            parent_child_uids.update(a.virtual_system_uids)
            parent_child_asset_ids.update(aid.lower() for aid in a.member_asset_ids)
            parent_child_asset_ids.update(aid.lower() for aid in a.virtual_system_asset_ids)

    matched = [
        a
        for a in all_assets
        if a.uid in parent_child_uids
        or a.asset_id.lower() in parent_child_asset_ids
        or a.parent_uid == parent_clean
        or a.parent_id == parent_clean
        or (a.parent_asset_id is not None and a.parent_asset_id.lower() == parent_lower)
        or (a.parent_uid is not None and a.parent_uid in matched_parent_uids)
        or (a.parent_id is not None and a.parent_id in matched_parent_ids)
        or (a.parent_asset_id is not None and a.parent_asset_id.lower() in matched_parent_asset_ids)
        or (a.parent_name is not None and a.parent_name.lower() == parent_lower)
    ]
    if expanded_types:
        t_set = {t.lower() for t in expanded_types}
        matched = [a for a in matched if a.type.lower() in t_set]
    return matched


def _filter_assets_locally(
    all_assets: Sequence[Asset],
    *,
    parent: str | None,
    expanded_types: Sequence[str] | None,
    roles: Sequence[str] | None,
    platforms: Sequence[str] | None,
    filter_text: str | None,
    filter_types_when_no_parent: bool,
) -> list[Asset]:
    """Apply parent, asset-type, role, platform, and text filters uniformly on live or cached assets."""
    has_parent = bool(parent and parent.strip())
    role_set = _normalize_classification_filter(roles)
    platform_set = _normalize_classification_filter(platforms)
    if has_parent:
        assert parent is not None
        assets = _filter_assets_by_parent(all_assets, parent, expanded_types)
        if role_set is not None:
            assets = [a for a in assets if a.asset_role.lower() in role_set] if role_set else []
        if platform_set is not None:
            assets = [a for a in assets if a.platform_family.lower() in platform_set] if platform_set else []
    else:
        assets = list(all_assets)
        if filter_types_when_no_parent and expanded_types is not None:
            type_set = {t.lower() for t in expanded_types}
            assets = [a for a in assets if a.type.lower() in type_set]
        if filter_types_when_no_parent and role_set is not None:
            assets = [a for a in assets if a.asset_role.lower() in role_set] if role_set else []
        if filter_types_when_no_parent and platform_set is not None:
            assets = [a for a in assets if a.platform_family.lower() in platform_set] if platform_set else []
    return _filter_assets(assets, filter_text)


def _pre_resolve_mgmt(client: ArodonataClient, mgmt_name: str | None) -> str | None:
    if mgmt_name and mgmt_name.strip():
        return resolve_mgmt_name(client, mgmt_name)
    if len(client.settings.mgmt_names) == 1:
        return client.settings.mgmt_names[0]
    return None


async def _run_typed_collection_tool(
    client: ArodonataClient,
    *,
    scope: Literal["objects", "services"],
    mgmt_name: str | None,
    domain: str | None,
    types: list[str] | None,
    normalizer: Callable[[str], str],
    default_types: Sequence[str],
    command_resolver: Callable[[str], tuple[str, dict[str, Any]]],
    fetcher: Callable[..., Awaitable[Sequence[Any]]],
    filter_fn: Callable[[Sequence[Any], str | None], list[Any]],
    serializer: Callable[..., dict[str, Any]],
    filter_text: str | None,
    names: list[str] | None,
    uids: list[str] | None,
    include_global: bool,
    details_level: str,
    limit: int,
    offset: int,
    cache_mode: str,
) -> CallToolResult:
    eff_mgmt = resolve_mgmt_name(client, mgmt_name)
    mode, is_live = _normalize_cache_mode(cache_mode, default="smart")
    normalized_types = list(dict.fromkeys(normalizer(t) for t in types if t and t.strip())) if types else None
    _validate_explicit_fanout_caps(
        types=normalized_types,
        tool_name=f"list_{scope}",
        mgmt_name=eff_mgmt,
        domain=domain,
    )

    eff_types_list = normalized_types or list(default_types)
    if is_live:
        if len(eff_types_list) > 1:
            consume_live_quota_if_needed(cost=len(eff_types_list))
    elif mode == "force":
        await _charge_force_fanout_quota(
            client,
            mgmt_name=eff_mgmt,
            domain=domain,
            type_count=len(eff_types_list),
            include_global=include_global,
        )

    eff_domain = await validate_domain_or_fail(client, eff_mgmt, domain, allow_refresh=(mode != "cache"))

    if is_live:
        live_envelope = await _fetch_live_collection(
            client,
            eff_mgmt=eff_mgmt,
            eff_domain=eff_domain,
            live_types=eff_types_list,
            command_resolver=command_resolver,
            filter_text=filter_text,
            names=names,
            uids=uids,
            details_level=details_level,
            limit=limit,
            offset=offset,
        )
        known_sids = await collect_known_sids(client, eff_mgmt)
        return json_tool_result(live_envelope, known_sids=known_sids)

    mode = await _upgrade_uninitialized_cache_mode(client, eff_mgmt, eff_domain, scope, mode)
    await _enforce_live_quota_if_sync_required(
        client,
        eff_mgmt,
        eff_domain,
        scope,
        mode,
        item_types=eff_types_list,
        include_global=include_global,
    )
    rows = await fetcher(
        mgmt_name=eff_mgmt,
        domain=eff_domain,
        types=normalized_types,
        names=names,
        uids=uids,
        include_global=include_global,
        cache_mode=mode,
    )
    item_type = normalized_types[0] if normalized_types and len(normalized_types) == 1 else "*"
    if mode != "cache":
        await _raise_if_sync_failed(client, eff_mgmt, eff_domain, scope, item_type, has_cached_data=bool(rows))
    filtered = filter_fn(rows, filter_text)
    age = await _compute_cache_age(
        client,
        eff_mgmt,
        eff_domain,
        scope,
        item_type,
        item_types=normalized_types,
        include_global=include_global,
    )
    serialized = [serializer(row, details_level=details_level) for row in filtered]
    envelope = _build_page_envelope(
        serialized,
        limit=limit,
        offset=offset,
        source="cache",
        cache_age_seconds=age,
        extra={"mgmt_name": eff_mgmt, "domain": eff_domain},
    )
    known_sids = await collect_known_sids(client, eff_mgmt)
    return json_tool_result(envelope, known_sids=known_sids)


async def _list_assets_impl(
    client: ArodonataClient,
    *,
    mgmt_name: str | None,
    domain: str | None,
    types: list[str] | None,
    roles: list[str] | None,
    platforms: list[str] | None,
    parent: str | None,
    filter_text: str | None,
    include_global: bool,
    details_level: str,
    limit: int,
    offset: int,
    cache_mode: str,
) -> CallToolResult:
    eff_mgmt = resolve_mgmt_name(client, mgmt_name)
    mode, is_live = _normalize_cache_mode(cache_mode, default="smart")
    _, clean_types = _validate_explicit_fanout_caps(
        types=types,
        tool_name="list_assets",
        mgmt_name=eff_mgmt,
        domain=domain,
    )
    if mode == "force" and not is_live:
        await _charge_force_fanout_quota(
            client,
            mgmt_name=eff_mgmt,
            domain=domain,
            include_global=include_global,
        )
    eff_domain = await validate_domain_or_fail(client, eff_mgmt, domain, allow_refresh=(mode != "cache"))
    expanded_types = expand_asset_types(clean_types) if clean_types else None
    has_parent = bool(parent and parent.strip())

    if is_live:
        q_res = await client.api_query(
            eff_mgmt,
            "show-gateways-and-servers",
            domain=eff_domain,
            details_level="full",
        )
        if not q_res.success:
            raise ToolFailure(
                f"show-gateways-and-servers failed on {eff_mgmt!r} ({eff_domain or 'default'}): "
                f"{q_res.error_message or 'API error'}",
                mgmt_name=eff_mgmt,
                domain=eff_domain,
            )
        live_assets = [
            Asset.from_cp_dict(eff_mgmt, eff_domain or "", raw_obj)
            for raw_obj in (q_res.objects or [])
            if isinstance(raw_obj, dict)
        ]
        ClusterRelationshipManager().enrich(live_assets)
        filtered_live = _filter_assets_locally(
            live_assets,
            parent=parent,
            expanded_types=expanded_types,
            roles=roles,
            platforms=platforms,
            filter_text=filter_text,
            filter_types_when_no_parent=True,
        )
        serialized_live = [_serialize_asset(a, details_level=details_level) for a in filtered_live]
        envelope_live = _build_page_envelope(
            serialized_live,
            limit=limit,
            offset=offset,
            source="live",
            cache_age_seconds=None,
            extra={"mgmt_name": eff_mgmt, "domain": eff_domain},
        )
        known_sids = await collect_known_sids(client, eff_mgmt)
        return json_tool_result(envelope_live, known_sids=known_sids)

    mode = await _upgrade_uninitialized_cache_mode(client, eff_mgmt, eff_domain, "assets", mode)
    await _enforce_live_quota_if_sync_required(
        client, eff_mgmt, eff_domain, "assets", mode, include_global=include_global
    )
    all_assets = await client.get_gateways(
        mgmt_name=eff_mgmt,
        domain=eff_domain,
        types=expanded_types if not has_parent else None,
        roles=roles if not has_parent else None,
        platforms=platforms if not has_parent else None,
        include_global=include_global,
        cache_mode=mode,
    )
    if mode != "cache":
        await _raise_if_sync_failed(client, eff_mgmt, eff_domain, "assets", "*", has_cached_data=bool(all_assets))

    filtered = _filter_assets_locally(
        all_assets,
        parent=parent,
        expanded_types=expanded_types,
        roles=roles,
        platforms=platforms,
        filter_text=filter_text,
        filter_types_when_no_parent=False,
    )
    age = await _compute_cache_age(client, eff_mgmt, eff_domain, "assets", "*", include_global=include_global)
    serialized = [_serialize_asset(a, details_level=details_level) for a in filtered]
    envelope = _build_page_envelope(
        serialized,
        limit=limit,
        offset=offset,
        source="cache",
        cache_age_seconds=age,
        extra={"mgmt_name": eff_mgmt, "domain": eff_domain},
    )
    known_sids = await collect_known_sids(client, eff_mgmt)
    return json_tool_result(envelope, known_sids=known_sids)


async def _search_objects_impl(
    client: ArodonataClient,
    *,
    query: str,
    mgmt_name: str | None,
    domain: str | None,
    domains: list[str] | None,
    types: list[str] | None,
    include_global: bool,
    max_depth: int,
    exact_match: bool,
    limit: int,
    offset: int,
    cache_mode: str,
) -> CallToolResult:
    mode, _ = _normalize_cache_mode(cache_mode, default="smart")
    pre_mgmt = _pre_resolve_mgmt(client, mgmt_name)
    pre_domains, raw_types = _validate_explicit_fanout_caps(
        domains=domains,
        types=types,
        tool_name="search_objects",
        mgmt_name=pre_mgmt,
        domain=domain,
    )
    part = partition_entity_types(types, expand_gateway_family=True)
    want_search_assets = bool(part.asset_types)
    want_search_objects = types is None or (not part.is_explicit_empty and bool(part.object_types))
    scope_count = max(1, int(want_search_objects) + int(want_search_assets))
    type_or_scope_cost = max(scope_count, len(raw_types) if raw_types else 1)

    if mode == "force":
        await _charge_force_fanout_quota(
            client,
            mgmt_name=pre_mgmt,
            domain=domain,
            domains=pre_domains,
            type_count=type_or_scope_cost,
            include_global=include_global,
        )

    eff_mgmt, eff_domain, clean_domains = await resolve_and_validate_scope(
        client,
        mgmt_name,
        domain=domain,
        domains=domains,
        cache_mode=mode,
    )
    target_domains = clean_domains if domains is not None else ([eff_domain] if eff_domain else None)

    # Pass 1: resolve every scope's upgraded mode and the final effective mode (no quota side effects)
    search_scope_modes: list[tuple[SyncScope, CacheMode]] = []
    if want_search_objects:
        search_scope_modes.append(
            (
                "objects",
                await _upgrade_uninitialized_cache_mode(
                    client, eff_mgmt, eff_domain, "objects", mode, domains=target_domains
                ),
            )
        )
    if want_search_assets:
        search_scope_modes.append(
            (
                "assets",
                await _upgrade_uninitialized_cache_mode(
                    client, eff_mgmt, eff_domain, "assets", mode, domains=target_domains
                ),
            )
        )
    eff_mode = mode
    for _scope, scope_mode in search_scope_modes:
        if scope_mode != "cache" and eff_mode == "cache":
            eff_mode = scope_mode

    # Pass 2a: charge EVERY scope against the final effective mode before executing any scope
    # (SCN-MCP-019-4); roll back pre-charged live slots on charge failure (REQ-MCP-019 pattern)
    charged_live = 0
    try:
        for scope, _scope_mode in search_scope_modes:
            if await _enforce_live_quota_if_sync_required(
                client, eff_mgmt, eff_domain, scope, eff_mode, domains=target_domains, include_global=include_global
            ):
                charged_live += 1
    except Exception:
        if charged_live:
            rollback_active_quota_if_needed(live_only=True)
        raise

    # Pass 2b: execute every scope under the shared effective mode
    result = await client.search_objects(
        query,
        mgmt_name=eff_mgmt,
        domains=target_domains,
        types=raw_types,
        include_global=include_global,
        max_depth=max_depth,
        exact_match=exact_match,
        cache_mode=eff_mode,
    )
    search_ages: list[float] = []
    if want_search_objects:
        obj_age = await _compute_cache_age(
            client, eff_mgmt, eff_domain, "objects", "*", domains=target_domains, include_global=include_global
        )
        if obj_age is not None:
            search_ages.append(obj_age)
    if want_search_assets:
        asset_age = await _compute_cache_age(
            client, eff_mgmt, eff_domain, "assets", "*", domains=target_domains, include_global=include_global
        )
        if asset_age is not None:
            search_ages.append(asset_age)
    age = max(search_ages) if search_ages else None
    envelope_mgmt = eff_mgmt or (client.settings.mgmt_names[0] if len(client.settings.mgmt_names) == 1 else None)
    serialized_matches = [_serialize_object(o, details_level="standard") for o in result.matches]
    envelope = _build_page_envelope(
        serialized_matches,
        limit=limit,
        offset=offset,
        source="cache",
        cache_age_seconds=age,
        extra={
            "query": result.query,
            "mgmt_name": envelope_mgmt,
            "domain": eff_domain,
            "memberships": {
                uid: [node.model_dump(mode="json") for node in nodes] for uid, nodes in result.memberships.items()
            },
        },
    )
    known_sids = await collect_known_sids(client, eff_mgmt)
    return json_tool_result(envelope, known_sids=known_sids)


async def _query_objects_impl(
    client: ArodonataClient,
    *,
    mgmt_name: str | None,
    domain: str | None,
    domains: list[str] | None,
    types: list[str] | None,
    roles: list[str] | None,
    platforms: list[str] | None,
    is_policy_target: bool | None,
    is_execution_target: bool | None,
    scope_origin: Literal["all", "local", "global"],
    name_pattern: str | None,
    ip_subnet: str | None,
    port: str | None,
    protocol: str | None,
    tags: list[str] | None,
    parent_id: str | None,
    parent_asset_id: str | None,
    include_global: bool,
    group_by: list[str] | None,
    aggregate: Literal["count", "list", "describe"],
    limit: int,
    offset: int,
    cache_mode: str,
) -> CallToolResult:
    mode, _ = _normalize_cache_mode(cache_mode, default="smart")
    pre_mgmt = _pre_resolve_mgmt(client, mgmt_name)
    pre_domains, clean_types = _validate_explicit_fanout_caps(
        domains=domains,
        types=types,
        tool_name="query_objects",
        mgmt_name=pre_mgmt,
        domain=domain,
    )

    if aggregate == "describe":
        want_objects, want_services, want_assets = True, False, False
        q_part = None
    else:
        group_specs = _parse_and_validate_group_by(group_by)
        _requested_types, want_objects, want_services, want_assets = resolve_query_scopes(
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
        q_part = partition_entity_types(types) if types is not None else None

    target_scopes: list[tuple[SyncScope, list[str] | None]] = []
    if want_objects:
        obj_item_types = q_part.object_types if q_part is not None else None
        target_scopes.append(("objects", obj_item_types or None))
    if want_services:
        svc_item_types = q_part.service_types if q_part is not None else list(DEFAULT_SERVICE_TYPES)
        target_scopes.append(("services", svc_item_types or None))
    if want_assets:
        target_scopes.append(("assets", None))
    if not target_scopes and aggregate == "describe":
        target_scopes.append(("objects", None))

    if mode == "force":
        unit_mult = max(1, len(target_scopes), len(clean_types) if clean_types else 1)
        await _charge_force_fanout_quota(
            client,
            mgmt_name=pre_mgmt,
            domain=domain,
            domains=pre_domains,
            type_count=unit_mult,
            include_global=include_global,
        )

    eff_mgmt, eff_domain, clean_domains = await resolve_and_validate_scope(
        client,
        mgmt_name,
        domain=domain,
        domains=domains,
        cache_mode=mode,
    )

    # Pass 1: resolve every scope's upgraded mode and the final effective mode (no quota side effects)
    query_scope_modes: list[tuple[SyncScope, list[str] | None, CacheMode]] = []
    for q_scope, q_types in target_scopes:
        if q_scope in ("objects", "services", "assets"):
            upgraded = await _upgrade_uninitialized_cache_mode(
                client, eff_mgmt, eff_domain, q_scope, mode, domains=clean_domains
            )
            query_scope_modes.append((q_scope, q_types, upgraded))
    eff_mode = mode
    for _q_scope, _q_types, scope_mode in query_scope_modes:
        if scope_mode != "cache" and eff_mode == "cache":
            eff_mode = scope_mode

    # Pass 2a: charge EVERY scope against the final effective mode before executing any scope
    # (SCN-MCP-019-4); roll back pre-charged live slots on charge failure (REQ-MCP-019 pattern)
    charged_live = 0
    try:
        for q_scope, q_types, _scope_mode in query_scope_modes:
            if await _enforce_live_quota_if_sync_required(
                client,
                eff_mgmt,
                eff_domain,
                q_scope,
                eff_mode,
                domains=domains,
                item_types=q_types,
                include_global=include_global,
            ):
                charged_live += 1
    except Exception:
        if charged_live:
            rollback_active_quota_if_needed(live_only=True)
        raise

    # Pass 2b: execute every scope under the shared effective mode
    eff_limit = max(1, min(int(limit), 1000))
    eff_offset = max(0, int(offset))
    result = await client.query_objects(
        mgmt_name=eff_mgmt,
        domain_name=eff_domain,
        domains=domains,
        types=types,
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
        parent_id=parent_id,
        parent_asset_id=parent_asset_id,
        include_global=include_global,
        group_by=group_by,
        aggregate=aggregate,
        limit=eff_limit,
        offset=eff_offset,
        cache_mode=eff_mode,
    )
    age_scopes: list[tuple[SyncScope, list[str] | None]] = (
        [("objects", None), ("services", None), ("assets", None)] if aggregate == "describe" else target_scopes
    )
    query_ages: list[float] = []
    for q_scope, q_types in age_scopes:
        q_item_type = q_types[0] if q_types and len(q_types) == 1 else "*"
        scope_age = await _compute_cache_age(
            client,
            eff_mgmt,
            eff_domain,
            q_scope,
            q_item_type,
            domains=clean_domains,
            item_types=q_types,
            include_global=include_global,
        )
        if scope_age is not None:
            query_ages.append(scope_age)
    age: float | None = max(query_ages) if query_ages else None
    result["source"] = "cache"
    result["cache_age_seconds"] = age
    known_sids = await collect_known_sids(client, eff_mgmt)
    return json_tool_result(result, known_sids=known_sids)


def register_object_tools(
    server: MCPServer,
    client_getter: Callable[[], ArodonataClient],
    _mcp_settings: ArodonataMCPSettings,
    *,
    quota_manager: MCPToolQuotaManager | None = None,
) -> None:
    """Register `list_objects`, `list_services`, `list_assets`, `search_objects`, and `query_objects`."""

    @server.tool(
        name="list_objects",
        description=(
            "List Check Point network objects from arodonata_objects (hosts, networks, address-ranges, "
            "dns-domains, groups, dynamic-objects, etc.) with optional types filter (e.g. types=['host', 'network'] "
            "or aliases 'range', 'dns', 'dynamic')."
        ),
    )
    @mcp_tool_guard("list_objects", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def list_objects(
        mgmt_name: str | None = None,
        domain: str | None = None,
        types: list[str] | None = None,
        filter: str | None = None,
        names: list[str] | None = None,
        uids: list[str] | None = None,
        include_global: bool = False,
        details_level: str = "standard",
        limit: int = 50,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        client = client_getter()
        return await _run_typed_collection_tool(
            client,
            scope="objects",
            mgmt_name=mgmt_name,
            domain=domain,
            types=types,
            normalizer=normalize_object_type,
            default_types=(
                getattr(getattr(client, "settings", None), "default_object_types", None) or DEFAULT_OBJECT_TYPES
            ),
            command_resolver=resolve_object_query_command,
            fetcher=client.get_objects,
            filter_fn=_filter_cp_objects,
            serializer=_serialize_object,
            filter_text=filter,
            names=names,
            uids=uids,
            include_global=include_global,
            details_level=details_level,
            limit=limit,
            offset=offset,
            cache_mode=cache_mode,
        )

    @server.tool(
        name="list_services",
        description=(
            "List Check Point service objects from arodonata_services (service-tcp, service-udp, service-icmp, "
            "service-group, service-other, etc.) supporting short type aliases ('tcp', 'udp', 'icmp', 'group', 'other')."
        ),
    )
    @mcp_tool_guard("list_services", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def list_services(
        mgmt_name: str | None = None,
        domain: str | None = None,
        types: list[str] | None = None,
        filter: str | None = None,
        names: list[str] | None = None,
        uids: list[str] | None = None,
        include_global: bool = False,
        details_level: str = "standard",
        limit: int = 50,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        client = client_getter()
        return await _run_typed_collection_tool(
            client,
            scope="services",
            mgmt_name=mgmt_name,
            domain=domain,
            types=types,
            normalizer=normalize_service_type,
            default_types=DEFAULT_SERVICE_TYPES,
            command_resolver=resolve_service_query_command,
            fetcher=client.get_services,
            filter_fn=_filter_cp_services,
            serializer=_serialize_service,
            filter_text=filter,
            names=names,
            uids=uids,
            include_global=include_global,
            details_level=details_level,
            limit=limit,
            offset=offset,
            cache_mode=cache_mode,
        )

    @server.tool(
        name="list_assets",
        description=(
            "List Check Point gateways, clusters, cluster members, VSX systems, virtual systems, and management "
            "servers (checkpoint-host) from arodonata_assets with optional types filter ('gateway', 'cluster', "
            "'member', 'vsx', 'vs', 'server' — automatically matching both REST and Check Point Cpmi* classes such as "
            "CpmiGatewayCluster, CpmiVsxNetobj, CpmiVsNetobj), classification filters (roles, platforms), and parent cluster/VSX filter."
        ),
    )
    @mcp_tool_guard("list_assets", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def list_assets(
        mgmt_name: str | None = None,
        domain: str | None = None,
        types: list[str] | None = None,
        roles: list[str] | None = None,
        platforms: list[str] | None = None,
        parent: str | None = None,
        filter: str | None = None,
        include_global: bool = False,
        details_level: str = "standard",
        limit: int = 50,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        return await _list_assets_impl(
            client_getter(),
            mgmt_name=mgmt_name,
            domain=domain,
            types=types,
            roles=roles,
            platforms=platforms,
            parent=parent,
            filter_text=filter,
            include_global=include_global,
            details_level=details_level,
            limit=limit,
            offset=offset,
            cache_mode=cache_mode,
        )

    @server.tool(
        name="search_objects",
        description=(
            "Search Check Point objects across IPv4, CIDR, range, wildcard, UID, or name with recursive parent "
            "group memberships across all configured management servers and domains. Defaults to cache_mode='smart' "
            "(auto-syncing uncached or stale domains); leave cache_mode='smart' unless offline-only inspection is required."
        ),
    )
    @mcp_tool_guard("search_objects", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def search_objects(
        query: str,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: list[str] | None = None,
        types: list[str] | None = None,
        include_global: bool = False,
        max_depth: int = 2,
        exact_match: bool = False,
        limit: int = 100,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        return await _search_objects_impl(
            client_getter(),
            query=query,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            types=types,
            include_global=include_global,
            max_depth=max_depth,
            exact_match=exact_match,
            limit=limit,
            offset=offset,
            cache_mode=cache_mode,
        )

    @server.tool(
        name="query_objects",
        description=(
            "Execute structured cross-domain filtering, grouping (group_by), counting (aggregate='count'|'list'), "
            "or progressive-disclosure schema introspection (aggregate='describe') over arodonata_objects, "
            "arodonata_services, and arodonata_assets, distinguishing local vs Global objects via original_domain, "
            "plus asset classification predicates (roles, platforms, is_policy_target, is_execution_target). "
            "Groupable fields: mgmt_name (aliases: mgmt, server), domain_name (alias: domain), original_domain, "
            "type (aliases: object_type, asset_type), asset_role, platform_family, is_policy_target, "
            "is_execution_target, color, protocol. Asset type aliases ('gateway', 'cluster', 'member', 'vsx', "
            "'vs', 'server') match both REST and Check Point Cpmi* classes. "
            "Defaults to cache_mode='smart' (auto-syncing uncached or stale domains)."
        ),
    )
    @mcp_tool_guard("query_objects", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def query_objects(
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: list[str] | None = None,
        types: list[str] | None = None,
        roles: list[str] | None = None,
        platforms: list[str] | None = None,
        is_policy_target: bool | None = None,
        is_execution_target: bool | None = None,
        scope_origin: Literal["all", "local", "global"] = "all",
        name_pattern: str | None = None,
        ip_subnet: str | None = None,
        port: str | None = None,
        protocol: str | None = None,
        tags: list[str] | None = None,
        parent_id: str | None = None,
        parent_asset_id: str | None = None,
        include_global: bool = False,
        group_by: list[str] | None = None,
        aggregate: Literal["count", "list", "describe"] = "list",
        limit: int = 100,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        return await _query_objects_impl(
            client_getter(),
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            types=types,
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
            parent_id=parent_id,
            parent_asset_id=parent_asset_id,
            include_global=include_global,
            group_by=group_by,
            aggregate=aggregate,
            limit=limit,
            offset=offset,
            cache_mode=cache_mode,
        )
