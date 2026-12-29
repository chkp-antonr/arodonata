"""MCP lookup tools (`list_domains`, `show_object`, `get_group_members`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from fnmatch import fnmatchcase

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from arodonata.client import ArodonataClient
from arodonata.core.context import SERVICE_COMMAND_TYPES
from arodonata.core.errors import AmbiguousObjectError
from arodonata.core.models.common import CANONICAL_ASSET_TYPES, CacheMode, SyncScope
from arodonata.core.primitives import parse_composite_id
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.mcp.errors import (
    ToolFailure,
    collect_known_sids,
    json_tool_result,
    mcp_tool_guard,
    resolve_mgmt_name,
    rollback_active_quota_if_needed,
    validate_domain_or_fail,
)
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.mcp.tools._common import (
    CANONICAL_LAYER_AND_PACKAGE_TYPES,
    _build_page_envelope,
    _compute_cache_age,
    _enforce_live_quota_if_sync_required,
    _entity_scope_and_type,
    _is_live_cache_mode,
    _normalize_cache_mode,
    _serialize_any_entity,
    _serialize_domain,
    _upgrade_uninitialized_cache_mode,
)
from arodonata.mcp.tools._show_object import (
    ambiguous_show_result,
    dedupe_exact_candidates,
    exact_match_result,
    live_show_object,
    load_show_object_candidates,
    sliced_candidate_result,
    validate_show_object_type,
)


async def _resolve_lookup_mode_and_enforce_live_quota(
    client: ArodonataClient,
    eff_mgmt: str,
    eff_domain: str | None,
    mode: CacheMode,
    *,
    scopes: Sequence[tuple[SyncScope, Sequence[str] | None]] | None = None,
    scope: SyncScope = "objects",
    item_types: list[str] | None = None,
) -> tuple[str | None, CacheMode]:
    """Resolve implicit domain sync mode and enforce live quota across all candidate scopes."""
    if mode != "cache" and eff_domain is None and not await client.cache.get_domains(eff_mgmt, include_global=True):
        await _enforce_live_quota_if_sync_required(client, eff_mgmt, None, "domains", mode)
    sync_domain, eff_mode = await client.search_service.resolve_implicit_domain_mode(eff_mgmt, eff_domain, mode)
    target_scopes: Sequence[tuple[SyncScope, Sequence[str] | None]] = (
        scopes if scopes is not None else [(scope, item_types)]
    )
    # DA-025 (REQ-MCP-019 pattern, matching objects.py Pass 2a): charge every candidate scope upfront
    # and roll back already-charged live slots when a later scope charge fails.
    charged_live = 0
    try:
        for target_scope, target_types in target_scopes:
            if await _enforce_live_quota_if_sync_required(
                client,
                eff_mgmt,
                sync_domain or eff_domain,
                target_scope,
                eff_mode,
                item_types=target_types,
            ):
                charged_live += 1
    except Exception:
        if charged_live:
            rollback_active_quota_if_needed(live_only=True)
        raise
    return sync_domain, eff_mode


def register_lookup_tools(
    server: MCPServer,
    client_getter: Callable[[], ArodonataClient],
    _mcp_settings: ArodonataMCPSettings,
    *,
    quota_manager: MCPToolQuotaManager | None = None,
) -> None:
    """Register `list_domains`, `show_object`, and `get_group_members`."""

    @server.tool(
        name="list_domains",
        description="List Check Point domains on a management server from arodonata_domains with server-level metadata and cache freshness.",
    )
    @mcp_tool_guard("list_domains", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def list_domains(
        mgmt_name: str | None = None,
        include_global: bool = False,
        details_level: str = "standard",
        limit: int = 50,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        client = client_getter()
        eff_mgmt = resolve_mgmt_name(client, mgmt_name)
        mode, is_live = _normalize_cache_mode(cache_mode, default="smart")
        if not is_live:
            mode = await _upgrade_uninitialized_cache_mode(client, eff_mgmt, None, "domains", mode)
            await _enforce_live_quota_if_sync_required(client, eff_mgmt, None, "domains", mode)
        domains = await client.get_domains(
            mgmt_name=eff_mgmt,
            include_global=include_global,
            cache_mode="force" if is_live else mode,
        )
        age = None if is_live else await _compute_cache_age(client, eff_mgmt, None, "domains", "*")
        serialized = [
            _serialize_domain(
                d,
                details_level=details_level,
                default_host=(ep.host if (ep := client.settings.servers.get(d.mgmt_name)) is not None else None),
            )
            for d in domains
        ]
        known_sids = await collect_known_sids(client, eff_mgmt)
        return json_tool_result(
            _build_page_envelope(
                serialized,
                limit=limit,
                offset=offset,
                source="live" if is_live else "cache",
                cache_age_seconds=age,
                extra={"mgmt_name": eff_mgmt},
            ),
            known_sids=known_sids,
        )

    @server.tool(
        name="show_object",
        description=(
            "Retrieve a Check Point object, service, gateway/cluster/VSX asset (including cached interfaces, "
            "blades, and cluster/VSX members), policy package, or rulebase layer by UID, exact name, explicit "
            "wildcard pattern (e.g. 'gw-*01', evaluated strictly as written without implicit prefix/suffix '*'), "
            "or substring fallback (returning up to limit=20 compact candidates when no exact match exists)."
        ),
    )
    @mcp_tool_guard("show_object", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def show_object(
        uid_or_name: str,
        mgmt_name: str | None = None,
        domain: str | None = None,
        obj_type: str | None = None,
        details_level: str = "full",
        limit: int = 20,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        client = client_getter()
        eff_mgmt = resolve_mgmt_name(client, mgmt_name)
        mode, is_live = _normalize_cache_mode(cache_mode, default="smart")
        eff_domain = await validate_domain_or_fail(client, eff_mgmt, domain, allow_refresh=(mode != "cache"))
        target_domain = eff_domain or "default"
        clean_obj_type = validate_show_object_type(obj_type, eff_mgmt, eff_domain)

        query_str = uid_or_name.strip() if uid_or_name else ""
        if not query_str:
            raise ToolFailure("uid_or_name must not be empty or whitespace", mgmt_name=eff_mgmt, domain=eff_domain)
        query_lower = query_str.lower()
        has_explicit_wildcard = "*" in query_str or "?" in query_str

        eff_mode: CacheMode = mode
        if not is_live:
            is_service_type = clean_obj_type is not None and (
                clean_obj_type in SERVICE_COMMAND_TYPES or clean_obj_type.startswith("service-")
            )
            is_asset_type = clean_obj_type is not None and clean_obj_type in {t.lower() for t in CANONICAL_ASSET_TYPES}
            is_layer_or_pkg_type = clean_obj_type is not None and clean_obj_type in CANONICAL_LAYER_AND_PACKAGE_TYPES
            eff_scope: SyncScope = (
                "services"
                if is_service_type
                else "assets"
                if is_asset_type
                else "rulebase"
                if is_layer_or_pkg_type
                else "objects"
            )
            item_types = [clean_obj_type] if clean_obj_type and eff_scope in ("objects", "services") else None
            lookup_scopes: Sequence[tuple[SyncScope, Sequence[str] | None]] = (
                [("objects", None), ("services", None), ("assets", None)]
                if clean_obj_type is None
                else [(eff_scope, item_types)]
            )
            sync_domain, eff_mode = await _resolve_lookup_mode_and_enforce_live_quota(
                client,
                eff_mgmt,
                eff_domain,
                mode,
                scopes=lookup_scopes,
            )

            known_sids = await collect_known_sids(client, eff_mgmt)
            if not has_explicit_wildcard and not is_layer_or_pkg_type:
                try:
                    found_exact = await client.find_object(
                        eff_mgmt, eff_domain, query_str, obj_type=clean_obj_type, cache_mode=eff_mode
                    )
                except AmbiguousObjectError as exc:
                    return ambiguous_show_result(eff_mgmt, exc.candidates, str(exc), known_sids=known_sids)
                if found_exact is not None:
                    return await exact_match_result(
                        client,
                        found_exact,
                        eff_mgmt=eff_mgmt,
                        target_domain=target_domain,
                        details_level=details_level,
                        known_sids=known_sids,
                    )

            candidates = await load_show_object_candidates(
                client,
                eff_mgmt=eff_mgmt,
                eff_domain=eff_domain,
                sync_domain=sync_domain,
                clean_obj_type=clean_obj_type,
                eff_mode=eff_mode,
                has_explicit_wildcard=has_explicit_wildcard,
                is_service_type=is_service_type,
                is_asset_type=is_asset_type,
                is_layer_or_pkg_type=is_layer_or_pkg_type,
            )

            if not has_explicit_wildcard:
                exact_cands = dedupe_exact_candidates(
                    [c for c in candidates if c.uid.lower() == query_lower or c.name.lower() == query_lower]
                )
                if exact_cands:
                    cand_domains = {
                        getattr(c, "original_domain", None) or getattr(c, "domain_name", None) or target_domain
                        for c in exact_cands
                    }
                    if eff_domain is None and len(cand_domains) > 1:
                        return ambiguous_show_result(
                            eff_mgmt,
                            [_serialize_any_entity(c, details_level="standard") for c in exact_cands],
                            f"Ambiguous lookup for {uid_or_name!r} on {eff_mgmt!r} matched across "
                            f"multiple domains ({', '.join(sorted(cand_domains))}). Specify 'domain'.",
                            known_sids=known_sids,
                        )
                    return await exact_match_result(
                        client,
                        exact_cands[0],
                        eff_mgmt=eff_mgmt,
                        target_domain=target_domain,
                        details_level=details_level,
                        known_sids=known_sids,
                    )

            if has_explicit_wildcard:
                wildcard_matches = [c for c in candidates if fnmatchcase(c.name.lower(), query_lower)]
                wc_pairs = (
                    {_entity_scope_and_type(c) for c in wildcard_matches}
                    if wildcard_matches
                    else {(sc_name, "*") for sc_name, _ in lookup_scopes}
                )
                wc_ages = [
                    a
                    for sc_name, it_val in wc_pairs
                    if (a := await _compute_cache_age(client, eff_mgmt, eff_domain, sc_name, it_val)) is not None
                ]
                age = max(wc_ages) if wc_ages else None
                if len(wildcard_matches) == 1:
                    matched_domain = getattr(wildcard_matches[0], "domain_name", None) or target_domain
                    single_dict = _serialize_any_entity(wildcard_matches[0], details_level=details_level)
                    return json_tool_result(
                        {
                            "from": 1,
                            "to": 1,
                            "total": 1,
                            "match_type": "wildcard",
                            "source": "cache",
                            "cache_age_seconds": age,
                            "mgmt_name": eff_mgmt,
                            "domain": matched_domain,
                            "object": single_dict,
                            "objects": [single_dict],
                        },
                        known_sids=known_sids,
                    )
                return sliced_candidate_result(
                    wildcard_matches,
                    match_type="wildcard",
                    age=age,
                    eff_mgmt=eff_mgmt,
                    domain=eff_domain or target_domain,
                    offset=offset,
                    limit=limit,
                    known_sids=known_sids,
                )

            substring_matches = [c for c in candidates if query_lower and query_lower in c.name.lower()]
            if substring_matches:
                sub_pairs = {_entity_scope_and_type(c) for c in substring_matches}
                sub_ages = [
                    a
                    for sc_name, it_val in sub_pairs
                    if (a := await _compute_cache_age(client, eff_mgmt, eff_domain, sc_name, it_val)) is not None
                ]
                age = max(sub_ages) if sub_ages else None
                matched_sub_domain = (
                    (getattr(substring_matches[0], "domain_name", None) or target_domain)
                    if len(substring_matches) == 1
                    else (eff_domain or target_domain)
                )
                eff_offset = max(0, offset)
                eff_limit = max(1, min(limit, 500))
                sliced_first = (
                    _serialize_any_entity(substring_matches[0], details_level="standard")
                    if len(substring_matches) == 1 and eff_offset == 0 and eff_limit >= 1
                    else None
                )
                shown_count = len(substring_matches[eff_offset : eff_offset + eff_limit])
                return sliced_candidate_result(
                    substring_matches,
                    match_type="substring_candidates",
                    age=age,
                    eff_mgmt=eff_mgmt,
                    domain=matched_sub_domain,
                    offset=offset,
                    limit=limit,
                    single_object=sliced_first,
                    hint=(
                        f"No exact match for {uid_or_name!r}; returning {shown_count} of "
                        f"{len(substring_matches)} cached substring candidate(s). Pass an exact name/UID "
                        "or an explicit wildcard pattern (e.g. 'prefix*suffix')."
                    ),
                    known_sids=known_sids,
                )

            if mode == "cache" or eff_mode == "cache":
                raise ToolFailure(
                    f"Object {uid_or_name!r} not found in cache on {eff_mgmt!r} ({target_domain}).",
                    mgmt_name=eff_mgmt,
                    domain=eff_domain,
                    known_sids=known_sids,
                )

        return await live_show_object(
            client,
            query_str=query_str,
            uid_or_name=uid_or_name,
            eff_mgmt=eff_mgmt,
            eff_domain=eff_domain,
            target_domain=target_domain,
            clean_obj_type=clean_obj_type,
            details_level=details_level,
        )

    @server.tool(
        name="get_group_members",
        description=(
            "Expand direct and recursive members of a Check Point network group (arodonata_objects), "
            "service-group (arodonata_services), or cluster/VSX container (arodonata_assets) from cache."
        ),
    )
    @mcp_tool_guard("get_group_members", client_getter, quota_manager=quota_manager, is_live_tool=_is_live_cache_mode)
    async def get_group_members(
        group_name_or_uid: str,
        mgmt_name: str | None = None,
        domain: str | None = None,
        recursive: bool = True,
        max_depth: int = 5,
        limit: int = 100,
        offset: int = 0,
        cache_mode: str = "smart",
    ) -> CallToolResult:
        client = client_getter()
        eff_mgmt = resolve_mgmt_name(client, mgmt_name)
        mode, _ = _normalize_cache_mode(cache_mode, default="smart")
        eff_domain = await validate_domain_or_fail(client, eff_mgmt, domain, allow_refresh=(mode != "cache"))
        clean_group = group_name_or_uid.strip() if group_name_or_uid else ""
        if eff_domain is None and clean_group.startswith(f"{eff_mgmt}:"):
            parsed_target = parse_composite_id(clean_group, expected_parts=3)
            if parsed_target is not None and parsed_target[0] == eff_mgmt:
                eff_domain = await validate_domain_or_fail(
                    client, eff_mgmt, parsed_target[1], allow_refresh=(mode != "cache")
                )
        target_domain = eff_domain or "default"
        sync_domain, eff_mode = await _resolve_lookup_mode_and_enforce_live_quota(
            client,
            eff_mgmt,
            eff_domain,
            mode,
            scopes=[("objects", None), ("services", None), ("assets", None)],
        )

        known_sids = await collect_known_sids(client, eff_mgmt)
        try:
            resolved_group, members = await client.search_service.resolve_group_with_members(
                eff_mgmt, eff_domain, group_name_or_uid, recursive=recursive, max_depth=max_depth, cache_mode=eff_mode
            )
        except AmbiguousObjectError as exc:
            return json_tool_result(
                {
                    "from": 1 if exc.candidates else 0,
                    "to": len(exc.candidates),
                    "total": len(exc.candidates),
                    "match_type": "ambiguous",
                    "source": "cache",
                    "cache_age_seconds": None,
                    "group": group_name_or_uid,
                    "mgmt_name": eff_mgmt,
                    "domain": None,
                    "objects": exc.candidates,
                    "hint": str(exc),
                },
                known_sids=known_sids,
            )
        matched_domain = (
            (getattr(resolved_group, "domain_name", None) if resolved_group is not None else None)
            or eff_domain
            or sync_domain
            or target_domain
        )
        grp_scope, grp_item_type = (
            _entity_scope_and_type(resolved_group) if resolved_group is not None else ("objects", "group")
        )
        age = await _compute_cache_age(client, eff_mgmt, matched_domain, grp_scope, grp_item_type)
        serialized = [_serialize_any_entity(m, details_level="standard") for m in members]
        return json_tool_result(
            _build_page_envelope(
                serialized,
                limit=limit,
                offset=offset,
                source="cache",
                cache_age_seconds=age,
                extra={"group": group_name_or_uid, "mgmt_name": eff_mgmt, "domain": matched_domain},
            ),
            known_sids=known_sids,
        )
