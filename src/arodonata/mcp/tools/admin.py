"""MCP administrative, cache synchronization, reporting, API reference, and raw API call tools."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal

import arlogi
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from arodonata.client import ArodonataClient
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import ValidationError, redact_sid, sanitize_mapping
from arodonata.core.models.common import SyncScope, normalize_object_type, normalize_service_type
from arodonata.core.primitives import is_readonly_command, validate_command_name
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.mcp.errors import (
    ToolFailure,
    collect_known_sids,
    consume_live_quota_if_needed,
    json_tool_result,
    mcp_tool_guard,
    register_active_mcp_sid,
    resolve_mgmt_name,
    rollback_active_quota_if_needed,
    validate_domain_or_fail,
)
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.mcp.tools._common import (
    MAX_MCP_API_TIMEOUT_SECONDS,
    _charge_force_fanout_quota,
    _is_refresh_action,
    _validate_explicit_fanout_caps,
    resolve_and_validate_scope,
)
from arodonata.reports import RangeScope, RenderOptions, ReportScope, SessionScope

logger = arlogi.get_logger(__name__)


def _parse_iso_datetime(
    value: str | None,
    field_name: str,
    mgmt_name: str,
    domain: str | None,
) -> datetime | None:
    """Parse an optional ISO-8601 timestamp string or raise an actionable `ToolFailure`."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ToolFailure(
            f"Invalid ISO-8601 {field_name!r} value {value!r}: expected non-empty ISO-8601 date/time string.",
            mgmt_name=mgmt_name,
            domain=domain,
        )
    try:
        return datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise ToolFailure(
            f"Invalid ISO-8601 {field_name!r} value {value!r}: {exc}. "
            "Expected ISO-8601 format such as '2026-10-24T00:00:00Z'.",
            mgmt_name=mgmt_name,
            domain=domain,
        ) from exc


async def _cache_control_impl(
    client: ArodonataClient,
    *,
    action: Literal["status", "refresh"],
    mgmt_name: str | None,
    domain: str | None,
    domains: list[str] | None,
    scope: SyncScope | None,
    types: list[str] | None,
    gateways: list[str] | str | None,
    collect_routes: bool,
    include_global: bool,
    mode: Literal["cache", "smart", "smart-fast", "force"],
) -> CallToolResult:
    eff_mgmt = resolve_mgmt_name(client, mgmt_name) if mgmt_name else None

    if action == "status":
        status_data = await client.get_cache_status(
            mgmt_name=eff_mgmt,
            domain_name=domain.strip() if domain else None,
            scope=scope,
        )
        known_sids = await collect_known_sids(client, eff_mgmt)
        return json_tool_result(status_data, known_sids=known_sids)

    if action != "refresh":
        raise ToolFailure(f"Invalid cache_control action {action!r}. Expected 'status' or 'refresh'.")

    target_scope: SyncScope = scope or "objects"
    if target_scope == "domains":
        dom_cache_mode: Literal["cache", "smart", "force"] = (
            "force" if mode == "force" else ("cache" if mode == "cache" else "smart")
        )
        # DA-010 / DA-034 (SCN-MCP-005-2): merge, strip, and deduplicate singular `domain` and
        # plural `domains` upfront BEFORE explicit fan-out cap validation (`MAX_MCP_EXPLICIT_DOMAINS=50`),
        # proportional live quota charging (`C > L` rejection), and scope validation execute.
        merged_raw: list[str] = []
        if domain and domain.strip():
            merged_raw.append(domain.strip())
        if domains is not None:
            merged_raw.extend(d.strip() for d in domains if d and d.strip())
        merged_domains: list[str] | None = list(dict.fromkeys(merged_raw)) if merged_raw else None
        pre_domains, _ = _validate_explicit_fanout_caps(
            domains=merged_domains,
            types=None,
            tool_name="cache_control(action='refresh')",
            mgmt_name=eff_mgmt,
            domain=None,
        )
        if mode != "cache":
            await _charge_force_fanout_quota(
                client,
                mgmt_name=eff_mgmt,
                domain=None,
                domains=pre_domains,
                type_count=1,
                include_global=include_global,
            )
        eff_mgmt, eff_domain, clean_domains = await resolve_and_validate_scope(
            client,
            mgmt_name,
            domain=None,
            domains=pre_domains,
            cache_mode=mode,
        )
        refreshed_domains = await client.get_domains(
            mgmt_name=eff_mgmt,
            include_global=include_global,
            cache_mode=dom_cache_mode,
        )
        selector_names = ([eff_domain] if eff_domain else []) + list(clean_domains or [])
        if selector_names:
            wanted = set(selector_names)
            refreshed_domains = [d for d in refreshed_domains if d.name in wanted]
        known_sids = await collect_known_sids(client, eff_mgmt)
        return json_tool_result(
            {
                "scope": "domains",
                "mgmt_name": eff_mgmt,
                "refreshed_count": len(refreshed_domains),
                "domains": [d.name for d in refreshed_domains],
            },
            known_sids=known_sids,
        )

    raw_clean_types: list[str] | None = None
    if types:
        if target_scope == "objects":
            raw_clean_types = [normalize_object_type(t) for t in types if t and t.strip()]
        elif target_scope == "services":
            raw_clean_types = [normalize_service_type(t) for t in types if t and t.strip()]
        else:
            raw_clean_types = [t.strip() for t in types if t and t.strip()]

    # DA-025 (SCN-MCP-005-2): merge, strip, and deduplicate singular `domain` and plural `domains`
    # upfront for non-domains scopes too (matching the `scope == "domains"` branch above) so a
    # `domain` + 50 `domains` combination cannot bypass the `MAX_MCP_EXPLICIT_DOMAINS=50` cap or
    # the proportional live quota charge before cap validation, quota charging, and scope validation run.
    merged_raw_ns: list[str] = []
    if domain and domain.strip():
        merged_raw_ns.append(domain.strip())
    if domains is not None:
        merged_raw_ns.extend(d.strip() for d in domains if d and d.strip())
    merged_domains_ns: list[str] | None = list(dict.fromkeys(merged_raw_ns)) if merged_raw_ns else None

    pre_domains, normalized_types = _validate_explicit_fanout_caps(
        domains=merged_domains_ns,
        types=raw_clean_types,
        tool_name="cache_control(action='refresh')",
        mgmt_name=eff_mgmt,
        domain=None,
    )
    if mode != "cache":
        await _charge_force_fanout_quota(
            client,
            mgmt_name=eff_mgmt,
            domain=None,
            domains=pre_domains,
            type_count=len(normalized_types) if normalized_types else 1,
            include_global=include_global,
        )

    eff_mgmt, _, clean_domains = await resolve_and_validate_scope(
        client,
        mgmt_name,
        domain=None,
        domains=pre_domains,
        cache_mode=mode,
    )
    if merged_domains_ns is not None:
        target_domains = clean_domains
    elif domains is not None:
        target_domains = []
    else:
        target_domains = None
    if target_scope == "objects":
        outcome = await client.refresh_objects(
            mgmt_name=eff_mgmt,
            domains=target_domains,
            types=normalized_types or None,
            include_global=include_global,
            mode=mode,
        )
    elif target_scope == "services":
        outcome = await client.refresh_services(
            mgmt_name=eff_mgmt,
            domains=target_domains,
            types=normalized_types or None,
            include_global=include_global,
            mode=mode,
        )
    elif target_scope == "assets":
        outcome = await client.refresh_assets(
            mgmt_name=eff_mgmt,
            domains=target_domains,
            include_global=include_global,
            mode=mode,
        )
    elif target_scope == "topology":
        outcome = await client.refresh_topology(
            mgmt_name=eff_mgmt,
            domains=target_domains,
            gateways=gateways,
            collect_routes=collect_routes,
            include_global=include_global,
            mode=mode,
        )
    else:
        outcome = await client.refresh_rulebases(
            mgmt_name=eff_mgmt,
            domains=target_domains,
            include_global=include_global,
            mode=mode,
        )
    known_sids = await collect_known_sids(client, eff_mgmt)
    return json_tool_result(outcome.model_dump(mode="json"), known_sids=known_sids)


async def _change_report_impl(
    client: ArodonataClient,
    *,
    mgmt_name: str | None,
    domain: str | None,
    session_uids: list[str] | None,
    from_date: str | None,
    to_date: str | None,
    from_session: str | None,
    to_session: str | None,
    scopes: list[dict[str, Any]] | None,
    format: Literal["markdown", "json", "html"],
    title: str,
    include_object_changes: bool,
    include_field_diffs: bool,
    include_warnings: bool,
    include_system_objects: bool,
) -> CallToolResult:
    eff_mgmt = resolve_mgmt_name(client, mgmt_name)
    probed_servers: set[str] = set()
    validated_dom_cache: dict[tuple[str, str], str] = {}

    async def _validate_dom_once(srv: str, dom_val: str | None) -> str | None:
        if not dom_val or not dom_val.strip():
            return None
        clean_d = dom_val.strip()
        key = (srv, clean_d)
        if key in validated_dom_cache:
            return validated_dom_cache[key]
        allow_live = srv not in probed_servers
        res_d = await validate_domain_or_fail(
            client, srv, clean_d, allow_refresh=allow_live, probed_servers=probed_servers
        )
        if res_d is not None:
            validated_dom_cache[key] = res_d
        return res_d

    if scopes and len(scopes) > 20:
        rollback_active_quota_if_needed()
        raise ToolFailure(
            "change_report supports at most 20 scopes per request.",
            mgmt_name=eff_mgmt,
            domain=domain.strip() if domain and domain.strip() else None,
        )

    unique_session_targets: set[tuple[str, str, str]] = set()
    if session_uids:
        top_dom_key = domain.strip().lower() if domain and domain.strip() else ""
        for s in session_uids:
            if isinstance(s, str) and s.strip():
                unique_session_targets.add((eff_mgmt, top_dom_key, s.strip()))
    if scopes:
        for raw_sc in scopes:
            if not isinstance(raw_sc, dict) or not isinstance(raw_sc.get("session_uids"), list):
                continue
            sc_m = str(raw_sc.get("mgmt_name") or eff_mgmt).strip() or eff_mgmt
            sc_d_raw = raw_sc.get("domain") or domain
            sc_d = str(sc_d_raw).strip().lower() if isinstance(sc_d_raw, str) and sc_d_raw.strip() else ""
            for s in raw_sc["session_uids"]:
                if isinstance(s, str) and s.strip():
                    unique_session_targets.add((sc_m, sc_d, s.strip()))
    if len(unique_session_targets) > 50:
        rollback_active_quota_if_needed()
        raise ToolFailure(
            f"change_report supports at most 50 unique session_uids per request (got {len(unique_session_targets)}).",
            mgmt_name=eff_mgmt,
            domain=domain.strip() if domain and domain.strip() else None,
        )

    eff_quota_cost = max(len(scopes or []), len(unique_session_targets))
    if eff_quota_cost > 1:
        consume_live_quota_if_needed(cost=eff_quota_cost)

    _allowed_scope_keys = frozenset(
        {"mgmt_name", "domain", "session_uids", "from_date", "to_date", "from_session", "to_session"}
    )

    parsed_scopes: list[ReportScope | dict[str, Any]] = []
    if scopes:
        eff_domain = await _validate_dom_once(eff_mgmt, domain)
        for raw_sc in scopes:
            sc_mgmt = resolve_mgmt_name(client, raw_sc.get("mgmt_name") or eff_mgmt)
            sc_dom = await _validate_dom_once(sc_mgmt, raw_sc.get("domain") or eff_domain)
            sc_copy = {k: v for k, v in raw_sc.items() if k in _allowed_scope_keys}
            sc_copy["mgmt_name"] = sc_mgmt
            sc_copy["domain"] = sc_dom
            for date_field in ("from_date", "to_date"):
                if (
                    date_field in sc_copy
                    and sc_copy[date_field] is not None
                    and not isinstance(sc_copy[date_field], datetime)
                ):
                    sc_copy[date_field] = _parse_iso_datetime(sc_copy[date_field], date_field, sc_mgmt, sc_dom)
            parsed_scopes.append(sc_copy)
    elif session_uids:
        eff_domain = await _validate_dom_once(eff_mgmt, domain)
        parsed_scopes.append(SessionScope(mgmt_name=eff_mgmt, domain=eff_domain, session_uids=session_uids))
    elif any(x is not None for x in (from_date, to_date, from_session, to_session)):
        eff_domain = await _validate_dom_once(eff_mgmt, domain)
        parsed_from = _parse_iso_datetime(from_date, "from_date", eff_mgmt, eff_domain)
        parsed_to = _parse_iso_datetime(to_date, "to_date", eff_mgmt, eff_domain)
        parsed_scopes.append(
            RangeScope(
                mgmt_name=eff_mgmt,
                domain=eff_domain,
                from_date=parsed_from,
                to_date=parsed_to,
                from_session=from_session,
                to_session=to_session,
            )
        )
    else:
        eff_domain = await _validate_dom_once(eff_mgmt, domain)
        raise ToolFailure(
            "Provide 'session_uids', range bounds ('from_date', 'to_date', 'from_session', 'to_session'), or 'scopes'.",
            mgmt_name=eff_mgmt,
            domain=eff_domain,
        )

    options = RenderOptions(
        title=title,
        include_object_changes=include_object_changes,
        include_field_diffs=include_field_diffs,
        include_warnings=include_warnings,
        include_system_objects=include_system_objects,
    )
    bundle = await client.build_change_report(parsed_scopes, formats=[format], options=options)
    if format == "html" and bundle.html is not None:
        rendered = bundle.html.decode("utf-8")
    elif format == "json" and bundle.json_text is not None:
        rendered = bundle.json_text
    else:
        rendered = bundle.markdown or ""

    known_sids = await collect_known_sids(client, None)
    return json_tool_result(
        {
            "format": format,
            "title": bundle.report.title,
            "session_count": len(bundle.report.sessions),
            "warning_count": len(bundle.report.warnings),
            "rendered": redact_sid(rendered, known_sids=known_sids),
            "report": bundle.report.model_dump(mode="json"),
        },
        known_sids=known_sids,
    )


async def _api_call_impl(
    client: ArodonataClient,
    mcp_settings: ArodonataMCPSettings,
    *,
    command: str,
    payload: dict[str, Any] | None,
    mgmt_name: str | None,
    domain: str | None,
    wait_for_task: bool,
    timeout: float | None,
) -> CallToolResult:
    if not isinstance(command, str) or not command.strip():
        raise ToolFailure("Command must not be empty.")

    try:
        clean_cmd = validate_command_name(command)
    except ValidationError as exc:
        raise ToolFailure(str(exc), mgmt_name=mgmt_name, domain=domain) from exc

    if not mcp_settings.allow_write_api and not is_readonly_command(clean_cmd):
        raise ToolFailure(
            f"Write or non-read-only command {clean_cmd!r} is prohibited when "
            "ARODONATA_MCP_ALLOW_WRITE_API=false. Only read-only 'show-*', 'where-used', and 'keepalive' "
            "commands are permitted."
        )

    eff_mgmt = resolve_mgmt_name(client, mgmt_name)
    eff_domain = await validate_domain_or_fail(client, eff_mgmt, domain)

    eff_timeout: float | None = None
    if timeout is not None:
        if timeout <= 0:
            raise ToolFailure("timeout must be a positive number of seconds.", mgmt_name=eff_mgmt, domain=eff_domain)
        eff_timeout = min(float(timeout), MAX_MCP_API_TIMEOUT_SECONDS)

    dedicated_sid: str | None = None
    if is_readonly_command(clean_cmd):
        res = await client.api_call(
            eff_mgmt,
            clean_cmd,
            payload or {},
            domain=eff_domain,
            wait_for_task=wait_for_task,
            timeout=eff_timeout,
        )
    else:
        sid, srv_ip = await client.api.create_dedicated_session(
            eff_mgmt,
            eff_domain,
            session_name="arodonata-mcp-api-call",
            session_description=f"MCP api_call: {clean_cmd}",
        )
        dedicated_sid = sid
        register_active_mcp_sid(sid)
        logout_succeeded = False
        try:
            res = await client.api_call(
                eff_mgmt,
                clean_cmd,
                payload or {},
                domain=eff_domain,
                sid=sid,
                server_ip=srv_ip,
                wait_for_task=wait_for_task,
                timeout=eff_timeout,
            )
            if clean_cmd == "logout":
                logout_succeeded = bool(res.success)
        finally:
            if not (clean_cmd == "logout" and logout_succeeded):
                await shielded_best_effort(
                    client.api.logout_sid(eff_mgmt, sid, server_ip=srv_ip),
                    known_sids=[sid] if sid else None,
                    label="MCP dedicated session logout",
                )

    known_sids = await collect_known_sids(client, eff_mgmt)
    if dedicated_sid and dedicated_sid not in known_sids:
        known_sids.append(dedicated_sid)
    if not res.success:
        err_msg = redact_sid(res.error_message or f"API command {clean_cmd!r} failed", known_sids=known_sids)
        raise ToolFailure(
            f"{clean_cmd} failed (status {res.status_code}): {err_msg}",
            mgmt_name=eff_mgmt,
            domain=eff_domain,
            known_sids=known_sids,
        )

    return json_tool_result(
        {
            "command": clean_cmd,
            "mgmt_name": eff_mgmt,
            "domain": eff_domain,
            "status_code": res.status_code,
            "source": "live",
            "cache_age_seconds": None,
            "data": sanitize_mapping(res.data, known_sids=known_sids),
        },
        known_sids=known_sids,
    )


async def _api_reference_impl(
    client: ArodonataClient,
    *,
    action: Literal["search", "describe", "validate"],
    query: str | None,
    command: str | list[str] | None,
    payload: dict[str, Any] | None,
    category: str | None,
    crud_type: str | None,
    api_family: str | None,
    version: str | None,
    mgmt_name: str | None,
    resolve_nested: bool,
    include_examples: bool,
    limit: int,
) -> CallToolResult:
    clean_action = (action or "search").strip().lower()
    if clean_action not in ("search", "describe", "validate"):
        raise ToolFailure(f"Invalid action {action!r}. Expected 'search', 'describe', or 'validate'.")

    await client.ensure_api_reference()
    eff_version = client.resolve_api_version(version, mgmt_name=mgmt_name)

    if clean_action == "search":
        hits = client.search_api_commands(
            query or "",
            category=category,
            crud_type=crud_type,
            api_family=api_family,
            version=eff_version,
            mgmt_name=mgmt_name,
            limit=limit,
        )
        return json_tool_result(
            {
                "action": "search",
                "target_version": eff_version,
                "total": len(hits),
                "commands": hits,
            }
        )

    if clean_action == "describe":
        if (
            command is None
            or (isinstance(command, str) and not command.strip())
            or (isinstance(command, list) and not any(isinstance(c, str) and c.strip() for c in command))
        ):
            raise ToolFailure("Parameter 'command' (string or list of strings) is required for action='describe'.")
        desc = client.describe_api_command(
            command,
            version=eff_version,
            mgmt_name=mgmt_name,
            resolve_nested=resolve_nested,
            include_examples=include_examples,
        )
        if desc is None:
            suggestions = client.search_api_commands(str(command), version=eff_version, limit=5)
            raise ToolFailure(
                f"Command {command!r} was not found or is not supported in Check Point API version {eff_version!r}. "
                f"Similar commands: {[s['name'] for s in suggestions]}."
            )
        return json_tool_result(
            {
                "action": "describe",
                "target_version": eff_version,
                **desc,
            }
        )

    if not isinstance(command, str) or not command.strip():
        raise ToolFailure("Parameter 'command' (non-empty string) is required for action='validate'.")
    val_res = client.validate_api_payload(
        command,
        payload or {},
        version=eff_version,
        mgmt_name=mgmt_name,
    )
    return json_tool_result({"action": "validate", **val_res})


def register_admin_tools(
    server: MCPServer,
    client_getter: Callable[[], ArodonataClient],
    mcp_settings: ArodonataMCPSettings,
    *,
    quota_manager: MCPToolQuotaManager | None = None,
) -> None:
    """Register `cache_control`, `change_report`, `api_call`, and `api_reference`."""

    @server.tool(
        name="cache_control",
        description=(
            "Inspect cache freshness across scopes (action='status') or trigger scoped synchronization "
            "(action='refresh', scope='domains'|'objects'|'services'|'assets'|'rulebase'|'topology', "
            "with optional gateways and collect_routes for scope='topology')."
        ),
    )
    @mcp_tool_guard("cache_control", client_getter, quota_manager=quota_manager, is_live_tool=_is_refresh_action)
    async def cache_control(
        action: Literal["status", "refresh"] = "status",
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: list[str] | None = None,
        scope: SyncScope | None = None,
        types: list[str] | None = None,
        gateways: list[str] | str | None = None,
        collect_routes: bool = False,
        include_global: bool = False,
        mode: Literal["cache", "smart", "smart-fast", "force"] = "smart",
    ) -> CallToolResult:
        return await _cache_control_impl(
            client_getter(),
            action=action,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            scope=scope,
            types=types,
            gateways=gateways,
            collect_routes=collect_routes,
            include_global=include_global,
            mode=mode,
        )

    @server.tool(
        name="change_report",
        description=(
            "Collect and render an auditable Check Point session change report across explicit session UIDs "
            "or a published date/session range in markdown, json, or html format."
        ),
    )
    @mcp_tool_guard("change_report", client_getter, quota_manager=quota_manager, is_live_tool=True)
    async def change_report(
        mgmt_name: str | None = None,
        domain: str | None = None,
        session_uids: list[str] | None = None,
        from_date: str | None = None,
        to_date: str | None = None,
        from_session: str | None = None,
        to_session: str | None = None,
        scopes: list[dict[str, Any]] | None = None,
        format: Literal["markdown", "json", "html"] = "markdown",
        title: str = "Check Point Policy Change Report",
        include_object_changes: bool = True,
        include_field_diffs: bool = True,
        include_warnings: bool = True,
        include_system_objects: bool = False,
    ) -> CallToolResult:
        return await _change_report_impl(
            client_getter(),
            mgmt_name=mgmt_name,
            domain=domain,
            session_uids=session_uids,
            from_date=from_date,
            to_date=to_date,
            from_session=from_session,
            to_session=to_session,
            scopes=scopes,
            format=format,
            title=title,
            include_object_changes=include_object_changes,
            include_field_diffs=include_field_diffs,
            include_warnings=include_warnings,
            include_system_objects=include_system_objects,
        )

    @server.tool(
        name="api_call",
        description=(
            "Execute a direct Check Point Management Web API command (e.g. 'where-used', 'show-sessions', "
            "'show-unused-objects', 'show-task'). By default only read-only commands "
            "('show-*', 'where-used', 'keepalive') are permitted unless ARODONATA_MCP_ALLOW_WRITE_API=true."
        ),
    )
    @mcp_tool_guard("api_call", client_getter, quota_manager=quota_manager, is_live_tool=True)
    async def api_call(
        command: str,
        payload: dict[str, Any] | None = None,
        mgmt_name: str | None = None,
        domain: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
    ) -> CallToolResult:
        return await _api_call_impl(
            client_getter(),
            mcp_settings,
            command=command,
            payload=payload,
            mgmt_name=mgmt_name,
            domain=domain,
            wait_for_task=wait_for_task,
            timeout=timeout,
        )

    @server.tool(
        name="api_reference",
        description=(
            "Offline Check Point Management & Gaia API reference discovery and request payload validator "
            "(covers Management API v1.9..v2.2 and Gaia v2.0.1). "
            "Use action='search' to find commands by keyword/category/crud_type, "
            "action='describe' to inspect version-filtered fields, field_alternatives, nested_objects, and examples "
            "(accepts a single command string or list of command names), "
            "and action='validate' to check a candidate request payload dictionary before calling api_call."
        ),
    )
    @mcp_tool_guard("api_reference", client_getter, quota_manager=quota_manager, is_live_tool=False)
    async def api_reference(
        action: Literal["search", "describe", "validate"] = "search",
        query: str | None = None,
        command: str | list[str] | None = None,
        payload: dict[str, Any] | None = None,
        category: str | None = None,
        crud_type: str | None = None,
        api_family: str | None = None,
        version: str | None = None,
        mgmt_name: str | None = None,
        resolve_nested: bool = True,
        include_examples: bool = True,
        limit: int = 15,
    ) -> CallToolResult:
        return await _api_reference_impl(
            client_getter(),
            action=action,
            query=query,
            command=command,
            payload=payload,
            category=category,
            crud_type=crud_type,
            api_family=api_family,
            version=version,
            mgmt_name=mgmt_name,
            resolve_nested=resolve_nested,
            include_examples=include_examples,
            limit=limit,
        )
