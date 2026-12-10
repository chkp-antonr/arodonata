"""Opt-in declarative CPCRUD MCP tools with HMAC-signed plan verification and staged session isolation."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any, Literal

import arlogi
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult

from arodonata.client import ArodonataClient
from arodonata.core.context import normalize_domain_key
from arodonata.core.errors import redact_sid, sanitize_mapping
from arodonata.cpcrud import ApplyReport, IpConflictPolicy, NameConflictPolicy
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.mcp.errors import (
    ToolFailure,
    collect_known_sids,
    json_tool_result,
    mcp_tool_guard,
    register_active_mcp_sid,
    resolve_mcp_caller_id,
    resolve_mgmt_name,
    validate_domain_or_fail,
)
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.mcp.tools._common import (
    MAX_MCP_API_TIMEOUT_SECONDS,
)
from arodonata.mcp.tools._common import (
    MAX_STORED_PLANS as MAX_STORED_PLANS,
)
from arodonata.mcp.tools._cpcrud_registry import (
    PlanStore,
    StagedSessionRegistry,
)
from arodonata.mcp.tools._cpcrud_registry import (
    _select_store_eviction_key as _select_store_eviction_key,
)

logger = arlogi.get_logger(__name__)


def register_cpcrud_tools(
    server: MCPServer,
    client_getter: Callable[[], ArodonataClient],
    mcp_settings: ArodonataMCPSettings,
    *,
    quota_manager: MCPToolQuotaManager | None = None,
) -> None:
    """Register the five HMAC-verified CPCRUD tools when `mcp_settings.cpcrud` is `True`."""
    if not mcp_settings.cpcrud:
        return

    plan_store = PlanStore()
    staged_registry = StagedSessionRegistry()

    @server.tool(
        name="cpcrud_validate",
        description="Validate a declarative CPCRUD YAML/JSON template offline against checkpoint_ops_schema.json.",
    )
    @mcp_tool_guard("cpcrud_validate", client_getter, quota_manager=quota_manager, is_live_tool=False)
    async def cpcrud_validate(
        template: dict[str, Any] | str,
    ) -> CallToolResult:
        client = client_getter()
        errors = client.cpcrud.validate(template)
        return json_tool_result(
            {
                "valid": len(errors) == 0,
                "error_count": len(errors),
                "errors": errors,
            }
        )

    @server.tool(
        name="cpcrud_plan",
        description=(
            "Plan deterministic idempotent Check Point CRUD actions from a YAML/JSON template using "
            "HybridStateReader and two-axis conflict policies."
        ),
    )
    @mcp_tool_guard("cpcrud_plan", client_getter, quota_manager=quota_manager, is_live_tool=True)
    async def cpcrud_plan(
        template: dict[str, Any] | str,
        on_name_conflict: NameConflictPolicy | None = None,
        on_ip_conflict: IpConflictPolicy | None = None,
    ) -> CallToolResult:
        client = client_getter()
        plan = await client.cpcrud.plan(
            template,
            on_name_conflict=on_name_conflict,
            on_ip_conflict=on_ip_conflict,
            validate_schema=True,
        )
        caller_id = resolve_mcp_caller_id()
        plan_id = str(uuid.uuid4())
        plan_store.store_plan(caller_id, plan_id, plan, None)
        plan_dict = plan.model_dump(mode="json")
        plan_dict["plan_id"] = plan_id
        plan_dict["plan_signature"] = plan_store.sign_plan(plan_dict, owner_id=caller_id, plan_id=plan_id)
        known_sids = await collect_known_sids(client)
        return json_tool_result(plan_dict, known_sids=known_sids)

    @server.tool(
        name="cpcrud_apply",
        description=(
            "Execute a verified CPCRUD Plan inside an isolated WriteSession per domain with stale-plan "
            "verification, optional session staging, and post-publish cache invalidation."
        ),
    )
    @mcp_tool_guard("cpcrud_apply", client_getter, quota_manager=quota_manager, is_live_tool=True)
    async def cpcrud_apply(
        plan: dict[str, Any] | None = None,
        plan_id: str | None = None,
        no_publish: bool = False,
        keep_session: bool = False,
        retry_remaining: int = 0,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> CallToolResult:
        if retry_remaining < 0 or retry_remaining > 3:
            raise ToolFailure("retry_remaining must be between 0 and 3.")
        if retry_remaining > 0 and no_publish:
            raise ToolFailure("retry_remaining > 0 cannot be combined with no_publish=True.")

        caller_id = resolve_mcp_caller_id()
        eff_plan_id, parsed_plan, _ = plan_store.resolve_verified_plan(plan, plan_id, caller_id=caller_id)
        client = client_getter()
        report = await client.cpcrud.apply(
            parsed_plan,
            force=False,
            no_publish=no_publish,
            keep_session=keep_session,
            retry_remaining=retry_remaining,
            session_name=session_name,
            session_description=session_description,
        )
        if no_publish and keep_session and report.staged_sessions:
            await staged_registry.store_batch(client, caller_id, report.staged_sessions)
        if eff_plan_id:
            plan_store.store_plan(caller_id, eff_plan_id, parsed_plan, report)
        else:
            plan_store.record_last_report(caller_id, report)
        report_dict = report.model_dump(mode="json")
        if eff_plan_id:
            report_dict["plan_id"] = eff_plan_id
        known_sids = await collect_known_sids(client)
        return json_tool_result(report_dict, known_sids=known_sids)

    @server.tool(
        name="cpcrud_inverse",
        description="Generate a schema-valid compensating rollback template from a verified CPCRUD Plan and ApplyReport.",
    )
    @mcp_tool_guard("cpcrud_inverse", client_getter, quota_manager=quota_manager, is_live_tool=False)
    async def cpcrud_inverse(
        plan: dict[str, Any] | None = None,
        plan_id: str | None = None,
        report: dict[str, Any] | None = None,
    ) -> CallToolResult:
        caller_id = resolve_mcp_caller_id()
        _, parsed_plan, stored_report = plan_store.resolve_verified_plan(plan, plan_id, caller_id=caller_id)
        client = client_getter()
        eff_report: ApplyReport | None = None
        if isinstance(report, dict):
            eff_report = ApplyReport.model_validate(report)
        elif stored_report is not None:
            eff_report = stored_report
        elif caller_id in plan_store.last_report_by_caller:
            eff_report = plan_store.last_report_by_caller[caller_id]

        if eff_report is None:
            raise ToolFailure(
                "cpcrud_inverse requires an ApplyReport (pass 'report', use a 'plan_id' that was applied, "
                "or call cpcrud_apply before cpcrud_inverse)."
            )
        inverse_tpl = client.cpcrud.inverse(parsed_plan, eff_report)
        known_sids = await collect_known_sids(client)
        return json_tool_result(inverse_tpl, known_sids=known_sids)

    @server.tool(
        name="cpcrud_staged_session",
        description=(
            "Adopt a staged Check Point session (created by cpcrud_apply with no_publish=True, keep_session=True) "
            "and either publish (action='publish', invalidating the domain cache) or discard "
            "(action='discard') uncommitted changes before logging out cleanly."
        ),
    )
    @mcp_tool_guard("cpcrud_staged_session", client_getter, quota_manager=quota_manager, is_live_tool=True)
    async def cpcrud_staged_session(
        session_uid: str,
        action: Literal["publish", "discard"] = "publish",
        mgmt_name: str | None = None,
        domain: str | None = None,
        timeout: float | None = None,
        allow_stale: bool = False,
    ) -> CallToolResult:
        if not session_uid or not session_uid.strip():
            raise ToolFailure("session_uid must not be empty.")
        if action not in ("publish", "discard"):
            raise ToolFailure(f"Invalid action {action!r}. Expected 'publish' or 'discard'.")

        caller_id = resolve_mcp_caller_id()
        client = client_getter()
        eff_mgmt = resolve_mgmt_name(client, mgmt_name)
        raw_domain = domain.strip() if domain and domain.strip() else None
        target_uid = session_uid.strip()
        st_key = (caller_id, eff_mgmt, normalize_domain_key(raw_domain), target_uid)
        async with staged_registry.lock:
            if st_key in staged_registry.in_flight_keys:
                raise ToolFailure(
                    f"Staged session {target_uid!r} is already being finalized concurrently.",
                    mgmt_name=eff_mgmt,
                    domain=raw_domain,
                    error_code="staged_session_in_flight",
                )
            stored_staged = staged_registry.sessions.get(st_key)
            if stored_staged is None:
                raise ToolFailure(
                    f"Unknown or foreign staged session_uid {target_uid!r} on {eff_mgmt!r} ({raw_domain or 'System Data'}). "
                    "cpcrud_staged_session only operates on sessions created by the active caller via "
                    "cpcrud_apply(..., no_publish=True, keep_session=True) on this MCP server.",
                    mgmt_name=eff_mgmt,
                    domain=raw_domain,
                )
            staged_registry.in_flight_keys.add(st_key)

        register_active_mcp_sid(stored_staged.sid)

        def _collect_staged_sids(base_sids: list[str]) -> list[str]:
            if stored_staged.sid and stored_staged.sid not in base_sids:
                base_sids.append(stored_staged.sid)
            return base_sids

        completed = False
        try:
            eff_domain = await validate_domain_or_fail(client, eff_mgmt, raw_domain)
            if action == "publish":
                eff_timeout = min(float(timeout), MAX_MCP_API_TIMEOUT_SECONDS) if timeout and timeout > 0 else None
                res = await client.cpcrud.publish_staged_session(
                    eff_mgmt,
                    eff_domain,
                    session_uid=target_uid,
                    sid=stored_staged.sid,
                    server_ip=stored_staged.server_ip,
                    timeout=eff_timeout,
                    force_disconnect=False,
                    allow_stale=allow_stale,
                    baseline_readable=stored_staged.baseline_readable,
                    baseline_session_uid=stored_staged.baseline_session_uid,
                    baseline_published_at=stored_staged.baseline_published_at,
                )
                known_sids = _collect_staged_sids(await collect_known_sids(client, eff_mgmt))
                if not res.success:
                    raise ToolFailure(
                        f"cpcrud_staged_session(action='publish') failed for session {session_uid!r}: "
                        f"{redact_sid(res.error_message or 'publish failed', known_sids=known_sids)}",
                        mgmt_name=eff_mgmt,
                        domain=eff_domain,
                        known_sids=known_sids,
                    )
                completed = True
                return json_tool_result(
                    {
                        "mgmt_name": eff_mgmt,
                        "domain": eff_domain,
                        "session_uid": target_uid,
                        "action": "publish",
                        "published": True,
                        "discarded": False,
                        "data": sanitize_mapping(res.data, known_sids=known_sids),
                    },
                    known_sids=known_sids,
                )

            res = await client.cpcrud.discard_staged_session(
                eff_mgmt,
                eff_domain,
                session_uid=target_uid,
                sid=stored_staged.sid,
                server_ip=stored_staged.server_ip,
                force_disconnect=False,
            )
            known_sids = _collect_staged_sids(await collect_known_sids(client, eff_mgmt))
            if not res.success:
                raise ToolFailure(
                    f"cpcrud_staged_session(action='discard') failed for session {session_uid!r}: "
                    f"{redact_sid(res.error_message or 'discard failed', known_sids=known_sids)}",
                    mgmt_name=eff_mgmt,
                    domain=eff_domain,
                    known_sids=known_sids,
                )
            completed = True
            return json_tool_result(
                {
                    "mgmt_name": eff_mgmt,
                    "domain": eff_domain,
                    "session_uid": target_uid,
                    "action": "discard",
                    "published": False,
                    "discarded": True,
                    "data": sanitize_mapping(res.data, known_sids=known_sids),
                },
                known_sids=known_sids,
            )
        finally:
            staged_registry.in_flight_keys.discard(st_key)
            if completed:
                async with staged_registry.lock:
                    if staged_registry.sessions.get(st_key) is stored_staged:
                        staged_registry.sessions.pop(st_key, None)


__all__ = [
    "MAX_STORED_PLANS",
    "_select_store_eviction_key",
    "register_cpcrud_tools",
]
