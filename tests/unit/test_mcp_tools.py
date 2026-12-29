"""Comprehensive unit tests for the consolidated Arodonata MCP tool surface, cache-aligned envelopes,
three-tier `show_object` matching, `show_rulebase` catalog discovery and local filtering,
domain pre-validation, `InvalidCredentialsError` mapping, and write/SID/CPCRUD guards.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable
from pathlib import Path
from typing import Any

import pytest
from mcp.types import CallToolResult, TextContent

from arodonata import ArodonataClient
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext, user_context
from arodonata.core.errors import REDACTED_PLACEHOLDER, InvalidCredentialsError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.objects import CPObject
from arodonata.mcp import create_mcp_server
from arodonata.mcp.errors import ToolFailure, collect_known_sids, mcp_tool_guard
from arodonata.mcp.tools import cpcrud as cpcrud_mod


class MCPFakeApi:
    """In-memory `ApiPort` double for MCP tool tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None, str | None]] = []
        self.call_details: list[dict[str, Any]] = []
        self.queries: list[tuple[str, str, str | None]] = []
        self.dedicated_sessions_created: list[tuple[str, str | None]] = []
        self.logged_out_sids: list[tuple[str, str]] = []
        self.published_uid = "pub-mcp-1"
        self.published_iso = "2026-10-24T10:00:00Z"
        self.raise_invalid_creds_for_domain: str | None = None
        self.raise_unexpected_for_command: str | None = None
        self.fail_command_with_sid: tuple[str, str] | None = None
        self._active_dedicated_sids: set[tuple[str, str]] = set()
        self.staged_uid_sequence: list[str] = []
        self.unique_dedicated_sids: bool = False
        self._sid_counter: int = 0
        self._sid_to_staged_uid: dict[str, str] = {}

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
    ) -> ApiCallResult:
        self.calls.append((mgmt_name, command, payload, domain))
        self.call_details.append(
            {
                "mgmt_name": mgmt_name,
                "command": command,
                "payload": payload,
                "domain": domain,
                "sid": sid,
                "server_ip": server_ip,
                "timeout": timeout,
            }
        )

        if self.raise_unexpected_for_command == command:
            raise KeyError("simulated-unexpected-key-failure")

        if self.raise_invalid_creds_for_domain and domain == self.raise_invalid_creds_for_domain:
            raise InvalidCredentialsError(f"Login rejected for domain {domain}")

        if self.fail_command_with_sid and self.fail_command_with_sid[0] == command:
            leaked_sid = self.fail_command_with_sid[1]
            return ApiCallResult(
                success=False,
                status_code=400,
                error_message=f"Command failed under X-chkp-sid: {leaked_sid}",
                data={"sid": leaked_sid},
            )

        if command == "show-domains":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {
                            "uid": "dom-corp",
                            "name": "Corp",
                            "type": "domain",
                            "color": "blue",
                            "comments": "Corporate domain",
                            "servers": [
                                {
                                    "name": "corp-cma-1",
                                    "ipv4-address": "10.1.0.1",
                                    "active": True,
                                    "multi-domain-server": {"ipv4-address": "10.0.0.1"},
                                }
                            ],
                        },
                        {
                            "uid": "dom-branch",
                            "name": "Branch",
                            "type": "domain",
                            "servers": [
                                {
                                    "name": "branch-cma-1",
                                    "ipv4-address": "10.2.0.1",
                                    "active": True,
                                    "multi-domain-server": {"ipv4-address": "10.0.0.1"},
                                }
                            ],
                        },
                    ]
                },
            )
        if command == "show-global-domain":
            return ApiCallResult(
                success=True,
                data={"uid": "dom-global", "name": "Global", "type": "global"},
            )
        if command == "show-last-published-session":
            return ApiCallResult(
                success=True,
                data={"uid": self.published_uid, "publish-time": {"iso-8601": self.published_iso}},
            )
        if command == "show-session":
            if payload and payload.get("uid") == "sess-100":
                return ApiCallResult(
                    success=True,
                    data={
                        "uid": "sess-100",
                        "name": "Ticket-100",
                        "user-name": "secadmin",
                        "state": "published",
                        "publish-time": {"iso-8601": "2026-10-24T10:00:00Z"},
                    },
                )
            req_uid = (payload or {}).get("uid")
            if isinstance(req_uid, str) and req_uid:
                staged_uid = req_uid
            elif sid and sid in self._sid_to_staged_uid:
                staged_uid = self._sid_to_staged_uid[sid]
            elif self.staged_uid_sequence:
                staged_uid = self.staged_uid_sequence.pop(0)
                if sid:
                    self._sid_to_staged_uid[sid] = staged_uid
            else:
                staged_uid = "sess-staged-mcp-1"
            return ApiCallResult(
                success=True,
                data={
                    "uid": staged_uid,
                    "name": "arodonata-cpcrud-staged",
                    "application": "arodonata",
                    "state": "open",
                    "locks": 0,
                    "changes": 0,
                    "number-of-published-changes": 0,
                },
            )
        if command == "show-changes":
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-details": [
                                {
                                    "operations": {
                                        "added-objects": [
                                            {"uid": "h-1", "name": "web-srv-1", "type": "host"},
                                        ]
                                    }
                                }
                            ]
                        }
                    ]
                },
            )
        if command == "show-packages":
            return ApiCallResult(
                success=True,
                data={
                    "packages": [
                        {
                            "uid": "pkg-std",
                            "name": "Standard",
                            "access": True,
                            "nat-policy": True,
                            "access-layers": [{"uid": "lay-net", "name": "Network", "position": 1}],
                        }
                    ],
                    "to": 1,
                    "total": 1,
                },
            )
        if command == "show-access-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "uid": "lay-net",
                    "name": "Network",
                    "rulebase": [
                        {
                            "uid": "rule-web-1",
                            "name": "Allow Web Server",
                            "type": "access-rule",
                            "rule-number": 1,
                            "enabled": True,
                            "source": [{"uid": "any", "name": "Any"}],
                            "destination": [{"uid": "h-1", "name": "web-srv-1"}],
                            "service": [{"uid": "svc-https", "name": "https"}],
                            "action": {"name": "Accept"},
                            "track": {"type": {"name": "Log"}},
                            "comments": "Prod HTTPS",
                        },
                        {
                            "uid": "rule-cleanup",
                            "name": "Cleanup rule",
                            "type": "access-rule",
                            "rule-number": 2,
                            "enabled": True,
                            "source": [{"uid": "any", "name": "Any"}],
                            "destination": [{"uid": "any", "name": "Any"}],
                            "service": [{"uid": "any", "name": "Any"}],
                            "action": {"name": "Drop"},
                        },
                    ],
                    "to": 2,
                    "total": 2,
                },
            )
        if command == "show-nat-rulebase":
            return ApiCallResult(
                success=True,
                data={
                    "package": "Standard",
                    "rulebase": [
                        {
                            "uid": "nat-1",
                            "name": "Web Static NAT",
                            "type": "nat-rule",
                            "rule-number": 1,
                            "enabled": True,
                            "method": "static",
                            "original-source": {"name": "Any"},
                            "original-destination": {"name": "web-srv-1"},
                            "original-service": {"name": "Any"},
                            "translated-source": {"name": "Original"},
                            "translated-destination": {"name": "web-srv-1"},
                            "translated-service": {"name": "Original"},
                        }
                    ],
                    "to": 1,
                    "total": 1,
                },
            )
        if command == "where-used":
            return ApiCallResult(
                success=True,
                data={"used-directly": {"total": 1, "objects": [], "access-control-rules": [{"uid": "rule-web-1"}]}},
            )
        if command.startswith(("add-", "set-")) and payload:
            _, _, obj_type = command.partition("-")
            name = str(payload.get("name") or payload.get("new-name") or "unnamed")
            uid = str(payload.get("uid") or f"uid-{obj_type}-{name}")
            return ApiCallResult(success=True, data={**payload, "uid": uid, "name": name, "type": obj_type})
        if command in ("publish", "discard"):
            return ApiCallResult(success=True, data={"message": "OK"})
        if command.startswith("show-"):
            obj_ident = (payload or {}).get("name") or (payload or {}).get("uid") or "unknown"
            return ApiCallResult(
                success=False,
                status_code=404,
                code="generic_err_object_not_found",
                error_message=f"Requested object [{obj_ident}] not found",
            )
        return ApiCallResult(success=True, data={"ok": True})

    async def api_query(
        self,
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        payload: dict[str, Any] | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        limit: int = 300,
    ) -> ApiQueryResult:
        self.queries.append((mgmt_name, command, domain))
        if command == "show-hosts":
            if domain == "Global":
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "h-glob-1",
                            "name": "global-dns-1",
                            "type": "host",
                            "ipv4-address": "8.8.8.8",
                            "domain": {"name": "Global"},
                        }
                    ],
                    total=1,
                )
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "h-1",
                        "name": "web-srv-1",
                        "type": "host",
                        "ipv4-address": "10.10.1.10",
                        "domain": {"name": domain or "Corp"},
                    },
                    {
                        "uid": "h-2",
                        "name": "web-srv-2",
                        "type": "host",
                        "ipv4-address": "10.10.1.11",
                        "domain": {"name": domain or "Corp"},
                    },
                    {
                        "uid": "h-glob-1",
                        "name": "global-dns-1",
                        "type": "host",
                        "ipv4-address": "8.8.8.8",
                        "domain": {"name": "Global"},
                    },
                ],
                total=3,
            )
        if command == "show-networks":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "n-1",
                        "name": "net-web",
                        "type": "network",
                        "subnet4": "10.10.1.0",
                        "mask-length4": 24,
                        "domain": {"name": domain or "Corp"},
                    }
                ],
                total=1,
            )
        if command == "show-groups":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "g-1",
                        "name": "grp-web-servers",
                        "type": "group",
                        "members": ["h-1"],
                        "domain": {"name": domain or "Corp"},
                    }
                ],
                total=1,
            )
        if command == "show-services-tcp":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "svc-https",
                        "name": "https",
                        "type": "service-tcp",
                        "port": "443",
                        "protocol": "tcp",
                        "domain": {"name": domain or "Corp"},
                    }
                ],
                total=1,
            )
        if command == "show-gateways-and-servers":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "gw-corp-1",
                        "name": "corp-gw-01",
                        "type": "simple-gateway",
                        "ipv4-address": "10.10.0.1",
                        "policy": {"access-policy-name": "Standard"},
                        "interfaces": [
                            {
                                "name": "eth0",
                                "ipv4-address": "10.10.0.1",
                                "ipv4-mask-length": 24,
                                "topology": "external",
                                "topology-settings": {"interface-leads-to-dmz": False},
                            },
                            {
                                "name": "eth1",
                                "ipv4-address": "10.10.1.1",
                                "ipv4-mask-length": 24,
                                "topology": "internal",
                                "topology-settings": {
                                    "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                                    "interface-leads-to-dmz": False,
                                },
                            },
                            {
                                "name": "eth2",
                                "ipv4-address": "172.16.20.1",
                                "ipv4-mask-length": 24,
                                "topology": "internal",
                                "topology-settings": {
                                    "ip-address-behind-this-interface": "network defined by the interface ip and net mask",
                                    "interface-leads-to-dmz": True,
                                },
                            },
                        ],
                        "network-security-blades": {"firewall": True},
                    },
                    {
                        "uid": "cl-corp-1",
                        "name": "corp-cluster-01",
                        "type": "simple-cluster",
                        "ipv4-address": "10.10.0.10",
                        "cluster-members": [
                            {"uid": "cm-1", "name": "corp-cluster-01-m1", "type": "cluster-member"},
                            {"uid": "cm-2", "name": "corp-cluster-01-m2", "type": "cluster-member"},
                        ],
                    },
                    {
                        "uid": "srv-mgmt-1",
                        "name": "corp-cma-srv",
                        "type": "checkpoint-host",
                        "ipv4-address": "10.1.0.1",
                    },
                ],
                total=3,
            )
        if command == "show-packages":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "pkg-std",
                        "name": "Standard",
                        "access": True,
                        "nat-policy": True,
                        "access-layers": [{"uid": "lay-net", "name": "Network", "position": 1}],
                    }
                ],
                total=1,
            )
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        self.dedicated_sessions_created.append((mgmt_name, domain))
        if self.unique_dedicated_sids:
            self._sid_counter += 1
            sid_val = f"dedicated-sid-{self._sid_counter}"
        else:
            sid_val = "dedicated-sid-999"
        self._active_dedicated_sids.add((mgmt_name, sid_val))
        return sid_val, "10.1.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        async def _done() -> bool:
            self.logged_out_sids.append((mgmt_name, sid))
            self._active_dedicated_sids.discard((mgmt_name, sid))
            return True

        return _done()

    async def close(self, *, logout: bool | None = None) -> None:
        return None


def _parse_tool_json(result: CallToolResult) -> dict[str, Any]:
    assert len(result.content) >= 1
    first = result.content[0]
    assert isinstance(first, TextContent)
    parsed: dict[str, Any] = json.loads(first.text)
    return parsed


def _get_tool_text(result: CallToolResult) -> str:
    assert len(result.content) >= 1
    first = result.content[0]
    assert isinstance(first, TextContent)
    return first.text


@pytest.mark.asyncio
async def test_consolidated_tool_count_and_cached_list_tools_envelopes() -> None:
    """Verify the consolidated tool surface (15 base tools, 20 with `cpcrud=True`),
    `list_*` envelopes (`from`, `to`, `total`, `source`, `cache_age_seconds`),
    short type alias normalization, and `list_assets(parent=...)` filtering.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        base_server = create_mcp_server(client, auth_mode="host", cpcrud=False)
        base_tools = await base_server.list_tools()
        base_tool_names = {t.name for t in base_tools}
        assert len(base_tool_names) == 15
        assert base_tool_names == {
            "list_domains",
            "list_objects",
            "list_services",
            "list_assets",
            "show_object",
            "show_rulebase",
            "locate_rules",
            "locate_gateways",
            "search_objects",
            "get_group_members",
            "query_objects",
            "cache_control",
            "change_report",
            "api_call",
            "api_reference",
        }

        cpcrud_server = create_mcp_server(client, auth_mode="host", cpcrud=True)
        cpcrud_tools = await cpcrud_server.list_tools()
        cpcrud_tool_names = {t.name for t in cpcrud_tools}
        assert len(cpcrud_tool_names) == 20
        assert cpcrud_tool_names - base_tool_names == {
            "cpcrud_validate",
            "cpcrud_plan",
            "cpcrud_apply",
            "cpcrud_inverse",
            "cpcrud_staged_session",
        }

        server = base_server

        # 1. list_domains preserves server-level fields (`servers`, `color`, `comments`)
        dom_res = await server.call_tool("list_domains", {"mgmt_name": "mds1", "details_level": "standard"})
        assert isinstance(dom_res, CallToolResult)
        assert dom_res.is_error is False
        dom_data = _parse_tool_json(dom_res)
        assert dom_data["from"] == 1
        assert dom_data["to"] == 2
        assert dom_data["total"] == 2
        assert dom_data["source"] == "cache"
        assert isinstance(dom_data["cache_age_seconds"], float)
        corp_dom = next(d for d in dom_data["objects"] if d["name"] == "Corp")
        assert corp_dom["name"] == "Corp"
        assert corp_dom["color"] == "blue"
        assert corp_dom["servers"][0]["name"] == "corp-cma-1"
        assert corp_dom["active_ip"] == "10.1.0.1"

        # 2. list_objects with types=["host"], types=["network"], types=["group"]
        hosts_res = await server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "Corp", "types": ["host"]},
        )
        assert isinstance(hosts_res, CallToolResult)
        hosts_data = _parse_tool_json(hosts_res)
        assert hosts_data["from"] == 1
        assert hosts_data["to"] == 3
        assert hosts_data["total"] == 3
        assert hosts_data["source"] == "cache"
        assert isinstance(hosts_data["cache_age_seconds"], float)

        nets_res = await server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "Corp", "types": ["network"]},
        )
        nets_data = _parse_tool_json(nets_res)
        assert nets_data["total"] == 1
        assert nets_data["source"] == "cache"

        grps_res = await server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "Corp", "types": ["group"]},
        )
        grps_data = _parse_tool_json(grps_res)
        assert grps_data["total"] == 1
        assert grps_data["objects"][0]["name"] == "grp-web-servers"

        # 3. list_services with short alias types=["tcp"]
        svcs_res = await server.call_tool(
            "list_services",
            {"mgmt_name": "mds1", "domain": "Corp", "types": ["tcp"]},
        )
        svcs_data = _parse_tool_json(svcs_res)
        assert svcs_data["total"] == 1
        assert svcs_data["objects"][0]["name"] == "https"
        assert svcs_data["source"] == "cache"

        # 4. list_assets with alias types=["gateway", "server"] and parent="corp-cluster-01"
        assets_res = await server.call_tool(
            "list_assets",
            {"mgmt_name": "mds1", "domain": "Corp", "types": ["gateway", "server"]},
        )
        assets_data = _parse_tool_json(assets_res)
        assert {a["name"] for a in assets_data["objects"]} == {"corp-gw-01", "corp-cma-srv"}

        members_res = await server.call_tool(
            "list_assets",
            {"mgmt_name": "mds1", "domain": "Corp", "parent": "corp-cluster-01"},
        )
        members_data = _parse_tool_json(members_res)
        assert [a["name"] for a in members_data["objects"]] == ["corp-cluster-01-m1", "corp-cluster-01-m2"]

        # 5. get_group_members works on cluster assets as well as network groups
        cl_members_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "corp-cluster-01", "mgmt_name": "mds1", "domain": "Corp"},
        )
        cl_members_data = _parse_tool_json(cl_members_res)
        assert [m["name"] for m in cl_members_data["objects"]] == ["corp-cluster-01-m1", "corp-cluster-01-m2"]


@pytest.mark.spec("SCN-MCP-002-2")
@pytest.mark.asyncio
async def test_show_object_three_tier_matching_and_pagination() -> None:
    """Verify `show_object` resolves across objects, services, assets, and layers with:
    - Tier 1: exact match (`match_type="exact"`, full details including asset `interfaces` and `network_security_blades`);
    - Tier 2: strict anchored wildcard (`*` or `?`) via `fnmatchcase` without implicit prefix/suffix `*`;
    - Tier 3: bounded substring candidate fallback (`match_type="substring_candidates"`, paginated by `limit` and `offset`).
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")
        await client.refresh_rulebases(mgmt_name="mds1", domains=["Corp"])

        # Tier 1: Exact match on gateway asset returns cached interfaces and blades without extra live call
        gw_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "corp-gw-01", "mgmt_name": "mds1", "domain": "Corp"},
        )
        assert gw_res.is_error is False
        gw_data = _parse_tool_json(gw_res)
        assert gw_data["match_type"] == "exact"
        assert gw_data["total"] == 1
        assert gw_data["object"]["uid"] == "gw-corp-1"
        assert gw_data["object"]["interfaces"][0]["name"] == "eth0"
        assert gw_data["object"]["network_security_blades"]["firewall"] is True

        # Tier 1 without domain: searches across all domains on mds1 instead of defaulting to non-existent 'default'
        gw_no_dom = await server.call_tool(
            "show_object",
            {"uid_or_name": "corp-gw-01", "mgmt_name": "mds1", "obj_type": "gateway"},
        )
        assert gw_no_dom.is_error is False
        gw_no_dom_data = _parse_tool_json(gw_no_dom)
        assert gw_no_dom_data["match_type"] == "exact"
        assert gw_no_dom_data["domain"] == "Corp"
        assert gw_no_dom_data["object"]["uid"] == "gw-corp-1"

        # Tier 1: Exact match on rulebase layer
        lyr_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "Network", "mgmt_name": "mds1", "domain": "Corp", "obj_type": "layer"},
        )
        assert lyr_res.is_error is False
        lyr_data = _parse_tool_json(lyr_res)
        assert lyr_data["match_type"] == "exact"
        assert lyr_data["object"]["uid"] == "lay-net"

        # Tier 2: Explicit wildcard (`web*1`) is anchored strictly as written (matches `web-srv-1`, NOT `web-srv-2`)
        wild_single = await server.call_tool(
            "show_object",
            {"uid_or_name": "web*1", "mgmt_name": "mds1", "domain": "Corp"},
        )
        assert wild_single.is_error is False
        wild_single_data = _parse_tool_json(wild_single)
        assert wild_single_data["match_type"] == "wildcard"
        assert wild_single_data["total"] == 1
        assert wild_single_data["object"]["name"] == "web-srv-1"

        # Tier 2: Explicit wildcard matching multiple objects (`web-srv-*`) with pagination (`limit=1, offset=1`)
        wild_multi = await server.call_tool(
            "show_object",
            {"uid_or_name": "web-srv-*", "mgmt_name": "mds1", "domain": "Corp", "limit": 1, "offset": 1},
        )
        assert wild_multi.is_error is False
        wild_multi_data = _parse_tool_json(wild_multi)
        assert wild_multi_data["match_type"] == "wildcard"
        assert wild_multi_data["total"] == 2
        assert wild_multi_data["from"] == 2
        assert wild_multi_data["to"] == 2
        assert [o["name"] for o in wild_multi_data["objects"]] == ["web-srv-2"]

        # Tier 3: Substring candidate fallback when no exact match exists ("web" matches web-srv-1, web-srv-2, net-web, grp-web-servers)
        sub_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "web", "mgmt_name": "mds1", "domain": "Corp", "limit": 2, "offset": 0},
        )
        assert sub_res.is_error is False
        sub_data = _parse_tool_json(sub_res)
        assert sub_data["match_type"] == "substring_candidates"
        assert sub_data["total"] == 4
        assert sub_data["from"] == 1
        assert sub_data["to"] == 2
        assert len(sub_data["objects"]) == 2
        assert "hint" in sub_data


@pytest.mark.spec("SCN-MCP-004-1", "SCN-MCP-005-1")
@pytest.mark.asyncio
async def test_query_objects_describe_and_cache_control_tools() -> None:
    """Scenario: Aggregate object counts across domains in a single tool call (`query_objects` supporting
    `aggregate='describe'`, `'count'`, `'list'`) and inspect/refresh via `cache_control(action='status'|'refresh')`.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # Warm objects, services, assets, rulebase in Corp and Branch via cache_control(action="refresh")
        await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "domains": ["Corp", "Branch"], "scope": "objects"},
        )
        await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "domain": "Corp", "scope": "services"},
        )
        await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "domain": "Corp", "scope": "assets"},
        )
        await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "domain": "Corp", "scope": "rulebase"},
        )
        await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "domain": "Corp", "scope": "topology"},
        )

        # 1. query_objects with aggregate="describe"
        desc_res = await server.call_tool(
            "query_objects",
            {"mgmt_name": "mds1", "include_global": True, "aggregate": "describe"},
        )
        assert isinstance(desc_res, CallToolResult)
        desc_data = _parse_tool_json(desc_res)
        assert "Corp" in desc_data["domains"]
        assert "Branch" in desc_data["domains"]
        assert desc_data["object_types"]["host"] == 6  # 3 in Corp + 3 in Branch
        assert desc_data["asset_types"]["simple-gateway"] == 1
        assert "original_domain" in desc_data["groupable_fields"]

        # 2. query_objects with group_by=["domain_name", "type"], aggregate="count"
        agg_res = await server.call_tool(
            "query_objects",
            {
                "mgmt_name": "mds1",
                "types": ["host", "network"],
                "group_by": ["domain_name", "type"],
                "aggregate": "count",
            },
        )
        assert isinstance(agg_res, CallToolResult)
        agg_data = _parse_tool_json(agg_res)
        assert agg_data["total"] == 8
        assert agg_data["group_by"] == ["domain_name", "type"]
        groups_map = {(g["domain_name"], g["type"]): g["count"] for g in agg_data["groups"]}
        assert groups_map[("Corp", "host")] == 3
        assert groups_map[("Corp", "network")] == 1
        assert groups_map[("Branch", "host")] == 3

        # 3. query_objects distinguishing domain-owned ("local") vs Global ("global") via original_domain
        local_only_res = await server.call_tool(
            "query_objects",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host"],
                "scope_origin": "local",
                "aggregate": "list",
            },
        )
        local_data = _parse_tool_json(local_only_res)
        assert local_data["total"] == 2
        assert {o["name"] for o in local_data["objects"]} == {"web-srv-1", "web-srv-2"}

        global_only_res = await server.call_tool(
            "query_objects",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host"],
                "scope_origin": "global",
                "aggregate": "list",
            },
        )
        global_data = _parse_tool_json(global_only_res)
        assert global_data["total"] == 1
        assert global_data["objects"][0]["name"] == "global-dns-1"
        assert global_data["objects"][0]["original_domain"] == "Global"

        # 4. cache_control(action="status") across all 6 scopes ("domains", "objects", "services", "assets", "rulebase", "topology")
        cs_res = await server.call_tool("cache_control", {"mgmt_name": "mds1", "action": "status"})
        assert isinstance(cs_res, CallToolResult)
        cs_data = _parse_tool_json(cs_res)
        assert cs_data["total_entries"] > 0
        for expected_scope in ("domains", "objects", "services", "assets", "rulebase", "topology"):
            assert expected_scope in cs_data["by_scope"]
            first_entry = cs_data["by_scope"][expected_scope][0]
            assert "item_type" in first_entry
            assert "last_published_at" in first_entry
            assert "last_session_uid" in first_entry
            assert "synced_at" in first_entry
            assert isinstance(first_entry["cache_age_seconds"], float)

        # 5. locate_gateways resolves affected gateways, domain, policy packages, and access layers
        loc_res = await server.call_tool(
            "locate_gateways",
            {
                "sources": ["10.10.1.5"],
                "destinations": ["172.16.20.10"],
                "mgmt_name": "mds1",
                "domain": "Corp",
                "cache_mode": "cache",
            },
        )
        assert isinstance(loc_res, CallToolResult)
        assert loc_res.is_error is False
        loc_data = _parse_tool_json(loc_res)
        assert loc_data["total"] == 1
        assert loc_data["source"] == "cache"
        assert loc_data["include_policy_inferred"] is True
        gw_cand = loc_data["gateways"][0]
        assert gw_cand["gateway_name"] == "corp-gw-01"
        assert gw_cand["domain_name"] == "Corp"
        assert gw_cand["installed_access_policy"] == "Standard"
        assert gw_cand["policy_packages"] == ["Standard"]
        assert gw_cand["access_layers"] == ["Network"]
        assert gw_cand["matched_flows"][0]["src_interface"] == "eth1"
        assert gw_cand["matched_flows"][0]["dst_interface"] == "eth2"
        assert gw_cand["matched_flows"][0]["match_type"] == "internal_to_internal"

        # 6. locate_gateways excludes gateway when both endpoints sit behind the same interface (eth1 -> eth1)
        loc_same = await server.call_tool(
            "locate_gateways",
            {
                "sources": ["10.10.1.5"],
                "destinations": ["10.10.1.99"],
                "mgmt_name": "mds1",
                "domain": "Corp",
                "include_policy_inferred": False,
                "cache_mode": "cache",
            },
        )
        assert isinstance(loc_same, CallToolResult)
        assert loc_same.is_error is False
        loc_same_data = _parse_tool_json(loc_same)
        assert loc_same_data["total"] == 0
        assert loc_same_data["include_policy_inferred"] is False
        assert loc_same_data["gateways"] == []


@pytest.mark.asyncio
async def test_show_rulebase_catalog_discovery_local_filter_and_live_parameters() -> None:
    """Scenario: `show_rulebase`:
    - returns the domain's cached `packages` and `layers` when `package` and `layer` are omitted or unmatched;
    - evaluates `filter` locally against the cached rulebase and cached objects/services in `markdown`, `model_friendly`, or `raw` format;
    - executes a live Management API query when live-only parameters (`show_hits`, `order`, etc.) or `cache_mode='live'` are passed.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # Warm hosts, services, and rulebase for Corp
        await client.get_hosts("mds1", "Corp")
        await client.get_services("mds1", "Corp")
        await client.refresh_rulebases(mgmt_name="mds1", domains=["Corp"])

        call_count_before = len(fake_api.calls)

        # 0. Catalog mode when package and layer are omitted
        cat_res = await server.call_tool(
            "show_rulebase",
            {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "cache"},
        )
        assert cat_res.is_error is False
        cat_data = _parse_tool_json(cat_res)
        assert cat_data["mode"] == "catalog"
        assert [p["name"] for p in cat_data["packages"]] == ["Standard"]
        assert [l_item["name"] for l_item in cat_data["layers"]] == ["Network"]

        # 0b. Catalog fallback when an unknown layer name is requested
        unmatched_res = await server.call_tool(
            "show_rulebase",
            {"mgmt_name": "mds1", "domain": "Corp", "layer": "NonExistentLayer", "cache_mode": "cache"},
        )
        assert unmatched_res.is_error is False
        unmatched_data = _parse_tool_json(unmatched_res)
        assert unmatched_data["mode"] == "catalog"
        assert "hint" in unmatched_data
        assert [l_item["name"] for l_item in unmatched_data["layers"]] == ["Network"]

        # 1. Local cache filter by IP ("10.10.1.10" resolves to host "web-srv-1" on rule #1!)
        rb_cached = await server.call_tool(
            "show_rulebase",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "rulebase_type": "access",
                "layer": "Network",
                "filter": "10.10.1.10",
                "format": "model_friendly",
                "cache_mode": "cache",
            },
        )
        assert isinstance(rb_cached, CallToolResult)
        assert rb_cached.is_error is False
        rb_data = _parse_tool_json(rb_cached)
        assert rb_data["source"] == "cache"
        assert isinstance(rb_data["cache_age_seconds"], float)
        assert rb_data["total"] == 1
        assert rb_data["rules"][0]["uid"] == "rule-web-1"
        assert "#1 'Allow Web Server'" in rb_data["rendered_text"]
        # Zero live API calls were made during cached catalog & filter evaluation!
        assert len(fake_api.calls) == call_count_before

        # 2. NAT rulebase local filter in markdown format
        nat_cached = await server.call_tool(
            "show_rulebase",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "rulebase_type": "nat",
                "package": "Standard",
                "filter": "web-srv-1",
                "format": "markdown",
                "cache_mode": "cache",
            },
        )
        assert isinstance(nat_cached, CallToolResult)
        nat_data = _parse_tool_json(nat_cached)
        assert nat_data["source"] == "cache"
        assert nat_data["total"] == 1
        assert "| 1 | Web Static NAT |" in nat_data["rendered_text"]
        assert len(fake_api.calls) == call_count_before

        # 3. Passing live-only parameter `show_hits=True` triggers live Management API query
        rb_live = await server.call_tool(
            "show_rulebase",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "rulebase_type": "access",
                "layer": "Network",
                "show_hits": True,
            },
        )
        assert isinstance(rb_live, CallToolResult)
        rb_live_data = _parse_tool_json(rb_live)
        assert rb_live_data["source"] == "live"
        assert rb_live_data["cache_age_seconds"] is None
        assert any(c[1] == "show-access-rulebase" and c[2] and c[2].get("show-hits") is True for c in fake_api.calls)


@pytest.mark.spec("SCN-MCP-010-1")
@pytest.mark.asyncio
async def test_unknown_domain_prevalidation_and_invalid_credentials_tool_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario: Unknown domain or rejected login (`InvalidCredentialsError`) logs `ToolFailure` at WARNING
    (without arguments or secrets) and returns an actionable error listing known domains on that management server
    rather than `'internal error: InvalidCredentialsError'`.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="super-secret-api-key-val")

    warning_logs: list[tuple[str, dict[str, Any]]] = []

    def capture_warning(msg: str, **kwargs: Any) -> None:
        warning_logs.append((msg, kwargs))

    monkeypatch.setattr("arodonata.mcp.errors.logger.warning", capture_warning)

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # 1. Calling list_objects with unknown domain "NonExistentDom":
        #    Performs a single domain-list refresh (`show-domains`), sees ["Corp", "Branch", "Global"],
        #    and fails BEFORE attempting any login or `show-hosts` query on "NonExistentDom"!
        res_unknown = await server.call_tool(
            "list_objects",
            {
                "mgmt_name": "mds1",
                "domain": "NonExistentDom",
                "types": ["host"],
                "filter": "sensitive-arg-should-not-be-logged",
            },
        )
        assert isinstance(res_unknown, CallToolResult)
        assert res_unknown.is_error is True
        err_text = _get_tool_text(res_unknown)
        assert "Unknown domain 'NonExistentDom'" in err_text
        assert "Corp" in err_text
        assert "Branch" in err_text
        assert ("mds1", "show-hosts", "NonExistentDom") not in fake_api.queries

        # Verify WARNING log was recorded without raw tool arguments or secrets
        assert len(warning_logs) == 1
        assert warning_logs[0][1]["tool"] == "list_objects"
        assert "sensitive-arg-should-not-be-logged" not in repr(warning_logs)
        assert "super-secret-api-key-val" not in repr(warning_logs)

        # 2. If login raises InvalidCredentialsError on a known domain ("Branch"), returns actionable
        #    message listing known domains rather than "internal error: InvalidCredentialsError"
        fake_api.raise_invalid_creds_for_domain = "Branch"
        res_cred = await server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "Branch", "types": ["host"]},
        )
        assert isinstance(res_cred, CallToolResult)
        assert res_cred.is_error is True
        cred_text = _get_tool_text(res_cred)
        assert "internal error: InvalidCredentialsError" not in cred_text
        assert "Authentication rejected" in cred_text
        assert "Corp" in cred_text
        assert "Branch" in cred_text


@pytest.mark.spec("SCN-MCP-010-2")
@pytest.mark.asyncio
async def test_write_api_protection_sid_masking_and_unexpected_exception_handling() -> None:
    """Scenario: `api_call` rejects non-read-only commands when `ARODONATA_MCP_ALLOW_WRITE_API=false`,
    masks any echoed SID in error messages, and returns `'internal error: <ExceptionClass>'` on unexpected exceptions.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(
            client,
            auth_mode="host",
            allow_write_api=False,
            cpcrud=True,
        )

        # 1. Non-show-* command in api_call is rejected before execution
        calls_before = len(fake_api.calls)
        res_write = await server.call_tool(
            "api_call",
            {
                "command": "add-host",
                "payload": {"name": "rogue-host", "ipv4-address": "10.9.9.9"},
                "mgmt_name": "mds1",
                "domain": "Corp",
            },
        )
        assert isinstance(res_write, CallToolResult)
        assert res_write.is_error is True
        write_err = _get_tool_text(res_write)
        assert "ARODONATA_MCP_ALLOW_WRITE_API=false" in write_err
        assert len(fake_api.calls) == calls_before

        # 2. Echoed SID in Management API error message is masked
        await client.get_domains("mds1")
        leaked_sid = "leaked-session-token-987654321"
        fake_api.fail_command_with_sid = ("show-generic-objects", leaked_sid)
        res_sid_err = await server.call_tool(
            "api_call",
            {
                "command": "show-generic-objects",
                "mgmt_name": "mds1",
                "domain": "Corp",
            },
        )
        assert isinstance(res_sid_err, CallToolResult)
        assert res_sid_err.is_error is True
        sid_err_text = _get_tool_text(res_sid_err)
        assert leaked_sid not in sid_err_text
        assert REDACTED_PLACEHOLDER in sid_err_text
        fake_api.fail_command_with_sid = None

        # 3. Unexpected internal exception returns "internal error: <ExceptionClass>" without stack trace
        fake_api.raise_unexpected_for_command = "show-time"
        res_crash = await server.call_tool(
            "api_call",
            {"command": "show-time", "mgmt_name": "mds1", "domain": "Corp"},
        )
        assert isinstance(res_crash, CallToolResult)
        assert res_crash.is_error is True
        crash_text = _get_tool_text(res_crash)
        assert crash_text == "internal error: KeyError"
        assert "simulated-unexpected-key-failure" not in crash_text
        fake_api.raise_unexpected_for_command = None

        # 4. Change report, api_call(command="where-used"), and cpcrud tools work end-to-end
        rep_res = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "session_uids": ["sess-100"],
                "format": "markdown",
                "include_system_objects": True,
            },
        )
        assert isinstance(rep_res, CallToolResult)
        assert rep_res.is_error is False
        rep_data = _parse_tool_json(rep_res)
        assert rep_data["session_count"] == 1
        assert "Ticket-100" in rep_data["rendered"]

        wu_res = await server.call_tool(
            "api_call",
            {"command": "where-used", "payload": {"name": "web-srv-1"}, "mgmt_name": "mds1", "domain": "Corp"},
        )
        assert isinstance(wu_res, CallToolResult)
        assert wu_res.is_error is False
        wu_data = _parse_tool_json(wu_res)
        assert wu_data["source"] == "live"

        # CPCRUD validate, plan, apply, inverse
        tpl = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "mcp-host-1", "ipv4-address": "10.50.0.10"}],
        }
        val_res = await server.call_tool("cpcrud_validate", {"template": tpl})
        assert _parse_tool_json(val_res)["valid"] is True

        plan_res = await server.call_tool("cpcrud_plan", {"template": tpl})
        plan_dict = _parse_tool_json(plan_res)
        assert plan_dict["actions"][0]["outcome"] == "create"
        assert "plan_id" in plan_dict
        assert "plan_signature" in plan_dict

        apply_res = await server.call_tool("cpcrud_apply", {"plan": plan_dict})
        apply_dict = _parse_tool_json(apply_res)
        assert apply_dict["published_domains"] == ["mds1:Corp"]

        inv_res = await server.call_tool("cpcrud_inverse", {"plan": plan_dict, "report": apply_dict})
        inv_dict = _parse_tool_json(inv_res)
        assert inv_dict["operations"][0]["operation"] == "delete"


@pytest.mark.spec("SCN-MCP-009-1", "SCN-MCP-009-2", "SCN-MCP-009-3", "SCN-MCP-010-2")
@pytest.mark.asyncio
async def test_mcp_cpcrud_tamper_resistance_staged_sessions_and_api_call_hardening() -> None:
    """Adversarial tests for C1, C2, W12, W25, W27, W28:
    - `cpcrud_apply` rejects unsigned or tampered plans (e.g. `run-script` command injection).
    - `cpcrud_apply` rejects `retry_remaining > 3`.
    - `cpcrud_inverse` requires an `ApplyReport` or applied `plan_id`.
    - `cpcrud_staged_session(action='publish'|'discard')` adopts and publishes/discards staged sessions.
    - `show_object` rejects non-canonical or traversal `obj_type` values.
    - `api_call` with `ALLOW_WRITE_API=false` permits `where-used` and `keepalive` and rejects `verify-policy`/`publish`/`logout`/traversal.
    - `api_call` with `ALLOW_WRITE_API=true` isolates mutating commands in dedicated sessions and caps `timeout <= 300.0`.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(
            client,
            auth_mode="host",
            allow_write_api=False,
            cpcrud=True,
        )
        await client.get_domains("mds1")

        # 1. C1: show_object rejects traversal or non-canonical obj_type
        for bad_type in ("../add-host", "host/../../run-script", "run-script", "not-a-type"):
            bad_obj_res = await server.call_tool(
                "show_object",
                {"uid_or_name": "web-srv-1", "mgmt_name": "mds1", "domain": "Corp", "obj_type": bad_type},
            )
            assert bad_obj_res.is_error is True

        # 2. C1 / W28: api_call with allow_write_api=False permits where-used, rejects publish/logout/traversal
        wu_call = await server.call_tool(
            "api_call",
            {"command": "where-used", "payload": {"name": "web-srv-1"}, "mgmt_name": "mds1", "domain": "Corp"},
        )
        assert wu_call.is_error is False

        for forbidden_cmd in ("publish", "discard", "logout", "run-script", "show-host/../run-script"):
            forb_res = await server.call_tool(
                "api_call",
                {"command": forbidden_cmd, "mgmt_name": "mds1", "domain": "Corp"},
            )
            assert forb_res.is_error is True

        # 3. C2: cpcrud_apply rejects unsigned or tampered plans
        tpl = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "mcp-host-2", "ipv4-address": "10.50.0.20"}],
        }
        plan_res = await server.call_tool("cpcrud_plan", {"template": tpl})
        signed_plan = _parse_tool_json(plan_res)

        # Tamper with command in action
        tampered_plan = json.loads(json.dumps(signed_plan))
        tampered_plan["actions"][0]["command"] = "run-script"
        calls_before_tamper = len(fake_api.calls)
        tamper_res = await server.call_tool("cpcrud_apply", {"plan": tampered_plan})
        assert tamper_res.is_error is True
        assert "Untrusted or tampered CPCRUD plan" in _get_tool_text(tamper_res)
        assert len(fake_api.calls) == calls_before_tamper

        # Unsigned forged plan
        unsigned_plan = {k: v for k, v in signed_plan.items() if k not in ("plan_id", "plan_signature")}
        unsigned_res = await server.call_tool("cpcrud_apply", {"plan": unsigned_plan})
        assert unsigned_res.is_error is True

        # retry_remaining > 3 is rejected
        retry_res = await server.call_tool("cpcrud_apply", {"plan": signed_plan, "retry_remaining": 10})
        assert retry_res.is_error is True
        assert "retry_remaining" in _get_tool_text(retry_res)

        # 4. W27 & C1 & W2: Staged session apply + cpcrud_staged_session(action="publish" | "discard")
        # Verify cpcrud_staged_session schema omits server_ip (W2)
        cpcrud_tools = await server.list_tools()
        staged_tool = next(t for t in cpcrud_tools if t.name == "cpcrud_staged_session")
        assert "server_ip" not in staged_tool.input_schema.get("properties", {})

        # Verify unregistered/foreign session_uid is rejected with ToolFailure BEFORE any Check Point call (C1)
        calls_before_foreign = len(fake_api.calls)
        foreign_staged_res = await server.call_tool(
            "cpcrud_staged_session",
            {"mgmt_name": "mds1", "domain": "Corp", "session_uid": "foreign-smartconsole-uid-999", "action": "discard"},
        )
        assert foreign_staged_res.is_error is True
        assert "Unknown or foreign staged session_uid" in _get_tool_text(foreign_staged_res)
        assert len(fake_api.calls) == calls_before_foreign

        staged_apply_res = await server.call_tool(
            "cpcrud_apply",
            {"plan_id": signed_plan["plan_id"], "no_publish": True, "keep_session": True},
        )
        assert staged_apply_res.is_error is False
        staged_report = _parse_tool_json(staged_apply_res)
        assert any(s["mgmt_name"] == "mds1" and s["domain_name"] == "Corp" for s in staged_report["staged_sessions"])
        staged_uid_1 = staged_report["staged_sessions"][0]["session_uid"]
        assert staged_uid_1 == "sess-staged-mcp-1"

        pub_staged_res = await server.call_tool(
            "cpcrud_staged_session",
            {"mgmt_name": "mds1", "domain": "Corp", "session_uid": staged_uid_1, "action": "publish"},
        )
        assert pub_staged_res.is_error is False
        assert _parse_tool_json(pub_staged_res)["published"] is True

        # Stage a second session and discard it
        staged_apply_2 = await server.call_tool(
            "cpcrud_apply",
            {"plan_id": signed_plan["plan_id"], "no_publish": True, "keep_session": True},
        )
        assert staged_apply_2.is_error is False
        staged_uid_2 = _parse_tool_json(staged_apply_2)["staged_sessions"][0]["session_uid"]

        disc_staged_res = await server.call_tool(
            "cpcrud_staged_session",
            {"mgmt_name": "mds1", "domain": "Corp", "session_uid": staged_uid_2, "action": "discard"},
        )
        assert disc_staged_res.is_error is False
        assert _parse_tool_json(disc_staged_res)["discarded"] is True

        # 5. W25: api_call with allow_write_api=True uses dedicated session and caps timeout <= 300s
        write_server = create_mcp_server(
            client,
            auth_mode="host",
            allow_write_api=True,
        )
        dedicated_before = len(fake_api.dedicated_sessions_created)
        write_call = await write_server.call_tool(
            "api_call",
            {
                "command": "add-host",
                "payload": {"name": "isolated-host", "ipv4-address": "10.88.0.1"},
                "mgmt_name": "mds1",
                "domain": "Corp",
                "timeout": 9999.0,
            },
        )
        assert write_call.is_error is False
        assert len(fake_api.dedicated_sessions_created) == dedicated_before + 1
        add_host_detail = next(d for d in reversed(fake_api.call_details) if d["command"] == "add-host")
        assert add_host_detail["sid"] == "dedicated-sid-999"
        assert add_host_detail["timeout"] == 300.0
        assert ("mds1", "dedicated-sid-999") in fake_api.logged_out_sids


@pytest.mark.spec("SCN-MCP-002-2", "SCN-MCP-003-1")
@pytest.mark.asyncio
async def test_mcp_cross_domain_show_object_and_get_group_members_ambiguity_and_zero_login() -> None:
    """Scenario (`W3`, `I3`):
    - `show_object` and `get_group_members` with `domain` omitted use `cache_mode='cache'` and `include_global=True` (zero live API calls).
    - When matching entities exist across multiple cached domains, both tools return `match_type='ambiguous'` with candidate objects.
    """
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # Seed domains and objects into cache directly
        await client.get_domains("mds1")
        await client.cache.replace_domain_objects(
            "mds1",
            "Global",
            [
                CPObject(uid="h-glob-dns", name="GlobalDNS", type="host", mgmt_name="mds1", domain_name="Global"),
                CPObject(
                    uid="g-glob-admins",
                    name="GlobalAdmins",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Global",
                    members=["h-glob-dns"],
                ),
            ],
            types=["host", "group"],
        )
        await client.cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject(uid="h-dup-corp", name="SharedHost", type="host", mgmt_name="mds1", domain_name="Corp"),
                CPObject(
                    uid="g-dup-corp",
                    name="SharedGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["h-dup-corp"],
                ),
            ],
            types=["host", "group"],
        )
        await client.cache.replace_domain_objects(
            "mds1",
            "Branch",
            [
                CPObject(uid="h-dup-branch", name="SharedHost", type="host", mgmt_name="mds1", domain_name="Branch"),
                CPObject(
                    uid="g-dup-branch",
                    name="SharedGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Branch",
                    members=["h-dup-branch"],
                ),
            ],
            types=["host", "group"],
        )

        calls_before = len(fake_api.calls)
        queries_before = len(fake_api.queries)

        # 1. Global entity and group are visible when domain is omitted, with zero API calls
        glob_obj_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "GlobalDNS", "mgmt_name": "mds1"},
        )
        assert glob_obj_res.is_error is False
        glob_obj_data = _parse_tool_json(glob_obj_res)
        assert glob_obj_data["match_type"] == "exact"
        assert glob_obj_data["domain"] == "Global"
        assert glob_obj_data["object"]["uid"] == "h-glob-dns"

        glob_grp_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "GlobalAdmins", "mgmt_name": "mds1"},
        )
        assert glob_grp_res.is_error is False
        glob_grp_data = _parse_tool_json(glob_grp_res)
        assert glob_grp_data["total"] == 1
        assert glob_grp_data["objects"][0]["name"] == "GlobalDNS"

        # 2. Cross-domain collision returns match_type="ambiguous" in both show_object and get_group_members
        amb_obj_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "SharedHost", "mgmt_name": "mds1"},
        )
        assert amb_obj_res.is_error is False
        amb_obj_data = _parse_tool_json(amb_obj_res)
        assert amb_obj_data["match_type"] == "ambiguous"
        assert amb_obj_data["total"] == 2
        assert {o["domain_name"] for o in amb_obj_data["objects"]} == {"Corp", "Branch"}
        assert "Ambiguous lookup" in amb_obj_data["hint"]

        amb_grp_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "SharedGroup", "mgmt_name": "mds1"},
        )
        assert amb_grp_res.is_error is False
        amb_grp_data = _parse_tool_json(amb_grp_res)
        assert amb_grp_data["match_type"] == "ambiguous"
        assert amb_grp_data["total"] == 2
        assert {o["domain_name"] for o in amb_grp_data["objects"]} == {"Corp", "Branch"}
        assert "Ambiguous lookup" in amb_grp_data["hint"]

        # Verify zero new live API calls or queries were triggered
        assert len(fake_api.calls) == calls_before
        assert len(fake_api.queries) == queries_before

        # 3. R3: Replicated Global object across Global, Corp, and Branch with identical UID and original_domain="Global"
        # is deduplicated by UID and does not trigger false AmbiguousObjectError
        await client.cache.upsert_objects(
            [
                CPObject(
                    uid="h-glob-dns",
                    name="GlobalDNS",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    original_domain="Global",
                ),
                CPObject(
                    uid="h-glob-dns",
                    name="GlobalDNS",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Branch",
                    original_domain="Global",
                ),
            ]
        )
        dedup_obj = await client.find_object("mds1", None, "GlobalDNS")
        assert dedup_obj is not None
        assert dedup_obj.uid == "h-glob-dns"
        assert dedup_obj.domain_name == "Global"

        dedup_show_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "GlobalDNS", "mgmt_name": "mds1"},
        )
        assert dedup_show_res.is_error is False
        dedup_show_data = _parse_tool_json(dedup_show_res)
        assert dedup_show_data["match_type"] == "exact"
        assert dedup_show_data["domain"] == "Global"

        # 4. R7: get_group_members returns the group's own domain ("Corp") even when members[0] is in "Global" or group is empty
        await client.cache.upsert_objects(
            [
                CPObject(
                    uid="h-glob-only",
                    name="GlobalOnlyHost",
                    type="host",
                    mgmt_name="mds1",
                    domain_name="Global",
                ),
                CPObject(
                    uid="g-corp-with-global-member",
                    name="CorpGroupWithGlobal",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=["h-glob-only"],
                ),
                CPObject(
                    uid="g-corp-empty",
                    name="CorpEmptyGroup",
                    type="group",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    members=[],
                ),
            ]
        )
        corp_glob_grp_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "CorpGroupWithGlobal", "mgmt_name": "mds1"},
        )
        assert corp_glob_grp_res.is_error is False
        corp_glob_grp_data = _parse_tool_json(corp_glob_grp_res)
        assert corp_glob_grp_data["domain"] == "Corp"
        assert corp_glob_grp_data["objects"][0]["domain_name"] == "Global"

        corp_empty_grp_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "CorpEmptyGroup", "mgmt_name": "mds1"},
        )
        assert corp_empty_grp_res.is_error is False
        corp_empty_grp_data = _parse_tool_json(corp_empty_grp_res)
        assert corp_empty_grp_data["domain"] == "Corp"
        assert corp_empty_grp_data["total"] == 0


@pytest.mark.asyncio
async def test_single_domain_smc_implicit_domain_refresh_and_async_api_reference() -> None:
    """Verify R2 and R9:
    - R2: On a single-domain server (SMC), `find_object`, `show_object`, and `get_group_members`
      with `domain=None` and `cache_mode="smart"` warm the cold cache via `refresh_objects`
      instead of silently degrading to `cache_mode="cache"`.
    - R9: `_resolve_api_version` does not force synchronous decompression when `client._api_reference` is `None`,
      and `await client.ensure_api_reference()` loads the engine asynchronously.
    """
    from arodonata.core.models.domains import DomainInfo

    fake_api = MCPFakeApi()
    orig_api_call = fake_api.api_call

    async def _smc_api_call(mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        res = await orig_api_call(mgmt_name, command, payload, **kwargs)
        if command == "show-domains" and isinstance(res.data, dict) and isinstance(res.data.get("objects"), list):
            return res.model_copy(
                update={"data": {"objects": [d for d in res.data["objects"] if d.get("name") == "Corp"]}}
            )
        return res

    fake_api.api_call = _smc_api_call  # type: ignore[method-assign]
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        # R9: _resolve_api_version does not instantiate client._api_reference
        assert client._api_reference is None
        ver = client._resolve_api_version(None, mgmt_name="mds1")
        assert ver == "v2.2"
        assert client._api_reference is None
        eng = await client.ensure_api_reference()
        assert eng is not None
        assert client._api_reference is eng

        # Seed a single non-global domain ("Corp") so mds1 acts as a single-domain server
        single_dom = [DomainInfo(mgmt_name="mds1", uid="dom-corp", name="Corp", active_ip="10.1.0.1")]
        await client.cache.upsert_domains(single_dom)

        # R2: Cold object cache on single-domain server with domain=None warms the single domain ("Corp")
        assert await client.cache.get_objects(mgmt_name="mds1") == []
        found = await client.find_object("mds1", None, "web-srv-1", cache_mode="smart")
        assert found is not None
        assert found.name == "web-srv-1"
        assert found.domain_name == "Corp"

        # Reset object cache, advance published_uid, and verify MCP show_object with domain=None (cache_mode="smart") warms "Corp"
        await client.cache.replace_domain_objects("mds1", "Corp", [], types=["host", "network", "group"])
        fake_api.published_uid = "pub-uid-smc-2"
        client.invalidate_domain("mds1", "Corp")
        assert await client.cache.get_objects(mgmt_name="mds1") == []
        server = create_mcp_server(client, auth_mode="host")
        show_res = await server.call_tool(
            "show_object",
            {"uid_or_name": "web-srv-1", "mgmt_name": "mds1"},
        )
        assert show_res.is_error is False
        show_data = _parse_tool_json(show_res)
        assert show_data["match_type"] == "exact"
        assert show_data["domain"] == "Corp"

        # Reset object cache, advance published_uid, and verify MCP get_group_members with domain=None (cache_mode="smart") warms "Corp"
        await client.cache.replace_domain_objects("mds1", "Corp", [], types=["host", "network", "group"])
        fake_api.published_uid = "pub-uid-smc-3"
        client.invalidate_domain("mds1", "Corp")
        assert await client.cache.get_objects(mgmt_name="mds1") == []
        grp_res = await server.call_tool(
            "get_group_members",
            {"group_name_or_uid": "grp-web-servers", "mgmt_name": "mds1"},
        )
        assert grp_res.is_error is False
        grp_data = _parse_tool_json(grp_res)
        assert grp_data["domain"] == "Corp"
        assert grp_data["total"] == 1


@pytest.mark.spec("SCN-CACHE-013-2", "SCN-CACHE-013-3")
@pytest.mark.asyncio
async def test_cold_cache_search_and_query_objects_gateway_types_multiserver_and_exact_cidr() -> None:
    """Verify cold-cache search/query behavior after domain-only discovery (e.g. Build Inventory):
    - `search_objects` with `types=['host', 'network', 'gateway']` strips `'gateway'` from `show-objects`,
      refreshes `arodonata_assets` for gateway matches, searches across all `mgmt_names` when `mgmt_name` is omitted,
      and auto-upgrades `cache_mode='cache'` -> `'smart'` when `arodonata_objects` has never been synced.
    - `query_objects` defaults to `cache_mode='smart'` and populates a cold object cache.
    - `exact_match=True` on IPv4 and CIDR excludes wider containing supernets (e.g. `10.0.0.0/8`).
    """
    fake_api = MCPFakeApi()
    orig_api_call = fake_api.api_call
    orig_api_query = fake_api.api_query

    async def _distinct_sms2_api_call(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        if mgmt_name == "sms2" and command == "show-domains":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {
                            "uid": "dom-sms2-corp",
                            "name": "Corp",
                            "type": "domain",
                            "servers": [
                                {
                                    "name": "sms2-cma-1",
                                    "ipv4-address": "10.20.0.1",
                                    "active": True,
                                    "multi-domain-server": {"ipv4-address": "10.0.0.2"},
                                }
                            ],
                        }
                    ]
                },
            )
        return await orig_api_call(mgmt_name, command, payload, **kwargs)

    fake_api.api_call = _distinct_sms2_api_call  # type: ignore[method-assign]

    async def _strict_api_query(
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiQueryResult:
        if command == "show-objects" and (payload or {}).get("type") == "gateway":
            return ApiQueryResult(success=False, error_message="Requested API type: not found")
        if mgmt_name == "sms2" and command == "show-hosts":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "h-sms2-1",
                        "name": "sms2-web-01",
                        "type": "host",
                        "ipv4-address": "10.10.1.99",
                        "domain": {"name": domain or "Corp"},
                    }
                ],
                total=1,
            )
        return await orig_api_query(
            mgmt_name,
            command,
            domain=domain,
            details_level=details_level,
            payload=payload,
            **kwargs,
        )

    fake_api.api_query = _strict_api_query  # type: ignore[method-assign]
    settings = ArodonataSettings(
        mgmt_names=["mds1", "sms2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret-1", "secret-2"],
    )

    async with ArodonataClient(settings, api=fake_api) as client:
        # Simulate post-Build-Inventory state: domains cached, objects cache completely uninitialized
        await client.get_domains("mds1", include_global=True)
        await client.get_domains("sms2", include_global=True)
        assert await client.cache.get_objects() == []

        server = create_mcp_server(client, auth_mode="host")

        # 1. Even if caller passes cache_mode="cache" on an uninitialized cache with types=["host", "network", "gateway"]
        # and mgmt_name omitted, search_objects warms both servers without failing on show-objects(type="gateway")
        res = await server.call_tool(
            "search_objects",
            {
                "query": "10.10.1.0/24",
                "types": ["host", "network", "gateway"],
                "include_global": True,
                "cache_mode": "cache",
            },
        )
        assert res.is_error is False
        data = _parse_tool_json(res)
        assert data["mgmt_name"] is None
        assert isinstance(data["cache_age_seconds"], float)
        matched_names = {(o["mgmt_name"], o["name"]) for o in data["objects"]}
        assert ("mds1", "web-srv-1") in matched_names
        assert ("mds1", "net-web") in matched_names
        assert ("mds1", "corp-gw-01") in matched_names
        assert ("sms2", "sms2-web-01") in matched_names

        # 2. Seed a wider supernet 10.0.0.0/8 and verify exact_match=True excludes it on CIDR and IPv4
        await client.cache.upsert_objects(
            [
                CPObject(
                    uid="n-super-10",
                    name="n10",
                    type="network",
                    mgmt_name="mds1",
                    domain_name="Global",
                    original_domain="Global",
                    subnet4="10.0.0.0",
                    mask_length4=8,
                )
            ]
        )
        broad_cidr = _parse_tool_json(
            await server.call_tool(
                "search_objects",
                {"query": "10.10.1.0/24", "mgmt_name": "mds1", "include_global": True, "exact_match": False},
            )
        )
        assert any(o["name"] == "n10" for o in broad_cidr["objects"])

        narrow_cidr = _parse_tool_json(
            await server.call_tool(
                "search_objects",
                {"query": "10.10.1.0/24", "mgmt_name": "mds1", "include_global": True, "exact_match": True},
            )
        )
        assert all(o["name"] != "n10" for o in narrow_cidr["objects"])
        assert any(o["name"] == "net-web" for o in narrow_cidr["objects"])
        assert any(o["name"] == "web-srv-1" for o in narrow_cidr["objects"])

        narrow_ip = _parse_tool_json(
            await server.call_tool(
                "search_objects",
                {"query": "10.10.1.10", "mgmt_name": "mds1", "include_global": True, "exact_match": True},
            )
        )
        assert all(o["name"] != "n10" for o in narrow_ip["objects"])
        assert all(o["name"] != "net-web" for o in narrow_ip["objects"])
        assert any(o["name"] == "web-srv-1" for o in narrow_ip["objects"])

    # 3. Fresh client: query_objects defaults to cache_mode="smart" and populates cold object cache
    async with ArodonataClient(settings, api=fake_api) as cold_client:
        await cold_client.get_domains("mds1", include_global=True)
        cold_server = create_mcp_server(cold_client, auth_mode="host")
        q_res = await cold_server.call_tool(
            "query_objects",
            {"mgmt_name": "mds1", "types": ["network"], "ip_subnet": "10.10.1.0/24"},
        )
        assert q_res.is_error is False
        q_data = _parse_tool_json(q_res)
        assert q_data["total"] >= 1
        assert any(o["name"] == "net-web" for o in q_data["objects"])

    # 4. Partial topology-hydrated objects (`scope="topology"` synced, `scope="objects"` empty) must still auto-upgrade `list_objects(cache_mode="cache")` to `"smart"`
    from arodonata.core.models.domains import DomainSyncState

    async with ArodonataClient(settings, api=fake_api) as partial_client:
        await partial_client.get_domains("mds1", include_global=True)
        await partial_client.cache.upsert_objects(
            [
                CPObject(
                    uid="partial-topo-net",
                    name="N_Partial_Specific",
                    type="network",
                    mgmt_name="mds1",
                    domain_name="Corp",
                    subnet4="10.250.0.0",
                    mask_length4=24,
                )
            ],
            sync_states=None,
        )
        await partial_client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="topology",
                item_type="*",
                status="ok",
                object_count=1,
            )
        )
        assert await partial_client.cache.list_sync_states(mgmt_name="mds1", domain_name="Corp", scope="objects") == []
        partial_server = create_mcp_server(partial_client, auth_mode="host")
        list_res = await partial_server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "cache"},
        )
        assert list_res.is_error is False
        list_data = _parse_tool_json(list_res)
        returned_names = {o["name"] for o in list_data["objects"]}
        assert "web-srv-1" in returned_names


@pytest.mark.spec("SCN-MCP-004-1")
@pytest.mark.asyncio
async def test_list_assets_and_query_objects_cpmi_aliases() -> None:
    """`list_assets` and `query_objects` match Check Point `Cpmi*` asset classes via short aliases case-insensitively."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import DomainSyncState

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.get_domains("mds1", include_global=True)
        await client.cache.replace_domain_assets(
            "mds1",
            "Corp",
            [
                Asset(uid="gw-1", name="gw-plain", type="CpmiGatewayPlain", mgmt_name="mds1", domain_name="Corp"),
                Asset(uid="cl-1", name="cl-cpmi", type="CpmiGatewayCluster", mgmt_name="mds1", domain_name="Corp"),
                Asset(uid="vs-1", name="vs-cpmi", type="CpmiVsNetobj", mgmt_name="mds1", domain_name="Corp"),
                Asset(uid="srv-1", name="cma-cpmi", type="CpmiHostCkp", mgmt_name="mds1", domain_name="Corp"),
            ],
            sync_states=[
                DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="assets", item_type="*", status="ok")
            ],
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="host", status="ok")
        )

        server = create_mcp_server(client, auth_mode="host")

        # "gateway" + "server" matches CpmiGatewayPlain and CpmiHostCkp, NOT CpmiGatewayCluster
        gw_srv = _parse_tool_json(
            await server.call_tool(
                "list_assets",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["gateway", "server"], "cache_mode": "cache"},
            )
        )
        assert {a["name"] for a in gw_srv["objects"]} == {"gw-plain", "cma-cpmi"}

        # "cluster" + "vs" matches CpmiGatewayCluster and CpmiVsNetobj
        cl_vs = _parse_tool_json(
            await server.call_tool(
                "list_assets",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["cluster", "vs"], "cache_mode": "cache"},
            )
        )
        assert {a["name"] for a in cl_vs["objects"]} == {"cl-cpmi", "vs-cpmi"}

        # query_objects with alias group_by=["domain", "type"] across Cpmi* assets
        q_grouped = _parse_tool_json(
            await server.call_tool(
                "query_objects",
                {
                    "mgmt_name": "mds1",
                    "types": ["gateway", "cluster", "vs", "server"],
                    "group_by": ["domain", "type"],
                    "aggregate": "count",
                    "cache_mode": "cache",
                },
            )
        )
        assert q_grouped["total"] == 4
        assert {g["type"] for g in q_grouped["groups"]} == {
            "CpmiGatewayPlain",
            "CpmiGatewayCluster",
            "CpmiVsNetobj",
            "CpmiHostCkp",
        }
        assert all(g["domain"] == "Corp" and g["domain_name"] == "Corp" for g in q_grouped["groups"])


@pytest.mark.spec("SCN-MCP-002-1")
def test_mcp_tools_package_backward_compatible_reexports() -> None:
    """Verify `arodonata.mcp.tools` package preserves all legacy constants, helpers, and tool registrars."""
    from arodonata.mcp import tools as mcp_tools
    from arodonata.rulebase import RULEBASE_TYPE_TO_COMMAND

    expected_attrs = (
        "CANONICAL_LAYER_AND_PACKAGE_TYPES",
        "CANONICAL_SHOW_OBJECT_TYPES",
        "MAX_MCP_API_TIMEOUT_SECONDS",
        "MAX_STORED_PLANS",
        "MCPCacheModeInput",
        "RULEBASE_TYPE_TO_LIVE_COMMAND",
        "_build_page_envelope",
        "_canonical_plan_payload",
        "_compute_cache_age",
        "_entity_scope_and_type",
        "_filter_assets",
        "_filter_cp_objects",
        "_filter_cp_services",
        "_get_v2_cache",
        "_normalize_cache_mode",
        "_raise_if_sync_failed",
        "_serialize_any_entity",
        "_serialize_asset",
        "_serialize_domain",
        "_serialize_layer",
        "_serialize_object",
        "_serialize_package",
        "_serialize_service",
        "_sign_plan",
        "_upgrade_uninitialized_cache_mode",
        "register_mcp_tools",
    )
    for attr in expected_attrs:
        assert hasattr(mcp_tools, attr), f"Missing backward-compatible export {attr!r} on arodonata.mcp.tools"

    assert mcp_tools.RULEBASE_TYPE_TO_LIVE_COMMAND is RULEBASE_TYPE_TO_COMMAND
    for public_sym in mcp_tools.__all__:
        assert hasattr(mcp_tools, public_sym)


@pytest.mark.spec("SCN-MCP-010-2")
@pytest.mark.asyncio
async def test_real_amgmt_dedicated_sid_and_api_call_sid_redaction() -> None:
    """SCN-MCP-010-2: Real `AMgmtClient.login_coordinator.active_dedicated_sids` and closed write SIDs are redacted."""
    # 1. Real AMgmtClient tracks dedicated SIDs on amgmt.login_coordinator
    real_settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret-k1")
    async with ArodonataClient(real_settings) as real_client:
        assert real_client.amgmt is not None
        real_client.amgmt.login_coordinator._active_dedicated_sids[("mds1", "real-ded-sid-777")] = "10.0.0.1"
        real_client.amgmt.login_coordinator._active_dedicated_sids[("other", "other-ded-sid-888")] = "10.0.0.2"

        assert real_client.get_active_dedicated_sids("mds1") == ["real-ded-sid-777"]
        assert set(real_client.get_active_dedicated_sids()) == {"real-ded-sid-777", "other-ded-sid-888"}
        collected = await collect_known_sids(real_client, "mds1")
        assert "real-ded-sid-777" in collected
        assert "other-ded-sid-888" not in collected
        # Clear test entries before close() so logout_all does not attempt live HTTP logouts
        real_client.amgmt.login_coordinator._active_dedicated_sids.clear()

    # 2. Failing mutating api_call redacts its just-logged-out dedicated SID from ToolFailure output
    fake_api = MCPFakeApi()
    async with ArodonataClient(real_settings, api=fake_api) as client:
        await client.get_domains("mds1")
        srv = create_mcp_server(client, auth_mode="host", allow_write_api=True)
        fake_api.fail_command_with_sid = ("add-host", "dedicated-sid-999")
        fail_res = await srv.call_tool(
            "api_call",
            {
                "command": "add-host",
                "payload": {"name": "fail-host", "ipv4-address": "10.1.2.3"},
                "mgmt_name": "mds1",
                "domain": "Corp",
            },
        )
        assert fail_res.is_error is True
        err_text = _get_tool_text(fail_res)
        assert "dedicated-sid-999" not in err_text
        assert REDACTED_PLACEHOLDER in err_text
        assert ("mds1", "dedicated-sid-999") in fake_api.logged_out_sids


@pytest.mark.spec("SCN-MCP-009-4")
@pytest.mark.asyncio
async def test_mcp_cpcrud_per_caller_isolation_and_eviction_discard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-009-4: CPCRUD plans/reports/staged sessions isolate per caller and eviction discards cleanly."""
    fake_api = MCPFakeApi()
    fake_api.unique_dedicated_sids = True
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    warn_logs: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(cpcrud_mod.logger, "warning", lambda msg, **kw: warn_logs.append((str(msg), dict(kw))))

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.get_domains("mds1")
        server = create_mcp_server(client, auth_mode="host", cpcrud=True)
        tpl_a = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "iso-host-a", "ipv4-address": "10.60.0.1"}],
        }
        tpl_b = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "iso-host-b", "ipv4-address": "10.60.0.2"}],
        }

        with user_context(user_id="TEAM_A", client_id="TEAM_A"):
            plan_a_dict = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_a}))
            fake_api.staged_uid_sequence.append("sess-evict-1")
            apply_a = _parse_tool_json(
                await server.call_tool(
                    "cpcrud_apply",
                    {"plan_id": plan_a_dict["plan_id"], "no_publish": True, "keep_session": True},
                )
            )
            staged_uid_a = apply_a["staged_sessions"][0]["session_uid"]
            assert staged_uid_a == "sess-evict-1"

        # TEAM_B cannot use TEAM_A's plan_id, signed plan dict, last_report, or staged session_uid
        with user_context(user_id="TEAM_B", client_id="TEAM_B"):
            calls_before = len(fake_api.calls)
            for tool_name, tool_args in (
                ("cpcrud_apply", {"plan_id": plan_a_dict["plan_id"]}),
                ("cpcrud_apply", {"plan": plan_a_dict}),
                ("cpcrud_inverse", {"plan_id": plan_a_dict["plan_id"]}),
                ("cpcrud_inverse", {"plan": plan_a_dict}),
                (
                    "cpcrud_staged_session",
                    {"mgmt_name": "mds1", "domain": "Corp", "session_uid": staged_uid_a, "action": "publish"},
                ),
            ):
                rej = await server.call_tool(tool_name, tool_args)
                assert rej.is_error is True
            assert len(fake_api.calls) == calls_before

            # TEAM_B generating its own plan still cannot inherit TEAM_A's last ApplyReport
            plan_b_dict = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_b}))
            inv_no_report = await server.call_tool("cpcrud_inverse", {"plan_id": plan_b_dict["plan_id"]})
            assert inv_no_report.is_error is True
            assert "requires an ApplyReport" in _get_tool_text(inv_no_report)

        # Eviction: cap MAX_STORED_PLANS=2 and stage 2 more sessions -> oldest (sess-evict-1) discarded & logged out
        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 2)
        with user_context(user_id="TEAM_A", client_id="TEAM_A"):
            fake_api.staged_uid_sequence.extend(["sess-evict-2", "sess-evict-3"])
            await server.call_tool(
                "cpcrud_apply",
                {"plan_id": plan_a_dict["plan_id"], "no_publish": True, "keep_session": True},
            )
            discards_before = [c for c in fake_api.calls if c[1] == "discard"]
            await server.call_tool(
                "cpcrud_apply",
                {"plan_id": plan_a_dict["plan_id"], "no_publish": True, "keep_session": True},
            )
            discards_after = [c for c in fake_api.calls if c[1] == "discard"]
            assert len(discards_after) == len(discards_before) + 1
            assert any(
                "Evicted oldest CPCRUD staged session" in msg and kw.get("session_uid") == "sess-evict-1"
                for msg, kw in warn_logs
            )
            assert ("mds1", "dedicated-sid-1") in fake_api.logged_out_sids
            assert "dedicated-sid-1" not in repr(warn_logs)

            # Evicted sess-evict-1 is no longer staged in registry
            evicted_res = await server.call_tool(
                "cpcrud_staged_session",
                {"mgmt_name": "mds1", "domain": "Corp", "session_uid": "sess-evict-1", "action": "publish"},
            )
            assert evicted_res.is_error is True
            assert "Unknown or foreign staged session_uid" in _get_tool_text(evicted_res)


@pytest.mark.spec("SCN-MCP-010-1")
@pytest.mark.asyncio
async def test_change_report_invalid_iso_dates_and_structured_tool_failure_core_keys() -> None:
    """Invalid ISO-8601 dates in `change_report` return actionable `ToolFailure`, and structured `ToolFailure` protects core keys."""
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.get_domains("mds1")
        srv = create_mcp_server(client, auth_mode="host")

        for bad_args in (
            {"mgmt_name": "mds1", "domain": "Corp", "from_date": "not-a-date"},
            {"mgmt_name": "mds1", "domain": "Corp", "to_date": "2026-99-99"},
            {"mgmt_name": "mds1", "domain": "Corp", "scopes": [{"from_date": "bad-scope-date"}]},
        ):
            res = await srv.call_tool("change_report", bad_args)
            assert res.is_error is True
            txt = _get_tool_text(res)
            assert "Invalid ISO-8601" in txt
            assert "internal error" not in txt

        @mcp_tool_guard("spoof_check_tool", lambda: client)
        async def _guarded_fail() -> CallToolResult:
            raise ToolFailure(
                "bad input secret=s1",
                error_code="custom_err",
                details={
                    "error": "spoof",
                    "error_code": "spoof",
                    "message": "spoof",
                    "tool": "spoof",
                    "safe_key": 42,
                },
            )

        err_res = await _guarded_fail()
        assert err_res.is_error is True
        err_json = _parse_tool_json(err_res)
        assert err_json["error"] == "ToolFailure"
        assert err_json["error_code"] == "custom_err"
        assert err_json["message"] == f"bad input secret={REDACTED_PLACEHOLDER}"
        assert err_json["tool"] == "spoof_check_tool"
        assert err_json["safe_key"] == 42


@pytest.mark.spec("SCN-MCP-006-1")
@pytest.mark.asyncio
async def test_public_method_wrappers_preserve_monkeypatch_consistency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Monkeypatching `ensure_and_load_snapshot` and `resolve_implicit_domain_mode` affects both public and legacy private callers."""
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        snap_calls: list[str] = []
        orig_snap = client.rulebase_source.ensure_and_load_snapshot

        async def _spy_snap(mgmt_name: str, domain_name: str, **kwargs: Any) -> Any:
            snap_calls.append(f"{mgmt_name}:{domain_name}")
            return await orig_snap(mgmt_name, domain_name, **kwargs)

        monkeypatch.setattr(client.rulebase_source, "ensure_and_load_snapshot", _spy_snap)
        await client.rulebase_source.ensure_and_load_snapshot("mds1", "Corp")
        await client.rulebase_source.locate_rules("mds1", "Corp", cache_mode="cache")
        assert snap_calls == ["mds1:Corp", "mds1:Corp"]
        assert not hasattr(client.rulebase_source, "_ensure_and_load_snapshot")

        mode_calls: list[str] = []

        async def _spy_mode(mgmt_name: str, eff_domain: str | None, cache_mode: str) -> Any:
            mode_calls.append(f"{mgmt_name}:{eff_domain}:{cache_mode}")
            return (eff_domain or "Corp"), cache_mode

        monkeypatch.setattr(client.search_service, "resolve_implicit_domain_mode", _spy_mode)
        await client.search_service._resolve_implicit_domain_mode("mds1", None, "smart")
        await client.find_object("mds1", None, "web-srv-1", cache_mode="cache")
        assert mode_calls == ["mds1:None:smart", "mds1:None:cache"]


@pytest.mark.spec("SCN-MCP-002-2", "SCN-MCP-004-1", "SCN-MCP-009-4", "SCN-MCP-010-1", "SCN-MCP-010-2")
@pytest.mark.asyncio
async def test_mcp_wave7_cache_mode_domain_validation_sid_redaction_and_cpcrud_hardening(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Wave 7 MCP hardening: show_object offline cache, default-mgmt domain check, TaskPollError SID scrub, and CPCRUD plan_id/eviction."""
    from arodonata.core.errors import TaskPollError
    from arodonata.core.models.domains import DomainInfo

    fake_api = MCPFakeApi()
    fake_api.unique_dedicated_sids = True
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d-c", name="Corp"),
                DomainInfo(id="mds1:Branch", mgmt_name="mds1", uid="d-b", name="Branch"),
            ]
        )
        server = create_mcp_server(client, auth_mode="host", allow_write_api=True, cpcrud=True)

        # 1. DA-044 / SCN-MCP-002-2: show_object cache_mode="cache" and multi-domain MDS downgrade do NOT call live show-object
        calls_before = len(fake_api.calls)
        miss_cache = await server.call_tool(
            "show_object",
            {"uid_or_name": "no-such-host", "mgmt_name": "mds1", "domain": "Corp", "cache_mode": "cache"},
        )
        assert miss_cache.is_error is True
        miss_mds = await server.call_tool(
            "show_object",
            {"uid_or_name": "no-such-host", "mgmt_name": "mds1"},
        )
        assert miss_mds.is_error is True
        assert len(fake_api.calls) == calls_before

        # 2. DA-045 / SCN-MCP-010-1: omitted mgmt_name still validates explicit domain across query_objects/locate_gateways/cache_control
        for tname, targs in (
            ("query_objects", {"domain": "UnknownDom"}),
            ("query_objects", {"domains": ["UnknownDom"]}),
            ("locate_gateways", {"sources": ["10.0.0.1"], "destinations": ["10.0.0.2"], "domain": "UnknownDom"}),
            ("cache_control", {"action": "refresh", "domain": "UnknownDom", "scope": "objects"}),
        ):
            bad_dom_res = await server.call_tool(tname, targs)
            assert bad_dom_res.is_error is True
            assert "Unknown domain" in _get_tool_text(bad_dom_res)

        # 3. VVAH-SEARCH-01 / SCN-MCP-004-1: query_objects bounds limit=99999 -> 1000 and negative offset -> 0
        bulk = [
            CPObject(uid=f"m-{i:04d}", name=f"mh-{i:04d}", type="host", mgmt_name="mds1", domain_name="Corp")
            for i in range(1005)
        ]
        await client.cache.replace_domain_objects("mds1", "Corp", bulk, types=["host"])
        q_clamped = await server.call_tool(
            "query_objects",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host"],
                "limit": 99999,
                "offset": -5,
                "cache_mode": "cache",
            },
        )
        assert q_clamped.is_error is False
        q_data = _parse_tool_json(q_clamped)
        assert len(q_data["objects"]) == 1000
        assert q_data["from"] == 1

        # 4. DA-037 / SCN-MCP-010-2: just-closed dedicated SID stays redacted on TaskPollError and logout_sid errors don't mask
        closed_leak_sid = "dedicated-sid-1"
        orig_api_call = client.api.api_call
        orig_logout_sid = client.api.logout_sid

        async def _poll_fail_with_sid(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            wait_for_task: bool = True,
            timeout: float | None = None,
        ) -> ApiCallResult:
            if command == "add-host":
                raise TaskPollError(f"Polling failed for token {sid or closed_leak_sid}")
            return ApiCallResult(success=True, data={})

        monkeypatch.setattr(client.api, "api_call", _poll_fail_with_sid)

        async def _broken_logout(mgmt_name: str, sid_val: str, *, server_ip: str | None = None) -> bool:
            fake_api.logged_out_sids.append((mgmt_name, sid_val))
            raise RuntimeError("cleanup boom")

        monkeypatch.setattr(client.api, "logout_sid", _broken_logout)
        api_err = await server.call_tool(
            "api_call",
            {
                "command": "add-host",
                "mgmt_name": "mds1",
                "domain": "Corp",
                "payload": {"name": "h-fail", "ip-address": "10.0.0.2"},
            },
        )
        assert api_err.is_error is True
        err_body = _get_tool_text(api_err)
        assert closed_leak_sid not in err_body
        assert "internal error: TaskPollError" in err_body

        # 5. VVAH-MCP-CPCRUD-01 / SCN-MCP-009-4: plan_id HMAC binding & same-caller staged session eviction
        monkeypatch.setattr(client.api, "api_call", orig_api_call)
        monkeypatch.setattr(client.api, "logout_sid", orig_logout_sid)
        tpl = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "cp-host", "ipv4-address": "10.70.0.1"}],
        }
        with user_context(user_id="TEAM_A", client_id="TEAM_A"):
            plan_a = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl}))
            rekeyed = dict(plan_a)
            rekeyed["plan_id"] = "tampered-plan-id"
            rekey_res = await server.call_tool("cpcrud_apply", {"plan": rekeyed})
            assert rekey_res.is_error is True
            assert "Untrusted or tampered CPCRUD plan" in _get_tool_text(rekey_res)

        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 2)
        with user_context(user_id="TEAM_A", client_id="TEAM_A"):
            fake_api.staged_uid_sequence.append("sess-keep-a")
            app_a = await server.call_tool(
                "cpcrud_apply",
                {"plan_id": plan_a["plan_id"], "no_publish": True, "keep_session": True},
            )
            assert app_a.is_error is False
            assert _parse_tool_json(app_a)["staged_sessions"][0]["session_uid"] == "sess-keep-a"
        with user_context(user_id="TEAM_B", client_id="TEAM_B"):
            plan_b = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl}))
            fake_api.staged_uid_sequence.extend(["sess-evict-b1", "sess-keep-b2"])
            app_b1 = await server.call_tool(
                "cpcrud_apply",
                {"plan_id": plan_b["plan_id"], "no_publish": True, "keep_session": True},
            )
            assert app_b1.is_error is False
            app_b2 = await server.call_tool(
                "cpcrud_apply",
                {"plan_id": plan_b["plan_id"], "no_publish": True, "keep_session": True},
            )
            assert app_b2.is_error is False
        # TEAM_A's staged session MUST survive when TEAM_B caused capacity overflow
        with user_context(user_id="TEAM_A", client_id="TEAM_A"):
            pub_a = await server.call_tool(
                "cpcrud_staged_session",
                {"mgmt_name": "mds1", "domain": "Corp", "session_uid": "sess-keep-a", "action": "publish"},
            )
            assert pub_a.is_error is False


@pytest.mark.spec("SCN-MCP-013-1")
@pytest.mark.asyncio
async def test_cache_mode_cache_domain_prevalidation_is_offline_and_charges_no_live_quota() -> None:
    """`cache_mode="cache"` domain pre-validation consults only cached `arodonata_domains` rows."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.mcp.errors import validate_domain_or_fail
    from arodonata.mcp.tools._common import _validate_optional_domains

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # Cold cache: no live show-domains call, domain accepted as-is.
        assert await validate_domain_or_fail(client, "mds1", "Anything", allow_refresh=False) == "Anything"
        await _validate_optional_domains(client, "mds1", ["Anything"], cache_mode="cache")
        await _validate_optional_domains(client, None, ["Anything"], cache_mode="cache")
        assert not any(c[1] == "show-domains" for c in fake_api.calls)

        # Warm cache: unknown domain fails with cached known domains and still no live traffic.
        await client.cache.upsert_domains(
            [
                DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d-c", name="Corp"),
                DomainInfo(id="mds1:Branch", mgmt_name="mds1", uid="d-b", name="Branch"),
            ]
        )
        res = await server.call_tool(
            "list_objects",
            {"mgmt_name": "mds1", "domain": "NonExistentDom", "types": ["host"], "cache_mode": "cache"},
        )
        assert res.is_error is True
        text = _get_tool_text(res)
        assert "Unknown domain 'NonExistentDom'" in text
        assert "Corp" in text and "Branch" in text
        assert not any(c[1] == "show-domains" for c in fake_api.calls)


@pytest.mark.spec("SCN-MCP-015-1")
@pytest.mark.asyncio
async def test_multi_scope_query_and_search_report_max_cache_age() -> None:
    """SCN-MCP-015-1: Multi-scope query_objects and search_objects report max cache_age_seconds across touched scopes."""
    from datetime import UTC, datetime, timedelta

    from arodonata.core.models.domains import DomainInfo, DomainSyncState

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains([DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d-c", name="Corp")])
        now = datetime.now(UTC).replace(tzinfo=None)
        old_ts = now - timedelta(seconds=7200)
        fresh_ts = now - timedelta(seconds=120)

        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                synced_at=old_ts,
                status="ok",
                object_count=1,
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="services",
                item_type="service-tcp",
                synced_at=fresh_ts,
                status="ok",
                object_count=1,
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="assets",
                item_type="*",
                synced_at=fresh_ts,
                status="ok",
                object_count=1,
            )
        )

        server = create_mcp_server(client, auth_mode="host")

        # 1. query_objects with service-tcp first (120s) and host second (7200s) must report >= 7200s
        q_res = await server.call_tool(
            "query_objects",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["service-tcp", "host"],
                "cache_mode": "cache",
            },
        )
        assert q_res.is_error is False
        q_payload = json.loads(_get_tool_text(q_res))
        assert q_payload["cache_age_seconds"] is not None
        assert q_payload["cache_age_seconds"] >= 7200

        # 2. search_objects spanning objects (7200s) and assets (120s) must report >= 7200s
        s_res = await server.call_tool(
            "search_objects",
            {
                "query": "gw",
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host", "gateway"],
                "cache_mode": "cache",
            },
        )
        assert s_res.is_error is False
        s_payload = json.loads(_get_tool_text(s_res))
        assert s_payload["cache_age_seconds"] is not None
        assert s_payload["cache_age_seconds"] >= 7200

        # 3. Reverse: objects fresh (120s) and assets stale (7200s) -> search_objects still reports >= 7200s
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                synced_at=fresh_ts,
                status="ok",
                object_count=1,
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="assets",
                item_type="*",
                synced_at=old_ts,
                status="ok",
                object_count=1,
            )
        )
        s_res_rev = await server.call_tool(
            "search_objects",
            {
                "query": "gw",
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host", "gateway"],
                "cache_mode": "cache",
            },
        )
        assert s_res_rev.is_error is False
        s_payload_rev = json.loads(_get_tool_text(s_res_rev))
        assert s_payload_rev["cache_age_seconds"] is not None
        assert s_payload_rev["cache_age_seconds"] >= 7200


@pytest.mark.spec("SCN-MCP-013-1")
@pytest.mark.asyncio
async def test_cache_control_refresh_mode_cache_charges_zero_live_quota_and_calls_no_show_domains() -> None:
    """SCN-MCP-013-1 (DA-032): `cache_control(action='refresh', mode='cache', scope='domains')` is offline."""
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=1)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota)

        fake_api.calls.clear()
        fake_api.queries.clear()
        res = await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "cache"},
        )
        assert res.is_error is False
        assert not any(c[1] == "show-domains" for c in fake_api.calls)
        # Live quota bucket (limit=1) remains untouched, so a subsequent live call succeeds once then hits quota
        live_ok = await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "force"},
        )
        assert live_ok.is_error is False
        quota_hit = await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "force"},
        )
        assert quota_hit.is_error is True


@pytest.mark.spec("SCN-MCP-016-1")
@pytest.mark.asyncio
async def test_fanout_quota_upfront_multi_mds_search_and_stalest_cache_age() -> None:
    """SCN-MCP-016-1 (DA-009, DA-013, DA-016, DA-037): Fan-out quota before show-domains, multi-MDS search, min synced_at."""
    from datetime import timedelta

    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.models.objects import CPObject
    from arodonata.mcp.quota import MCPToolQuotaManager

    # 1. Oversize cache_control and change_report fan-out rejected BEFORE show-domains calls
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=2)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota)
        fake_api.calls.clear()

        cc_res = await server.call_tool(
            "cache_control",
            {
                "action": "refresh",
                "mgmt_name": "mds1",
                "domains": ["D1", "D2", "D3"],
                "scope": "objects",
                "mode": "smart",
            },
        )
        assert cc_res.is_error is True
        assert not any(c[1] == "show-domains" for c in fake_api.calls)

        cr_res = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "scopes": [
                    {"mgmt_name": "mds1", "domain": "D1", "session_uids": ["s1"]},
                    {"mgmt_name": "mds1", "domain": "D2", "session_uids": ["s2"]},
                    {"mgmt_name": "mds1", "domain": "D3", "session_uids": ["s3"]},
                ],
            },
        )
        assert cr_res.is_error is True
        assert not any(c[1] == "show-domains" for c in fake_api.calls)

    # 2. Multi-MDS search_objects(mgmt_name=None, domain=...) spans all servers + stalest min(synced_at) across domains
    settings_multi = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret1", "secret2"],
    )
    async with ArodonataClient(settings_multi, api=MCPFakeApi()) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="DomA"),
                DomainInfo(mgmt_name="mds2", uid="d2", name="DomB"),
            ]
        )
        now_t = utc_now()
        old_t = now_t - timedelta(seconds=7200)
        fresh_t = now_t - timedelta(seconds=60)
        await client.cache.upsert_objects(
            [
                CPObject.from_cp_dict(
                    "mds2", "DomB", {"uid": "h-m2", "name": "Web_DomB", "type": "host", "ipv4-address": "10.2.2.2"}
                )
            ]
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="DomA", scope="objects", item_type="host", synced_at=old_t, status="ok"
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds2", domain_name="DomB", scope="objects", item_type="host", synced_at=fresh_t, status="ok"
            )
        )
        server = create_mcp_server(client, auth_mode="host")
        res = await server.call_tool(
            "search_objects",
            {"query": "Web_DomB", "domain": "DomB", "cache_mode": "cache"},
        )
        assert res.is_error is False
        data = _parse_tool_json(res)
        assert data["total"] == 1
        assert data["objects"][0]["name"] == "Web_DomB"
        assert data["cache_age_seconds"] is not None
        assert data["cache_age_seconds"] < 300

        all_doms_res = await server.call_tool(
            "search_objects",
            {"query": "Web", "cache_mode": "cache"},
        )
        assert all_doms_res.is_error is False
        assert _parse_tool_json(all_doms_res)["cache_age_seconds"] >= 7200


@pytest.mark.spec("SCN-MCP-016-2")
@pytest.mark.asyncio
async def test_guard_offline_errors_staged_sid_registration_and_owner_fair_plan_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-016-2 (DA-015, DA-024): Guard offline errors without DB, register staged SID, and fair plan_store."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.mcp.errors import _ACTIVE_MCP_EXTRA_SIDS

    # 1. api_reference ValidationError on an uninitialized DB does not touch arodonata_domains or raise OperationalError
    client = ArodonataClient(
        settings=ArodonataSettings(
            mgmt_name="mds1",
            mgmt_ip="10.0.0.1",
            api_key="secret",
            database_url="sqlite+aiosqlite:///:memory:",
        )
    )
    server = create_mcp_server(client, auth_mode="host")
    err_res = await server.call_tool("api_reference", {"action": "describe", "command": [f"c{i}" for i in range(51)]})
    assert err_res.is_error is True
    assert "OperationalError" not in _get_tool_text(err_res)

    # 2. cpcrud_staged_session registers stored_staged.sid for exception redaction + owner-fair plan_store
    fake_api = MCPFakeApi()
    async with ArodonataClient(
        settings=ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret"), api=fake_api
    ) as cl2:
        await cl2.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        srv2 = create_mcp_server(cl2, auth_mode="host", cpcrud=True)

        seen_extra_sids: list[str] = []
        orig_pub = cl2.cpcrud.publish_staged_session

        async def _boom_pub(*args: Any, **kwargs: Any) -> Any:
            _ = (args, kwargs)
            seen_extra_sids.extend(_ACTIVE_MCP_EXTRA_SIDS.get(()))
            raise RuntimeError("boom with StoredBareSid778899")

        with user_context(user_id="alice", client_id="alice"):
            p_res = await srv2.call_tool(
                "cpcrud_plan",
                {
                    "template": {
                        "version": 1,
                        "mgmt_name": "mds1",
                        "domain": "Corp",
                        "objects": [{"type": "host", "name": "H_stage", "ipv4-address": "10.0.0.99"}],
                    }
                },
            )
            p_id = _parse_tool_json(p_res)["plan_id"]
            assert p_id

        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 2)
        with user_context(user_id="bob", client_id="bob"):
            for idx in range(3):
                await srv2.call_tool(
                    "cpcrud_plan",
                    {
                        "template": {
                            "version": 1,
                            "mgmt_name": "mds1",
                            "domain": "Corp",
                            "objects": [{"type": "host", "name": f"H_bob_{idx}", "ipv4-address": "10.0.0.50"}],
                        }
                    },
                )

        with user_context(user_id="alice", client_id="alice"):
            apply_res = await srv2.call_tool(
                "cpcrud_apply", {"plan_id": p_id, "no_publish": True, "keep_session": True}
            )
            assert apply_res.is_error is False
            staged_uid = _parse_tool_json(apply_res)["staged_sessions"][0]["session_uid"]

            cl2.cpcrud.publish_staged_session = _boom_pub  # type: ignore[method-assign]
            try:
                st_res = await srv2.call_tool(
                    "cpcrud_staged_session",
                    {"mgmt_name": "mds1", "domain": "Corp", "session_uid": staged_uid, "action": "publish"},
                )
                assert st_res.is_error is True
                assert seen_extra_sids  # stored_staged.sid was registered before publish_staged_session ran
            finally:
                cl2.cpcrud.publish_staged_session = orig_pub  # type: ignore[method-assign]


@pytest.mark.spec("SCN-MCP-016-3")
@pytest.mark.asyncio
async def test_typed_uuid_show_object_cpmi_aliases_and_clamped_show_rulebase() -> None:
    """SCN-MCP-016-3 (DA-017, DA-043): Typed UUID uid lookup, Cpmi*/underscore aliases, and clamped show_rulebase."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.mcp.tools._show_object import validate_show_object_type

    assert validate_show_object_type("CpmiGatewayCluster", "mds1", "Corp") == "simple-cluster"
    assert validate_show_object_type("simple_gateway", "mds1", "Corp") == "simple-gateway"

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        await client.refresh_rulebases(mgmt_name="mds1", domains=["Corp"])
        server = create_mcp_server(client, auth_mode="host")

        # 1. Typed UUID live lookup sends payload["uid"] (not "name")
        uuid_target = "12345678-1234-1234-1234-1234567890ab"
        fake_api.calls.clear()
        await server.call_tool(
            "show_object",
            {
                "uid_or_name": uuid_target,
                "mgmt_name": "mds1",
                "domain": "Corp",
                "obj_type": "host",
                "cache_mode": "live",
            },
        )
        host_calls = [c[2] for c in fake_api.calls if c[1] == "show-host"]
        assert host_calls
        assert host_calls[-1].get("uid") == uuid_target
        assert "name" not in host_calls[-1]

        # 2. Cached show_rulebase clamps negative offset and excessive limit
        rb_res = await server.call_tool(
            "show_rulebase",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "package": "Standard",
                "offset": -5,
                "limit": 100000,
                "cache_mode": "cache",
            },
        )
        assert rb_res.is_error is False
        rb_data = _parse_tool_json(rb_res)
        assert rb_data["from"] == 1
        assert rb_data["to"] >= 1


@pytest.mark.spec("SCN-MCP-017-1")
@pytest.mark.asyncio
async def test_mcp_wave11_list_domains_hint_multidomain_upgrade_asset_roles_and_owner_fair_staged_eviction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-017-1: Covers DA-022, DA-032, DA-040, DA-049, and DA-054 in MCP tools."""
    from datetime import UTC, datetime

    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.mcp.config import ArodonataMCPSettings
    from arodonata.mcp.errors import format_invalid_credentials_failure
    from arodonata.mcp.tools._cache import _upgrade_uninitialized_cache_mode

    # 1. DA-022: format_invalid_credentials_failure references list_domains, never show_domains
    cred_err = format_invalid_credentials_failure(mgmt_name="mds1", domain="Corp", known_domains=[])
    assert "call list_domains first" in str(cred_err)
    assert "show_domains" not in str(cred_err)

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="Corp"),
                DomainInfo(mgmt_name="mds1", uid="d2", name="UncachedDom"),
            ]
        )
        now = datetime.now(UTC).replace(tzinfo=None)
        await client.cache.replace_domain_objects(
            "mds1",
            "Corp",
            [],
            types=["host"],
            sync_states=[
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    scope="objects",
                    item_type="host",
                    synced_at=now,
                    status="ok",
                )
            ],
        )

        # 2. DA-049: multi-domain _upgrade_uninitialized_cache_mode upgrades when any requested domain is cold
        upgraded = await _upgrade_uninitialized_cache_mode(
            client,
            "mds1",
            None,
            "objects",
            "cache",
            domains=["Corp", "UncachedDom"],
        )
        assert upgraded == "smart"

        await client.cache.replace_domain_objects(
            "mds1",
            "UncachedDom",
            [],
            types=["host"],
            sync_states=[
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name="UncachedDom",
                    scope="objects",
                    item_type="host",
                    synced_at=now,
                    status="ok",
                )
            ],
        )
        still_cached = await _upgrade_uninitialized_cache_mode(
            client,
            "mds1",
            None,
            "objects",
            "cache",
            domains=["Corp", "UncachedDom"],
        )
        assert still_cached == "cache"

        # 3. DA-040 & DA-054: list_objects/list_services parity + list_assets/query_objects roles/platforms filters
        cluster = Asset.from_cp_dict(
            "mds1",
            "Corp",
            {"uid": "cl-1", "name": "corp-cl", "type": "simple-cluster", "os-name": "Gaia"},
        )
        member = Asset.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "mem-1",
                "name": "corp-mem-1",
                "type": "cluster-member",
                "os-name": "Gaia",
                "hardware": "Maestro MHO-175",
            },
        )
        member = member.model_copy(update={"parent_uid": "cl-1", "parent_name": "corp-cl"})
        cluster = cluster.model_copy(update={"member_uids": ["mem-1"]})
        emb_gw = Asset.from_cp_dict(
            "mds1",
            "Corp",
            {
                "uid": "gw-emb",
                "name": "branch-spark",
                "type": "simple-gateway",
                "os-name": "Gaia Embedded",
                "hardware": "Quantum Spark 1590",
            },
        )
        await client.cache.replace_domain_assets(
            "mds1",
            "Corp",
            [cluster, member, emb_gw],
            sync_states=[
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    scope="assets",
                    item_type="*",
                    synced_at=now,
                    status="ok",
                    object_count=3,
                )
            ],
        )
        await client.refresh_objects(mgmt_name="mds1", domains=["Corp"])
        await client.refresh_services(mgmt_name="mds1", domains=["Corp"])

        mcp_settings = ArodonataMCPSettings(cpcrud=True, enable_write_tools=True)
        server = create_mcp_server(client, auth_mode="host", mcp_settings=mcp_settings)

        objs_res = await server.call_tool(
            "list_objects", {"mgmt_name": "mds1", "domain": "Corp", "types": ["host"], "cache_mode": "cache"}
        )
        assert objs_res.is_error is False
        assert _parse_tool_json(objs_res)["total"] >= 1

        svcs_res = await server.call_tool(
            "list_services", {"mgmt_name": "mds1", "domain": "Corp", "types": ["tcp"], "cache_mode": "cache"}
        )
        assert svcs_res.is_error is False
        assert _parse_tool_json(svcs_res)["total"] >= 1

        la_role = _parse_tool_json(
            await server.call_tool(
                "list_assets",
                {"mgmt_name": "mds1", "domain": "Corp", "roles": ["cluster_member"], "cache_mode": "cache"},
            )
        )
        assert [o["name"] for o in la_role["objects"]] == ["corp-mem-1"]

        la_parent_plat = _parse_tool_json(
            await server.call_tool(
                "list_assets",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "parent": "corp-cl",
                    "platforms": ["maestro"],
                    "cache_mode": "cache",
                },
            )
        )
        assert [o["name"] for o in la_parent_plat["objects"]] == ["corp-mem-1"]

        qo_exec = _parse_tool_json(
            await server.call_tool(
                "query_objects",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "platforms": ["gaia_embedded"],
                    "is_policy_target": True,
                    "is_execution_target": True,
                    "cache_mode": "cache",
                },
            )
        )
        assert [o["name"] for o in qo_exec["objects"]] == ["branch-spark"]

        # 4. DA-032: Staged session registry never lets a 3rd caller evict single-session peers,
        # while preferring greedy owners (>1 slot) before rejecting.
        tpl_base = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "H_fair_stage", "ipv4-address": "10.9.9.10"}],
        }
        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 2)
        fake_api.unique_dedicated_sids = True
        with user_context(user_id="PEER_A", client_id="PEER_A"):
            plan_a = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_base}))
            fake_api.staged_uid_sequence.append("sess-peer-a")
            app_a = await server.call_tool(
                "cpcrud_apply", {"plan_id": plan_a["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert app_a.is_error is False

        with user_context(user_id="PEER_B", client_id="PEER_B"):
            plan_b = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_base}))
            fake_api.staged_uid_sequence.append("sess-peer-b1")
            app_b1 = await server.call_tool(
                "cpcrud_apply", {"plan_id": plan_b["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert app_b1.is_error is False

        with user_context(user_id="PEER_C", client_id="PEER_C"):
            plan_c = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_base}))
            fake_api.staged_uid_sequence.append("sess-peer-c-rejected")
            discards_before = len([c for c in fake_api.calls if c[1] == "discard"])
            app_c_full = await server.call_tool(
                "cpcrud_apply", {"plan_id": plan_c["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert app_c_full.is_error is True
            assert "Staged session registry is full" in _get_tool_text(app_c_full)
            assert len([c for c in fake_api.calls if c[1] == "discard"]) >= discards_before + 1

        # Raise cap to 3, let PEER_B take a 2nd slot (now PEER_A=1, PEER_B=2 -> full at 3),
        # then PEER_C evicts PEER_B's oldest slot rather than PEER_A's sole slot.
        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 3)
        with user_context(user_id="PEER_B", client_id="PEER_B"):
            fake_api.staged_uid_sequence.append("sess-peer-b2")
            app_b2 = await server.call_tool(
                "cpcrud_apply", {"plan_id": plan_b["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert app_b2.is_error is False

        with user_context(user_id="PEER_C", client_id="PEER_C"):
            fake_api.staged_uid_sequence.append("sess-peer-c-ok")
            app_c_ok = await server.call_tool(
                "cpcrud_apply", {"plan_id": plan_c["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert app_c_ok.is_error is False

        with user_context(user_id="PEER_A", client_id="PEER_A"):
            pub_a = await server.call_tool(
                "cpcrud_staged_session",
                {"mgmt_name": "mds1", "domain": "Corp", "session_uid": "sess-peer-a", "action": "publish"},
            )
            assert pub_a.is_error is False


@pytest.mark.spec("SCN-MCP-018-1")
@pytest.mark.asyncio
async def test_scn_mcp_018_1_change_report_session_uid_cap_quota_and_owned_sessions_strip() -> None:
    """SCN-MCP-018-1: MCP change_report bounds unique session_uids <= 50, charges proportional quota, and strips owned_sessions."""
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        quota_mgr = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota_mgr)
        await client.get_domains("mds1")

        # 1. > 50 unique session_uids is rejected with ToolFailure
        too_many = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "session_uids": [f"s-{i}" for i in range(51)],
            },
        )
        assert too_many.is_error is True
        assert "at most 50 unique session_uids" in _get_tool_text(too_many)

        # 2. Caller-injected owned_sessions in scopes is stripped + multi-session UID charges proportional quota
        used_before = quota_mgr.live_bucket_count(client_id="anonymous")
        res_ok = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "scopes": [
                    {
                        "mgmt_name": "mds1",
                        "domain": "Corp",
                        "session_uids": ["s-1", "s-2", "s-3"],
                        "owned_sessions": {
                            "s-1": {"sid": "INJECTED-OWNED-SID", "server_ip": "192.0.2.99", "session_uid": "s-1"}
                        },
                    }
                ],
                "format": "json",
            },
        )
        assert res_ok.is_error is False
        assert not any(
            c_kw.get("sid") == "INJECTED-OWNED-SID" for *_a, c_kw in fake_api.calls if isinstance(c_kw, dict)
        )
        used_after = quota_mgr.live_bucket_count(client_id="anonymous")
        assert used_after - used_before >= 3


@pytest.mark.spec("SCN-MCP-018-2")
@pytest.mark.asyncio
async def test_scn_mcp_018_2_atomic_staged_batch_and_list_assets_live_filtering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-018-2: cpcrud_apply multi-domain staged batch rejects atomically on capacity, and list_assets(cache_mode='live') filters locally."""
    import arodonata.mcp.tools.cpcrud as cpcrud_mod

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host", cpcrud=True)
        await client.get_domains("mds1")

        # 1. Multi-domain staged batch with only 1 free slot (MAX_STORED_PLANS=2, 1 peer present)
        #    MUST reject atomically and discard BOTH new batch sessions without self-evicting sibling!
        monkeypatch.setattr(cpcrud_mod, "MAX_STORED_PLANS", 2)
        tpl_single = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Corp",
            "objects": [{"type": "host", "name": "H_peer_slot", "ipv4-address": "10.8.8.1"}],
        }
        with user_context(user_id="PEER_EXISTING", client_id="PEER_EXISTING"):
            p_peer = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_single}))
            fake_api.staged_uid_sequence.append("sess-existing-peer")
            r_peer = await server.call_tool(
                "cpcrud_apply", {"plan_id": p_peer["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert r_peer.is_error is False

        tpl_two_dom = {
            "version": 1,
            "mgmt_name": "mds1",
            "operations": [
                {"operation": "add", "domain": "Corp", "type": "host", "name": "H_d1", "ipv4-address": "10.8.8.2"},
                {"operation": "add", "domain": "Global", "type": "host", "name": "H_d2", "ipv4-address": "10.8.8.3"},
            ],
        }
        with user_context(user_id="BATCH_CALLER", client_id="BATCH_CALLER"):
            p_batch = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl_two_dom}))
            fake_api.staged_uid_sequence.extend(["sess-batch-1", "sess-batch-2"])
            discards_before = len([c for c in fake_api.calls if c[1] == "discard"])
            r_batch = await server.call_tool(
                "cpcrud_apply", {"plan_id": p_batch["plan_id"], "no_publish": True, "keep_session": True}
            )
            assert r_batch.is_error is True
            assert "Staged session registry is full" in _get_tool_text(r_batch)
            discards_after = len([c for c in fake_api.calls if c[1] == "discard"])
            assert discards_after - discards_before >= 2

        # Existing peer's sole staged session must still be publishable!
        with user_context(user_id="PEER_EXISTING", client_id="PEER_EXISTING"):
            r_pub = await server.call_tool(
                "cpcrud_staged_session",
                {"mgmt_name": "mds1", "domain": "Corp", "session_uid": "sess-existing-peer", "action": "publish"},
            )
            assert r_pub.is_error is False

        # 2. list_assets(..., cache_mode="live") applies types, roles, platforms, and filter locally
        live_filtered = _parse_tool_json(
            await server.call_tool(
                "list_assets",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "types": ["gateway"],
                    "roles": ["gateway"],
                    "filter": "corp-gw",
                    "cache_mode": "live",
                },
            )
        )
        assert live_filtered["source"] == "live"
        assert [o["name"] for o in live_filtered["objects"]] == ["corp-gw-01"]


@pytest.mark.spec("SCN-MCP-019-1")
@pytest.mark.asyncio
async def test_scn_mcp_019_1_quota_dedup_caps_and_upfront_rollback() -> None:
    """SCN-MCP-019-1: change_report dedups by (mgmt, domain, session_uid), caps >20 scopes upfront without leaking quota, and list_objects caps/charges proportional live types."""
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        quota_mgr = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota_mgr)
        await client.get_domains("mds1")

        # 1. Reusing 30 session_uids across 2 distinct domains -> 60 unique targets (> 50) rejected cleanly without consuming quota
        before_count = quota_mgr.live_bucket_count("anonymous")
        multi_dom_reuse = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "scopes": [
                    {"mgmt_name": "mds1", "domain": "Corp", "session_uids": [f"u-{i}" for i in range(30)]},
                    {"mgmt_name": "mds1", "domain": "Global", "session_uids": [f"u-{i}" for i in range(30)]},
                ],
            },
        )
        assert multi_dom_reuse.is_error is True
        assert quota_mgr.live_bucket_count("anonymous") == before_count

        # 2. > 20 scopes rejected upfront without consuming quota
        too_many_scopes = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "scopes": [{"mgmt_name": "mds1", "domain": "Corp", "session_uids": [f"s-{i}"]} for i in range(21)],
            },
        )
        assert too_many_scopes.is_error is True
        assert "at most 20 scopes" in _get_tool_text(too_many_scopes)
        assert quota_mgr.live_bucket_count("anonymous") == before_count

        # 3. list_objects deduplicates repeated types and charges proportional live quota (3 unique live types = 3 slots)
        orig_call = fake_api.api_call

        async def _collection_api(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kw: Any,
        ) -> Any:
            if command in {"show-hosts", "show-networks", "show-groups"}:
                return ApiCallResult(success=True, data={"total": 0, "objects": []})
            return await orig_call(mgmt_name, command, payload, **kw)

        fake_api.api_call = _collection_api  # type: ignore[method-assign]
        res_live = await server.call_tool(
            "list_objects",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "types": ["host", "host", "network", "group", "network"],
                "cache_mode": "live",
            },
        )
        assert res_live.is_error is False
        assert quota_mgr.live_bucket_count("anonymous") == before_count + 3


@pytest.mark.spec("SCN-MCP-019-2")
@pytest.mark.asyncio
async def test_scn_mcp_019_2_live_filters_full_assets_and_probe_miss_refresh() -> None:
    """SCN-MCP-019-2: Cache hit on first domain does not suppress show-domains refresh on miss; live list_assets queries full and list_objects/list_services honor names/uids."""
    from arodonata.core.models.domains import DomainInfo

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")
        # Seed only "Corp" in cache while API also knows "MissingLaterDom" (not yet cached)
        await client.cache.upsert_domains(
            [DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.0.0.1")]
        )
        fake_api.domains = [
            {"uid": "d-corp", "name": "Corp", "domain-type": "domain"},
            {"uid": "d-global", "name": "Global", "domain-type": "global domain"},
        ]

        # 1. Domain 1 ("Corp") hits cache; Domain 2 ("Global") misses and triggers one-time show-domains refresh
        fake_api.calls.clear()
        res_multi = await server.call_tool(
            "change_report",
            {
                "mgmt_name": "mds1",
                "scopes": [
                    {"mgmt_name": "mds1", "domain": "Corp", "session_uids": ["s-1"]},
                    {"mgmt_name": "mds1", "domain": "Global", "session_uids": ["s-2"]},
                ],
            },
        )
        assert res_multi.is_error is False
        assert any(cmd == "show-domains" for _m, cmd, _p, _d in fake_api.calls)

        # 2. Live list_assets queries details_level="full" before projecting requested details_level="uid"
        observed_asset_details: list[str] = []
        orig_query = fake_api.api_query

        async def _spy_query(
            mgmt_name: str,
            command: str,
            *,
            domain: str | None = None,
            details_level: str = "standard",
            **kw: Any,
        ) -> Any:
            if command == "show-gateways-and-servers":
                observed_asset_details.append(details_level)
            return await orig_query(mgmt_name, command, domain=domain, details_level=details_level, **kw)

        fake_api.api_query = _spy_query  # type: ignore[method-assign]
        res_assets = await server.call_tool(
            "list_assets",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "details_level": "uid",
                "cache_mode": "live",
            },
        )
        assert res_assets.is_error is False
        assert observed_asset_details == ["full"]

        # 3. Live list_objects and list_services honor names and uids filters
        orig_query2 = fake_api.api_query

        async def _filter_query(
            mgmt_name: str,
            command: str,
            *,
            domain: str | None = None,
            details_level: str = "standard",
            **kw: Any,
        ) -> Any:
            if command == "show-hosts":
                from arodonata.core.models.common import ApiQueryResult

                return ApiQueryResult(
                    success=True,
                    objects=[
                        {"uid": "h-u1", "name": "HostOne", "type": "host", "ipv4-address": "10.0.0.1"},
                        {"uid": "h-u2", "name": "HostTwo", "type": "host", "ipv4-address": "10.0.0.2"},
                    ],
                    total=2,
                )
            if command == "show-services-tcp":
                from arodonata.core.models.common import ApiQueryResult

                return ApiQueryResult(
                    success=True,
                    objects=[
                        {"uid": "s-u1", "name": "TCP_1", "type": "service-tcp", "port": "81"},
                        {"uid": "s-u2", "name": "TCP_2", "type": "service-tcp", "port": "82"},
                    ],
                    total=2,
                )
            return await orig_query2(mgmt_name, command, domain=domain, details_level=details_level, **kw)

        fake_api.api_query = _filter_query  # type: ignore[method-assign]
        obj_res = _parse_tool_json(
            await server.call_tool(
                "list_objects",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["host"], "names": ["HostTwo"], "cache_mode": "live"},
            )
        )
        assert [o["uid"] for o in obj_res["objects"]] == ["h-u2"]
        svc_res = _parse_tool_json(
            await server.call_tool(
                "list_services",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["tcp"], "uids": ["s-u1"], "cache_mode": "live"},
            )
        )
        assert [o["name"] for o in svc_res["objects"]] == ["TCP_1"]


@pytest.mark.spec("SCN-MCP-019-3")
@pytest.mark.asyncio
async def test_scn_mcp_019_3_staged_store_lock_and_inflight_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-019-3: Concurrent cpcrud_apply eviction stays within MAX_STORED_PLANS and concurrent cpcrud_staged_session rejects in-flight duplicates."""
    import asyncio

    from arodonata.mcp.config import ArodonataMCPSettings
    from arodonata.mcp.tools import _common as mcp_common_mod
    from arodonata.mcp.tools import cpcrud as mcp_cpcrud_mod

    fake_api = MCPFakeApi()
    fake_api.unique_dedicated_sids = True
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    entered = asyncio.Event()
    release = asyncio.Event()
    orig_call = fake_api.api_call

    async def _slow_publish_api(
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kw: Any,
    ) -> Any:
        if command == "publish":
            entered.set()
            await release.wait()
        return await orig_call(mgmt_name, command, payload, **kw)

    async with ArodonataClient(settings, api=fake_api) as client:
        monkeypatch.setattr(mcp_cpcrud_mod, "MAX_STORED_PLANS", 2)
        monkeypatch.setattr(mcp_common_mod, "MAX_STORED_PLANS", 2)
        mcp_settings = ArodonataMCPSettings(cpcrud=True)
        server = create_mcp_server(client, mcp_settings=mcp_settings, auth_mode="host")
        await client.get_domains("mds1")

        # Stage 2 sessions as different callers under tight MAX_STORED_PLANS=2 -> 3rd succeeds without KeyError/overflow
        for idx in range(3):
            tpl = {
                "version": 1,
                "mgmt_name": "mds1",
                "domain": "Corp",
                "objects": [{"type": "host", "name": f"H_lock_{idx}", "ipv4-address": f"10.9.0.{idx + 1}"}],
            }
            with user_context(user_id=f"LOCK_U_{idx % 2}", client_id=f"LOCK_U_{idx % 2}"):
                p = _parse_tool_json(await server.call_tool("cpcrud_plan", {"template": tpl}))
                fake_api.staged_uid_sequence.append(f"sess-lock-{idx}")
                r = await server.call_tool(
                    "cpcrud_apply",
                    {"plan_id": p["plan_id"], "no_publish": True, "keep_session": True},
                )
                assert r.is_error is False

        # Concurrent cpcrud_staged_session on the same key must fail cleanly on the second call while first is in-flight
        fake_api.api_call = _slow_publish_api  # type: ignore[method-assign]
        with user_context(user_id="LOCK_U_0", client_id="LOCK_U_0"):
            t1 = asyncio.create_task(
                server.call_tool(
                    "cpcrud_staged_session",
                    {
                        "mgmt_name": "mds1",
                        "domain": "Corp",
                        "session_uid": "sess-lock-2",
                        "action": "publish",
                        "allow_stale": True,
                    },
                )
            )
            await entered.wait()
            t2 = await server.call_tool(
                "cpcrud_staged_session",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "session_uid": "sess-lock-2",
                    "action": "publish",
                    "allow_stale": True,
                },
            )
            assert t2.is_error is True
            assert "already being finalized concurrently" in _get_tool_text(t2)
            release.set()
            r1 = await t1
            assert r1.is_error is False


@pytest.mark.spec("SCN-MCP-020-2")
@pytest.mark.asyncio
async def test_mcp_show_rulebase_dynamic_domain_and_paginated_live_collection() -> None:
    """SCN-MCP-020-2: show_rulebase resolves domain dynamically (no 'default') and _fetch_live_collection paginates >500 items."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.core.models.rulebase import DomainRulebaseSnapshot, RulebaseLayerEntry, RulebasePackageLayerEntry

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    orig_query = fake_api.api_query
    query_limits: list[int] = []

    big_hosts = [
        {"uid": f"uid-h-{i}", "name": f"Host_{i:04d}", "type": "host", "ipv4-address": f"10.1.{i // 256}.{i % 256}"}
        for i in range(600)
    ]

    async def _paged_query(
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        limit: int = 500,
        **kw: Any,
    ) -> Any:
        if command == "show-hosts":
            query_limits.append(limit)
            return ApiQueryResult(success=True, objects=big_hosts, total=len(big_hosts))
        return await orig_query(mgmt_name, command, domain=domain, details_level=details_level, limit=limit, **kw)

    fake_api.api_query = _paged_query  # type: ignore[method-assign]

    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains([DomainInfo(id="mds1:RealDom", mgmt_name="mds1", uid="dr-1", name="RealDom")])
        await client.cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="RealDom",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="RealDom",
                        package_uid="pkg-real",
                        package_name="Corp_Pkg",
                        rulebase_type="access",
                        layer_uid="l-real",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1", domain_name="RealDom", uid="l-real", name="Network", rulebase_type="access"
                    )
                ],
            )
        )
        server = create_mcp_server(client, auth_mode="host")

        # 1. show_rulebase without `domain` resolves "RealDom" dynamically (never "default")
        cat = _parse_tool_json(await server.call_tool("show_rulebase", {"mgmt_name": "mds1", "cache_mode": "cache"}))
        assert cat["mode"] == "catalog"
        assert cat["domain"] == "RealDom"
        assert [p["name"] for p in cat["packages"]] == ["Corp_Pkg"]

        # 2. Live list_objects with names filter finds item at offset >= 500 via paginated api_query
        res_paged = _parse_tool_json(
            await server.call_tool(
                "list_objects",
                {
                    "mgmt_name": "mds1",
                    "domain": "RealDom",
                    "types": ["host"],
                    "names": ["Host_0555"],
                    "cache_mode": "live",
                },
            )
        )
        assert res_paged["total"] == 1
        assert res_paged["objects"][0]["name"] == "Host_0555"


@pytest.mark.spec("SCN-MCP-021-2")
@pytest.mark.asyncio
async def test_show_rulebase_catalog_hint_quota_rollback_and_known_domains_live_charge() -> None:
    """SCN-MCP-021-2: show_rulebase catalog emits hint_message + rolls back live quota on warm hit; get_known_domain_names charges live quota internally."""
    from arodonata.core.context import user_context
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.models.rulebase import (
        DomainRulebaseSnapshot,
        RulebaseLayerEntry,
        RulebasePackageLayerEntry,
    )
    from arodonata.mcp.config import ArodonataMCPSettings
    from arodonata.mcp.errors import (
        _ACTIVE_MCP_QUOTA_STATE,
        ToolFailure,
        _ActiveQuotaState,
        get_known_domain_names,
    )
    from arodonata.mcp.quota import MCPToolQuotaManager

    clock = [1000.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=20,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=MCPFakeApi(),
    ) as client:
        now_dt = client._now() if hasattr(client, "_now") else __import__("datetime").datetime.utcnow()
        await client.cache.upsert_domains([DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d1", name="Corp")])
        await client.cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="Corp",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg-1",
                        package_name="Corp_Pkg",
                        rulebase_type="access",
                        layer_uid="l-1",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1", domain_name="Corp", uid="l-1", name="Network", rulebase_type="access"
                    )
                ],
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="*",
                status="ok",
                synced_at=now_dt,
            )
        )

        server = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)
        with user_context(client_id="CAT_CLIENT", user_id="u1"):
            cat = _parse_tool_json(
                await server.call_tool(
                    "show_rulebase",
                    {"mgmt_name": "mds1", "domain": "Corp", "show_hits": True, "cache_mode": "smart"},
                )
            )
            assert cat["mode"] == "catalog"
            assert "Live-only parameters were ignored" in cat["hint_message"]
            assert "cached rulebase catalog" in cat["hint_message"]
            # General quota kept (1), unused live quota rolled back (0)
            gen_dq, live_dq = qm._get_buckets("CAT_CLIENT:u1")
            assert len(gen_dq) == 1
            assert len(live_dq) == 0

            # Live mode without live-only params triggers live refresh and uses accurate refreshed-catalog wording
            cat_live = _parse_tool_json(
                await server.call_tool(
                    "show_rulebase",
                    {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "live"},
                )
            )
            assert cat_live["mode"] == "catalog"
            assert "Live mode was ignored" in cat_live["hint_message"]
            assert "refreshed rulebase catalog" in cat_live["hint_message"]
            _, live_dq_after_live = qm._get_buckets("CAT_CLIENT:u1")
            assert len(live_dq_after_live) == 1

            # Live mode + live-only params mentions both and refreshed catalog
            cat_both = _parse_tool_json(
                await server.call_tool(
                    "show_rulebase",
                    {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "live", "show_hits": True},
                )
            )
            assert "Live mode and live-only parameters were ignored" in cat_both["hint_message"]
            assert "refreshed rulebase catalog" in cat_both["hint_message"]

    # 1b. Cold domains cache + warm rulebase cache: validate_domain_or_fail performs live get_domains(force),
    # so catalog path MUST NOT roll back the live quota unit consumed for that real live call.
    qm_dom_miss = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])
    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"),
        api=MCPFakeApi(),
    ) as client_dom_miss:
        # Intentionally leave domains table EMPTY while warming the rulebase cache for "Corp"
        await client_dom_miss.cache.replace_domain_rulebase(
            DomainRulebaseSnapshot(
                mgmt_name="mds1",
                domain_name="Corp",
                package_layers=[
                    RulebasePackageLayerEntry(
                        mgmt_name="mds1",
                        domain_name="Corp",
                        package_uid="pkg-1",
                        package_name="Corp_Pkg",
                        rulebase_type="access",
                        layer_uid="l-1",
                        layer_name="Network",
                        position=1,
                    )
                ],
                layers=[
                    RulebaseLayerEntry(
                        mgmt_name="mds1", domain_name="Corp", uid="l-1", name="Network", rulebase_type="access"
                    )
                ],
            )
        )
        await client_dom_miss.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="*",
                status="ok",
                synced_at=now_dt,
            )
        )
        srv_dom_miss = create_mcp_server(client_dom_miss, mcp_settings=mcp_cfg, quota_manager=qm_dom_miss)
        with user_context(client_id="CAT_DOM_MISS", user_id="u1"):
            cat_miss = _parse_tool_json(
                await srv_dom_miss.call_tool(
                    "show_rulebase",
                    {"mgmt_name": "mds1", "domain": "Corp", "show_hits": True, "cache_mode": "smart"},
                )
            )
            assert cat_miss["mode"] == "catalog"
            gen_dq_m, live_dq_m = qm_dom_miss._get_buckets("CAT_DOM_MISS:u1")
            assert len(gen_dq_m) == 1
            assert len(live_dq_m) == 1

    # 2. get_known_domain_names(..., refresh_if_empty=True) charges live quota internally on cold domain refresh
    qm2 = MCPToolQuotaManager(
        rate_limit_per_minute=20,
        live_rate_limit_per_minute=1,
        monotonic_fn=lambda: clock[0],
    )
    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"),
        api=MCPFakeApi(),
    ) as cold_client:
        state = _ActiveQuotaState(
            quota_manager=qm2,
            client_id="DOM_MISS:u2",
            tool_name="custom_tool",
            general_units_consumed=1,
            live_units_consumed=0,
        )
        tok = _ACTIVE_MCP_QUOTA_STATE.set(state)
        try:
            names = await get_known_domain_names(cold_client, "mds1", refresh_if_empty=True)
            assert isinstance(names, list)
            assert state.live_units_consumed == 1
            _, live_dq2 = qm2._get_buckets("DOM_MISS:u2")
            assert len(live_dq2) == 1
        finally:
            _ACTIVE_MCP_QUOTA_STATE.reset(tok)

        # When live quota is already exhausted (1/1), a second cold refresh raises ToolFailure rate_limit_exceeded
        qm2_exhausted = MCPToolQuotaManager(
            rate_limit_per_minute=20,
            live_rate_limit_per_minute=1,
            monotonic_fn=lambda: clock[0],
        )
        qm2_exhausted.check_and_consume("DOM_MISS:u3", is_live=True)
        async with ArodonataClient(
            ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"),
            api=MCPFakeApi(),
        ) as cold_client2:
            state2 = _ActiveQuotaState(
                quota_manager=qm2_exhausted,
                client_id="DOM_MISS:u3",
                tool_name="custom_tool",
                general_units_consumed=1,
                live_units_consumed=0,
            )
            tok2 = _ACTIVE_MCP_QUOTA_STATE.set(state2)
            try:
                with pytest.raises(ToolFailure, match="Rate limit exceeded"):
                    await get_known_domain_names(cold_client2, "mds1", refresh_if_empty=True)
            finally:
                _ACTIVE_MCP_QUOTA_STATE.reset(tok2)


@pytest.mark.spec("SCN-MCP-021-3")
@pytest.mark.asyncio
async def test_failed_api_call_logout_still_cleans_up_and_cross_worker_plan_wording() -> None:
    """SCN-MCP-021-3: Failed/raising api_call('logout') still executes shielded logout_sid(); cross-worker plan rejection clarifies process-local HMAC keys."""
    from arodonata.core.context import user_context
    from arodonata.core.models.domains import DomainInfo

    logout_sid_calls: list[str] = []
    logout_mode: dict[str, str] = {"mode": "fail_result"}

    class _LogoutTestApi(MCPFakeApi):
        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return (f"sid-ded-{logout_mode['mode']}", "10.0.0.1")

        async def logout_sid(self, _mgmt: str, sid: str, **_kw: Any) -> bool:
            logout_sid_calls.append(sid)
            return True

        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
        ) -> ApiCallResult:
            if command == "logout":
                if logout_mode["mode"] == "fail_result":
                    return ApiCallResult(
                        success=False, status_code=500, error_code="err_logout", error_message="logout failed"
                    )
                if logout_mode["mode"] == "raise_exc":
                    raise RuntimeError("socket reset during logout")
                return ApiCallResult(success=True, status_code=200, data={"message": "OK"})
            return await super().api_call(mgmt_name, command, payload, **kwargs)

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"),
        api=_LogoutTestApi(),
    ) as client:
        await client.cache.upsert_domains([DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d1", name="Corp")])
        srv_w1 = create_mcp_server(client, auth_mode="host", allow_write_api=True, cpcrud=True)
        srv_w2 = create_mcp_server(client, auth_mode="host", allow_write_api=True, cpcrud=True)

        # 1a. api_call("logout") returning success=False MUST still invoke shielded logout_sid()
        logout_mode["mode"] = "fail_result"
        res_fail = await srv_w1.call_tool("api_call", {"mgmt_name": "mds1", "domain": "Corp", "command": "logout"})
        assert res_fail.is_error is True
        assert "sid-ded-fail_result" in logout_sid_calls

        # 1b. api_call("logout") raising exception MUST still invoke shielded logout_sid()
        logout_mode["mode"] = "raise_exc"
        res_exc = await srv_w1.call_tool("api_call", {"mgmt_name": "mds1", "domain": "Corp", "command": "logout"})
        assert res_exc.is_error is True
        assert "sid-ded-raise_exc" in logout_sid_calls

        # 1c. api_call("logout") succeeding does NOT double-call logout_sid()
        logout_sid_calls.clear()
        logout_mode["mode"] = "ok"
        res_ok = await srv_w1.call_tool("api_call", {"mgmt_name": "mds1", "domain": "Corp", "command": "logout"})
        assert res_ok.is_error is False
        assert logout_sid_calls == []

        # 2. Plan signed by worker 1 rejected by worker 2 with explicit cross-worker/post-restart process-local wording
        with user_context(client_id="W_CLIENT", user_id="u1"):
            plan_w1 = _parse_tool_json(
                await srv_w1.call_tool(
                    "cpcrud_plan",
                    {
                        "template": {
                            "version": 1,
                            "mgmt_name": "mds1",
                            "domain": "Corp",
                            "objects": [{"name": "H_Worker1", "type": "host", "ipv4-address": "10.70.0.1"}],
                        }
                    },
                )
            )
            rej_w2 = await srv_w2.call_tool("cpcrud_apply", {"plan": plan_w1})
            assert rej_w2.is_error is True
            rej_text = rej_w2.content[0].text
            assert "process-local" in rej_text
            assert "cross-worker" in rej_text


@pytest.mark.spec("SCN-CACHE-006-3")
@pytest.mark.asyncio
async def test_mcp_list_objects_uses_settings_default_object_types() -> None:
    """SCN-CACHE-006-3: MCP list_objects(types=None) honors ArodonataSettings.default_object_types."""
    from arodonata import APPLICATION_SITE_OBJECT_TYPES, DEFAULT_OBJECT_TYPES

    class _AppSiteMcpApi(MCPFakeApi):
        async def api_query(
            self,
            mgmt_name: str,
            command: str,
            *,
            domain: str | None = None,
            details_level: str = "standard",
            payload: dict[str, Any] | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            limit: int = 300,
        ) -> ApiQueryResult:
            if command == "show-application-sites":
                self.queries.append((mgmt_name, command, domain))
                return ApiQueryResult(
                    success=True,
                    objects=[
                        {
                            "uid": "site-mcp-1",
                            "name": "MCP_Win_Update",
                            "type": "application-site",
                            "primary-category": "Custom_Application_Site",
                            "url-list": [r"\.windowsupdate\.com"],
                            "urls-defined-as-regular-expression": True,
                        }
                    ],
                    total=1,
                )
            return await super().api_query(
                mgmt_name,
                command,
                domain=domain,
                details_level=details_level,
                payload=payload,
                sid=sid,
                server_ip=server_ip,
                limit=limit,
            )

    fake_api = _AppSiteMcpApi()
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="secret",
        default_object_types=[*DEFAULT_OBJECT_TYPES, *APPLICATION_SITE_OBJECT_TYPES],
    )
    async with ArodonataClient(settings, api=fake_api) as client:
        server = create_mcp_server(client, auth_mode="host")

        # 1. smart mode with types=None syncs configured default_object_types including application-site*
        smart_env = _parse_tool_json(
            await server.call_tool("list_objects", {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "smart"})
        )
        smart_names = {item["name"] for item in smart_env["objects"]}
        assert "MCP_Win_Update" in smart_names
        queried_cmds = {cmd for _, cmd, _ in fake_api.queries}
        assert "show-application-sites" in queried_cmds
        assert "show-application-site-categories" in queried_cmds
        assert "show-application-site-groups" in queried_cmds

        # 2. live mode with types=None also queries configured default_object_types
        fake_api.queries.clear()
        live_env = _parse_tool_json(
            await server.call_tool("list_objects", {"mgmt_name": "mds1", "domain": "Corp", "cache_mode": "live"})
        )
        assert live_env["source"] == "live"
        assert "MCP_Win_Update" in {item["name"] for item in live_env["objects"]}
        assert any(cmd == "show-application-sites" for _, cmd, _ in fake_api.queries)


@pytest.mark.spec("SCN-MCP-022-2")
@pytest.mark.asyncio
async def test_warm_include_global_false_ignores_stale_global_and_staged_ownership_runs_before_domain_probe() -> None:
    """SCN-MCP-022-2: Stale Global is ignored when include_global=False; staged session rejects foreign UID pre-API."""
    from datetime import timedelta

    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=300)
    client = ArodonataClient(settings=settings, engine="sqlite+aiosqlite:///:memory:", api=fake_api)  # type: ignore[arg-type]
    await client.initialize()
    try:
        now_ts = utc_now().replace(microsecond=0)
        orig_api_call = fake_api.api_call

        async def _pub1_api_call(mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kw: Any) -> Any:
            if command == "show-domains":
                return ApiCallResult(
                    success=True,
                    data={"objects": [{"uid": "d-c", "name": "Corp", "type": "domain"}]},
                )
            if command == "show-last-published-session":
                return ApiCallResult(
                    success=True,
                    data={"uid": "pub-1", "publish-time": {"iso-8601": now_ts.strftime("%Y-%m-%dT%H:%M:%SZ")}},
                )
            return await orig_api_call(mgmt_name, command, payload, **kw)

        fake_api.api_call = _pub1_api_call  # type: ignore[method-assign]
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-c", name="Corp", active_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d-g", name="Global", active_ip="10.0.0.1"),
            ]
        )
        await client.cache.upsert_objects(
            [
                CPObject(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    uid="h-loc-1",
                    name="Local_Host",
                    type="host",
                    ipv4_address="10.1.1.10",
                )
            ]
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="",
                scope="domains",
                item_type="*",
                synced_at=now_ts - timedelta(seconds=10),
                status="ok",
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                last_session_uid="pub-1",
                last_published_at=now_ts,
                synced_at=now_ts - timedelta(seconds=10),
                status="ok",
            )
        )
        # Global slice is very stale (1000s ago) and never touched when include_global=False
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Global",
                scope="objects",
                item_type="host",
                last_session_uid="pub-0",
                synced_at=now_ts - timedelta(seconds=1000),
                status="ok",
            )
        )

        qm = MCPToolQuotaManager(rate_limit_per_minute=20, live_rate_limit_per_minute=2)
        server = create_mcp_server(client, auth_mode="host", allow_write_api=True, cpcrud=True, quota_manager=qm)
        with user_context(user_id="u1", client_id="WARM_ISO_CLIENT"):
            res = _parse_tool_json(
                await server.call_tool(
                    "list_objects",
                    {"mgmt_name": "mds1", "types": ["host"], "include_global": False, "cache_mode": "smart"},
                )
            )
            assert [o["name"] for o in res["objects"]] == ["Local_Host"]
            assert qm.live_bucket_count("WARM_ISO_CLIENT:u1") == 0
            assert res["cache_age_seconds"] is not None
            assert res["cache_age_seconds"] < 100.0

            # Foreign / unknown staged session_uid fails BEFORE calling live show-domains for NonExistentDom
            calls_before = len(fake_api.calls)
            res_foreign = await server.call_tool(
                "cpcrud_staged_session",
                {
                    "session_uid": "foreign-session-999",
                    "action": "publish",
                    "mgmt_name": "mds1",
                    "domain": "NonExistentDom",
                },
            )
            assert res_foreign.is_error is True
            assert "Unknown or foreign staged session_uid" in res_foreign.content[0].text  # type: ignore[union-attr]
            assert len(fake_api.calls) == calls_before
    finally:
        await client.close()


@pytest.mark.spec("SCN-MCP-022-3")
@pytest.mark.asyncio
async def test_staged_cancellation_clears_inflight_key_and_live_show_object_uses_name_capable_command() -> None:
    """SCN-MCP-022-3: Cancelled cpcrud_staged_session clears in_flight_staged_keys; non-UUID show_object avoids show-object(uid=name)."""
    import asyncio

    from arodonata.core.models.domains import DomainInfo

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    client = ArodonataClient(settings=settings, engine="sqlite+aiosqlite:///:memory:", api=fake_api)  # type: ignore[arg-type]
    await client.initialize()
    try:
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-c", name="Corp", active_ip="10.0.0.1")])

        orig_api_call = fake_api.api_call
        seen_api_calls: list[tuple[str, dict[str, Any] | None]] = []

        async def _show_generic_api_call(
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kw: Any,
        ) -> ApiCallResult:
            seen_api_calls.append((command, payload))
            if command == "show-generic-objects" and (payload or {}).get("name") == "MyWebHost":
                return ApiCallResult(
                    success=True,
                    data={"objects": [{"uid": "u-web-99", "name": "MyWebHost", "type": "host"}]},
                )
            return await orig_api_call(mgmt_name, command, payload, **kw)

        fake_api.api_call = _show_generic_api_call  # type: ignore[method-assign]
        server = create_mcp_server(client, auth_mode="host", allow_write_api=True, cpcrud=True)

        # 1. Non-UUID live show_object routes via show-generic-objects(name=...), never show-object(uid=name)
        live_res = _parse_tool_json(
            await server.call_tool(
                "show_object",
                {"uid_or_name": "MyWebHost", "mgmt_name": "mds1", "domain": "Corp", "cache_mode": "live"},
            )
        )
        assert live_res["object"]["uid"] == "u-web-99"
        assert not any(cmd == "show-object" and (pl or {}).get("uid") == "MyWebHost" for cmd, pl in seen_api_calls)
        assert any(
            cmd == "show-generic-objects" and (pl or {}).get("name") == "MyWebHost" for cmd, pl in seen_api_calls
        )

        # 2. Cancelling cpcrud_staged_session clears in_flight_staged_keys synchronously so retry is NOT stuck
        await client.cache.replace_domain_objects(
            "mds1",
            "Corp",
            [
                CPObject(
                    mgmt_name="mds1", domain_name="Corp", uid="h-ex", name="H_Ex", type="host", ipv4_address="10.1.1.1"
                )
            ],
            types=["host"],
        )
        from datetime import datetime as _dt

        from arodonata.core.models.domains import DomainSyncState
        from arodonata.cpcrud.models import StagedSessionInfo

        for dom in ("Corp", "Global"):
            await client.cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dom,
                    scope="objects",
                    item_type="host",
                    last_session_uid="pub-1",
                    last_published_at=_dt(2026, 10, 24, 8, 0, 0),
                    status="ok",
                )
            )
        # Apply with no_publish=True, keep_session=True to register a staged session cleanly via cpcrud tool
        entered_publish = asyncio.Event()
        release_publish = asyncio.Event()

        async def _slow_publish(
            mgmt_name: str,
            domain_name: str,
            *,
            session_uid: str,
            **_kw: Any,
        ) -> ApiCallResult:
            if not entered_publish.is_set():
                entered_publish.set()
                await release_publish.wait()
            return ApiCallResult(success=True, data={"uid": session_uid, "task-id": "t-1"})

        staged_uid = "staged-cancel-uid-1"

        with user_context(user_id="u1", client_id="STAGED_CANCEL_USER"):
            plan_res = _parse_tool_json(
                await server.call_tool(
                    "cpcrud_plan",
                    {
                        "mgmt_name": "mds1",
                        "domain": "Corp",
                        "template": {"objects": [{"type": "host", "name": "NewH", "ipv4-address": "10.2.3.4"}]},
                    },
                )
            )
            orig_apply = client.cpcrud.apply
            orig_pub_staged = client.cpcrud.publish_staged_session

            async def _fake_apply(*_a: Any, **_kw: Any) -> Any:
                from arodonata.cpcrud.models import ApplyReport

                return ApplyReport(
                    plan_id=plan_res["plan_id"],
                    success=True,
                    staged_sessions=[
                        StagedSessionInfo(
                            mgmt_name="mds1",
                            domain_name="Corp",
                            session_uid=staged_uid,
                            sid="sid-staged-1",
                            server_ip="10.0.0.1",
                        )
                    ],
                )

            client.cpcrud.apply = _fake_apply  # type: ignore[method-assign]
            try:
                apply_res = _parse_tool_json(
                    await server.call_tool(
                        "cpcrud_apply",
                        {"plan": plan_res, "no_publish": True, "keep_session": True},
                    )
                )
                assert apply_res["staged_sessions"][0]["session_uid"] == staged_uid
            finally:
                client.cpcrud.apply = orig_apply  # type: ignore[method-assign]

            client.cpcrud.publish_staged_session = _slow_publish  # type: ignore[method-assign]
            try:
                task = asyncio.create_task(
                    server.call_tool(
                        "cpcrud_staged_session",
                        {"session_uid": staged_uid, "action": "publish", "mgmt_name": "mds1", "domain": "Corp"},
                    )
                )
                await entered_publish.wait()
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task

                # Retrying immediately succeeds (key was discarded synchronously, never leaked as staged_session_in_flight)
                release_publish.set()
                retry_res = _parse_tool_json(
                    await server.call_tool(
                        "cpcrud_staged_session",
                        {"session_uid": staged_uid, "action": "publish", "mgmt_name": "mds1", "domain": "Corp"},
                    )
                )
                assert retry_res["published"] is True
            finally:
                client.cpcrud.publish_staged_session = orig_pub_staged  # type: ignore[method-assign]

        # SCN-CPCRUD-030-3: cpcrud_apply rejects retry_remaining > 0 alongside no_publish=True
        bad_retry = await server.call_tool(
            "cpcrud_apply",
            {"plan": plan_res, "no_publish": True, "retry_remaining": 1},
        )
        assert bad_retry.is_error is True
        assert "no_publish" in _get_tool_text(bad_retry)
    finally:
        await client.close()


@pytest.mark.spec("SCN-MCP-023-1")
@pytest.mark.asyncio
async def test_staged_registry_lock_cancellation_and_eviction_loop_shielded(tmp_path: Path) -> None:
    """SCN-MCP-023-1: StagedSessionRegistry shields batch discard on lock cancellation and mid-eviction cancellation."""
    import asyncio

    from arodonata.cpcrud.models import StagedSessionInfo
    from arodonata.mcp.tools._cpcrud_registry import PlanStore, StagedSessionRegistry

    registry = StagedSessionRegistry(max_entries=2)
    discarded_uids: list[str] = []
    first_discard_entered = asyncio.Event()
    allow_first_discard = asyncio.Event()

    class _FakeCpcrud:
        async def discard_staged_session(
            self,
            _m: str,
            _d: str,
            *,
            session_uid: str,
            sid: str | None = None,
            server_ip: str | None = None,
            force_disconnect: bool = False,
        ) -> Any:
            _ = (sid, server_ip, force_disconnect)
            if session_uid == "ev-1":
                first_discard_entered.set()
                await allow_first_discard.wait()
            discarded_uids.append(session_uid)
            return ApiCallResult(success=True, data={})

    class _FakeCache:
        async def list_sids(self, **_kw: Any) -> list[Any]:
            return []

    class _FakeClient:
        cpcrud = _FakeCpcrud()
        cache = _FakeCache()

    fake_client = _FakeClient()

    # 1. Pre-populate 2 staged entries so inserting 2 new ones triggers 2 evictions
    for suid in ("ev-1", "ev-2"):
        registry.sessions[("caller-1", "mds1", "Corp", suid)] = StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-{suid}",
            server_ip="10.0.0.1",
            session_uid=suid,
            owner_key="caller-1",
        )

    new_batch = [
        StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-{suid}",
            server_ip="10.0.0.1",
            session_uid=suid,
            owner_key="caller-1",
        )
        for suid in ("new-1", "new-2")
    ]

    # Cancel caller mid-eviction loop while ev-1 discard is running -> BOTH ev-1 AND ev-2 finish discarding!
    task_ev = asyncio.create_task(registry.store_batch(fake_client, "caller-1", new_batch))  # type: ignore[arg-type]
    await first_discard_entered.wait()
    task_ev.cancel()
    allow_first_discard.set()
    with pytest.raises(asyncio.CancelledError):
        await task_ev
    # Give shielded loop a turn to complete ev-2 discard
    await asyncio.sleep(0.05)
    assert discarded_uids == ["ev-1", "ev-2"]

    # 2. Cancelled while waiting on registry.lock -> newly created batch sessions are still discarded!
    discarded_uids.clear()
    cancel_batch = [
        StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid="sid-c1",
            server_ip="10.0.0.1",
            session_uid="c-1",
            owner_key="caller-1",
        )
    ]
    async with registry.lock:
        task_lock = asyncio.create_task(registry.store_batch(fake_client, "caller-1", cancel_batch))  # type: ignore[arg-type]
        await asyncio.sleep(0.01)
        task_lock.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task_lock
    assert discarded_uids == ["c-1"]
    assert isinstance(PlanStore(), PlanStore)


@pytest.mark.spec("SCN-MCP-024-1")
@pytest.mark.asyncio
async def test_cache_control_refresh_enforces_explicit_type_caps_and_charges_per_type_quota() -> None:
    """SCN-MCP-024-1 (DA-004): cache_control(action='refresh') caps explicit unique types at 20 and charges type_count quota."""
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=2)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota)

        # 1. >20 explicit object types rejected before any live call or quota exhaustion
        many_types = [
            "host",
            "network",
            "address-range",
            "group",
            "multicast-address-range",
            "group-with-exclusion",
            "security-zone",
            "time",
            "time-group",
            "dynamic-object",
            "dns-domain",
            "application-site",
            "application-site-category",
            "application-site-group",
            "simple-gateway",
            "simple-cluster",
            "checkpoint-host",
            "cluster-member",
            "vsx-gateway",
            "vsx-cluster",
            "access-role",
        ]
        cap_res = await server.call_tool(
            "cache_control",
            {
                "action": "refresh",
                "mgmt_name": "mds1",
                "domain": "Corp",
                "scope": "objects",
                "types": many_types,
                "mode": "force",
            },
        )
        assert cap_res.is_error is True

        # 2. Alias deduplication ("range" + "address-range" -> "address-range") charges len(["address-range", "host"]) == 2
        ok_res = await server.call_tool(
            "cache_control",
            {
                "action": "refresh",
                "mgmt_name": "mds1",
                "domain": "Corp",
                "scope": "objects",
                "types": ["range", "address-range", "host"],
                "mode": "force",
            },
        )
        assert ok_res.is_error is False

        # Bucket (limit=2) is now exhausted -> another live call fails with quota error
        exhausted_res = await server.call_tool(
            "cache_control",
            {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "force"},
        )
        assert exhausted_res.is_error is True


@pytest.mark.spec("SCN-MCP-024-2")
@pytest.mark.asyncio
async def test_show_rulebase_multi_or_zero_domain_error_preserves_live_domain_refresh_quota() -> None:
    """SCN-MCP-024-2 (DA-010): show_rulebase preserves live quota charge when domain discovery hit live show-domains."""
    from arodonata.core.context import user_context
    from arodonata.core.models.common import ApiCallResult
    from arodonata.mcp.config import ArodonataMCPSettings
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()

    async def _multi_dom_api_call(
        mgmt: str,
        cmd: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        **_kw: Any,
    ) -> ApiCallResult:
        if cmd == "show-domains":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {"uid": "d1", "name": "Corp", "type": "domain"},
                        {"uid": "d2", "name": "Branch", "type": "domain"},
                    ],
                    "total": 2,
                },
            )
        return await MCPFakeApi.api_call(fake_api, mgmt, cmd, payload, domain=domain, **_kw)

    fake_api.api_call = _multi_dom_api_call  # type: ignore[method-assign]
    mcp_cfg = ArodonataMCPSettings(auth_mode="host", tool_rate_limit_per_minute=20, live_tool_rate_limit_per_minute=1)
    qm = MCPToolQuotaManager.from_settings(mcp_cfg)

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"), api=fake_api
    ) as client:
        server = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)
        with user_context(user_id="u1", client_id="RB_DOM_QUOTA"):
            err_res = await server.call_tool("show_rulebase", {"mgmt_name": "mds1", "cache_mode": "smart"})
            assert err_res.is_error is True

            # Because live show-domains ran (live_domain_refresh=True), quota=1 MUST stay charged
            next_live = await server.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "force"},
            )
            assert next_live.is_error is True
            assert _parse_tool_json(next_live)["error_code"] == "rate_limit_exceeded"
            assert "rate limit" in _parse_tool_json(next_live)["message"].lower()


@pytest.mark.spec("SCN-MCP-024-3")
@pytest.mark.asyncio
async def test_show_object_generic_object_routes_non_uuid_to_plural_and_uuid_to_singular() -> None:
    """SCN-MCP-024-3 (DA-015): generic-object uses show-generic-objects(name=...) for names and show-generic-object(uid=...) for UUIDs."""
    from arodonata.core.models.common import ApiCallResult

    fake_api = MCPFakeApi()
    seen_calls: list[tuple[str, dict[str, Any] | None]] = []
    orig_api_call = fake_api.api_call

    async def _recording_api_call(
        mgmt: str,
        cmd: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        **kw: Any,
    ) -> ApiCallResult:
        seen_calls.append((cmd, payload))
        if cmd == "show-generic-objects":
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "11111111-2222-3333-4444-555555555555", "name": "MyGenObj", "type": "host"}]},
            )
        if cmd == "show-generic-object":
            return ApiCallResult(
                success=True,
                data={"uid": "11111111-2222-3333-4444-555555555555", "name": "MyGenObj", "type": "host"},
            )
        return await orig_api_call(mgmt, cmd, payload, domain=domain, **kw)

    fake_api.api_call = _recording_api_call  # type: ignore[method-assign]
    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"), api=fake_api
    ) as client:
        server = create_mcp_server(client, auth_mode="host")
        res_name = _parse_tool_json(
            await server.call_tool(
                "show_object",
                {
                    "uid_or_name": "MyGenObj",
                    "obj_type": "generic-object",
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "cache_mode": "live",
                },
            )
        )
        assert res_name["object"]["uid"] == "11111111-2222-3333-4444-555555555555"
        assert any(cmd == "show-generic-objects" and (pl or {}).get("name") == "MyGenObj" for cmd, pl in seen_calls)
        assert not any(cmd == "show-generic-object" and (pl or {}).get("name") == "MyGenObj" for cmd, pl in seen_calls)

        seen_calls.clear()
        res_uid = _parse_tool_json(
            await server.call_tool(
                "show_object",
                {
                    "uid_or_name": "11111111-2222-3333-4444-555555555555",
                    "obj_type": "generic-object",
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "cache_mode": "live",
                },
            )
        )
        assert res_uid["object"]["name"] == "MyGenObj"
        assert any(
            cmd == "show-generic-object" and (pl or {}).get("uid") == "11111111-2222-3333-4444-555555555555"
            for cmd, pl in seen_calls
        )


@pytest.mark.spec("SCN-MCP-019-4")
async def test_scn_mcp_019_4_search_and_query_charge_every_scope_under_final_eff_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-019-4: search_objects/query_objects compute the final effective mode across scopes first, then charge EVERY scope against it (rolling back pre-charged slots on failure) before executing any scope."""
    from datetime import timedelta

    import arodonata.mcp.tools.objects as objects_mod
    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.models.objects import CPObject
    from arodonata.mcp.quota import MCPToolQuotaManager

    real_enforce = objects_mod._enforce_live_quota_if_sync_required
    old_t = utc_now() - timedelta(seconds=7200)
    fresh_t = utc_now() - timedelta(seconds=60)

    async def _seed_domains(client: ArodonataClient) -> None:
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="dom-corp", name="Corp")])

    # (a) cache_mode="cache" with an uninitialized objects scope (upgraded to "smart") and a stale-but-initialized
    #     assets scope: the stale scope MUST charge under the upgraded effective mode, never under "cache".
    fake_a = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_a) as client:
        await _seed_domains(client)
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="assets", item_type="*", synced_at=old_t, status="ok"
            )
        )
        quota_a = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server_a = create_mcp_server(client, auth_mode="host", quota_manager=quota_a)
        seen_a: list[tuple[str, str, bool]] = []

        async def spy_a(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            charged = await real_enforce(cli, mgmt, dom, scope, mode, **kw)
            seen_a.append((str(scope), str(mode), charged))
            return charged

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", spy_a)
        await server_a.call_tool(
            "search_objects",
            {"query": "Web", "domain": "Corp", "types": ["host", "simple-gateway"], "cache_mode": "cache"},
        )
        assert seen_a == [("objects", "smart", True), ("assets", "smart", True)]
        # The invocation-level live bucket dedups repeated per-scope charges (delta semantics)
        assert quota_a.live_bucket_count("anonymous") == 1
        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)

    # (b) An uninitialized scope alone is charged once under the upgraded effective mode.
    fake_b = MCPFakeApi()
    async with ArodonataClient(settings, api=fake_b) as client:
        await _seed_domains(client)
        quota_b = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server_b = create_mcp_server(client, auth_mode="host", quota_manager=quota_b)
        seen_b: list[tuple[str, str, bool]] = []

        async def spy_b(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            charged = await real_enforce(cli, mgmt, dom, scope, mode, **kw)
            seen_b.append((str(scope), str(mode), charged))
            return charged

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", spy_b)
        await server_b.call_tool(
            "search_objects", {"query": "Web", "domain": "Corp", "types": ["host"], "cache_mode": "cache"}
        )
        assert seen_b == [("objects", "smart", True)]
        assert quota_b.live_bucket_count("anonymous") == 1
        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)

    # (c) An all-warm "cache" call charges nothing for any scope.
    fake_c = MCPFakeApi()
    async with ArodonataClient(settings, api=fake_c) as client:
        await _seed_domains(client)
        await client.cache.upsert_objects(
            [
                CPObject.from_cp_dict(
                    "mds1", "Corp", {"uid": "h-warm", "name": "Web_warm", "type": "host", "ipv4-address": "10.9.9.9"}
                )
            ]
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="objects", item_type="*", synced_at=fresh_t, status="ok"
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="assets", item_type="*", synced_at=fresh_t, status="ok"
            )
        )
        quota_c = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server_c = create_mcp_server(client, auth_mode="host", quota_manager=quota_c)
        seen_c: list[tuple[str, str, bool]] = []

        async def spy_c(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            charged = await real_enforce(cli, mgmt, dom, scope, mode, **kw)
            seen_c.append((str(scope), str(mode), charged))
            return charged

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", spy_c)
        res_c = await server_c.call_tool(
            "search_objects",
            {"query": "Web", "domain": "Corp", "types": ["host", "simple-gateway"], "cache_mode": "cache"},
        )
        assert seen_c == [("objects", "cache", False), ("assets", "cache", False)]
        assert quota_c.live_bucket_count("anonymous") == 0
        assert res_c.is_error is False
        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)

    # (d) A charge failure on the second scope rolls back the first scope's pre-charged slot before any execution.
    fake_d = MCPFakeApi()
    async with ArodonataClient(settings, api=fake_d) as client:
        await _seed_domains(client)
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="assets", item_type="*", synced_at=old_t, status="ok"
            )
        )
        quota_d = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server_d = create_mcp_server(client, auth_mode="host", quota_manager=quota_d)
        executed_d: list[bool] = []

        async def flaky_enforce(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            if scope == "assets":
                raise RuntimeError("charge backend exploded")
            return await real_enforce(cli, mgmt, dom, scope, mode, **kw)

        async def recorder(*args: Any, **kwargs: Any) -> Any:
            executed_d.append(True)
            raise RuntimeError("execution must not run after a charge failure")

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", flaky_enforce)
        monkeypatch.setattr(client, "search_objects", recorder)
        res_d = await server_d.call_tool(
            "search_objects",
            {"query": "Web", "domain": "Corp", "types": ["host", "simple-gateway"], "cache_mode": "cache"},
        )
        assert res_d.is_error is True
        assert executed_d == []  # no scope executed after the charge failure
        assert quota_d.live_bucket_count("anonymous") == 0  # pre-charged slot rolled back
        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)

    # (e) query_objects charges every scope (objects uninitialized + services/assets stale) under the upgraded mode.
    fake_e = MCPFakeApi()
    async with ArodonataClient(settings, api=fake_e) as client:
        await _seed_domains(client)
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="services", item_type="*", synced_at=old_t, status="ok"
            )
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Corp", scope="assets", item_type="*", synced_at=old_t, status="ok"
            )
        )
        quota_e = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server_e = create_mcp_server(client, auth_mode="host", quota_manager=quota_e)
        seen_e: list[tuple[str, str, bool]] = []

        async def spy_e(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            charged = await real_enforce(cli, mgmt, dom, scope, mode, **kw)
            seen_e.append((str(scope), str(mode), charged))
            return charged

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", spy_e)
        await server_e.call_tool(
            "query_objects",
            {"domain": "Corp", "types": ["host", "service-tcp", "simple-gateway"], "cache_mode": "cache"},
        )
        assert [(s, m) for s, m, _ in seen_e] == [("objects", "smart"), ("services", "smart"), ("assets", "smart")]
        assert all(charged for _, _, charged in seen_e)
        assert quota_e.live_bucket_count("anonymous") == 1  # deduped intra-invocation charge
        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)


@pytest.mark.spec("SCN-MCP-022-1")
@pytest.mark.asyncio
async def test_domain_omitted_force_show_rulebase_charges_proportional_fanout_quota() -> None:
    """DA-006 (SCN-MCP-022-1): show_rulebase(domain=None, layer=..., cache_mode="force") charges proportional multi-domain fan-out quota and rejects when the fan-out exceeds the live limit."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.mcp.quota import MCPToolQuotaManager

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="DomA"),
                DomainInfo(mgmt_name="mds1", uid="d2", name="DomB"),
            ]
        )
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=5)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota)

        # 1. First force run charges the proportional fan-out: 2 cached domains x 2 scopes (package + rulebase) = 4 live slots.
        await server.call_tool(
            "show_rulebase", {"mgmt_name": "mds1", "layer": "nonexistent-layer", "cache_mode": "force"}
        )
        assert quota.live_bucket_count("anonymous") == 4

        # 2. Same window, fan-out cost now exceeds what the remaining live quota can cover -> upfront rejection.
        calls_before = len(fake_api.calls)
        denied = await server.call_tool(
            "show_rulebase", {"mgmt_name": "mds1", "layer": "nonexistent-layer", "cache_mode": "force"}
        )
        assert denied.is_error is True
        assert "rate_limit_exceeded" in _get_tool_text(denied)
        assert quota.live_bucket_count("anonymous") == 4  # pre-charged guard slot rolled back, no slot leak
        assert len(fake_api.calls) == calls_before  # rejected before any live Management API call


@pytest.mark.spec("SCN-MCP-023-1")
@pytest.mark.asyncio
async def test_store_batch_awaits_bounded_cleanup_before_propagating_cancellation_and_cap_failure() -> None:
    """DA-014 (SCN-MCP-023-1): store_batch() awaits shielded cleanup to completion before CancelledError or the capacity ToolFailure propagates."""
    import asyncio

    from arodonata.cpcrud.models import StagedSessionInfo
    from arodonata.mcp.tools._cpcrud_registry import StagedSessionRegistry

    discarded_uids: list[str] = []
    slow_discard_entered = asyncio.Event()
    allow_slow_discard = asyncio.Event()

    class _FakeCpcrud:
        async def discard_staged_session(
            self,
            _m: str,
            _d: str,
            *,
            session_uid: str,
            sid: str | None = None,
            server_ip: str | None = None,
            force_disconnect: bool = False,
        ) -> Any:
            _ = (sid, server_ip, force_disconnect)
            discarded_uids.append(session_uid)
            if session_uid == "slow-1":
                slow_discard_entered.set()
                await allow_slow_discard.wait()
            return ApiCallResult(success=True, data={})

    class _FakeCache:
        async def list_sids(self, **_kw: Any) -> list[Any]:
            return []

    class _FakeClient:
        cpcrud = _FakeCpcrud()
        cache = _FakeCache()

    def _info(suid: str) -> StagedSessionInfo:
        return StagedSessionInfo(
            mgmt_name="mds1",
            domain_name="Corp",
            sid=f"sid-{suid}",
            server_ip="10.0.0.1",
            session_uid=suid,
            owner_key="caller-1",
        )

    fake_client = _FakeClient()

    # 1. Mid-eviction cancellation: cleanup must complete INLINE (bounded shielded wait), i.e. both popped
    #    sessions are already discarded when the CancelledError surfaces (no detached tail task).
    registry = StagedSessionRegistry(max_entries=2)
    registry.sessions[("caller-1", "mds1", "Corp", "slow-1")] = _info("slow-1")
    registry.sessions[("caller-1", "mds1", "Corp", "tail-2")] = _info("tail-2")
    task_ev = asyncio.create_task(registry.store_batch(fake_client, "caller-1", [_info("new-1"), _info("new-2")]))  # type: ignore[arg-type]
    await slow_discard_entered.wait()
    task_ev.cancel()
    allow_slow_discard.set()
    with pytest.raises(asyncio.CancelledError):
        await task_ev
    assert discarded_uids == ["slow-1", "tail-2"]  # no grace sleep: cleanup was awaited before re-raise

    # 2. Cancellation during the capacity-rejection discard of the new batch: the new sessions are fully
    #    discarded before the CancelledError surfaces instead of leaking open server sessions.
    discarded_uids.clear()
    slow_discard_entered.clear()
    allow_slow_discard.clear()
    registry_cap = StagedSessionRegistry(max_entries=1)
    task_cap = asyncio.create_task(
        registry_cap.store_batch(fake_client, "caller-1", [_info("slow-1"), _info("fast-2")])
    )  # type: ignore[arg-type]
    await slow_discard_entered.wait()
    task_cap.cancel()
    allow_slow_discard.set()
    with pytest.raises(asyncio.CancelledError):
        await task_cap
    assert discarded_uids == ["slow-1", "fast-2"]

    # 3. Plain capacity rejection: ToolFailure raised only after every new batch session was discarded.
    discarded_uids.clear()
    with pytest.raises(ToolFailure, match="capacity"):
        await registry_cap.store_batch(fake_client, "caller-1", [_info("cap-3"), _info("cap-4")])  # type: ignore[arg-type]
    assert discarded_uids == ["cap-3", "cap-4"]


@pytest.mark.spec("SCN-MCP-021-3")
@pytest.mark.asyncio
async def test_api_call_propagates_server_identity_error_from_logout_sid_fail_closed() -> None:
    """DA-014 (SCN-MCP-021-3): _api_call_impl propagates ServerIdentityError from shielded logout_sid() fail-closed instead of returning tool success."""
    from arodonata.core.errors import ServerIdentityError
    from arodonata.core.models.domains import DomainInfo

    class _IdentityFailLogoutApi(MCPFakeApi):
        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return ("sid-idfail", "10.0.0.1")

        async def logout_sid(self, _mgmt: str, sid: str, **_kw: Any) -> bool:
            raise ServerIdentityError(f"peer identity changed while logging out {sid}")

    fake_api = _IdentityFailLogoutApi()
    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1"), api=fake_api
    ) as client:
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d1", name="Corp")])
        server = create_mcp_server(client, auth_mode="host", allow_write_api=True)
        res = await server.call_tool(
            "api_call",
            {
                "mgmt_name": "mds1",
                "domain": "Corp",
                "command": "add-host",
                "payload": {"name": "H_idfail", "ipv4-address": "10.77.0.1"},
            },
        )
        # The mutating command executed, but the ServerIdentityError from the dedicated-session logout
        # must fail the call closed rather than being swallowed into a successful tool result.
        assert any(c[1] == "add-host" for c in fake_api.calls)
        assert res.is_error is True
        assert "ServerIdentityError" in _get_tool_text(res)


@pytest.mark.spec("SCN-MCP-016-1")
@pytest.mark.asyncio
async def test_multi_mds_shared_global_cold_on_one_server_charges_live_quota() -> None:
    """DA-017 (SCN-MCP-016-1): with mgmt_name=None, every configured server owning a shared 'Global' domain is freshness-checked; mds2 cold charges live quota, all-warm charges nothing."""
    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.mcp.errors import json_tool_result, mcp_tool_guard
    from arodonata.mcp.quota import MCPToolQuotaManager
    from arodonata.mcp.tools._cache import _enforce_live_quota_if_sync_required

    settings = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret1", "secret2"],
        cache_ttl=300,
    )
    async with ArodonataClient(settings, api=MCPFakeApi()) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="g1", name="Global", is_global=True),
                DomainInfo(mgmt_name="mds2", uid="g2", name="Global", is_global=True),
            ]
        )
        fresh_t = utc_now().replace(microsecond=0)
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="Global", scope="objects", item_type="*", synced_at=fresh_t, status="ok"
            )
        )
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=5)

        @mcp_tool_guard("shared_global_probe", lambda: client, quota_manager=quota, is_live_tool=False)
        async def _probe() -> CallToolResult:
            charged = await _enforce_live_quota_if_sync_required(
                client, None, "Global", "objects", "smart", include_global=True
            )
            return json_tool_result({"sync_required": charged})

        # mds1:Global warm but mds2:Global cold -> shared-domain fan-out MUST charge live quota (DA-017).
        res_cold = await _probe()
        assert res_cold.is_error is False
        assert _parse_tool_json(res_cold)["sync_required"] is True
        assert quota.live_bucket_count("anonymous") == 1

        # Every owning server warm -> pure cache answer with an additional zero live charge.
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds2", domain_name="Global", scope="objects", item_type="*", synced_at=fresh_t, status="ok"
            )
        )
        res_warm = await _probe()
        assert res_warm.is_error is False
        assert _parse_tool_json(res_warm)["sync_required"] is False
        assert quota.live_bucket_count("anonymous") == 1


@pytest.mark.spec("SCN-MCP-017-1", "SCN-MCP-016-1")
@pytest.mark.asyncio
async def test_combined_domain_and_domains_upgrades_cold_scope_charges_quota_and_ages_dom_b(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-017 (SCN-MCP-017-1/SCN-MCP-016-1): domain="DomA" + domains=["DomB"] upgrades the cold DomB slice to smart, charges quota under the upgraded mode, and reports cache_age_seconds for DomB."""
    from datetime import timedelta

    import arodonata.mcp.tools.objects as objects_mod
    from arodonata.core.models.common import utc_now
    from arodonata.core.models.domains import DomainInfo, DomainSyncState
    from arodonata.core.models.objects import CPObject
    from arodonata.mcp.quota import MCPToolQuotaManager

    real_enforce = objects_mod._enforce_live_quota_if_sync_required
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", cache_ttl=3600)
    async with ArodonataClient(settings, api=fake_api) as client:
        fresh_t = utc_now().replace(microsecond=0)
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="da", name="DomA"),
                DomainInfo(mgmt_name="mds1", uid="db", name="DomB"),
            ]
        )
        # DomA warm (state + rows), DomB cold (domain row only, never synchronized).
        await client.cache.upsert_objects(
            [
                CPObject.from_cp_dict(
                    "mds1", "DomA", {"uid": "h-a1", "name": "Web_DomA", "type": "host", "ipv4-address": "10.1.1.1"}
                )
            ]
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1", domain_name="DomA", scope="objects", item_type="*", synced_at=fresh_t, status="ok"
            )
        )
        quota = MCPToolQuotaManager(live_rate_limit_per_minute=10)
        server = create_mcp_server(client, auth_mode="host", quota_manager=quota)
        seen: list[tuple[str, str, bool]] = []

        async def spy(cli: Any, mgmt: Any, dom: Any, scope: Any, mode: Any, **kw: Any) -> bool:
            charged = await real_enforce(cli, mgmt, dom, scope, mode, **kw)
            seen.append((str(scope), str(mode), charged))
            return charged

        monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", spy)
        try:
            # Phase 1: cold DomB must upgrade the scope to "smart" despite the warm singular DomA
            # selector (pre-fix the `domain is None and domains` guard skipped the cold check) and the
            # quota charge must run under the upgraded mode.
            res_cold = await server.call_tool(
                "search_objects",
                {"query": "Web", "domain": "DomA", "domains": ["DomB"], "cache_mode": "cache"},
            )
            assert res_cold.is_error is False, _get_tool_text(res_cold)
            assert seen == [("objects", "smart", True)]
            assert quota.live_bucket_count("anonymous") == 1

            # Phase 2: both selectors initialized (DomB warm-but-stale) -> pure "cache" run with zero
            # extra charge, and cache_age_seconds must report the touched DomB slice age (pre-fix the
            # `domain_name="DomA"` state query filtered every DomB row away and returned None).
            seen.clear()
            stale_t = utc_now().replace(microsecond=0) - timedelta(seconds=600)
            await client.cache.upsert_domains(
                [
                    DomainInfo(mgmt_name="mds1", uid="da", name="DomA"),
                    DomainInfo(mgmt_name="mds1", uid="db", name="DomB"),
                ]
            )
            await client.cache.upsert_objects(
                [
                    CPObject.from_cp_dict(
                        "mds1", "DomB", {"uid": "h-b1", "name": "Web_DomB", "type": "host", "ipv4-address": "10.2.2.2"}
                    )
                ]
            )
            await client.cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1", domain_name="DomB", scope="objects", item_type="*", synced_at=stale_t, status="ok"
                )
            )
            res_warm = await server.call_tool(
                "search_objects",
                {"query": "Web", "domain": "DomA", "domains": ["DomB"], "cache_mode": "cache"},
            )
        finally:
            monkeypatch.setattr(objects_mod, "_enforce_live_quota_if_sync_required", real_enforce)

        assert res_warm.is_error is False, _get_tool_text(res_warm)
        assert seen == [("objects", "cache", False)]
        assert quota.live_bucket_count("anonymous") == 1  # no additional live charge for the warm run
        data = _parse_tool_json(res_warm)
        assert data["cache_age_seconds"] is not None
        assert 550.0 <= data["cache_age_seconds"] <= 700.0
