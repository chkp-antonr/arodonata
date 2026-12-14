"""Unit tests for GatewayCommandBundle repository script lifecycle and offline mgmt_cli bootstrap."""

from __future__ import annotations

import base64
from typing import Any

import pytest

from arodonata.core.context import auth_context
from arodonata.core.errors import ValidationError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.gateway_exec import GatewayCommandBundle
from arodonata.core.models.scripts import RepositoryScriptStatus
from arodonata.core.services.gateway_exec.compiler import compile_gateway_command_bundle
from arodonata.core.services.gateway_exec.lifecycle import (
    build_mgmt_cli_bootstrap_script,
    build_mgmt_cli_cleanup_script,
    check_command_bundle_script,
    delete_command_bundle_script,
    ensure_command_bundle_script,
)
from arodonata.core.services.script_service import ScriptRepositoryService


class _FakeRepoApi:
    def __init__(self, *, read_only: bool = False) -> None:
        self.read_only = read_only
        self.scripts: dict[tuple[str, str], dict[str, Any]] = {}
        self.calls: list[tuple[str, str, str | None, dict[str, Any] | None]] = []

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
        task_timeout: float | None = None,
    ) -> ApiCallResult:
        _ = (sid, server_ip, wait_for_task, timeout, task_timeout)
        self.calls.append((mgmt_name, command, domain, payload))
        dom = domain or ""
        p = payload or {}

        if command == "show-repository-script":
            name = str(p.get("name") or p.get("uid") or "")
            entry = self.scripts.get((dom, name))
            if entry is None:
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message=f"Requested object [{name}] not found",
                )
            return ApiCallResult(success=True, data=entry)

        if command in ("add-repository-script", "set-repository-script", "delete-repository-script", "publish"):
            if self.read_only:
                return ApiCallResult(
                    success=False,
                    status_code=400,
                    error_code="generic_err_no_permissions",
                    error_message="Operation is not allowed in read only mode",
                )
            if command == "add-repository-script":
                name = str(p["name"])
                obj = {
                    "uid": f"uid-{dom}-{name}",
                    "name": name,
                    "script-body": p["script-body"],
                    "comments": p.get("comments", ""),
                }
                self.scripts[(dom, name)] = obj
                return ApiCallResult(success=True, data=obj)
            if command == "set-repository-script":
                name = str(p.get("name") or "")
                if not name and p.get("uid"):
                    for (d, n), obj in self.scripts.items():
                        if d == dom and obj["uid"] == p["uid"]:
                            name = n
                            break
                obj = self.scripts[(dom, name)]
                obj["script-body"] = p["script-body"]
                if "comments" in p:
                    obj["comments"] = p["comments"]
                return ApiCallResult(success=True, data=obj)
            if command == "delete-repository-script":
                name = str(p.get("name") or p.get("uid") or "")
                self.scripts.pop((dom, name), None)
                return ApiCallResult(success=True, data={"message": "ok"})
            return ApiCallResult(success=True, data={"tasks": [{"status": "succeeded"}]})

        if command == "run-script":
            name = str(p.get("script-name") or "")
            if (dom, name) not in self.scripts:
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message=f"Requested repository script [{name}] not found",
                )
            return ApiCallResult(
                success=True,
                data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": "ok"}]}]},
            )
        return ApiCallResult(success=True, data={})

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        _ = (args, kwargs)
        return ApiQueryResult(success=True, objects=[])

    async def create_dedicated_session(
        self, mgmt_name: str, domain: str | None = None, **kwargs: Any
    ) -> tuple[str, str]:
        _ = (mgmt_name, domain, kwargs)
        if self.read_only:
            from arodonata.core.errors import SessionStateError

            raise SessionStateError("Read-only API key cannot open write session")
        return "ws-sid-1", "10.0.0.1"

    async def logout_sid(self, mgmt_name: str, sid: str, *, server_ip: str | None = None) -> bool:
        _ = (mgmt_name, sid, server_ip)
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        _ = logout


@pytest.mark.spec("SCN-GWEXEC-006-1")
@pytest.mark.asyncio
async def test_ro_check_vs_idempotent_rw_ensure_and_delete_bundle_script() -> None:
    """SCN-GWEXEC-006-1: RO check never mutates; RW ensure idempotently adds/updates/skips; delete removes."""
    bundle = GatewayCommandBundle(
        name="pqc-audit-v1",
        description="PQC audit bundle",
        commands={"cert": "openssl version"},
    )

    ro_api = _FakeRepoApi(read_only=True)
    ro_svc = ScriptRepositoryService(api=ro_api)

    with auth_context(api_key="ro-key"):
        st = await check_command_bundle_script(ro_svc, "mds1", bundle, domain="DomA")
        assert st.exists is False
        assert st.error_code == "repository_script_not_found"
        assert [c[1] for c in ro_api.calls] == ["show-repository-script"]

    rw_api = _FakeRepoApi(read_only=False)
    rw_svc = ScriptRepositoryService(api=rw_api)

    # First ensure -> created
    res1 = await ensure_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert res1.action == "created"
    assert res1.published is True

    # Second ensure -> unchanged (zero write/publish calls!)
    rw_api.calls.clear()
    res2 = await ensure_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert res2.action == "unchanged"
    assert res2.published is False
    assert [c[1] for c in rw_api.calls] == ["show-repository-script"]

    # Outdated script -> updated
    rw_api.scripts[("DomA", "pqc-audit-v1")]["script-body"] = "#!/bin/bash\necho old\n"
    st_outdated = await check_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert st_outdated.exists is True
    assert st_outdated.matches_expected is False

    res3 = await ensure_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert res3.action == "updated"
    assert res3.published is True

    # Delete
    deleted = await delete_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert deleted is True
    st_after = await check_command_bundle_script(rw_svc, "mds1", bundle, domain="DomA")
    assert st_after.exists is False


@pytest.mark.spec("SCN-GWEXEC-006-2")
def test_mgmt_cli_bootstrap_and_cleanup_scripts_escape_and_validate() -> None:
    """SCN-GWEXEC-006-2: Bootstrap encodes base64 only for missing/outdated domains and rejects control chars."""
    bundle = GatewayCommandBundle(name="pqc-audit-v1", commands={"ver": "fw ver"})
    expected_b64 = base64.b64encode(compile_gateway_command_bundle(bundle).encode("utf-8")).decode("ascii")

    statuses = [
        RepositoryScriptStatus(
            mgmt_name="mds1",
            domain_name="Dom Missing",
            script_ref="pqc-audit-v1",
            exists=False,
            matches_expected=False,
        ),
        RepositoryScriptStatus(
            mgmt_name="mds1",
            domain_name="Dom'Outdated",
            script_ref="pqc-audit-v1",
            exists=True,
            matches_expected=False,
        ),
        RepositoryScriptStatus(
            mgmt_name="mds1",
            domain_name="Dom-OK",
            script_ref="pqc-audit-v1",
            exists=True,
            matches_expected=True,
        ),
    ]
    boot = build_mgmt_cli_bootstrap_script(bundle, statuses, comments="Provision bundle")
    assert "mgmt_cli -r true -d 'Dom Missing' add-repository-script name pqc-audit-v1 script-body-base64 " in boot
    assert (
        "mgmt_cli -r true -d 'Dom'\"'\"'Outdated' set-repository-script name pqc-audit-v1 script-body-base64 " in boot
    )
    assert expected_b64 in boot
    assert "Dom-OK" not in boot

    # Mapping input with all ok emits comment only
    boot_ok = build_mgmt_cli_bootstrap_script(bundle, {"Dom-OK": "ok"})
    assert "add-repository-script" not in boot_ok
    assert "set-repository-script" not in boot_ok

    cleanup = build_mgmt_cli_cleanup_script(bundle, ["Dom Missing", "Dom'Outdated"])
    assert "mgmt_cli -r true -d 'Dom Missing' delete-repository-script name pqc-audit-v1" in cleanup
    assert "mgmt_cli -r true -d 'Dom'\"'\"'Outdated' delete-repository-script name pqc-audit-v1" in cleanup

    # Control chars / newlines rejected with ValidationError
    with pytest.raises(ValidationError):
        build_mgmt_cli_bootstrap_script(bundle, {"Dom\nBad": "missing"})
    with pytest.raises(ValidationError):
        build_mgmt_cli_bootstrap_script(
            bundle,
            [
                RepositoryScriptStatus(
                    mgmt_name="mds\x00bad",
                    domain_name="DomA",
                    script_ref="pqc-audit-v1",
                    exists=False,
                )
            ],
        )
    with pytest.raises(ValidationError):
        build_mgmt_cli_cleanup_script(bundle, ["Dom\rBad"])
    with pytest.raises(ValidationError):
        build_mgmt_cli_cleanup_script("", ["DomA"])


@pytest.mark.spec("SCN-GWEXEC-012-4", "SCN-GWEXEC-013-1")
def test_bootstrap_fails_closed_on_errored_status_and_resolver_port_dedupe() -> None:
    """SCN-GWEXEC-012-4, SCN-GWEXEC-013-1: bootstrap rejects errored status; resolver rejects bool vsid and preserves port."""
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.gateway_exec import GatewayCommand, RawSshTarget
    from arodonata.core.services.gateway_exec.resolver import _extract_raw_vsid, resolve_execution_targets

    bundle = GatewayCommandBundle(
        name="pqc-audit-v1",
        commands={"ver": GatewayCommand(command="show version all", shell="clish")},
    )
    with pytest.raises(ValidationError, match="permission_denied"):
        build_mgmt_cli_bootstrap_script(
            bundle,
            [
                RepositoryScriptStatus(
                    mgmt_name="mds1",
                    domain_name="DomA",
                    script_ref="pqc-audit-v1",
                    exists=False,
                    error_code="repository_script_permission_denied",
                    error="insufficient privileges",
                )
            ],
        )
    with pytest.raises(ValidationError, match="unsupported"):
        build_mgmt_cli_bootstrap_script(
            bundle,
            [
                RepositoryScriptStatus(
                    mgmt_name="mds1",
                    domain_name="DomA",
                    script_ref="pqc-audit-v1",
                    exists=False,
                    error_code="repository_script_unsupported",
                    error="R80.40 unsupported",
                )
            ],
        )

    asset_bool = Asset.from_cp_dict(
        "mds1",
        "DomA",
        {"uid": "u-bool", "name": "gw-normal", "type": "simple-gateway", "virtual-system-id": True},
    )
    assert _extract_raw_vsid(asset_bool) is None

    targets = resolve_execution_targets(
        (),
        (),
        raw_targets=[
            RawSshTarget(host="192.0.2.90", port=22),
            RawSshTarget(host="192.0.2.90", port=2222),
        ],
    )
    assert [(t.node_ipv4, t.ssh_port) for t in targets] == [("192.0.2.90", 22), ("192.0.2.90", 2222)]
