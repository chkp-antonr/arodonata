"""Unit tests for unified target resolution and GatewayExecutionService orchestration."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.lock_adapter import SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.gateway_exec import GatewayCommandBundle, RawSshTarget
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.gateway_exec.orchestrator import GatewayExecutionService
from arodonata.core.services.gateway_exec.resolver import resolve_execution_targets
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator


class _FakeExecApi:
    def __init__(self, *, run_script_delay: float = 0.0) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []
        self.active_cprid = 0
        self.max_cprid = 0
        self.run_script_delay = run_script_delay
        self.fail_inline = False
        self.repo_scripts: dict[str, str] = {}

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
        _ = (domain, sid, server_ip, wait_for_task, timeout, task_timeout)
        self.calls.append((mgmt_name, command, payload))
        if command == "run-script":
            self.active_cprid += 1
            self.max_cprid = max(self.max_cprid, self.active_cprid)
            try:
                if self.run_script_delay > 0:
                    await asyncio.sleep(self.run_script_delay)
                if self.fail_inline:
                    return ApiCallResult(success=False, error_code="err_failed", error_message="inline failed")
                script_type = (payload or {}).get("script-type") or "one time"
                targets = (payload or {}).get("targets") or ["node"]
                if script_type == "repository":
                    body = (
                        "===ARODONATA_EXEC_BUNDLE_START===\n"
                        "===ARODONATA_SGM_START id=local===\n"
                        "===ARODONATA_VS_START vsid=1 name=vgw-app-exl===\n"
                        "===ARODONATA_CMD_START check===\ncprid-app-ok\n===ARODONATA_CMD_END check rc=0===\n"
                        "===ARODONATA_VS_END===\n"
                        "===ARODONATA_VS_START vsid=2 name=vgw-core-exl===\n"
                        "===ARODONATA_CMD_START check===\ncprid-core-ok\n===ARODONATA_CMD_END check rc=0===\n"
                        "===ARODONATA_VS_END===\n"
                        "===ARODONATA_SGM_END===\n"
                        "===ARODONATA_EXEC_BUNDLE_END===\n"
                    )
                else:
                    body = (
                        "===ARODONATA_EXEC_BUNDLE_START===\n"
                        "===ARODONATA_SGM_START id=local===\n"
                        "===ARODONATA_VS_START vsid=0 name=VS0===\n"
                        f"===ARODONATA_CMD_START check===\ncprid-{targets[0]}\n===ARODONATA_CMD_END check rc=0===\n"
                        "===ARODONATA_VS_END===\n"
                        "===ARODONATA_SGM_END===\n"
                        "===ARODONATA_EXEC_BUNDLE_END===\n"
                    )
                return ApiCallResult(
                    success=True,
                    data={
                        "tasks": [
                            {
                                "status": "succeeded",
                                "task-details": [{"responseMessage": body}],
                            }
                        ]
                    },
                )
            finally:
                self.active_cprid -= 1
        return ApiCallResult(success=True, data={})

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        _ = (args, kwargs)
        return ApiQueryResult(success=True, objects=[])

    async def create_dedicated_session(
        self, mgmt_name: str, domain: str | None = None, **kwargs: Any
    ) -> tuple[str, str]:
        _ = (mgmt_name, domain, kwargs)
        return "ded-sid-secret-1234", "10.0.0.1"

    async def logout_sid(self, mgmt_name: str, sid: str, *, server_ip: str | None = None) -> bool:
        _ = (mgmt_name, sid, server_ip)
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        _ = logout


async def _make_exec_service(
    *,
    api: _FakeExecApi | None = None,
    gateway_ssh_concurrency: int = 10,
    gateway_cprid_concurrency: int = 2,
    vsnext_smo_map: dict[str, str] | None = None,
) -> tuple[DatabaseManager, SqlCacheAdapter, _FakeExecApi, GatewayExecutionService]:
    db = DatabaseManager()
    await db.initialize()
    cache = SqlCacheAdapter(db)
    lock_port = SqlLockAdapter(db)
    eff_api = api or _FakeExecApi()
    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="k",
        gateway_ssh_concurrency=gateway_ssh_concurrency,
        gateway_cprid_concurrency=gateway_cprid_concurrency,
        vsnext_smo_map=vsnext_smo_map or {},
    )
    dom_svc = DomainService(settings=settings, api=eff_api, cache=cache, lock_port=lock_port)
    coord = DomainSyncCoordinator(
        settings=settings, api=eff_api, cache=cache, lock_port=lock_port, domain_service=dom_svc
    )
    asset_svc = AssetRefreshService(settings=settings, api=eff_api, cache=cache, coordinator=coord)
    svc = GatewayExecutionService(settings=settings, api=eff_api, cache=cache, asset_service=asset_svc)
    return db, cache, eff_api, svc


@pytest.mark.spec("SCN-GWEXEC-004-1")
@pytest.mark.asyncio
async def test_vsx_and_vsnext_targets_coalesce_across_ssh_and_cprid() -> None:
    """SCN-GWEXEC-004-1: Multiple VS/VGW targets on one SMO chassis coalesce to a single execution over SSH & CPRID."""
    smo = Asset.from_cp_dict(
        "mds1",
        "Dom-Core",
        {
            "uid": "uid-smo-78",
            "name": "sgsin-vsn8220-78",
            "type": "CpmiVsxClusterNetobj",
            "hardware": "ElasticXL",
            "ipv4-address": "192.0.2.78",
        },
    )
    vgw_app = Asset.from_cp_dict(
        "mds1",
        "Dom-App",
        {
            "uid": "uid-vgw-app",
            "name": "vgw-app-exl",
            "type": "simple-gateway",
            "hardware": "Open server",
            "ipv4-address": "10.1.0.1",
            "raw_data": {},
        },
    ).model_copy(update={"raw_data": {"vsid": 1}})
    vgw_core = Asset.from_cp_dict(
        "mds1",
        "Dom-App",
        {
            "uid": "uid-vgw-core",
            "name": "vgw-core-exl",
            "type": "simple-gateway",
            "hardware": "Open server",
            "ipv4-address": "10.2.0.1",
        },
    ).model_copy(update={"raw_data": {"vsid": 2}})

    db, cache, api, svc = await _make_exec_service(
        vsnext_smo_map={"vgw-app-exl": "sgsin-vsn8220-78", "vgw-core-exl": "sgsin-vsn8220-78"}
    )
    try:
        await cache.replace_domain_assets("mds1", "Dom-Core", [smo])
        await cache.replace_domain_assets("mds1", "Dom-App", [vgw_app, vgw_core])

        ssh_calls: list[str] = []

        async def _ssh_cli(target: GatewayCliTarget, script: str) -> GatewayCliResult:
            _ = script
            ssh_calls.append(target.node_name)
            return GatewayCliResult(
                success=True,
                executor="ssh",
                stdout=(
                    "===ARODONATA_EXEC_BUNDLE_START===\n"
                    "===ARODONATA_SGM_START id=1_01===\n"
                    "===ARODONATA_VS_START vsid=1 name=vgw-app-exl===\n"
                    "===ARODONATA_CMD_START check===\nssh-app-ok\n===ARODONATA_CMD_END check rc=0===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_VS_START vsid=2 name=vgw-core-exl===\n"
                    "===ARODONATA_CMD_START check===\nssh-core-ok\n===ARODONATA_CMD_END check rc=0===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_SGM_END===\n"
                    "===ARODONATA_EXEC_BUNDLE_END===\n"
                ),
            )

        bundle = GatewayCommandBundle(name="diag-v1", vs_scope="all", commands={"check": "echo ok"})

        # 1. Over SSH: only ONE flight against sgsin-vsn8220-78 for both VGWs
        ssh_out = await svc.collect_gateway_commands(
            bundle,
            mgmt_name="mds1",
            domains=["Dom-App"],
            gateway_cli=_ssh_cli,
            fallback=False,
        )
        assert len(ssh_calls) == 1
        assert ssh_out.succeeded_targets == 2
        by_gw = {n.gateway_name: n for n in ssh_out.nodes}
        assert by_gw["vgw-app-exl"].sgms["1_01"].vs_results["1"].commands["check"].stdout == "ssh-app-ok"
        assert "2" not in by_gw["vgw-app-exl"].sgms["1_01"].vs_results
        assert by_gw["vgw-core-exl"].sgms["1_01"].vs_results["2"].commands["check"].stdout == "ssh-core-ok"
        assert "1" not in by_gw["vgw-core-exl"].sgms["1_01"].vs_results

        # 2. Over CPRID repository mode: only ONE run-script call for both VGWs
        cprid_out = await svc.collect_gateway_commands(
            bundle,
            mgmt_name="mds1",
            domains=["Dom-App"],
            transports=["cprid"],
            cprid_script_mode="repository",
        )
        run_calls = [c for c in api.calls if c[1] == "run-script"]
        assert len(run_calls) == 1
        assert "args" not in (run_calls[0][2] or {})
        assert cprid_out.succeeded_targets == 2
        by_gw_c = {n.gateway_name: n for n in cprid_out.nodes}
        assert by_gw_c["vgw-app-exl"].sgms["local"].vs_results["1"].commands["check"].stdout == "cprid-app-ok"
        assert by_gw_c["vgw-core-exl"].sgms["local"].vs_results["2"].commands["check"].stdout == "cprid-core-ok"
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-004-2")
@pytest.mark.asyncio
async def test_non_sic_hosts_skip_cprid_and_virtual_switches_excluded() -> None:
    """SCN-GWEXEC-004-2: management_server/mds/log_server/mho/raw SSH hosts never invoke CPRID; virtual_switch excluded."""
    assets = [
        Asset.from_cp_dict("mds1", "System", {"uid": "u-mgmt", "name": "sms-1", "type": "checkpoint-host"}),
        Asset.from_cp_dict("mds1", "System", {"uid": "u-mds", "name": "mds-1", "type": "mds"}),
        Asset.from_cp_dict(
            "mds1",
            "System",
            {
                "uid": "u-log",
                "name": "log-1",
                "type": "checkpoint-host",
                "management-blades": {"logging-and-status": True},
            },
        ),
        Asset.from_cp_dict(
            "mds1",
            "System",
            {"uid": "u-mho", "name": "mho-1", "type": "checkpoint-host", "hardware": "MHO-140 Orchestrator"},
        ),
        Asset.from_cp_dict(
            "mds1",
            "DomA",
            {"uid": "u-vsw", "name": "vsw-500", "type": "virtual-switch", "virtual-system-id": 500},
        ),
    ]
    resolved = resolve_execution_targets(
        assets,
        assets,
        raw_targets=[RawSshTarget(host="192.0.2.210", name="raw-mho")],
        include_non_sic=True,
    )
    names = {t.node_name for t in resolved}
    assert names == {"sms-1", "mds-1", "log-1", "mho-1", "192.0.2.210"}
    assert "vsw-500" not in names
    assert all(not t.is_sic_managed for t in resolved)

    db, cache, api, svc = await _make_exec_service()
    try:
        await cache.replace_domain_assets("mds1", "System", assets[:4])
        await cache.replace_domain_assets("mds1", "DomA", [assets[4]])

        bundle = GatewayCommandBundle(name="non-sic-diag", commands={"uname": "uname -n"})
        outcome = await svc.collect_gateway_commands(
            bundle,
            mgmt_name="mds1",
            domains=["System", "DomA"],
            raw_targets=["192.0.2.210"],
            include_non_sic=True,
            fallback=True,
        )
        assert outcome.total_targets == 5
        assert outcome.failed_targets == 5
        assert all(n.error_code == "non_sic_requires_ssh" for n in outcome.nodes)
        assert not any(c[1] == "run-script" for c in api.calls)
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-005-1")
@pytest.mark.asyncio
async def test_independent_ssh_and_cprid_semaphores() -> None:
    """SCN-GWEXEC-005-1: Up to 10 SSH flights run concurrently while CPRID tasks per MDS stay capped at 2."""
    api = _FakeExecApi(run_script_delay=0.05)
    db, cache, _, svc = await _make_exec_service(api=api, gateway_ssh_concurrency=10, gateway_cprid_concurrency=2)
    try:
        gws = [
            Asset.from_cp_dict(
                "mds1",
                "DomA",
                {"uid": f"u-gw-{i}", "name": f"gw-{i}", "type": "simple-gateway", "ipv4-address": f"10.0.1.{i}"},
            )
            for i in range(14)
        ]
        await cache.replace_domain_assets("mds1", "DomA", gws)

        active_ssh = 0
        max_ssh = 0

        async def _ssh_cli(target: GatewayCliTarget, _script: str) -> GatewayCliResult:
            nonlocal active_ssh, max_ssh
            active_ssh += 1
            max_ssh = max(max_ssh, active_ssh)
            try:
                await asyncio.sleep(0.05)
                idx = int(target.node_name.split("-")[1])
                if idx >= 10:
                    return GatewayCliResult(success=False, error_message="ssh refused", executor="ssh")
                return GatewayCliResult(
                    success=True,
                    executor="ssh",
                    stdout=(
                        "===ARODONATA_SGM_START id=local===\n"
                        "===ARODONATA_CMD_START check===\nok\n===ARODONATA_CMD_END check rc=0===\n"
                        "===ARODONATA_SGM_END===\n"
                    ),
                )
            finally:
                active_ssh -= 1

        bundle = GatewayCommandBundle(name="conc-test", vs_scope="vs0", commands={"check": "echo ok"})
        outcome = await svc.collect_gateway_commands(
            bundle,
            mgmt_name="mds1",
            domains=["DomA"],
            gateway_cli=_ssh_cli,
            fallback=True,
        )
        assert outcome.total_targets == 14
        assert outcome.succeeded_targets == 14
        assert max_ssh == 10
        assert api.max_cprid == 2
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-005-2")
@pytest.mark.asyncio
async def test_pluggable_transport_port_chain_and_fallback() -> None:
    """SCN-GWEXEC-005-2: Custom GatewayTransportPort participates in fallback chain and records executor."""

    class _GaiaApiTransport:
        @property
        def name(self) -> str:
            return "gaia_api"

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(
            self,
            target: GatewayCliTarget,
            script: str,
            *,
            timeout: float = 30.0,
            bundle: GatewayCommandBundle | None = None,
            repository_script_name: str | None = None,
        ) -> GatewayCliResult:
            _ = (script, timeout, bundle, repository_script_name)
            return GatewayCliResult(
                success=True,
                executor="gaia_api",
                stdout=(
                    "===ARODONATA_SGM_START id=local===\n"
                    f"===ARODONATA_CMD_START check===\ngaia-api-{target.node_name}\n===ARODONATA_CMD_END check rc=0===\n"
                    "===ARODONATA_SGM_END===\n"
                ),
            )

        async def close(self) -> None:
            return None

    db, cache, _, svc = await _make_exec_service()
    try:
        gw = Asset.from_cp_dict("mds1", "DomA", {"uid": "u-gw", "name": "gw-1", "type": "simple-gateway"})
        await cache.replace_domain_assets("mds1", "DomA", [gw])

        async def _failing_ssh(_t: GatewayCliTarget, _s: str) -> GatewayCliResult:
            return GatewayCliResult(success=False, error_message="port 22 closed", executor="ssh")

        svc.set_gateway_cli(_failing_ssh)
        svc.set_gateway_transport(_GaiaApiTransport())

        bundle = GatewayCommandBundle(name="chain-v1", vs_scope="vs0", commands={"check": "show version"})
        out = await svc.collect_gateway_commands(bundle, mgmt_name="mds1", domains=["DomA"], fallback=True)
        assert out.succeeded_targets == 1
        assert out.nodes[0].executor == "gaia_api"
        assert out.nodes[0].sgms["local"].commands["check"].stdout == "gaia-api-gw-1"
    finally:
        await svc.close()
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-005-3")
@pytest.mark.asyncio
async def test_run_gateway_script_adhoc_with_vs_wrapping_never_writes_repository() -> None:
    """SCN-GWEXEC-005-3: run_gateway_script wraps VS context without writing to Check Point Script Repository."""
    db, cache, api, svc = await _make_exec_service()
    try:
        gw = Asset.from_cp_dict("mds1", "DomA", {"uid": "u-gw", "name": "gw-1", "type": "simple-gateway"})
        await cache.replace_domain_assets("mds1", "DomA", [gw])

        captured: list[str] = []

        async def _ssh_cli(_t: GatewayCliTarget, script: str) -> str:
            # DA-011/SCN-GWEXEC-008-5: `wrap_vs_context=True` output is now validated in the transport chain,
            # so the fake gateway echoes the VS/command markers a real wrapped script would produce.
            captured.append(script)
            return (
                "===ARODONATA_VS_START vsid=0 name=VS0===\n"
                "===ARODONATA_CMD_START check===\nadhoc-ok\n===ARODONATA_CMD_END check rc=0===\n"
                "===ARODONATA_VS_END===\n"
            )

        out_ssh = await svc.run_gateway_script(
            "ip route show",
            mgmt_name="mds1",
            domains=["DomA"],
            wrap_vs_context=True,
            gateway_cli=_ssh_cli,
        )
        assert out_ssh.succeeded_targets == 1
        assert "adhoc-ok" in out_ssh.nodes[0].raw_stdout
        assert "/etc/profile.d/CP.sh" in captured[0]
        assert "/etc/profile.d/vsenv.sh" in captured[0]
        assert "ip route show" in captured[0]

        out_cprid = await svc.run_gateway_script(
            "fw ver",
            mgmt_name="mds1",
            domains=["DomA"],
            wrap_vs_context=True,
            transports=["cprid"],
        )
        assert out_cprid.succeeded_targets == 1
        assert not any(c[1] in ("add-repository-script", "set-repository-script") for c in api.calls)
        run_calls = [c for c in api.calls if c[1] == "run-script"]
        assert len(run_calls) == 1
        assert run_calls[0][2] is not None and "script" in run_calls[0][2]
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_gateway_exec_orchestrator_error_and_auto_mode_branches() -> None:
    """Cover CpridGatewayTransport SessionStateError retries, permission errors, auto mode, and transport closing."""
    from arodonata.core.errors import SessionError, SessionStateError, ValidationError
    from arodonata.core.services.gateway_exec.orchestrator import CliPortGatewayTransport, CpridGatewayTransport
    from arodonata.core.services.script_service import ScriptRepositoryService

    target = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="u-gw",
        gateway_name="gw-1",
        gateway_type="simple-gateway",
        node_uid="u-gw",
        node_name="gw-1",
        node_ipv4="10.0.0.10",
    )

    # 1. CliPortGatewayTransport sync + async close() and runtime exception
    class _SyncCloseCli:
        def __init__(self) -> None:
            self.closed = False

        async def execute_command(self, t: GatewayCliTarget, s: str, *, timeout: float = 30.0) -> GatewayCliResult:
            _ = (t, s, timeout)
            raise RuntimeError("boom")

        def close(self) -> None:
            self.closed = True

    sync_cli = _SyncCloseCli()
    tr_sync = CliPortGatewayTransport(sync_cli)
    err_res = await tr_sync.execute(target, "echo 1")
    assert err_res.success is False and "boom" in (err_res.error_message or "")
    await tr_sync.close()
    assert sync_cli.closed is True

    # 2. CpridGatewayTransport _run_inline error & SessionStateError retry paths
    class _RetryApi:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.calls = 0
            self.logouts = 0

        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
        ) -> ApiCallResult:
            _ = (mgmt_name, payload)
            self.calls += 1
            if command == "show-repository-script":
                if self.mode == "probe_boom":
                    raise RuntimeError("probe crashed")
                return ApiCallResult(
                    success=False,
                    status_code=404,
                    error_code="generic_err_object_not_found",
                    error_message="not found",
                )
            if command == "run-script":
                if self.mode in ("retry_sid", "retry_standalone") and kwargs.get("sid") is None:
                    raise SessionStateError("read-only sid")
                if self.mode == "session_perm":
                    raise SessionError("Operation is not allowed in read only mode")
                if self.mode == "generic_err":
                    raise RuntimeError("unexpected transport crash")
                if self.mode == "api_perm_fail":
                    return ApiCallResult(
                        success=False,
                        status_code=403,
                        error_code="generic_err_no_permissions",
                        error_message="no permissions",
                    )
                return ApiCallResult(
                    success=True,
                    data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": "ok"}]}]},
                )
            return ApiCallResult(success=True, data={})

        async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
            _ = (args, kwargs)
            return ApiQueryResult(success=True, objects=[])

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            _ = (args, kwargs)
            return "ded-1", "10.0.0.1"

        async def logout_sid(self, *args: Any, **kwargs: Any) -> bool:
            _ = (args, kwargs)
            self.logouts += 1
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            _ = logout

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="k", tls_trust="lab-memory")

    # Retry with session_getter
    async def _getter(_m: str, _d: str) -> tuple[str, str]:
        return "shared-ded-1", "10.0.0.1"

    api1 = _RetryApi("retry_sid")
    tr1 = CpridGatewayTransport(
        api=api1,
        script_service=ScriptRepositoryService(api=api1, settings=settings),
        cprid_script_mode="inline",
        session_getter=_getter,
    )
    assert (await tr1.execute(target, "fw ver")).success is True

    # Retry creating & logging out standalone dedicated session
    api2 = _RetryApi("retry_standalone")
    tr2 = CpridGatewayTransport(
        api=api2,
        script_service=ScriptRepositoryService(api=api2, settings=settings),
        cprid_script_mode="inline",
    )
    assert (await tr2.execute(target, "fw ver")).success is True
    assert api2.logouts == 1

    # Session permission error, generic error, and API permission failure
    for mode, expected_code in (
        ("session_perm", "repository_script_permission_denied"),
        ("generic_err", None),
        ("api_perm_fail", "repository_script_permission_denied"),
    ):
        ap = _RetryApi(mode)
        tr = CpridGatewayTransport(
            api=ap,
            script_service=ScriptRepositoryService(api=ap, settings=settings),
            cprid_script_mode="inline",
        )
        res = await tr.execute(target, "fw ver")
        assert res.success is False
        assert res.error_code == expected_code

    # Auto mode fallback -> inline cached on second call, plus probe exception cleanup
    api_auto = _RetryApi("auto_ok")
    tr_auto = CpridGatewayTransport(
        api=api_auto,
        script_service=ScriptRepositoryService(api=api_auto, settings=settings),
        cprid_script_mode="auto",
    )
    assert (await tr_auto.execute(target, "fw ver")).success is True
    assert (await tr_auto.execute(target, "fw ver")).success is True  # hits cached "inline"

    # 3. Empty targets + raw_targets validation + dict transports initialization
    db, _cache, _, svc = await _make_exec_service()
    try:
        empty_out = await svc.collect_gateway_commands(
            GatewayCommandBundle(name="empty", commands={"v": "echo 1"}),
            mgmt_name="mds1",
            domains=["MissingDom"],
        )
        assert empty_out.total_targets == 0
        raw_out = await svc.collect_gateway_commands(
            GatewayCommandBundle(name="raw-str", commands={"v": "echo 1"}),
            raw_targets=["10.0.0.50", {"host": "10.0.0.51", "port": 2222, "name": "log-srv"}],
            transports=["cprid"],
            fallback=False,
        )
        assert raw_out.failed_targets == 2
        assert all(n.error_code == "non_sic_requires_ssh" for n in raw_out.nodes)
        with pytest.raises(ValidationError):
            await svc.collect_gateway_commands(
                GatewayCommandBundle(name="bad-raw", commands={"v": "echo 1"}),
                raw_targets=["   "],
            )
    finally:
        await svc.close()
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-008-2")
@pytest.mark.invariant("INV-GWEXEC-003")
@pytest.mark.asyncio
async def test_failed_gexec_malformed_bundle_adhoc_vs_and_single_vs_slicing_fail_closed() -> None:
    """SCN-GWEXEC-008-2 (DA-002, DA-014): gexec rc, malformed bundles, ad-hoc VS failure, and single-VS slicing."""
    from arodonata.core.errors import ValidationError
    from arodonata.core.models.gateway_exec import GatewayCommand, GatewayCommandBundle
    from arodonata.core.services.gateway_exec.compiler import GEXEC_END_MARKER, GEXEC_ERROR_PREFIX, GEXEC_START_MARKER
    from arodonata.core.services.gateway_exec.orchestrator import CliPortGatewayTransport
    from arodonata.core.services.gateway_exec.parser import parse_bundle_stdout

    # 1. Non-zero gexec exit marker propagates via extract_gexec_error_rc and fails NodeExecutionResult closed
    raw_gexec = (
        "===ARODONATA_EXEC_BUNDLE_START===\n"
        f"{GEXEC_START_MARKER}\n"
        "[1_01] ===ARODONATA_VS_START vsid=0 name=VS0===\n"
        "[1_01] ===ARODONATA_CMD_START chk===\n"
        "[1_01] partial output\n"
        "[1_01] ===ARODONATA_CMD_END chk rc=0===\n"
        "[1_01] ===ARODONATA_VS_END===\n"
        f"{GEXEC_ERROR_PREFIX}rc=7===\n"
        f"{GEXEC_END_MARKER}\n"
        "===ARODONATA_EXEC_BUNDLE_END===\n"
    )
    sgms = parse_bundle_stdout(raw_gexec)
    assert sgms["1_01"].vs_results["0"].commands["chk"].exit_code == 0
    raw_gexec_no_sgm = (
        "===ARODONATA_EXEC_BUNDLE_START===\n"
        f"{GEXEC_START_MARKER}\n"
        f"{GEXEC_ERROR_PREFIX}rc=7===\n"
        f"{GEXEC_END_MARKER}\n"
        "===ARODONATA_EXEC_BUNDLE_END===\n"
    )
    assert parse_bundle_stdout(raw_gexec_no_sgm)["local"].success is False

    # 2. Malformed bundle output (no markers) triggers bundle_output_malformed & fallback;
    # Single-VS target slices only its VS even on multi-VS bundle
    class _FallbackCpridApi:
        def __init__(self) -> None:
            self.run_script_calls = 0

        async def api_call(self, _m: str, cmd: str, *_a: Any, **_kw: Any) -> ApiCallResult:
            if cmd == "run-script":
                self.run_script_calls += 1
                multi_vs = (
                    "===ARODONATA_EXEC_BUNDLE_START===\n"
                    "===ARODONATA_SGM_START id=local===\n"
                    "===ARODONATA_VS_START vsid=1 name=vs-a===\n"
                    "===ARODONATA_CMD_START v===\n"
                    "vs1-ok\n"
                    "===ARODONATA_CMD_END v rc=0===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_VS_START vsid=2 name=vs-b===\n"
                    "===ARODONATA_CMD_START v===\n"
                    "vs2-ok\n"
                    "===ARODONATA_CMD_END v rc=0===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_SGM_END id=local===\n"
                    "===ARODONATA_EXEC_BUNDLE_END===\n"
                )
                return ApiCallResult(
                    success=True,
                    data={"tasks": [{"status": "succeeded", "task-details": [{"responseMessage": multi_vs}]}]},
                )
            return ApiCallResult(success=True, data={})

        async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
            return ApiQueryResult(success=True, objects=[])

        async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
            return "sid-gw2", "10.0.0.1"

        async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
            return True

        async def close(self, *, logout: bool | None = None) -> None:
            _ = logout

    class _BadMarkerSshCli:
        def __init__(self, payload: str = "garbled non-bundle stdout") -> None:
            self._payload = payload

        async def execute_command(
            self, target: GatewayCliTarget, script: str, *, timeout: float = 30.0
        ) -> GatewayCliResult:
            _ = (target, script, timeout)
            return GatewayCliResult(success=True, stdout=self._payload, executor="ssh")

    db2 = DatabaseManager()
    await db2.initialize()
    try:
        cache2 = SqlCacheAdapter(db2)
        lock2 = SqlLockAdapter(db2)
        settings2 = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k", cprid_script_mode="inline")
        api2 = _FallbackCpridApi()
        dom2 = DomainService(settings=settings2, api=api2, cache=cache2, lock_port=lock2)
        coord2 = DomainSyncCoordinator(settings=settings2, api=api2, cache=cache2, lock_port=lock2, domain_service=dom2)
        asset2 = AssetRefreshService(settings=settings2, api=api2, cache=cache2, coordinator=coord2)
        svc = GatewayExecutionService(
            settings=settings2,
            api=api2,
            cache=cache2,
            asset_service=asset2,
            transports=[CliPortGatewayTransport(_BadMarkerSshCli())],
        )
        await cache2.replace_domain_assets(
            "mds1",
            "DomA",
            [
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "u-vs1", "name": "vs-a", "type": "CpmiVsNetobj", "ipv4-address": "10.0.0.2"}
                ).model_copy(update={"raw_data": {"vsid": 1}}),
            ],
        )
        out = await svc.collect_gateway_commands(
            GatewayCommandBundle(name="v-chk", commands={"v": GatewayCommand(command="echo vs1-ok")}),
            mgmt_name="mds1",
            domains=["DomA"],
            fallback=True,
        )
        assert api2.run_script_calls == 1
        assert out.succeeded_targets == 1
        assert "1" in out.nodes[0].sgms["local"].vs_results
        assert "2" not in out.nodes[0].sgms["local"].vs_results
        assert list(out.nodes[0].sgms["local"].vs_results["1"].commands.keys()) == ["v"]
        assert "vs1-ok" in out.nodes[0].sgms["local"].vs_results["1"].commands["v"].stdout

        # Verify non-zero gexec rc causes NodeExecutionResult fail-closed with exit_code=7
        svc_gexec = GatewayExecutionService(
            settings=settings2,
            api=api2,
            cache=cache2,
            asset_service=asset2,
            transports=[CliPortGatewayTransport(_BadMarkerSshCli(raw_gexec))],
        )
        gexec_out = await svc_gexec.collect_gateway_commands(
            GatewayCommandBundle(name="chk-gexec", commands={"chk": GatewayCommand(command="echo hi")}),
            mgmt_name="mds1",
            domains=["DomA"],
            fallback=False,
        )
        assert gexec_out.nodes[0].success is False
        assert gexec_out.nodes[0].exit_code == 7

        # Also validate run_gateway_script rejects unsafe vs_scope with ValidationError
        with pytest.raises(ValidationError):
            await svc.run_gateway_script(
                "echo ok", raw_targets=["10.0.0.50"], wrap_vs_context=True, vs_scope=["bad$(id)"]
            )
    finally:
        if svc is not None:
            await svc.close()
        await db2.close()


@pytest.mark.spec("SCN-GWEXEC-008-3")
@pytest.mark.asyncio
async def test_custom_transport_exception_isolates_per_target_while_identity_error_aborts() -> None:
    """SCN-GWEXEC-008-3 (DA-009, DA-014): Custom GatewayTransportPort exceptions isolate per target and fall back."""
    from arodonata.core.errors import UnknownServerCertificateError
    from arodonata.core.models.gateway_exec import GatewayCommandBundle

    class _ExplodingCustomTransport:
        name = "custom-boom"

        def __init__(self, *, raise_identity_on: str | None = None) -> None:
            self._id_target = raise_identity_on

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(
            self,
            target: GatewayCliTarget,
            script: str,
            *,
            timeout: float = 30.0,
            **kwargs: Any,
        ) -> GatewayCliResult:
            _ = (script, timeout, kwargs)
            if self._id_target and target.gateway_name == self._id_target:
                raise UnknownServerCertificateError("untrusted peer")
            if target.gateway_name == "gw-1":
                raise RuntimeError("transient custom transport failure")
            return GatewayCliResult(
                success=True,
                executor="custom-boom",
                stdout=(
                    "===ARODONATA_EXEC_BUNDLE_START===\n"
                    "===ARODONATA_VS_START vsid=0 name=VS0===\n"
                    "===ARODONATA_SGM_START id=local===\n"
                    "===ARODONATA_CMD_START v===\nok-gw2\n===ARODONATA_CMD_END v rc=0===\n"
                    "===ARODONATA_SGM_END id=local===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_EXEC_BUNDLE_END===\n"
                ),
            )

        async def close(self) -> None:
            return None

    class _SecondaryOkTransport:
        name = "secondary-ok"

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(
            self,
            target: GatewayCliTarget,
            script: str,
            *,
            timeout: float = 30.0,
            **kwargs: Any,
        ) -> GatewayCliResult:
            _ = (target, script, timeout, kwargs)
            return GatewayCliResult(
                success=True,
                executor="secondary-ok",
                stdout=(
                    "===ARODONATA_EXEC_BUNDLE_START===\n"
                    "===ARODONATA_VS_START vsid=0 name=VS0===\n"
                    "===ARODONATA_SGM_START id=local===\n"
                    "===ARODONATA_CMD_START v===\nfallback-ok\n===ARODONATA_CMD_END v rc=0===\n"
                    "===ARODONATA_SGM_END id=local===\n"
                    "===ARODONATA_VS_END===\n"
                    "===ARODONATA_EXEC_BUNDLE_END===\n"
                ),
            )

        async def close(self) -> None:
            return None

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
        api = _FakeExecApi()
        dom = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom)
        asset = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        await cache.replace_domain_assets(
            "mds1",
            "DomA",
            [
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "u1", "name": "gw-1", "type": "simple-gateway", "ipv4-address": "10.0.0.11"}
                ),
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "u2", "name": "gw-2", "type": "simple-gateway", "ipv4-address": "10.0.0.12"}
                ),
            ],
        )

        svc = GatewayExecutionService(
            settings=settings,
            api=api,
            cache=cache,
            asset_service=asset,
            transports=[_ExplodingCustomTransport(), _SecondaryOkTransport()],
        )
        out = await svc.collect_gateway_commands(
            GatewayCommandBundle(name="iso", commands={"v": "echo 1"}),
            mgmt_name="mds1",
            domains=["DomA"],
            transports=["custom-boom", "secondary-ok"],
            fallback=True,
        )
        assert out.succeeded_targets == 2
        by_gw = {n.gateway_name: n for n in out.nodes}
        assert by_gw["gw-1"].executor == "secondary-ok"
        assert by_gw["gw-2"].executor == "custom-boom"

        svc_id = GatewayExecutionService(
            settings=settings,
            api=api,
            cache=cache,
            asset_service=asset,
            transports=[_ExplodingCustomTransport(raise_identity_on="gw-1"), _SecondaryOkTransport()],
        )
        with pytest.raises(UnknownServerCertificateError):
            await svc_id.collect_gateway_commands(
                GatewayCommandBundle(name="id-fail", commands={"v": "echo 1"}),
                mgmt_name="mds1",
                domains=["DomA"],
                transports=["custom-boom", "secondary-ok"],
                fallback=True,
            )
    finally:
        await db.close()


@pytest.mark.invariant("INV-GWEXEC-002")
@pytest.mark.asyncio
async def test_vsx_node_coalescer_error_cancel_and_reclaim_paths() -> None:
    """Cover VsxNodeCoalescer leader error/cancel propagation, follower identity propagation, and reclaim."""
    from arodonata.core.errors import UnknownServerCertificateError
    from arodonata.core.services.gateway_exec._coalescer import CoalescedFlightPayload, VsxNodeCoalescer

    t1 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="gw-1",
        gateway_name="VS1",
        gateway_type="vsx",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=1,
        vs_name="VS1",
    )
    t2 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="gw-2",
        gateway_name="VS2",
        gateway_type="vsx",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=2,
        vs_name="VS2",
    )

    # 1. Leader RuntimeError -> waiting follower calls on_leader_error; reclaim spawns a fresh leader
    coalescer: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
    started = asyncio.Event()
    release = asyncio.Event()

    async def _fail_leader() -> CoalescedFlightPayload[str]:
        started.set()
        await release.wait()
        raise RuntimeError("boom leader")

    async def _ok_follower(p: CoalescedFlightPayload[str]) -> str:
        return f"follow:{p.value}"

    task_lead = asyncio.create_task(
        coalescer.run_domain_cprid_flight(
            t1,
            leader_fn=_fail_leader,
            follower_fn=_ok_follower,
            on_leader_error=lambda exc: f"handled:{exc}",
            reclaim_on_failed_future=True,
        )
    )
    await started.wait()
    task_follow = asyncio.create_task(
        coalescer.run_domain_cprid_flight(
            t2,
            leader_fn=lambda: asyncio.sleep(
                0, result=CoalescedFlightPayload(value="reclaimed", leader_domain_key="doma")
            ),  # type: ignore[arg-type, return-value]
            follower_fn=_ok_follower,
            on_leader_error=lambda exc: f"handled:{exc}",
            reclaim_on_failed_future=True,
        )
    )
    await asyncio.sleep(0.01)
    release.set()
    with pytest.raises(RuntimeError, match="boom leader"):
        await task_lead
    assert await task_follow == "handled:boom leader"

    reclaimed = await coalescer.run_domain_cprid_flight(
        t1,
        leader_fn=lambda: asyncio.sleep(
            0, result=CoalescedFlightPayload(value="ok-reclaimed", leader_domain_key="doma")
        ),  # type: ignore[arg-type, return-value]
        follower_fn=_ok_follower,
        on_leader_error=lambda exc: f"handled:{exc}",
        reclaim_on_failed_future=True,
    )
    assert reclaimed == "ok-reclaimed"

    # 2. ServerIdentityError propagates through follower; leader CancelledError converts to on_leader_error
    coalescer_id: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
    id_started = asyncio.Event()
    id_release = asyncio.Event()

    async def _id_leader() -> CoalescedFlightPayload[str]:
        id_started.set()
        await id_release.wait()
        raise UnknownServerCertificateError("bad host key")

    t_lead_id = asyncio.create_task(
        coalescer_id.run_ssh_flight(
            t1,
            leader_fn=_id_leader,
            follower_fn=_ok_follower,
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda exc: f"err:{exc}",
        )
    )
    await id_started.wait()
    t_follow_id = asyncio.create_task(
        coalescer_id.run_ssh_flight(
            t2,
            leader_fn=_id_leader,
            follower_fn=_ok_follower,
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda exc: f"err:{exc}",
        )
    )
    await asyncio.sleep(0.01)
    id_release.set()
    with pytest.raises(UnknownServerCertificateError):
        await t_lead_id
    with pytest.raises(UnknownServerCertificateError):
        await t_follow_id

    coalescer_cancel: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
    c_started = asyncio.Event()

    async def _cancel_leader() -> CoalescedFlightPayload[str]:
        c_started.set()
        await asyncio.sleep(10)
        return CoalescedFlightPayload(value="never", leader_domain_key="doma")

    t_lead_c = asyncio.create_task(
        coalescer_cancel.run_ssh_flight(
            t1,
            leader_fn=_cancel_leader,
            follower_fn=_ok_follower,
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda exc: f"err:{exc}",
        )
    )
    await c_started.wait()
    t_follow_c = asyncio.create_task(
        coalescer_cancel.run_ssh_flight(
            t2,
            leader_fn=_cancel_leader,
            follower_fn=_ok_follower,
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda exc: f"err:{exc}",
        )
    )
    await asyncio.sleep(0.01)
    t_lead_c.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t_lead_c
    assert "cancelled" in await t_follow_c


@pytest.mark.spec("SCN-GWEXEC-010-3", "SCN-GWEXEC-012-1", "SCN-GWEXEC-012-2")
@pytest.mark.asyncio
async def test_orchestrator_lifecycle_shared_semaphores_coalescer_reclaim_and_global_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-GWEXEC-010-3, SCN-GWEXEC-012-1/2: closed lifecycle, shared+narrowing ceilings, reclaim, and global bypass."""
    import gc

    from arodonata.core.errors import ValidationError
    from arodonata.core.models.gateway_exec import GatewayCommand
    from arodonata.core.services.gateway_exec import CliPortGatewayTransport
    from arodonata.core.services.gateway_exec._coalescer import CoalescedFlightPayload, VsxNodeCoalescer

    # 1. Coalescer SSH flight reclaims cancelled/failed slots by default & emits zero unretrieved-exception warnings
    t1 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_uid="gw-1",
        gateway_name="VS1",
        gateway_type="vsx",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=1,
        vs_name="VS1",
    )
    t2 = GatewayCliTarget(
        mgmt_name="mds1",
        domain_name="DomB",
        gateway_uid="gw-2",
        gateway_name="VS2",
        gateway_type="vsx",
        node_uid="chassis-1",
        node_name="chassis-1",
        vsid=2,
        vs_name="VS2",
    )
    loop = asyncio.get_running_loop()
    loop_errors: list[dict[str, Any]] = []
    orig_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))
    try:
        coal: VsxNodeCoalescer[str] = VsxNodeCoalescer([t1, t2], cross_domain_ssh=True)
        started = asyncio.Event()

        async def _cancellable_leader() -> CoalescedFlightPayload[str]:
            started.set()
            await asyncio.sleep(10)
            return CoalescedFlightPayload(value="never", leader_domain_key="doma")

        t_c = asyncio.create_task(
            coal.run_ssh_flight(
                t1,
                leader_fn=_cancellable_leader,
                follower_fn=lambda p: asyncio.sleep(0, result=p.value),  # type: ignore[arg-type, return-value]
                cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
                on_leader_error=lambda exc: f"err:{exc}",
            )
        )
        await started.wait()
        t_c.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_c
        # Reclaim on cancelled SSH future (0 followers) succeeds!
        res_reclaimed = await coal.run_ssh_flight(
            t2,
            leader_fn=lambda: asyncio.sleep(  # type: ignore[arg-type, return-value]
                0, result=CoalescedFlightPayload(value="ssh-reclaimed", leader_domain_key="domb")
            ),
            follower_fn=lambda p: asyncio.sleep(0, result=p.value),  # type: ignore[arg-type, return-value]
            cprid_fallback_fn=lambda: asyncio.sleep(0, result="fb"),  # type: ignore[arg-type, return-value]
            on_leader_error=lambda exc: f"err:{exc}",
        )
        assert res_reclaimed == "ssh-reclaimed"
        del coal
        gc.collect()
        await asyncio.sleep(0)
        assert not [c for c in loop_errors if "exception was never retrieved" in str(c.get("message", ""))]
    finally:
        loop.set_exception_handler(orig_handler)

    # 2. Shared ceiling semaphore + outer-first narrowing semaphore + global-only VS bypass
    db, cache, api, svc = await _make_exec_service()
    svc._settings = svc._settings.model_copy(update={"gateway_ssh_concurrency": 2, "gateway_cprid_concurrency": 2})
    try:
        active_ssh = 0
        max_ssh = 0
        narrow_active = 0
        max_narrow = 0

        async def _slow_cli(target: GatewayCliTarget, command: str) -> GatewayCliResult:
            nonlocal active_ssh, max_ssh, narrow_active, max_narrow
            active_ssh += 1
            max_ssh = max(max_ssh, active_ssh)
            if "narrow" in command:
                narrow_active += 1
                max_narrow = max(max_narrow, narrow_active)
            await asyncio.sleep(0.03)
            active_ssh -= 1
            if "narrow" in command:
                narrow_active -= 1
            return GatewayCliResult(
                success=True,
                stdout=(
                    "===ARODONATA_EXEC_START===\n"
                    "===ARODONATA_SGM_START id=global===\n"
                    "===ARODONATA_CMD_START ver===\n"
                    "R82\n"
                    "===ARODONATA_CMD_END ver rc=0===\n"
                    "===ARODONATA_SGM_END===\n"
                    "===ARODONATA_EXEC_END===\n"
                ),
                exit_code=0,
                executor="ssh",
            )

        svc.set_gateway_cli(_slow_cli)
        global_bundle = GatewayCommandBundle(
            name="global-ver",
            commands={"ver": GatewayCommand(command="show version all", shell="gclish", sgm_scope="global")},
        )
        raw_t = [RawSshTarget(host=f"192.0.2.{i}", vsid=i, vs_name=f"VS{i}") for i in range(10, 14)]
        raw_t_b = [RawSshTarget(host=f"192.0.2.{i}", vsid=i, vs_name=f"VS{i}") for i in range(20, 23)]

        # Combined active SSH across two concurrent callers (wide=4, narrow=1) MUST stay <= ceiling(2), narrow <= 1!
        out_wide, out_narrow = await asyncio.gather(
            svc.collect_gateway_commands(global_bundle, raw_targets=raw_t, ssh_concurrency=4),
            svc.run_gateway_script("echo narrow", raw_targets=raw_t_b, ssh_concurrency=1),
        )
        assert out_wide.succeeded_targets == 4
        assert all("global" in n.sgms and n.success for n in out_wide.nodes)
        assert out_narrow.succeeded_targets == 3
        assert max_ssh <= 2
        assert max_narrow == 1

        # 3. CliPortGatewayTransport callable enforces timeout via asyncio.wait_for
        async def _hanging_cli(target: GatewayCliTarget, script: str) -> str:
            _ = (target, script)
            await asyncio.sleep(1.0)
            return "late"

        tr_hang = CliPortGatewayTransport(_hanging_cli)
        tmo_res = await tr_hang.execute(t1, "echo wait", timeout=0.02)
        assert tmo_res.success is False
        assert tmo_res.error_code == "cli_timeout"

        # 4. Parameter validation guards (bool, <=0, NaN, NUL, blank repository_script_name)
        for bad_kwargs in (
            {"timeout": True},
            {"timeout": 0},
            {"timeout": float("nan")},
            {"ssh_concurrency": True},
            {"ssh_concurrency": 0},
            {"cprid_concurrency": False},
            {"gexec_timeout": True},
            {"repository_script_name": "   "},
        ):
            with pytest.raises(ValidationError):
                await svc.collect_gateway_commands(global_bundle, raw_targets=raw_t[:1], **bad_kwargs)  # type: ignore[arg-type]

        # 5. Cancellation-safe close() closes remaining transports and closed service fails closed
        closed_flags: list[str] = []

        class _CancelFirstTransport:
            name = "t-first"

            def supports_target(self, target: GatewayCliTarget) -> bool:
                return False

            async def execute(self, *args: Any, **kwargs: Any) -> GatewayCliResult:  # pragma: no cover
                raise NotImplementedError

            async def close(self) -> None:
                closed_flags.append("first")
                raise asyncio.CancelledError

        class _SecondTransport:
            name = "t-second"

            def supports_target(self, target: GatewayCliTarget) -> bool:
                return False

            async def execute(self, *args: Any, **kwargs: Any) -> GatewayCliResult:  # pragma: no cover
                raise NotImplementedError

            async def close(self) -> None:
                closed_flags.append("second")

        svc.set_gateway_transport(_CancelFirstTransport())
        svc.set_gateway_transport(_SecondTransport())
        with pytest.raises(asyncio.CancelledError):
            await svc.close()
        assert closed_flags == ["first", "second"]

        with pytest.raises(RuntimeError, match="closed"):
            await svc.collect_gateway_commands(global_bundle, raw_targets=raw_t[:1])
        with pytest.raises(RuntimeError, match="closed"):
            await svc.run_gateway_script("echo x", raw_targets=raw_t[:1])
        with pytest.raises(RuntimeError, match="closed"):
            svc.set_gateway_cli(None)
        with pytest.raises(RuntimeError, match="closed"):
            svc.set_gateway_transport("x", None)
    finally:
        await api.close()
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-010-3", "SCN-GWEXEC-012-2", "SCN-GWEXEC-013-2")
@pytest.mark.asyncio
async def test_adhoc_raw_vs_wrapped_error_non_retry_and_adapter_taskgroup_scrubbing() -> None:
    """SCN-GWEXEC-010-3, SCN-GWEXEC-012-2, SCN-GWEXEC-013-2: wrap_vs_context, ad-hoc non-retry, and secret scrubbing."""
    from types import SimpleNamespace

    from arodonata.adapters.ssh.asyncssh_adapter import AsyncSshGatewayCliAdapter
    from arodonata.core.errors import UnknownServerCertificateError

    db, cache, api, svc = await _make_exec_service()
    secret_pw = "SshOrchestratorPass!77"
    try:
        # 1. wrap_vs_context=False keeps raw stdout unparsed (sgms == {}); wrap_vs_context=True surfaces VsExecutionResult.error
        async def _vs_cli(target: GatewayCliTarget, script: str) -> GatewayCliResult:
            _ = target
            if "ARODONATA_VS_START" in script:
                return GatewayCliResult(
                    success=True,
                    stdout=(
                        "===ARODONATA_VS_START vsid=2 name=VS2===\n"
                        "===ARODONATA_VS_ERROR vsid=2 name=VS2 error=vsenv 2 failed (rc=12)===\n"
                        "===ARODONATA_VS_END===\n"
                    ),
                    exit_code=0,
                    executor="ssh",
                )
            return GatewayCliResult(
                success=True,
                stdout="[FW1] ad-hoc literal output without markers\n",
                exit_code=0,
                executor="ssh",
            )

        svc.set_gateway_cli(_vs_cli)
        t_vs = [RawSshTarget(host="192.0.2.30", vsid=2, vs_name="VS2")]
        raw_res = await svc.run_gateway_script("echo raw", raw_targets=t_vs, wrap_vs_context=False)
        assert raw_res.nodes[0].sgms == {}
        assert "[FW1]" in raw_res.nodes[0].raw_stdout

        vs_err_res = await svc.run_gateway_script("echo wrapped", raw_targets=t_vs, wrap_vs_context=True, vs_scope=[2])
        assert vs_err_res.nodes[0].success is False
        assert "12" in (vs_err_res.nodes[0].error_message or "")

        # 2. run_gateway_script passes allow_stale_retry=False -> pre-exec ChannelOpenError NOT retried
        import asyncssh

        calls = 0

        class _ChanFailConn:
            def is_closed(self) -> bool:
                return False

            async def run(self, cmd: str, *, input: str = "") -> SimpleNamespace:  # noqa: A002
                nonlocal calls
                _ = (cmd, input)
                calls += 1
                if calls == 2:
                    raise asyncssh.ChannelOpenError(1, f"leaked {secret_pw}")
                return SimpleNamespace(exit_status=0, stdout="ok\n", stderr="")

            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                return None

        conn = _ChanFailConn()

        async def _conn_factory(host: str, **kwargs: Any) -> _ChanFailConn:
            _ = (host, kwargs)
            return conn

        ssh_adapter = AsyncSshGatewayCliAdapter(username="admin", password=secret_pw, connect_fn=_conn_factory)
        svc.set_gateway_cli(ssh_adapter)
        warm = await svc.run_gateway_script("echo warm", raw_targets=[RawSshTarget(host="192.0.2.40")])
        assert warm.succeeded_targets == 1
        second = await svc.run_gateway_script("echo sec", raw_targets=[RawSshTarget(host="192.0.2.40")])
        assert second.failed_targets == 1
        assert secret_pw not in (second.nodes[0].error_message or "")
        assert secret_pw not in second.nodes[0].stderr
        assert calls == 2  # allow_stale_retry=False skipped retry

        # 3. TaskGroup escaping ServerIdentityError ALSO gets adapter secret scrubbed while preserving class
        async def _bad_cert_connect(host: str, **kwargs: Any) -> _ChanFailConn:
            _ = (host, kwargs)
            raise UnknownServerCertificateError(f"cert bad with password={secret_pw}")

        ssh_bad = AsyncSshGatewayCliAdapter(username="admin", password=secret_pw, connect_fn=_bad_cert_connect)
        svc.set_gateway_cli(ssh_bad)
        with pytest.raises(UnknownServerCertificateError) as exc_info:
            await svc.run_gateway_script("echo fail-id", raw_targets=[RawSshTarget(host="192.0.2.41")])
        assert secret_pw not in str(exc_info.value)
    finally:
        await svc.close()
        await api.close()
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-015-1")
def test_extract_cprid_execution_domains_dedups_and_excludes_non_sic_and_unresolved() -> None:
    """SCN-GWEXEC-015-1: extract_cprid_execution_domains sorts unique execution domains and excludes non-SIC/unresolved VS."""
    import arodonata
    from arodonata.core import services as core_services
    from arodonata.core.services import gateway_exec as gw_exec_pkg
    from arodonata.core.services.gateway_exec.resolver import extract_cprid_execution_domains

    assert arodonata.extract_cprid_execution_domains is core_services.extract_cprid_execution_domains
    assert arodonata.extract_cprid_execution_domains is gw_exec_pkg.extract_cprid_execution_domains
    assert arodonata.extract_cprid_execution_domains is extract_cprid_execution_domains

    targets = [
        GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="Dom-App",
            node_domain_name="Dom-Core",
            gateway_uid="u-vs1",
            gateway_name="vs1",
            gateway_type="CpmiVsClusterNetobj",
            node_uid="u-m1",
            node_name="m1",
            vsid=1,
            vs_name="vs1",
        ),
        GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="Dom-Web",
            node_domain_name="dom-core",
            gateway_uid="u-vs2",
            gateway_name="vs2",
            gateway_type="CpmiVsClusterNetobj",
            node_uid="u-m1",
            node_name="m1",
            vsid=2,
            vs_name="vs2",
        ),
        GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="Dom-App",
            node_domain_name="Dom-App",
            gateway_uid="u-gw1",
            gateway_name="gw1",
            gateway_type="simple-gateway",
            node_uid="u-gw1",
            node_name="gw1",
        ),
        GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="Dom-Orphan",
            node_domain_name="Dom-Orphan",
            node_domain_unresolved=True,
            gateway_uid="u-vs-orphan",
            gateway_name="vs-orphan",
            gateway_type="CpmiVsClusterNetobj",
            node_uid="u-vs-orphan",
            node_name="vs-orphan",
            vsid=9,
            vs_name="vs-orphan",
        ),
        GatewayCliTarget(
            mgmt_name="mds1",
            domain_name="Dom-Mgmt",
            node_domain_name="Dom-Mgmt",
            gateway_uid="u-log",
            gateway_name="log-srv",
            gateway_type="checkpoint-host",
            node_uid="u-log",
            node_name="log-srv",
            is_sic_managed=False,
            target_role="log_server",
        ),
        GatewayCliTarget(
            mgmt_name="__raw__",
            domain_name="__raw__",
            node_domain_name="__raw__",
            gateway_uid="10.0.0.9",
            gateway_name="raw",
            gateway_type="raw_ssh",
            node_uid="10.0.0.9",
            node_name="10.0.0.9",
            is_sic_managed=False,
            target_role="raw_ssh",
        ),
    ]

    result = extract_cprid_execution_domains(targets)
    assert result == {"mds1": ["Dom-App", "Dom-Core"]}


@pytest.mark.spec("SCN-GWEXEC-015-2", "SCN-GWEXEC-015-3")
@pytest.mark.asyncio
async def test_resolve_cprid_execution_domains_facade_hydration_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-GWEXEC-015-2 / SCN-GWEXEC-015-3: Facades hydrate parents without whole-MDS scan and fail closed."""
    from unittest.mock import AsyncMock

    from arodonata import ArodonataClient
    from arodonata.core.errors import CacheError, ServerIdentityError
    from arodonata.core.models.assets import Asset
    from arodonata.core.models.domains import DomainInfo, RefreshOutcome
    from arodonata.core.services import gateway_exec as gw_exec_pkg
    from arodonata.core.services.asset_service import AssetRefreshService
    from arodonata.core.services.domain_service import DomainService
    from arodonata.core.services.object_service import ObjectService
    from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
    from arodonata.core.services.topology_service import TopologyService

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        write_commands: list[str] = []

        class _ReadOnlyDomainApi:
            async def api_call(self, _m: str, command: str, *_a: Any, **_kw: Any) -> ApiCallResult:
                if command in ("add-repository-script", "set-repository-script", "delete-repository-script", "publish"):
                    write_commands.append(command)
                return ApiCallResult(success=True, data={})

            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=[])

            async def create_dedicated_session(self, *_a: Any, **_kw: Any) -> tuple[str, str]:
                return "sid-ro-1", "10.0.0.1"

            async def logout_sid(self, *_a: Any, **_kw: Any) -> bool:
                return True

            async def close(self, *, logout: bool | None = None) -> None:
                _ = logout

        api = _ReadOnlyDomainApi()
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        obj_svc = ObjectService(settings=settings, api=api, cache=cache, coordinator=coord)
        gw_exec_svc = GatewayExecutionService(settings=settings, api=api, cache=cache, asset_service=asset_svc)
        topo_svc = TopologyService(
            settings=settings,
            api=api,
            cache=cache,
            coordinator=coord,
            asset_service=asset_svc,
            object_service=obj_svc,
        )

        chassis = Asset.from_cp_dict(
            "mds1",
            "Dom-Core",
            {
                "uid": "u-ch",
                "name": "ch1",
                "type": "CpmiVsxClusterNetobj",
                "ipv4-address": "10.99.0.1",
                "cluster-member-names": [{"uid": "u-m1", "name": "m1"}],
            },
        )
        member = Asset.from_cp_dict(
            "mds1",
            "Dom-Core",
            {"uid": "u-m1", "name": "m1", "type": "CpmiVsxClusterMember", "ipv4-address": "10.99.0.2"},
        )
        vs_app = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {"uid": "u-vs", "name": "vs-app", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.1.0.1"},
        ).model_copy(update={"parent_id": chassis.id, "raw_data": {"vsid": 1}})
        vsw_app = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {
                "uid": "u-vsw",
                "name": "vsw207",
                "type": "CpmiVsClusterNetobj",
                "isBridge": True,
                "firewall": "NOT_MINUS_INSTALLED",
                "ipaddr": "",
            },
        )
        log_srv = Asset.from_cp_dict(
            "mds1",
            "Dom-App",
            {
                "uid": "u-log",
                "name": "dom-log",
                "type": "checkpoint-host",
                "ipv4-address": "10.1.0.50",
                "management-blades": {"logging-and-status": True, "network-policy-management": False},
            },
        )
        await cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d-app", name="Dom-App"),
                DomainInfo(mgmt_name="mds1", uid="d-core", name="Dom-Core"),
            ]
        )
        await cache.replace_domain_assets("mds1", "Dom-App", [vs_app, vsw_app, log_srv])

        refresh_calls: list[dict[str, Any]] = []

        async def _hydrate_parent(**kwargs: Any) -> RefreshOutcome:
            refresh_calls.append(dict(kwargs))
            assert kwargs.get("domains") == ["Dom-Core"]
            assert kwargs.get("mode") == "smart"
            await cache.replace_domain_assets("mds1", "Dom-Core", [chassis, member])
            return RefreshOutcome(scope="assets", refreshed_domains=["Dom-Core"])

        asset_svc.refresh_assets = AsyncMock(side_effect=_hydrate_parent)  # type: ignore[method-assign]

        # 1. GatewayExecutionService & TopologyService agree on {"mds1": ["Dom-Core"]}
        res_exec = await gw_exec_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"])
        assert res_exec == {"mds1": ["Dom-Core"]}
        assert len(refresh_calls) == 1
        assert await topo_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"]) == {
            "mds1": ["Dom-Core"]
        }
        assert write_commands == []

        # 2. ArodonataClient facade delegates identically
        client = ArodonataClient(settings=settings, db_manager=db, cache=cache, lock_port=lock_port, api=api)
        assert await client.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"]) == {
            "mds1": ["Dom-Core"]
        }

        # 3. Closed GatewayExecutionService fails closed
        await gw_exec_svc.close()
        with pytest.raises(RuntimeError, match="closed"):
            await gw_exec_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-App"])

        # 4. Unresolved VS parent logs WARNING and is excluded (returns {}) instead of emitting Dom-Orphan
        warnings_logged: list[str] = []
        from arodonata.core.services.gateway_exec import _parent_hydration as parent_hyd_mod

        monkeypatch.setattr(
            parent_hyd_mod.logger,
            "warning",
            lambda msg, *args: warnings_logged.append(msg % args if args else str(msg)),
        )
        vs_orphan = Asset.from_cp_dict(
            "mds1",
            "Dom-Orphan",
            {"uid": "u-vs-orphan", "name": "vs-orphan", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.4.0.1"},
        ).model_copy(update={"raw_data": {"vsid": 7}})
        await cache.replace_domain_assets("mds1", "Dom-Orphan", [vs_orphan])
        assert await topo_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-Orphan"]) == {}
        assert any("unresolved physical VSX parent" in w for w in warnings_logged)

        # 5. Parent hydration failure -> CacheError, while ServerIdentityError/CancelledError propagate
        vs_fail = Asset.from_cp_dict(
            "mds1",
            "Dom-Fail",
            {"uid": "u-vs-fail", "name": "vs-fail", "type": "CpmiVsClusterNetobj", "ipv4-address": "10.5.0.1"},
        ).model_copy(update={"parent_id": "mds1:Dom-Missing-Core:u-ch-miss", "raw_data": {"vsid": 8}})
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-miss", name="Dom-Missing-Core")])
        await cache.replace_domain_assets("mds1", "Dom-Fail", [vs_fail])
        asset_svc.refresh_assets = AsyncMock(  # type: ignore[method-assign]
            return_value=RefreshOutcome(scope="assets", failed_domains={"mds1:Dom-Missing-Core": "unreachable"})
        )
        with pytest.raises(CacheError):
            await topo_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-Fail"])

        asset_svc.refresh_assets = AsyncMock(side_effect=ServerIdentityError("cert mismatch"))  # type: ignore[method-assign]
        with pytest.raises(ServerIdentityError):
            await topo_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-Fail"])

        asset_svc.refresh_assets = AsyncMock(side_effect=asyncio.CancelledError())  # type: ignore[method-assign]
        with pytest.raises(asyncio.CancelledError):
            await topo_svc.resolve_cprid_execution_domains(mgmt_name="mds1", domains=["Dom-Fail"])
        _ = gw_exec_pkg
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-005-4")
@pytest.mark.asyncio
async def test_run_gateway_script_adhoc_never_reexecutes_after_post_dispatch_failure() -> None:
    """SCN-GWEXEC-005-4 (DA-005): post-dispatch/unclassified ad-hoc failures never fall back to CPRID; pre-dispatch does."""

    class _PhaseSshTransport:
        name = "ssh"

        def __init__(self, result: GatewayCliResult) -> None:
            self.result = result
            self.calls = 0

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(
            self,
            target: GatewayCliTarget,
            script: str,
            *,
            timeout: float = 30.0,
            **kwargs: Any,
        ) -> GatewayCliResult:
            _ = (target, script, timeout, kwargs)
            self.calls += 1
            return self.result

        async def close(self) -> None:
            return None

    db = DatabaseManager()
    await db.initialize()
    try:
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")
        api = _FakeExecApi()
        dom_svc = DomainService(settings=settings, api=api, cache=cache, lock_port=lock_port)
        coord = DomainSyncCoordinator(
            settings=settings, api=api, cache=cache, lock_port=lock_port, domain_service=dom_svc
        )
        asset_svc = AssetRefreshService(settings=settings, api=api, cache=cache, coordinator=coord)
        await cache.replace_domain_assets(
            "mds1",
            "DomA",
            [
                Asset.from_cp_dict(
                    "mds1", "DomA", {"uid": "u1", "name": "gw-1", "type": "simple-gateway", "ipv4-address": "10.0.0.11"}
                )
            ],
        )
        tr = _PhaseSshTransport(GatewayCliResult(success=False, exit_code=1, executor="ssh"))
        svc = GatewayExecutionService(settings=settings, api=api, cache=cache, asset_service=asset_svc)

        blocked_cases = {
            "nonzero_exit": GatewayCliResult(
                success=False, exit_code=3, executor="ssh", error_message="rc=3", dispatch_phase="post_dispatch"
            ),
            "timeout": GatewayCliResult(
                success=False,
                exit_code=1,
                executor="ssh",
                error_code="ssh_timeout",
                error_message="timed out",
                dispatch_phase="post_dispatch",
            ),
            "output_limit": GatewayCliResult(
                success=False,
                exit_code=1,
                executor="ssh",
                error_code="ssh_output_limit_exceeded",
                dispatch_phase="post_dispatch",
            ),
            "signal": GatewayCliResult(
                success=False,
                exit_code=143,
                executor="ssh",
                error_code="ssh_signal_terminated",
                dispatch_phase="post_dispatch",
            ),
            "unknown_phase": GatewayCliResult(
                success=False, exit_code=1, executor="ssh", error_message="mid-stream disconnect"
            ),
        }
        for label, failure in blocked_cases.items():
            tr.result = failure
            tr.calls = 0
            api.calls.clear()
            out = await svc.run_gateway_script(
                "iptables -F",
                mgmt_name="mds1",
                domains=["DomA"],
                transports=[tr, "cprid"],
                fallback=True,
            )
            assert out.succeeded_targets == 0, label
            assert out.failed_targets == 1, label
            assert tr.calls == 1, label
            assert [c for c in api.calls if c[1] == "run-script"] == [], label
            assert out.nodes[0].executor == "ssh", label

        fallback_cases = {
            "legacy_missing_host": GatewayCliResult(
                success=False, exit_code=1, executor="ssh", error_code="missing_ssh_host", error_message="no host"
            ),
            "explicit_pre_dispatch": GatewayCliResult(
                success=False,
                exit_code=1,
                executor="ssh",
                error_code="ssh_connect_failed",
                error_message="kex failed",
                dispatch_phase="pre_dispatch",
            ),
        }
        for label, failure in fallback_cases.items():
            tr.result = failure
            tr.calls = 0
            api.calls.clear()
            out = await svc.run_gateway_script(
                "fw tab -t user_resources -x",
                mgmt_name="mds1",
                domains=["DomA"],
                transports=[tr, "cprid"],
                fallback=True,
            )
            assert out.succeeded_targets == 1, label
            assert out.nodes[0].executor == "cprid", label
            assert tr.calls == 1, label
            assert len([c for c in api.calls if c[1] == "run-script"]) == 1, label
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-008-5")
@pytest.mark.asyncio
async def test_run_gateway_script_wrapped_adhoc_markerless_output_fails_closed() -> None:
    """SCN-GWEXEC-008-5 (DA-011): empty or marker-less `wrap_vs_context=True` stdout fails closed, no CPRID re-run."""
    db, cache, api, svc = await _make_exec_service()
    try:
        gw = Asset.from_cp_dict("mds1", "DomA", {"uid": "u-gw", "name": "gw-1", "type": "simple-gateway"})
        await cache.replace_domain_assets("mds1", "DomA", [gw])

        for bad_output in ("", "plain text without markers\n"):

            async def _raw_cli(_t: GatewayCliTarget, _script: str, _out: str = bad_output) -> str:
                return _out

            api.calls.clear()
            out = await svc.run_gateway_script(
                "ip route show",
                mgmt_name="mds1",
                domains=["DomA"],
                wrap_vs_context=True,
                gateway_cli=_raw_cli,
                fallback=True,
            )
            assert out.succeeded_targets == 0, bad_output
            assert out.nodes[0].error_code == "bundle_output_malformed", bad_output
            assert [c for c in api.calls if c[1] == "run-script"] == [], bad_output

        async def _raw_plain(_t: GatewayCliTarget, _script: str) -> str:
            return "default via 10.0.0.1 dev eth0"

        out_plain = await svc.run_gateway_script(
            "ip route show",
            mgmt_name="mds1",
            domains=["DomA"],
            gateway_cli=_raw_plain,
        )
        assert out_plain.succeeded_targets == 1
        assert "10.0.0.1" in out_plain.nodes[0].raw_stdout
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-012-3")
@pytest.mark.spec("SCN-GWEXEC-012-3")
def test_decode_cprid_task_output_fails_closed_on_present_invalid_tasks() -> None:
    """SCN-GWEXEC-012-3 (DA-009/DA-020): a present `tasks` value never rescues via top-level responseMessage/output synthesis."""
    from arodonata.core.services.gateway_exec._cprid_executor import decode_cprid_task_output

    for payload in (
        {"tasks": [], "responseMessage": "b2s="},
        {"tasks": [], "output": "ok"},
        {"tasks": None, "output": "ok"},
        {"tasks": "ok", "responseMessage": "b2s="},
        {"tasks": ["not-a-dict"], "output": "ok"},
    ):
        ok_bad, out_bad, err_bad = decode_cprid_task_output(payload)
        assert ok_bad is False, payload
        assert out_bad == "", payload
        assert "cprid_empty_payload" in err_bad, payload

    # DA-020: a present, decodable `tasks` list that yields empty stdout must NEVER fall through to
    # top-level `responseMessage`/`output` synthesis (SCN-GWEXEC-012-3 / INV-SCRIPT-003).
    for payload, expected_ok in (
        ({"tasks": [{"status": "failed", "task-details": [None]}], "output": "ok"}, False),
        ({"tasks": [{"status": "failed", "task-details": [None]}], "responseMessage": "b2s="}, False),
        ({"tasks": [{"status": "succeeded", "task-details": []}], "output": "ok"}, True),
    ):
        ok_af, out_af, _err_af = decode_cprid_task_output(payload)
        assert ok_af is expected_ok, payload
        assert out_af == "", payload

    ok_legacy, out_legacy, _ = decode_cprid_task_output(
        {"task-details": [{"statusCode": "succeeded", "responseMessage": "aGk="}], "status": "succeeded"}
    )
    assert ok_legacy is True
    assert out_legacy == "hi"


@pytest.mark.spec("SCN-GWEXEC-008-3", "SCN-GWEXEC-011-2")
@pytest.mark.asyncio
async def test_taskgroup_preserves_unwrapped_server_identity_error_over_sibling_exception() -> None:
    """DA-005: when sibling TaskGroup tasks raise ServerIdentityError and RuntimeError together, unwrapped ServerIdentityError wins."""
    from arodonata.core.errors import UnknownServerCertificateError
    from arodonata.core.models.gateway_exec import GatewayCommand, RawSshTarget

    db, _cache, _api, svc = await _make_exec_service()
    try:
        from arodonata.core.services.gateway_exec._cprid_executor import extract_prioritized_exception

        # 1. Direct nested BaseExceptionGroup prioritization check
        nested = BaseExceptionGroup(
            "outer",
            [
                RuntimeError("sibling failure"),
                ExceptionGroup("inner", [UnknownServerCertificateError("gw1:22 SHA256:nested")]),
            ],
        )
        winner = extract_prioritized_exception(nested)
        assert isinstance(winner, UnknownServerCertificateError)

        # 2. Live orchestrator TaskGroup: patch _get_node_lock so sibling 2 raises RuntimeError in TaskGroup
        #    while sibling 1 raises UnknownServerCertificateError simultaneously.
        raw_targets = [
            RawSshTarget(host="host-a", name="host-a"),
            RawSshTarget(host="host-b", name="host-b"),
        ]
        orig_get_node_lock = svc._get_node_lock

        class _ExplodingLock:
            async def __aenter__(self) -> None:
                await asyncio.sleep(0.01)
                raise RuntimeError("sibling taskgroup failure")

            async def __aexit__(self, *_a: Any) -> None:
                return None

        def _patched_lock(mgmt_key: str, node_key: str) -> Any:
            if "host-b" in node_key:
                return _ExplodingLock()
            return orig_get_node_lock(mgmt_key, node_key)

        async def _id_fail_cli(target: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
            await asyncio.sleep(0.01)
            raise UnknownServerCertificateError(f"{target.node_name}:22 SHA256:mitm")

        svc._get_node_lock = _patched_lock  # type: ignore[method-assign]
        bundle = GatewayCommandBundle(
            name="id_prio",
            commands={"ver": GatewayCommand(command="echo ok", sgm_scope="local")},
        )
        with pytest.raises(UnknownServerCertificateError):
            await svc.collect_gateway_commands(bundle, raw_targets=raw_targets, gateway_cli=_id_fail_cli)
        with pytest.raises(UnknownServerCertificateError):
            await svc.run_gateway_script("echo ok", raw_targets=raw_targets, gateway_cli=_id_fail_cli)
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-008-5", "SCN-GWEXEC-011-4")
@pytest.mark.asyncio
async def test_non_sic_target_preserves_post_dispatch_ssh_errors_and_fallback_false() -> None:
    """DA-012: execute_over_chain() preserves post-dispatch SSH error_code/dispatch_phase and fallback=False on non-SIC targets."""
    from arodonata.core.models.gateway_exec import RawSshTarget

    db, _cache, _api, svc = await _make_exec_service()
    try:
        raw_target = [RawSshTarget(host="192.0.2.99", name="mds-host")]

        # 1. Post-dispatch ssh_timeout and ssh_output_limit_exceeded preserved on non-SIC target
        for code in ("ssh_timeout", "ssh_output_limit_exceeded", "ssh_signal_terminated"):

            async def _post_fail_cli(_t: GatewayCliTarget, _cmd: str, _c: str = code) -> GatewayCliResult:
                return GatewayCliResult(
                    success=False,
                    stdout="",
                    stderr=f"failed: {_c}",
                    exit_code=1,
                    executor="ssh",
                    error_code=_c,
                    error_message=f"failed: {_c}",
                    dispatch_phase="post_dispatch",
                )

            out = await svc.run_gateway_script("echo hi", raw_targets=raw_target, gateway_cli=_post_fail_cli)
            assert out.failed_targets == 1
            assert out.nodes[0].error_code == code

        # 2. bundle_output_malformed on VS-wrapped ad-hoc script preserved on non-SIC target
        async def _markerless_cli(_t: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
            return GatewayCliResult(success=True, stdout="no markers here\n", stderr="", exit_code=0, executor="ssh")

        out_malformed = await svc.run_gateway_script(
            "echo hi",
            raw_targets=raw_target,
            wrap_vs_context=True,
            gateway_cli=_markerless_cli,
        )
        assert out_malformed.failed_targets == 1
        assert out_malformed.nodes[0].error_code == "bundle_output_malformed"

        # 3. fallback=False preserves SSH error_code instead of rewriting to non_sic_requires_ssh
        async def _pre_fail_cli(_t: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr="connection refused",
                exit_code=1,
                executor="ssh",
                error_code="ssh_connect_failed",
                error_message="connection refused",
                dispatch_phase="pre_dispatch",
            )

        out_no_fb = await svc.run_gateway_script(
            "echo hi",
            raw_targets=raw_target,
            fallback=False,
            gateway_cli=_pre_fail_cli,
        )
        assert out_no_fb.failed_targets == 1
        assert out_no_fb.nodes[0].error_code == "ssh_connect_failed"
    finally:
        await db.close()


@pytest.mark.spec("SCN-GWEXEC-012-1")
@pytest.mark.asyncio
async def test_adhoc_callable_timeout_does_not_fallback_to_cprid() -> None:
    """Gate A W5: timed-out GatewayCliCallable stamps dispatch_phase='unknown' so ad-hoc run_gateway_script(fallback=True) never re-executes on CPRID."""
    db, cache, api, svc = await _make_exec_service()
    try:
        gw = Asset.from_cp_dict(
            "mds1",
            "DomA",
            {"uid": "u-timeout-gw", "name": "gw-timeout", "type": "simple-gateway", "ipv4-address": "10.0.0.5"},
        )
        await cache.replace_domain_assets("mds1", "DomA", [gw])

        async def _hanging_cli(_t: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
            await asyncio.sleep(5.0)
            return GatewayCliResult(success=True, stdout="never", exit_code=0, executor="ssh")

        out = await svc.run_gateway_script(
            "echo once",
            mgmt_name="mds1",
            domain="DomA",
            gateways=["gw-timeout"],
            gateway_cli=_hanging_cli,
            fallback=True,
            timeout=0.05,
        )
        assert out.failed_targets == 1
        assert out.nodes[0].error_code == "cli_timeout"
        assert not any(cmd == "run-script" for _, cmd, _ in api.calls)
    finally:
        await db.close()
