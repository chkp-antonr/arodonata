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
            captured.append(script)
            return "adhoc-ok"

        out_ssh = await svc.run_gateway_script(
            "ip route show",
            mgmt_name="mds1",
            domains=["DomA"],
            wrap_vs_context=True,
            gateway_cli=_ssh_cli,
        )
        assert out_ssh.succeeded_targets == 1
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
