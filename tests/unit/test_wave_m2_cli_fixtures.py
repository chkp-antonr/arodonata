"""Unit and HTTPS seam tests for Wave M2 single-source CLI/CPRID resolution and built-in Check Point CLI fixtures."""

from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from arodonata.core.models.gateway_exec import GatewayCommand, GatewayCommandBundle
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.services.gateway_exec.compiler import compile_gateway_command_bundle
from arodonata.testing import FileReplayApiMock, FileReplayCliMock
from arodonata.testing._cli_builtin_fixtures import derive_hardware_identity, infer_command_key, is_scalable_node_name
from arodonata.testing._cli_hooks import CliCallContext, CliHookResult
from arodonata.testing.mock_server import CheckPointReplayHttpServer

REPO_ROOT = Path(__file__).resolve().parents[2]


def _mk_target(uid: str, name: str, ip: str, domain: str = "Branch") -> GatewayCliTarget:
    return GatewayCliTarget(
        mgmt_name="mds",
        domain_name=domain,
        gateway_uid=uid,
        gateway_name=name,
        gateway_type="simple-gateway",
        node_uid=uid,
        node_name=name,
        node_ipv4=ip,
        vsid=0,
    )


def _decode_cprid_stdout(res_data: dict[str, Any]) -> str:
    b64_msg = res_data["tasks"][0]["task-details"][0]["responseMessage"]
    return base64.b64decode(b64_msg).decode("utf-8")


@pytest.mark.spec("SCN-ITEST-057-1")
def test_no_direct_override_or_hook_calls_in_replay_cli_or_run_script() -> None:
    """AST gate confirming `_replay_cli.py` and `_replay_run_script.py` route exclusively through `resolve_cli_command_output`."""
    forbidden = {"match_runtime_cli_override", "invoke_cli_hooks"}
    for fname in ("_replay_cli.py", "_replay_run_script.py"):
        path = REPO_ROOT / "src" / "arodonata" / "testing" / fname
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id in forbidden]
        assert not found, f"{fname} must not directly reference {found}; route through resolve_cli_command_output"


@pytest.mark.spec("SCN-ITEST-057-1")
@pytest.mark.asyncio
async def test_six_tier_precedence_parity_across_ssh_and_cprid(tmp_path: Path) -> None:
    """SSH, CPRID one-time, and CPRID repository paths share identical 6-tier resolution precedence."""
    overlay = tmp_path / "ov"
    (overlay / "cli").mkdir(parents=True)
    (overlay / "cli" / "br-spb-gw-01__cmd_fw_ver.txt").write_text("TIER4-DISK-FW-VER\n", encoding="utf-8")

    api = FileReplayApiMock(overlay_dirs=[overlay])
    cli = api.cli_mock
    sid, _ = await api.create_dedicated_session("mds", "Branch")
    assert (
        await api.api_call(
            "mds",
            "add-repository-script",
            {"name": "repo-fw-ver", "script-body": "fw ver\n"},
            domain="Branch",
            sid=sid,
        )
    ).success
    assert (await api.api_call("mds", "publish", {}, domain="Branch", sid=sid)).success

    target = _mk_target("uid-branch-gw-001", "br-spb-gw-01", "172.21.0.11")

    async def _run_all_three() -> tuple[str, str, str]:
        ssh_res = await cli.execute_command(target, "fw ver")
        assert ssh_res.success
        ot_res = await api.api_call(
            "mds",
            "run-script",
            {"script-name": "ot-fw-ver", "script": "fw ver", "targets": ["br-spb-gw-01"]},
            domain="Branch",
            sid=sid,
        )
        assert ot_res.success
        repo_res = await api.api_call(
            "mds",
            "run-script",
            {"script-type": "repository", "script-name": "repo-fw-ver", "targets": ["br-spb-gw-01"]},
            domain="Branch",
            sid=sid,
        )
        assert repo_res.success
        return (
            ssh_res.stdout.strip(),
            _decode_cprid_stdout(ot_res.data).strip(),
            _decode_cprid_stdout(repo_res.data).strip(),
        )

    # Tier 4 (M2 disk fixture) wins over Tier 5 (built-in)
    assert await _run_all_three() == ("TIER4-DISK-FW-VER",) * 3

    # Tier 3 (legacy set_cli_stdout) wins over Tier 4
    cli.set_cli_stdout("br-spb-gw-01", 0, "TIER3-MEM-OVERRIDE\n")
    assert await _run_all_three() == ("TIER3-MEM-OVERRIDE",) * 3

    # Tier 2 (LIFO CLI hook) wins over Tier 3
    cli.register_cli_command_handler(lambda _ctx: "TIER2-HOOK-OLD\n", command_key="fw_ver")
    cli.register_cli_command_handler(lambda _ctx: "TIER2-HOOK-NEW\n", command_key="fw_ver")
    assert await _run_all_three() == ("TIER2-HOOK-NEW",) * 3

    # Tier 1 (runtime cli-override) wins over Tier 2
    cli.set_command_override("br-spb-gw-01", "TIER1-RUNTIME-OVERRIDE\n", command_key="fw_ver")
    assert await _run_all_three() == ("TIER1-RUNTIME-OVERRIDE",) * 3

    # Clearing Tiers 1-3 falls back to Tier 4, and without overlay falls back to Tier 5 (built-in)
    api_no_ov = FileReplayApiMock()
    sid2, _ = await api_no_ov.create_dedicated_session("mds", "Branch")
    ssh_t5 = await api_no_ov.cli_mock.execute_command(target, "fw ver")
    cprid_t5 = await api_no_ov.api_call(
        "mds",
        "run-script",
        {"script-name": "ot-fw-ver", "script": "fw ver", "targets": ["br-spb-gw-01"]},
        domain="Branch",
        sid=sid2,
    )
    assert ssh_t5.success and cprid_t5.success
    assert "This is Check Point's software version R81.20" in ssh_t5.stdout
    assert ssh_t5.stdout == _decode_cprid_stdout(cprid_t5.data)


@pytest.mark.spec("SCN-ITEST-057-2")
@pytest.mark.asyncio
async def test_standalone_key_inference_and_route_script_non_interference() -> None:
    """Standalone commands infer canonical keys while multi-marker route scripts preserve Tier 6 route fixtures."""
    assert infer_command_key('clish -c "show asset all"') == "show_asset_all"
    assert infer_command_key("fw ver") == "fw_ver"
    assert infer_command_key("echo ===ARODONATA_IP_ROUTE_START===\nip -4 route show\n") is None

    api = FileReplayApiMock()
    target = _mk_target("uid-branch-gw-001", "br-spb-gw-01", "172.21.0.11")
    route_script = 'echo "===ARODONATA_IP_ROUTE_START==="\nip -4 route show\necho "===ARODONATA_IP_ROUTE_END==="\n'
    route_res = await api.cli_mock.execute_command(target, route_script)
    assert route_res.success
    assert "===ARODONATA_IP_ROUTE_START===" in route_res.stdout
    assert "10.11.1.0/24" in route_res.stdout

    asset_res = await api.cli_mock.execute_command(target, 'clish -c "show asset all"')
    assert asset_res.success
    assert "Serial Number: CP" in asset_res.stdout


@pytest.mark.spec("SCN-ITEST-058-1")
@pytest.mark.asyncio
async def test_builtin_cli_outputs_r8120_vs_r8220_and_deterministic_hardware() -> None:
    """All 8 built-in CLI commands emit deterministic R81.20 vs R82.20 and SHA-256 hardware outputs."""
    api = FileReplayApiMock()
    cli = api.cli_mock

    r81_target = _mk_target("uid-branch-gw-001", "br-spb-gw-01", "172.21.0.11")
    r82_target = _mk_target("uid-dc-pod-exl-smo-01", "dc-pod-exl-smo-01", "172.29.7.60", domain="DC_Pod")
    cl_target = _mk_target("uid-br-hq-node-1a", "br-hq-node-1a", "172.29.1.11")

    expected_hw = derive_hardware_identity("br-spb-gw-01")
    for cmd, needle in (
        ("fw ver", "R81.20"),
        ("cpinfo -y all", "JHF_R81_20_T89"),
        ("cpstat os -f all", "OS Name: Gaia"),
        ("cphaprob state", "HA module not started"),
        ("asg stat", "not applicable"),
        ('clish -c "show asset all"', expected_hw["serial_number"]),
        ('clish -c "show version all"', "Check Point Gaia R81.20"),
        ('clish -c "show configuration"', "set web ssl-port 443"),
    ):
        res = await cli.execute_command(r81_target, cmd)
        assert res.success, f"Failed {cmd}: {res.stderr}"
        assert needle in res.stdout, f"Missing {needle!r} in output of {cmd!r}: {res.stdout!r}"

    # R82.20 ElasticXL differences
    r82_cfg = await cli.execute_command(r82_target, 'clish -c "show configuration"')
    r82_asg = await cli.execute_command(r82_target, "asg stat")
    r82_ver = await cli.execute_command(r82_target, "fw ver")
    assert "set ntp server primary 10.250.0.10 version 4 prefer on" in r82_cfg.stdout
    assert "set web tls-min-version 1.2" in r82_cfg.stdout
    assert "1_01" in r82_asg.stdout and "1_02" in r82_asg.stdout
    assert "R82.20" in r82_ver.stdout

    # Cluster member cphaprob state
    cl_ha = await cli.execute_command(cl_target, "cphaprob state")
    assert "High Availability" in cl_ha.stdout
    assert "br-hq-node-1a" in cl_ha.stdout and "br-hq-node-1b" in cl_ha.stdout


@pytest.mark.spec("SCN-ITEST-058-2")
@pytest.mark.asyncio
async def test_compiled_bundle_multi_sgm_vsx_mixed_tier_and_malformed_gexec() -> None:
    """Compiled bundles render per-SGM `[1_01]`/`[1_02]`, per-VS excluding L2 switch, single-fire hooks, and fail-closed gexec."""
    api = FileReplayApiMock()
    cli = api.cli_mock

    # 1. Scalable Platform multi-SGM bundle + mixed-tier hook single-firing check
    sgm_bundle = GatewayCommandBundle(
        name="sgm_health",
        sgm_scope="all_sgms",
        commands={
            "fw_ver": GatewayCommand(command="fw ver"),
            "show_asset_all": GatewayCommand(command="show asset all", shell="clish"),
            "custom_hook": GatewayCommand(command="echo custom"),
        },
    )
    sgm_script = compile_gateway_command_bundle(sgm_bundle)
    hook_calls: list[tuple[str | None, str | None]] = []

    def _hook(ctx: CliCallContext) -> CliHookResult | None:
        hook_calls.append((ctx.sgm_id, ctx.command_key))
        if ctx.command_key == "custom_hook":
            return CliHookResult(stdout=f"HOOK-{ctx.sgm_id}\n")
        return None

    cli.register_cli_command_handler(_hook)
    cli.set_command_override("dc-pod-exl-smo-01", "RMA-SERIAL-SGM2\n", sgm_id="1_02", command_key="show_asset_all")

    exl_target = _mk_target("uid-dc-pod-exl-smo-01", "dc-pod-exl-smo-01", "172.29.7.60", domain="DC_Pod")
    sgm_res = await cli.execute_command(exl_target, sgm_script)
    assert sgm_res.success
    assert "===ARODONATA_GEXEC_START===" in sgm_res.stdout
    assert "[1_01] ===ARODONATA_CMD_START fw_ver===" in sgm_res.stdout
    assert "[1_02] RMA-SERIAL-SGM2" in sgm_res.stdout
    assert "[1_01] HOOK-1_01" in sgm_res.stdout
    assert "[1_02] HOOK-1_02" in sgm_res.stdout
    # Hook fired strictly once per non-overridden leaf (5 leaves: 3 on 1_01 + 2 on 1_02 since show_asset_all on 1_02 hit Tier 1)
    assert len(hook_calls) == 5

    # 2. VSX bundle excludes L2 Virtual Switch (dc-pod-vsw207 / VSID 500)
    vsx_bundle = GatewayCommandBundle(
        name="vsx_ver",
        vs_scope="all",
        commands={"fw_ver": GatewayCommand(command="fw ver")},
    )
    vsx_script = compile_gateway_command_bundle(vsx_bundle)
    vsx_target = _mk_target("uid-dc-pod-vsx-local-01", "dc-pod-vsx-local-01", "172.29.7.50", domain="DC_Pod")
    vsx_res = await cli.execute_command(vsx_target, vsx_script)
    assert vsx_res.success
    assert "vsid=0 name=VS0" in vsx_res.stdout
    assert "vsid=1 name=dc-pod-local-vs01" in vsx_res.stdout
    assert "dc-pod-vsw207" not in vsx_res.stdout
    assert "vsid=500" not in vsx_res.stdout

    # 3. Malformed base64 gexec fails closed
    bad_gexec = (
        'echo "===ARODONATA_EXEC_BUNDLE_START==="\n'
        'echo "===ARODONATA_GEXEC_START==="\n'
        'gexec -a -x 30 -c "echo !!!NOT_VALID_BASE64!!! | base64 -d | bash"\n'
        'echo "===ARODONATA_GEXEC_END==="\n'
        'echo "===ARODONATA_EXEC_BUNDLE_END==="\n'
    )
    bad_res = await cli.execute_command(exl_target, bad_gexec)
    assert bad_res.success
    assert "===ARODONATA_GEXEC_ERROR rc=1===" in bad_res.stdout

    # 4. Explicit nonexistent VSID & VSID 500 fail closed (never fall back to VS0)
    bad_vs_script = (
        'echo "===ARODONATA_EXEC_BUNDLE_START==="\n'
        'echo "===ARODONATA_SGM_START id=local==="\n'
        "_vid=7\n"
        "_vid=500\n"
        'echo "===ARODONATA_CMD_START fw_ver==="\n'
        "bash -c 'fw ver' </dev/null || _rc=$?\n"
        'echo "===ARODONATA_CMD_END fw_ver rc=0==="\n'
        'echo "===ARODONATA_SGM_END==="\n'
        'echo "===ARODONATA_EXEC_BUNDLE_END==="\n'
    )
    non_vsx_target = _mk_target("uid-branch-gw-001", "br-spb-gw-01", "172.21.0.11")
    bad_vs_res = await cli.execute_command(non_vsx_target, bad_vs_script)
    assert bad_vs_res.success
    assert "===ARODONATA_VS_ERROR vsid=7 name=VS_7 error=vsenv 7 failed===" in bad_vs_res.stdout
    assert "===ARODONATA_VS_ERROR vsid=500 name=VS_500 error=vsenv 500 failed===" in bad_vs_res.stdout
    assert "vsid=0 name=VS0" not in bad_vs_res.stdout

    # 5. Word-boundary Scalable Platform detection avoids false positives like flexlab-gw / nexlink-01
    assert is_scalable_node_name("flexlab-gw") is False
    assert is_scalable_node_name("nexlink-01") is False
    assert is_scalable_node_name("dc-pod-exl-smo-01") is True
    assert is_scalable_node_name("dc-pod-maestro-sg-04") is True


@pytest.mark.spec("SCN-ITEST-058-3")
@pytest.mark.asyncio
async def test_https_seam_rma_cli_override_and_snapshot_restore() -> None:
    """`POST /__testing__/cli-override` mutates built-in `show_asset_all` mid-scenario and reverts on restore/reset."""
    server = CheckPointReplayHttpServer(enable_test_control=True)
    await server.start()
    try:
        headers = {"X-Arodonata-Test-Token": server.test_control_token}
        base_url = f"https://{server.host}:{server.port}"
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
            # Save baseline snapshot
            async with session.post(f"{base_url}/__testing__/snapshot", json={"name": "pre_rma"}, headers=headers) as r:
                assert r.status == 200

            # Login to DC_Pod
            async with session.post(
                f"{base_url}/web_api/login", json={"user": "admin", "password": "pw", "domain": "DC_Pod"}
            ) as r:
                sid = (await r.json())["sid"]

            async def _run_asset_http(cur_sid: str) -> str:
                async with session.post(
                    f"{base_url}/web_api/run-script",
                    json={
                        "script-name": "asset",
                        "script": 'clish -c "show asset all"',
                        "targets": ["dc-pod-exl-smo-01"],
                    },
                    headers={"X-chkp-sid": cur_sid},
                ) as r:
                    tid = (await r.json())["tasks"][0]["task-id"]
                async with session.post(
                    f"{base_url}/web_api/show-task",
                    json={"task-id": tid, "details-level": "full"},
                    headers={"X-chkp-sid": cur_sid},
                ) as r:
                    return _decode_cprid_stdout(await r.json())

            # Baseline show_asset_all over CPRID
            baseline_out = await _run_asset_http(sid)
            assert "Serial Number: CP" in baseline_out

            # Inject mid-chain RMA override
            async with session.post(
                f"{base_url}/__testing__/cli-override",
                json={
                    "node_name": "dc-pod-exl-smo-01",
                    "vsid": 0,
                    "command_key": "show_asset_all",
                    "stdout": "Serial Number: CPRMA9999999\n",
                },
                headers=headers,
            ) as r:
                assert r.status == 200

            mutated_out = await _run_asset_http(sid)
            assert mutated_out == "Serial Number: CPRMA9999999\n"

            # Restore snapshot -> reverts cleanly to built-in baseline
            async with session.post(f"{base_url}/__testing__/restore", json={"name": "pre_rma"}, headers=headers) as r:
                assert r.status == 200
            async with session.post(
                f"{base_url}/web_api/login", json={"user": "admin", "password": "pw", "domain": "DC_Pod"}
            ) as r:
                sid2 = (await r.json())["sid"]
            restored_out = await _run_asset_http(sid2)
            assert restored_out == baseline_out
    finally:
        await server.stop()


@pytest.mark.spec("SCN-ITEST-058-4")
@pytest.mark.asyncio
async def test_patch_gateway_attributes_and_overlay_reflect_in_builtin_cli(tmp_path: Path) -> None:
    """`patch_gateway_attributes` and overlays update built-in CLI outputs and revert on `restore_state()`."""
    api = FileReplayApiMock()
    snap = api.snapshot_state()
    target = _mk_target("uid-branch-gw-001", "br-spb-gw-01", "172.21.0.11")

    before = await api.cli_mock.execute_command(target, "fw ver")
    assert "R81.20" in before.stdout

    api.patch_gateway_attributes("Branch", "br-spb-gw-01", {"version": "R82.20", "hardware": "ElasticXL"})
    after = await api.cli_mock.execute_command(target, "fw ver")
    assert "R82.20" in after.stdout
    cfg_after = await api.cli_mock.execute_command(target, 'clish -c "show configuration"')
    assert "set web tls-min-version 1.2" in cfg_after.stdout

    api.restore_state(snap)
    reverted = await api.cli_mock.execute_command(target, "fw ver")
    assert "R81.20" in reverted.stdout

    # Standalone FileReplayCliMock with overlay directory
    ov = tmp_path / "ov_gw"
    (ov / "domains" / "Branch").mkdir(parents=True)
    (ov / "domains" / "Branch" / "show-gateways-and-servers.json").write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "uid": "uid-branch-gw-001",
                        "name": "br-spb-gw-01",
                        "type": "simple-gateway",
                        "version": "R82.20",
                        "hardware": "ElasticXL",
                        "ipv4-address": "172.21.0.11",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    standalone_cli = FileReplayCliMock(overlay_dirs=[ov])
    ov_res = await standalone_cli.execute_command(target, "fw ver")
    assert "R82.20" in ov_res.stdout
