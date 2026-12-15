"""Unit tests for ArodonataClient gateway execution facades and FileReplayCliMock multi-SGM/bundle replay."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata import (
    ArodonataClient,
    ArodonataSettings,
    GatewayCliResult,
    GatewayCliTarget,
    GatewayCommand,
    GatewayCommandBundle,
)
from arodonata.core.ports import GatewayTransportPort
from arodonata.testing import FileReplayApiMock, FileReplayCliMock


class _CustomTransport(GatewayTransportPort):
    """Minimal pluggable GatewayTransportPort used to verify `ArodonataClient.set_gateway_transport`."""

    name = "custom_ssh"

    def __init__(self) -> None:
        self.calls: list[str] = []

    def supports_target(self, target: GatewayCliTarget) -> bool:
        _ = target
        return True

    async def execute(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float = 30.0,
        bundle: Any = None,
        repository_script_name: str | None = None,
    ) -> GatewayCliResult:
        _ = (script, timeout, bundle, repository_script_name)
        self.calls.append(target.node_name)
        return GatewayCliResult(
            success=True,
            executor=self.name,
            exit_code=0,
            stdout=(
                "===ARODONATA_EXEC_BUNDLE_START===\n"
                "===ARODONATA_SGM_START id=local===\n"
                "===ARODONATA_VS_START vsid=0 name=VS0===\n"
                "===ARODONATA_CMD_START custom_cmd===\n"
                f"custom-ok:{target.node_name}\n"
                "===ARODONATA_CMD_END custom_cmd rc=0===\n"
                "===ARODONATA_VS_END===\n"
                "===ARODONATA_SGM_END===\n"
                "===ARODONATA_EXEC_BUNDLE_END===\n"
            ),
        )


@pytest.mark.spec("SCN-CLIENT-024-1")
@pytest.mark.asyncio
async def test_client_gateway_exec_facades_and_file_replay_cli_mock() -> None:
    """Verify all 9 additive ArodonataClient gateway_exec methods and FileReplayCliMock bundle/multi-SGM replay."""
    api_mock = FileReplayApiMock()
    cli_mock = FileReplayCliMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
    )

    bundle = GatewayCommandBundle(
        name="arodonata-smoke-bundle",
        description="Read-only smoke bundle",
        commands={
            "ver": GatewayCommand(command="fw ver", vs_scope="vs0"),
            "cpha": GatewayCommand(command="cphaprob state", vs_scope="vs0"),
        },
    )

    # Configure multi-SGM ElasticXL output on br-spb-gw-01 and raw bundle override on dc-edge-gw-01
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_01",
        vsid=0,
        vs_name="VS0",
        command_key="ver",
        stdout="This is Check Point's software version R82\n",
        exit_code=0,
    )
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_01",
        vsid=0,
        vs_name="VS0",
        command_key="cpha",
        stdout="Cluster Mode: Active\n",
        exit_code=0,
    )
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_02",
        vsid=0,
        vs_name="VS0",
        command_key="ver",
        stdout="This is Check Point's software version R82\n",
        exit_code=0,
    )
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_02",
        vsid=0,
        vs_name="VS0",
        command_key="cpha",
        stdout="Cluster Mode: Standby\n",
        exit_code=0,
    )
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_03",
        vsid=0,
        vs_name="VS0",
        command_key="ver",
        stdout="This is Check Point's software version R82\n",
        exit_code=0,
    )
    cli_mock.set_sgm_command_output(
        "br-spb-gw-01",
        sgm_id="1_03",
        vsid=0,
        vs_name="VS0",
        command_key="cpha",
        stdout="Cluster Mode: Active\n",
        exit_code=0,
    )
    cli_mock.set_bundle_stdout(
        "perim-dmz-gw-01",
        (
            "===ARODONATA_EXEC_BUNDLE_START===\n"
            "===ARODONATA_SGM_START id=local===\n"
            "===ARODONATA_VS_START vsid=0 name=VS0===\n"
            "===ARODONATA_CMD_START ver===\n"
            "This is Check Point's software version R81.20\n"
            "===ARODONATA_CMD_END ver rc=0===\n"
            "===ARODONATA_CMD_START cpha===\n"
            "Cluster Mode: Active\n"
            "===ARODONATA_CMD_END cpha rc=0===\n"
            "===ARODONATA_VS_END===\n"
            "===ARODONATA_SGM_END===\n"
            "===ARODONATA_EXEC_BUNDLE_END===\n"
        ),
    )

    async with ArodonataClient(settings, api=api_mock, gateway_cli=cli_mock) as client:
        # 1. compile_gateway_command_bundle (local & gexec all-SGM)
        compiled = client.compile_gateway_command_bundle(bundle)
        assert "===ARODONATA_EXEC_BUNDLE_START===" in compiled
        gexec_bundle = GatewayCommandBundle(
            name="gexec-bundle",
            commands={"ver": GatewayCommand(command="fw ver", sgm_scope="all_sgms", vs_scope="vs0")},
        )
        compiled_gexec = client.compile_gateway_command_bundle(gexec_bundle, gexec_timeout=15)
        assert "-x 15" in compiled_gexec

        # 2. collect_gateway_commands with FileReplayCliMock multi-SGM + dedupe_sgms=True
        outcome = await client.collect_gateway_commands(
            bundle,
            mgmt_name="mds",
            domain="Branch",
            gateways=["br-spb-gw-01"],
            dedupe_sgms=True,
        )
        assert outcome.total_targets >= 1
        assert outcome.succeeded_targets == outcome.total_targets
        assert outcome.deduped_sgms is True
        first_node = outcome.nodes[0]
        assert first_node.success is True
        assert sorted(first_node.sgms) == ["1_01", "1_02"]
        assert first_node.sgms["1_01"].matching_sgm_ids == ["1_01", "1_03"]
        assert "R82" in first_node.sgms["1_01"].vs_results["0"].commands["ver"].stdout
        assert "Standby" in first_node.sgms["1_02"].vs_results["0"].commands["cpha"].stdout

        # Verify bundle stdout override renders properly
        edge_outcome = await client.collect_gateway_commands(
            bundle,
            mgmt_name="mds",
            domain="Perimeter",
            gateways=["perim-dmz-gw-01"],
        )
        assert edge_outcome.succeeded_targets >= 1
        assert "R81.20" in edge_outcome.nodes[0].sgms["local"].vs_results["0"].commands["ver"].stdout

        # 3. run_gateway_script (raw + wrap_vs_context=True)
        script_outcome = await client.run_gateway_script(
            "uname -n",
            mgmt_name="mds",
            domain="Branch",
            gateways=["br-spb-gw-01"],
            wrap_vs_context=True,
        )
        assert script_outcome.succeeded_targets >= 1
        assert script_outcome.nodes[0].success is True

        # 4. check / ensure / delete_command_bundle_script lifecycle via ScriptRepositoryService
        pre_status = await client.check_command_bundle_script("mds", bundle, domain="Branch")
        assert pre_status.exists is False
        assert pre_status.matches_expected is False

        ensure_res = await client.ensure_command_bundle_script("mds", bundle, domain="Branch")
        assert ensure_res.action == "created"

        post_status = await client.check_command_bundle_script("mds", bundle, domain="Branch")
        assert post_status.exists is True
        assert post_status.matches_expected is True

        # 5. build_mgmt_cli_bootstrap_script & build_mgmt_cli_cleanup_script
        bootstrap_sh = client.build_mgmt_cli_bootstrap_script(bundle, [pre_status])
        cleanup_sh = client.build_mgmt_cli_cleanup_script(bundle, ["Branch"])
        assert "mgmt_cli -r true" in bootstrap_sh
        assert bundle.name in bootstrap_sh
        assert "delete-repository-script" in cleanup_sh
        assert "Branch" in cleanup_sh

        deleted = await client.delete_command_bundle_script("mds", bundle, domain="Branch")
        assert deleted is True

        # 6. set_gateway_transport registration, routing, and removal
        custom = _CustomTransport()
        client.set_gateway_transport("custom_ssh", custom)
        custom_bundle = GatewayCommandBundle(
            name="custom-tr-bundle",
            commands={"custom_cmd": "echo hi"},
        )
        custom_outcome = await client.collect_gateway_commands(
            custom_bundle,
            mgmt_name="mds",
            domain="Branch",
            gateways=["br-spb-gw-01"],
            transports=["custom_ssh"],
            fallback=False,
        )
        assert custom.calls
        assert custom_outcome.nodes[0].executor == "custom_ssh"
        assert "custom-ok:" in custom_outcome.nodes[0].sgms["local"].vs_results["0"].commands["custom_cmd"].stdout

        client.set_gateway_transport("custom_ssh", None)
        removed_outcome = await client.collect_gateway_commands(
            custom_bundle,
            mgmt_name="mds",
            domain="Branch",
            gateways=["br-spb-gw-01"],
            transports=["custom_ssh"],
            fallback=False,
        )
        assert removed_outcome.failed_targets >= 1
        assert removed_outcome.nodes[0].error_code == "no_available_transport"

        # 7. Existing collect_gateway_routes compatibility remains intact
        route_report = await client.collect_gateway_routes(
            mgmt_name="mds",
            domains=["Branch"],
            gateways=["br-spb-gw-01"],
        )
        assert route_report.total_gateways >= 1
        assert route_report.succeeded_gateways >= 1


@pytest.mark.spec("SCN-ITEST-051-1")
@pytest.mark.asyncio
async def test_replay_mock_run_script_enforces_cross_domain_target_ownership() -> None:
    """SCN-ITEST-051-1: FileReplayApiMock rejects foreign-domain physical targets with HTTP 404 while allowing synthetic targets."""
    api_mock = FileReplayApiMock()
    foreign_res = await api_mock.api_call(
        "mds",
        "run-script",
        {
            "script-name": "probe-cross-domain",
            "script": "echo ok",
            "targets": ["uid-dc-vsx-chassis-01"],
        },
        domain="DB_Seg",
        wait_for_task=True,
    )
    assert foreign_res.success is False
    assert foreign_res.status_code == 404
    assert foreign_res.error_code == "generic_err_object_not_found"
    assert "Requested object [uid-dc-vsx-chassis-01] not found" in (foreign_res.error_message or "")

    owning_res = await api_mock.api_call(
        "mds",
        "run-script",
        {
            "script-name": "probe-owning-domain",
            "script": "echo ok",
            "targets": ["uid-dc-vsx-chassis-01"],
        },
        domain="DC_Spine",
        wait_for_task=True,
    )
    assert owning_res.success is True

    synthetic_res = await api_mock.api_call(
        "mds",
        "run-script",
        {
            "script-name": "probe-synthetic",
            "script": "echo ok",
            "targets": ["synthetic-adhoc-gw-999"],
        },
        domain="DB_Seg",
        wait_for_task=True,
    )
    assert synthetic_res.success is True


@pytest.mark.spec("SCN-ITEST-051-2", "SCN-TOPO-033-4")
@pytest.mark.asyncio
async def test_enterprise_dataset_cpmi_vsw207_and_cross_domain_vsx_replay_all_modes() -> None:
    """SCN-ITEST-051-2 / SCN-TOPO-033-4: Replay dataset vsw207 shape and cross-domain VSX CPRID across repository, inline, and auto modes."""
    cli_mock = FileReplayCliMock()
    cli_mock.set_sgm_command_output(
        "dc-vsx-chassis-01",
        sgm_id="local",
        command_key="uname",
        stdout="Linux\n",
        vsid=51,
        vs_name="db-seg-vs-vault-01",
    )
    api_mock = FileReplayApiMock(cli_mock=cli_mock)
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
    )

    bundle = GatewayCommandBundle(
        name="arodonata-vsx-smoke-bundle",
        description="Read-only VSX smoke bundle",
        commands={"uname": GatewayCommand(command="uname -s", vs_scope="all")},
    )

    async with ArodonataClient(settings=settings, api=api_mock) as client:
        # 1. Verify dc-pod-vsw207 in enterprise_raw_dataset uses CPMI shape and classifies as virtual_switch
        await client.refresh_assets(mgmt_name="mds", domains=["DC_Pod"], mode="force")
        dc_pod_assets = await client.get_gateways(mgmt_name="mds", domain="DC_Pod", cache_mode="cache")
        vsw207 = next(a for a in dc_pod_assets if a.name == "dc-pod-vsw207")
        assert vsw207.asset_role == "virtual_switch"
        assert vsw207.is_policy_target is False
        assert vsw207.is_execution_target is False
        assert vsw207.raw_data.get("isBridge") is True
        assert vsw207.raw_data.get("firewall") == "NOT_MINUS_INSTALLED"
        assert "network-security-blades" not in vsw207.raw_data

        # 2. Discover CPRID execution domains for DB_Seg VS (only DB_Seg + DC_Spine hydrated, zero repo writes)
        api_mock.call_log.clear()
        exec_domains = await client.resolve_cprid_execution_domains(
            mgmt_name="mds",
            domains=["DB_Seg"],
            gateways=["db-seg-vs-vault-01"],
        )
        assert exec_domains == {"mds": ["DC_Spine"]}
        refreshed_domains = {
            entry["domain"] for entry in api_mock.call_log if entry["command"] == "show-gateways-and-servers"
        }
        assert refreshed_domains <= {"DB_Seg", "DC_Spine"}

        # 3. Provision repository scripts ONLY in DC_Spine (not in DB_Seg)
        await client.ensure_route_collection_script("mds", domain="DC_Spine")
        await client.ensure_command_bundle_script("mds", bundle, domain="DC_Spine")

        # 4. Exercise route collection and bundle collection across repository, inline, and auto modes
        for mode in ("repository", "inline", "auto"):
            api_mock.call_log.clear()
            route_out = await client.collect_gateway_routes(
                mgmt_name="mds",
                domains=["DB_Seg"],
                gateways=["db-seg-vs-vault-01"],
                cprid_script_mode=mode,
                fallback_to_cprid=True,
            )
            assert route_out.succeeded_gateways == 1, f"mode={mode} route failed: {route_out.gateways}"
            assert route_out.gateways[0].domain_name == "DB_Seg"
            assert route_out.gateways[0].routes_collected > 0
            persisted_db_seg = await client._cache.get_gateway_topology(
                mgmt_name="mds",
                domain_name="DB_Seg",
                gateway_uids=["uid-db-seg-vs-vault-01"],
            )
            assert persisted_db_seg
            persisted_dc_spine = await client._cache.get_gateway_topology(
                mgmt_name="mds",
                domain_name="DC_Spine",
                gateway_uids=["uid-db-seg-vs-vault-01"],
            )
            assert persisted_dc_spine == []

            bundle_out = await client.collect_gateway_commands(
                bundle,
                mgmt_name="mds",
                domains=["DB_Seg"],
                gateways=["db-seg-vs-vault-01"],
                cprid_script_mode=mode,
                fallback=True,
            )
            assert bundle_out.succeeded_targets == 1, f"mode={mode} bundle failed: {bundle_out.nodes}"
            node = bundle_out.nodes[0]
            assert node.domain_name == "DB_Seg"
            assert node.node_domain_name == "DC_Spine"
            assert node.sgms["local"].vs_results["51"].commands["uname"].stdout.strip() == "Linux"

            run_script_domains = {
                entry["domain"]
                for entry in api_mock.call_log
                if entry["command"] == "run-script"
                and "uid-dc-vsx-chassis-01" in (entry["payload"].get("targets") or [])
            }
            assert run_script_domains == {"DC_Spine"}
