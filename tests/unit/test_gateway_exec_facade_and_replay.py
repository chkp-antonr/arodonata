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
