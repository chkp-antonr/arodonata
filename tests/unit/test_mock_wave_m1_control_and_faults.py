"""Wave M1 tests: `/__testing__/{cli-override,faults,seed}`, RMA mid-chain mutation, and snapshot/reset isolation."""

from __future__ import annotations

import base64

import aiohttp
import pytest

from arodonata.core.models.topology import GatewayCliTarget
from arodonata.testing import (
    MDSM_R82_CHANGES,
    ApiFaultRule,
    CheckPointReplayHttpServer,
    FileReplayApiMock,
)


@pytest.mark.spec("SCN-ITEST-056-1")
@pytest.mark.asyncio
async def test_https_testing_cli_override_auth_and_runtime_control() -> None:
    """`POST /__testing__/cli-override` enforces auth and controls SSH & CPRID outputs at runtime."""
    async with CheckPointReplayHttpServer(host="127.0.0.1", port=0, enable_test_control=True) as srv:
        root_url = f"https://127.0.0.1:{srv.port}"
        headers = {"X-Arodonata-Test-Token": srv.test_control_token}
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as http:
            async with http.post(
                f"{root_url}/__testing__/cli-override",
                json={"node_name": "br-spb-gw-01", "stdout": "nope"},
            ) as unauth:
                assert unauth.status == 401

            async with http.post(
                f"{root_url}/__testing__/cli-override",
                headers=headers,
                json={"node_name": "br-spb-gw-01", "vsid": 0, "stdout": "rma-post-output\n", "exit_code": 0},
            ) as ok:
                assert ok.status == 200

            target = GatewayCliTarget(
                mgmt_name="mds",
                domain_name="Branch",
                gateway_uid="uid-gw-1",
                gateway_name="br-spb-gw-01",
                gateway_type="simple-gateway",
                node_uid="uid-gw-1",
                node_name="br-spb-gw-01",
            )
            ssh_res = await srv.api_mock.cli_mock.execute_command(target, "echo check")
            assert ssh_res.success and ssh_res.stdout == "rma-post-output\n"

            async with http.post(
                f"{root_url}/__testing__/cli-override",
                headers=headers,
                json={"clear_all": True},
            ) as cleared:
                assert cleared.status == 200
            assert srv.api_mock.cli_mock._command_overrides == {}


@pytest.mark.spec("SCN-ITEST-056-2")
@pytest.mark.asyncio
async def test_https_testing_faults_and_python_fault_injection() -> None:
    """`POST /__testing__/faults` and `configure_faults()` inject one-shot API, SSH, CPRID, and RBAC faults."""
    async with CheckPointReplayHttpServer(host="127.0.0.1", port=0, enable_test_control=True) as srv:
        root_url = f"https://127.0.0.1:{srv.port}"
        headers = {"X-Arodonata-Test-Token": srv.test_control_token}
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as http:
            async with http.post(
                f"{root_url}/__testing__/faults",
                headers=headers,
                json={
                    "fail_all_ssh": True,
                    "fail_cprid_nodes": {"br-spb-gw-01": {"message": "SIC unreachable", "count": 1}},
                    "api_faults": [
                        {
                            "command": "show-hosts",
                            "domain": "Branch",
                            "status_code": 429,
                            "error_code": "err_too_many_requests",
                            "message": "Rate limited once",
                            "times": 1,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            sid, _ = await srv.api_mock.create_dedicated_session("mds", "Branch")

            # Contract-violating request still fails at ApiContractChecker BEFORE consuming one-shot fault
            bad = await srv.api_mock.api_call("mds", "show-hosts", {"invalid-param": 1}, domain="Branch", sid=sid)
            assert bad.status_code == 400

            # First valid show-hosts consumes the one-shot 429 fault; second succeeds
            r1 = await srv.api_mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid)
            assert not r1.success and r1.status_code == 429 and r1.error_code == "err_too_many_requests"
            r2 = await srv.api_mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid)
            assert r2.success

            # First CPRID run-script to br-spb-gw-01 returns EA-037 failed SIC task; second succeeds
            c1 = await srv.api_mock.api_call(
                "mds",
                "run-script",
                {"script-name": "probe", "script": "echo ok", "targets": ["br-spb-gw-01"]},
                domain="Branch",
                sid=sid,
            )
            assert not c1.success
            t1 = c1.data["tasks"][0]
            assert t1["status"] == "failed"
            assert t1["task-details"][0]["statusCode"] == "failed"
            assert "SIC unreachable" in base64.b64decode(t1["task-details"][0]["responseError"]).decode("utf-8")

            c2 = await srv.api_mock.api_call(
                "mds",
                "run-script",
                {"script-name": "probe", "script": "echo ok", "targets": ["br-spb-gw-01"]},
                domain="Branch",
                sid=sid,
            )
            assert c2.success

            async with http.post(f"{root_url}/__testing__/faults", headers=headers, json={"clear": True}) as clr:
                assert clr.status == 200
            assert srv.api_mock.cli_mock.fail_all_ssh is False


@pytest.mark.spec("SCN-ITEST-056-3")
@pytest.mark.asyncio
async def test_https_testing_seed_object_upsert_gateway_patch_and_fail_closed_guards() -> None:
    """`POST /__testing__/seed` upserts objects and patches gateways while rejecting System Data & immutable fields."""
    async with CheckPointReplayHttpServer(host="127.0.0.1", port=0, enable_test_control=True) as srv:
        root_url = f"https://127.0.0.1:{srv.port}"
        headers = {"X-Arodonata-Test-Token": srv.test_control_token}
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as http:
            # System Data -> 400
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={"domain": "System Data", "collection_command": "show-hosts", "object": {"name": "x"}},
            ) as sys_resp:
                assert sys_resp.status == 400

            # Unknown domain -> 404
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={"domain": "NoSuchDomain", "collection_command": "show-hosts", "object": {"name": "x"}},
            ) as unk_resp:
                assert unk_resp.status == 404

            # Immutable identity field patch -> 400
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={"domain": "Branch", "gateway": "br-spb-gw-01", "patch": {"uid": "hijack"}},
            ) as imm_resp:
                assert imm_resp.status == 400

            # Valid gateway attribute patch -> 200
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={
                    "domain": "Branch",
                    "gateway": "br-spb-gw-01",
                    "patch": {"hardware": "Quantum 9400", "version": "R82"},
                },
            ) as gw_resp:
                assert gw_resp.status == 200

            # Valid domain object upsert -> 200
            async with http.post(
                f"{root_url}/__testing__/seed",
                headers=headers,
                json={
                    "domain": "Branch",
                    "collection_command": "show-hosts",
                    "object": {
                        "uid": "uid-seeded-h1",
                        "name": "H_Seeded_1",
                        "type": "host",
                        "ipv4-address": "10.251.0.1",
                    },
                },
            ) as obj_resp:
                assert obj_resp.status == 200

            sid, _ = await srv.api_mock.create_dedicated_session("mds", "Branch")
            gw = await srv.api_mock.api_call(
                "mds", "show-simple-gateway", {"name": "br-spb-gw-01"}, domain="Branch", sid=sid
            )
            assert gw.success and gw.data["hardware"] == "Quantum 9400" and gw.data["version"] == "R82"
            host = await srv.api_mock.api_call("mds", "show-host", {"uid": "uid-seeded-h1"}, domain="Branch", sid=sid)
            assert host.success and host.data["name"] == "H_Seeded_1"


@pytest.mark.spec("SCN-ITEST-056-4")
@pytest.mark.asyncio
async def test_rma_mid_chain_mutation_and_snapshot_restore_reset_isolation() -> None:
    """RMA mid-chain mutation + `snapshot_state()` / `restore_state()` / `reset()` isolate all Wave M1 state."""
    mock = FileReplayApiMock()
    mock.set_profile(MDSM_R82_CHANGES, transport_profile="cprid_only")
    mock.configure_faults(api_faults=[ApiFaultRule(command="show-hosts", status_code=503, times=2)])
    mock.cli_mock.set_command_override("br-spb-gw-01", "serial=NEW-RMA-UNIT\n", vsid=0)
    mock.patch_gateway_attributes("Branch", "br-spb-gw-01", {"hardware": "Quantum-RMA"})

    # Capture snapshot when 2 one-shot faults remain
    snap = mock.snapshot_state()

    # Consume 1 fault, mutate CLI override & hardware further
    sid, _ = await mock.create_dedicated_session("mds", "Branch")
    r_first = await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid)
    assert not r_first.success and r_first.status_code == 503
    mock.cli_mock.set_command_override("br-spb-gw-01", "serial=MUTATED-AGAIN\n", vsid=0)
    mock.patch_gateway_attributes("Branch", "br-spb-gw-01", {"hardware": "Other-HW"})

    # Restore snapshot -> exact 2 remaining faults, profile, CLI override, and RMA hardware return
    mock.restore_state(snap)
    assert mock.profile == MDSM_R82_CHANGES
    assert mock.cli_mock.fail_all_ssh is True
    sid2, _ = await mock.create_dedicated_session("mds", "Branch")
    assert (await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid2)).status_code == 503
    assert (await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid2)).status_code == 503
    assert (await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid2)).success
    gw_restored = await mock.api_call("mds", "show-simple-gateway", {"name": "br-spb-gw-01"}, domain="Branch", sid=sid2)
    assert gw_restored.data["hardware"] == "Quantum-RMA"

    # Reset -> reverts all runtime mutations back to clean baseline
    mock.reset()
    assert mock.profile.name == "mdsm_default"
    assert mock.cli_mock.fail_all_ssh is False
    assert mock.cli_mock._command_overrides == {}
    sid3, _ = await mock.create_dedicated_session("mds", "Branch")
    assert (await mock.api_call("mds", "show-hosts", {"limit": 1}, domain="Branch", sid=sid3)).success
    gw_clean = await mock.api_call("mds", "show-simple-gateway", {"name": "br-spb-gw-01"}, domain="Branch", sid=sid3)
    assert gw_clean.data.get("hardware") != "Quantum-RMA"
