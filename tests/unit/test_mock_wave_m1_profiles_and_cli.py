"""Wave M1 tests: standalone CLI, Dockerfile.mock, TransportProfile, registry, and runtime profile switching."""

from __future__ import annotations

import tomllib
from pathlib import Path

import aiohttp
import pytest

from arodonata.core.models.topology import GatewayCliTarget
from arodonata.testing import (
    ALL_PROFILES,
    MDSM_CPRID_ONLY,
    MDSM_CPRID_REPO_ONLY,
    MDSM_DEFAULT,
    MDSM_HYBRID,
    MDSM_R82_CHANGES,
    STANDALONE_SMS,
    TRANSPORT_CPRID_ONLY,
    TRANSPORT_CPRID_REPO_ONLY,
    TRANSPORT_HYBRID,
    TRANSPORT_SSH_ONLY,
    CheckPointReplayHttpServer,
    FileReplayApiMock,
    FileReplayCliMock,
    ServerQuirk,
    TransportProfile,
    get_profile,
    get_transport_profile,
    list_profiles,
    list_transport_profiles,
    make_replay_client,
    replay_client,
)
from arodonata.testing.contract import ApiContractChecker
from arodonata.testing.mock_server import build_arg_parser
from arodonata.testing.mock_server import main as mock_server_main

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.spec("SCN-ITEST-052-1")
def test_pyproject_defines_arodonata_mock_entrypoint_and_mock_extra(capsys: pytest.CaptureFixture[str]) -> None:
    """`pyproject.toml` defines `arodonata-mock` script and `[mock]` extra, and `--list-profiles` exits 0."""
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["scripts"]["arodonata-mock"] == "arodonata.testing.mock_server:main"
    assert "cryptography>=44.0.0" in data["project"]["optional-dependencies"]["mock"]

    rc = mock_server_main(["--list-profiles"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "mdsm_default" in out
    assert "mdsm_cprid_only" in out
    assert "cprid_repo_only" in out


@pytest.mark.spec("SCN-ITEST-052-2")
def test_dockerfile_mock_and_sdist_exclusion() -> None:
    """`Dockerfile.mock` is non-root multi-stage Python 3.13-slim and excluded from sdist."""
    dockerfile = (REPO_ROOT / "Dockerfile.mock").read_text(encoding="utf-8")
    assert "FROM python:3.13-slim AS builder" in dockerfile
    assert "FROM python:3.13-slim AS runtime" in dockerfile
    assert dockerfile.count("XDG_CACHE_HOME=/opt/arodonata/cache") >= 2
    assert ".[mock]" in dockerfile
    assert "ensure_enterprise_raw_dataset" in dockerfile
    assert "USER arodonata" in dockerfile
    assert "EXPOSE 8443" in dockerfile
    assert 'ENTRYPOINT ["arodonata-mock"]' in dockerfile
    assert 'CMD ["--host", "0.0.0.0", "--port", "8443"]' in dockerfile

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "/Dockerfile.mock" in data["tool"]["hatch"]["build"]["targets"]["sdist"]["exclude"]


@pytest.mark.spec("SCN-ITEST-053-1")
def test_transport_profiles_and_named_registry_preserve_all_profiles_and_quirks() -> None:
    """Registry resolves all 5 base profiles + 3 composite presets while keeping ALL_PROFILES & ServerQuirk intact."""
    assert len(ALL_PROFILES) == 5
    assert set(ServerQuirk) == {
        ServerQuirk.NO_UNIVERSAL_SHOW_OBJECTS,
        ServerQuirk.WRAPPED_SHOW_CHANGES,
        ServerQuirk.SMS_SHOW_DOMAINS_NOT_FOUND,
    }
    assert set(list_profiles()) == {
        "mdsm_default",
        "standalone_sms",
        "standalone_sms_no_show_domains",
        "mdsm_no_show_objects",
        "mdsm_r82_changes",
        "mdsm_hybrid",
        "mdsm_cprid_only",
        "mdsm_cprid_repo_only",
    }
    assert set(list_transport_profiles()) == {"hybrid", "cprid_only", "cprid_repo_only", "ssh_only"}
    assert get_profile("mdsm_hybrid") == MDSM_HYBRID
    assert get_profile("mdsm_cprid_only") == MDSM_CPRID_ONLY
    assert get_profile("mdsm_cprid_repo_only") == MDSM_CPRID_REPO_ONLY
    assert get_transport_profile("hybrid") == TRANSPORT_HYBRID
    assert get_transport_profile("cprid_only") == TRANSPORT_CPRID_ONLY
    assert get_transport_profile("cprid_repo_only") == TRANSPORT_CPRID_REPO_ONLY
    assert get_transport_profile("ssh_only") == TRANSPORT_SSH_ONLY

    with pytest.raises(ValueError, match="Unknown server profile"):
        get_profile("nonexistent_profile")
    with pytest.raises(ValueError, match="Unknown transport profile"):
        get_transport_profile("nonexistent_transport")
    with pytest.raises(ValueError, match="Invalid manage_repository_scripts"):
        TransportProfile(name="bad", manage_repository_scripts="admin")


@pytest.mark.spec("SCN-ITEST-053-2")
@pytest.mark.asyncio
async def test_profiles_and_transport_kwarg_precedence_across_constructors() -> None:
    """Typed or string profiles wire transport defaults while explicit kwargs always take precedence."""
    mock = FileReplayApiMock(profile="mdsm_cprid_repo_only")
    assert mock.profile == MDSM_CPRID_REPO_ONLY
    assert mock.transport_profile == TRANSPORT_CPRID_REPO_ONLY
    assert mock.cli_mock.fail_all_ssh is True
    assert mock.allow_one_time_script is False
    assert mock.allow_repository_script is True
    assert mock.manage_repository_scripts == "read"

    # SSH fails for any node under fail_all_ssh
    ssh_res = await mock.cli_mock.execute_command(
        GatewayCliTarget(
            mgmt_name="mds",
            domain_name="Branch",
            gateway_uid="uid-gw-1",
            gateway_name="br-spb-gw-01",
            gateway_type="simple-gateway",
            node_uid="uid-gw-1",
            node_name="br-spb-gw-01",
        ),
        "echo hi",
    )
    assert not ssh_res.success
    assert ssh_res.exit_code == 255

    # Explicit kwargs override transport profile defaults
    custom_cli = FileReplayCliMock(fail_ssh_nodes={"only-this-gw"})
    override_mock = FileReplayApiMock(
        profile="mdsm_cprid_repo_only",
        allow_one_time_script=True,
        manage_repository_scripts="write",
        cli_mock=custom_cli,
    )
    assert override_mock.allow_one_time_script is True
    assert override_mock.manage_repository_scripts == "write"
    assert override_mock.cli_mock is custom_cli
    assert override_mock.cli_mock.fail_all_ssh is False
    assert override_mock.cli_mock.fail_ssh_nodes == {"only-this-gw"}

    # make_replay_client & replay_client accept string profile & transport_profile
    client = make_replay_client(profile="mdsm_default", transport_profile="ssh_only")
    assert isinstance(client.api, FileReplayApiMock)
    assert client.api.allow_one_time_script is False
    assert client.api.allow_repository_script is False
    await client.close()

    async with replay_client(profile="mdsm_hybrid") as rclient:
        assert isinstance(rclient.api, FileReplayApiMock)
        assert rclient.api.profile == MDSM_HYBRID

    srv = CheckPointReplayHttpServer(profile="standalone_sms", transport_profile="cprid_only")
    assert srv.api_mock.profile == STANDALONE_SMS
    assert srv.api_mock.transport_profile == TRANSPORT_CPRID_ONLY


@pytest.mark.spec("SCN-ITEST-053-3")
def test_cli_parser_supports_profile_transport_overlay_and_extension_flags() -> None:
    """`build_arg_parser()` parses `--profile`, `--transport`, `--list-profiles`, `--overlay-dir`, `--extension`."""
    args = build_arg_parser().parse_args(
        [
            "--profile",
            "mdsm_cprid_only",
            "--transport",
            "ssh_only",
            "--overlay-dir",
            "/tmp/ov1",
            "--overlay-dir",
            "/tmp/ov2",
            "--extension",
            "pkg.mod:make_ext",
        ]
    )
    assert args.profile == "mdsm_cprid_only"
    assert args.transport == "ssh_only"
    assert [str(p) for p in args.overlay_dirs] == ["/tmp/ov1", "/tmp/ov2"]
    assert args.extensions == ["pkg.mod:make_ext"]


@pytest.mark.spec("SCN-ITEST-053-4")
@pytest.mark.asyncio
async def test_runtime_set_profile_and_https_testing_profile_endpoint() -> None:
    """`set_profile()` and `POST /__testing__/profile` switch profile/schema/transport and preserve checker waivers."""
    mock = FileReplayApiMock(profile=MDSM_DEFAULT)
    mock._contract_checker = ApiContractChecker(
        api_version=MDSM_DEFAULT.api_version,
        extension_commands={"custom-ext-cmd": "unit test waiver"},
    )
    sid, _ = await mock.create_dedicated_session("mds", "Branch")
    assert mock.get_active_sid_binding(sid) is not None

    # Switch with reset_sessions=False keeps active SID and preserves custom extension_commands
    mock.set_profile("mdsm_r82_changes", transport_profile="cprid_only", reset_sessions=False)
    assert mock.profile == MDSM_R82_CHANGES
    assert mock.api_version == "v2.2"
    assert mock.cli_mock.fail_all_ssh is True
    assert mock.get_active_sid_binding(sid) is not None
    assert mock._contract_checker is not None
    assert "custom-ext-cmd" in mock._contract_checker.extension_commands

    # Switch with reset_sessions=True clears active sessions
    mock.set_profile("standalone_sms", reset_sessions=True)
    assert mock.profile == STANDALONE_SMS
    assert mock.get_active_sid_binding(sid) is None

    # HTTPS POST /__testing__/profile
    async with CheckPointReplayHttpServer(host="127.0.0.1", port=0, enable_test_control=True) as srv:
        root_url = f"https://127.0.0.1:{srv.port}"
        headers = {"X-Arodonata-Test-Token": srv.test_control_token}
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as http:
            async with http.post(f"{root_url}/__testing__/profile", json={"profile": "standalone_sms"}) as unauth:
                assert unauth.status == 401
            async with http.post(
                f"{root_url}/__testing__/profile",
                headers=headers,
                json={"profile": "does-not-exist"},
            ) as bad:
                assert bad.status == 400
            async with http.post(
                f"{root_url}/__testing__/profile",
                headers=headers,
                json={"profile": "mdsm_cprid_repo_only", "reset_sessions": True},
            ) as ok:
                assert ok.status == 200
                body = await ok.json()
                assert body["profile"] == "mdsm_cprid_repo_only"
                assert body["transport_profile"] == "cprid_repo_only"
                assert srv.api_mock.allow_one_time_script is False
