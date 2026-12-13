"""Tests for the Consumer Testing Kit and Provider-Supplied Port Conformance Suite (`SCN-ITEST-047-*`, `SCN-ITEST-048-*`)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from arodonata import (
    ArodonataClient,
    CertificateMismatchError,
    CliPortGatewayTransport,
    CpridGatewayTransport,
    GatewayCliResult,
    GatewayCliTarget,
    KnownHostsSshVerifier,
    StrictSshHostKeyVerifier,
    TofuSshHostKeyVerifier,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import (
    MDSM_DEFAULT,
    MDSM_R82_CHANGES,
    STANDALONE_SMS,
    FileReplayApiMock,
    ReplayCallContext,
    SshHostKeyConformanceScenario,
    assert_gateway_transport_port_conformance,
    assert_ssh_host_key_verifier_conformance,
    make_replay_client,
    replay_client,
)
from arodonata.testing._emulator_models import cp_error


@pytest.mark.spec("SCN-ITEST-047-1")
async def test_make_replay_client_and_replay_client_across_profiles_and_cleanup() -> None:
    # 1. MDSM_DEFAULT via replay_client async context manager
    async with replay_client(
        profile=MDSM_DEFAULT,
        command_overrides={"show-api-versions": lambda ctx: {"current-version": "2.1", "domain": ctx.domain}},
    ) as client:
        assert isinstance(client, ArodonataClient)
        assert isinstance(client.api, FileReplayApiMock)
        assert client.api.enforce_api_contract is True
        domains = await client.get_domains("mds")
        assert len(domains) >= 1
        ver = await client.api_call("mds", "show-api-versions", {})
        assert ver.success and ver.data["current-version"] == "2.1"

    # 2. STANDALONE_SMS and MDSM_R82_CHANGES via make_replay_client
    async with make_replay_client(profile=STANDALONE_SMS) as sms_client:
        assert isinstance(sms_client.api, FileReplayApiMock)
        assert sms_client.api.profile == STANDALONE_SMS
        sms_domains = await sms_client.get_domains("mds")
        assert len(sms_domains) == 1

    async with make_replay_client(profile=MDSM_R82_CHANGES) as r82_client:
        assert isinstance(r82_client.api, FileReplayApiMock)
        assert r82_client.api.profile == MDSM_R82_CHANGES

    # 3. Exception inside replay_client still closes client cleanly
    closed_flag = False
    shared_mock = FileReplayApiMock(profile=MDSM_DEFAULT)
    with pytest.raises(RuntimeError, match="boom"):
        async with replay_client(mock=shared_mock) as err_client:
            orig_close = err_client.close

            async def _track_close(*args: Any, **kwargs: Any) -> None:
                nonlocal closed_flag
                closed_flag = True
                await orig_close(*args, **kwargs)

            err_client.close = _track_close  # type: ignore[method-assign]
            raise RuntimeError("boom")
    assert closed_flag is True

    # 4. Conflicting profile or enforce_api_contract with explicit mock fails closed
    with pytest.raises(ValueError, match="Conflicting profile"):
        make_replay_client(mock=shared_mock, profile=STANDALONE_SMS)
    with pytest.raises(ValueError, match="Conflicting enforce_api_contract"):
        make_replay_client(mock=shared_mock, enforce_api_contract=False)


@pytest.mark.spec("SCN-ITEST-047-2")
async def test_command_override_runs_after_contract_check_and_supports_fallthrough() -> None:
    mock = FileReplayApiMock(enforce_api_contract=True)
    seen_contexts: list[ReplayCallContext] = []

    def _override_show_hosts(ctx: ReplayCallContext) -> ApiCallResult | dict[str, Any] | None:
        seen_contexts.append(ctx)
        if ctx.payload.get("filter") == "custom-dict":
            return {"objects": [{"uid": "u-ov", "name": "override-host"}], "total": 1}
        if ctx.payload.get("filter") == "custom-error":
            return cp_error("err_custom", "Injected failure", status_code=500)
        return None  # Fall through to built-in emulator dispatch

    mock.register_command_override("show-hosts", _override_show_hosts)

    # Contract violation MUST be rejected BEFORE override runs
    bad = await mock.api_call("mds", "show-hosts", {"not-a-real-cp-param": 123}, domain="Branch")
    assert bad.success is False
    assert seen_contexts == []

    # Valid payload -> Mapping wrapped in cp_ok
    ok_map = await mock.api_call("mds", "show-hosts", {"filter": "custom-dict"}, domain="Branch")
    assert ok_map.success is True
    assert ok_map.data["objects"][0]["name"] == "override-host"
    assert len(seen_contexts) == 1
    # ReplayCallContext.sid and credential fields in payload must not leak in repr/str
    ctx_with_secrets = ReplayCallContext(
        mgmt_name="mds",
        command="login",
        payload={"api-key": "SUPER_SECRET_API_KEY", "password": "SUPER_SECRET_PASSWORD", "domain": "Branch"},
        domain="Branch",
        sid="SUPER_SECRET_SID_999",
    )
    rendered = f"{ctx_with_secrets!r} {ctx_with_secrets!s}"
    assert "SUPER_SECRET_SID_999" not in rendered
    assert "SUPER_SECRET_API_KEY" not in rendered
    assert "SUPER_SECRET_PASSWORD" not in rendered

    # Valid payload -> ApiCallResult returned directly
    err_res = await mock.api_call("mds", "show-hosts", {"filter": "custom-error"}, domain="Branch")
    assert err_res.success is False and err_res.status_code == 500

    # Valid payload returning None falls through to built-in emulator
    fallthrough = await mock.api_call("mds", "show-hosts", {"limit": 2}, domain="Branch")
    assert fallthrough.success is True
    assert len(fallthrough.data.get("objects", [])) >= 1

    # Invalid return type from override raises TypeError fail-closed
    mock.register_command_override("show-networks", lambda _ctx: 12345)  # type: ignore[arg-type,return-value]
    with pytest.raises(TypeError, match="must return ApiCallResult, Mapping, or None"):
        await mock.api_call("mds", "show-networks", {}, domain="Branch")


@pytest.mark.spec("SCN-ITEST-047-3")
async def test_command_overrides_and_seeded_objects_isolate_across_snapshot_restore_and_reset() -> None:
    mock = FileReplayApiMock()
    snap_clean = mock.snapshot_state()

    seeded = mock.seed_domain_object(
        "Branch",
        "show-hosts",
        {"name": "seeded-host-1", "type": "host", "ipv4-address": "198.51.100.77"},
    )
    assert seeded["uid"]
    res_seeded = await mock.api_call("mds", "show-hosts", {"filter": "seeded-host-1"}, domain="Branch")
    assert any(o["name"] == "seeded-host-1" for o in res_seeded.data["objects"])

    mock.register_command_override("show-api-versions", lambda _ctx: {"current-version": "9.9"})
    snap_modified = mock.snapshot_state()
    assert (await mock.api_call("mds", "show-api-versions", {})).data["current-version"] == "9.9"

    # Restore clean snapshot -> both override and seeded host disappear
    mock.restore_state(snap_clean)
    assert (await mock.api_call("mds", "show-api-versions", {})).data["current-version"] != "9.9"
    res_after_clean = await mock.api_call("mds", "show-hosts", {"filter": "seeded-host-1"}, domain="Branch")
    assert not any(o["name"] == "seeded-host-1" for o in res_after_clean.data["objects"])

    # Restore modified snapshot -> both override and seeded host return
    mock.restore_state(snap_modified)
    assert (await mock.api_call("mds", "show-api-versions", {})).data["current-version"] == "9.9"
    res_restored = await mock.api_call("mds", "show-hosts", {"filter": "seeded-host-1"}, domain="Branch")
    assert any(o["name"] == "seeded-host-1" for o in res_restored.data["objects"])

    # reset() clears overrides and reverts seeded objects completely
    mock.reset()
    assert (await mock.api_call("mds", "show-api-versions", {})).data["current-version"] != "9.9"
    res_reset = await mock.api_call("mds", "show-hosts", {"filter": "seeded-host-1"}, domain="Branch")
    assert not any(o["name"] == "seeded-host-1" for o in res_reset.data["objects"])

    # clear_command_overrides removes targeted or all overrides
    mock.register_command_override("show-api-versions", lambda _ctx: {"current-version": "8.8"})
    mock.clear_command_overrides("show-api-versions")
    assert (await mock.api_call("mds", "show-api-versions", {})).data["current-version"] != "8.8"


@pytest.mark.spec("SCN-ITEST-047-4")
async def test_legacy_subclass_skipping_super_init_remains_compatible() -> None:
    from collections import Counter

    class LegacyCustomDatasetMock(FileReplayApiMock):
        def __init__(self) -> None:
            # Intentionally skips super().__init__() like FPCR_v2's CustomDatasetReplayApiMock
            self._show_domains = {"objects": []}
            self._show_global_domain = {}
            self._show_mdss = {"objects": []}
            self._domain_data = {"Branch": {"show-hosts": {"objects": [], "from": 0, "to": 0, "total": 0}}}
            self._node_uid_to_name = {}
            self._show_global_assignments = []
            self._initial_domain_data = {}
            self._initial_global_assignments = []
            self._dirty_domains = set()
            self._domain_generation = Counter()
            self._tasks = {}
            self._sid_bindings = {}
            self._work_sessions = {}
            self._published_session_by_domain = {}
            self._published_deltas = {}
            self._sid_seq = 0
            self._task_seq = 0
            self._session_seq = 0
            self._uid_seq = 0
            self._ts_seq = 1794300000000
            self.api_call_counts = Counter()
            self.api_query_counts = Counter()
            self.command_counts = Counter()
            self.gateway_detail_queries = []
            self.call_log = []

    sub_a = LegacyCustomDatasetMock()
    sub_b = LegacyCustomDatasetMock()

    # Standard call works without AttributeError
    res_a = await sub_a.api_call("mds", "show-hosts", {}, domain="Branch")
    assert res_a.success is True

    # Registering an override on sub_a does NOT mutate sub_b or class default
    sub_a.register_command_override("show-hosts", lambda _ctx: {"objects": [{"name": "only-a"}], "total": 1})
    assert (await sub_a.api_call("mds", "show-hosts", {}, domain="Branch")).data["objects"][0]["name"] == "only-a"
    assert (await sub_b.api_call("mds", "show-hosts", {}, domain="Branch")).data["objects"] == []
    assert FileReplayApiMock._command_overrides is None


@pytest.mark.spec("SCN-ITEST-048-1")
async def test_gateway_transport_port_conformance_builtin_and_negative() -> None:
    # 1. Built-in CliPortGatewayTransport passes full conformance suite
    async def _ok_cli(_target: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
        return GatewayCliResult(success=True, stdout="ok", stderr="", exit_code=0, executor="ssh")

    async def _fail_cli(_target: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
        raise RuntimeError("ssh refused")

    async def _cancel_cli(_target: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
        raise asyncio.CancelledError()

    async def _id_cli(_target: GatewayCliTarget, _cmd: str) -> GatewayCliResult:
        raise CertificateMismatchError("host key changed")

    await assert_gateway_transport_port_conformance(
        lambda: CliPortGatewayTransport(_ok_cli, name="ssh"),
        failing_factory=lambda: CliPortGatewayTransport(_fail_cli, name="ssh"),
        cancelling_factory=lambda: CliPortGatewayTransport(_cancel_cli, name="ssh"),
        identity_error_factory=lambda: CliPortGatewayTransport(_id_cli, name="ssh"),
    )

    # 2. Built-in CpridGatewayTransport passes protocol/target/execute conformance
    async with make_replay_client() as client:
        cprid_target = GatewayCliTarget(
            mgmt_name="mds",
            domain_name="Branch",
            gateway_uid="gw-branch-01",
            gateway_name="gw-branch-01",
            gateway_type="simple-gateway",
            node_uid="gw-branch-01",
            node_name="gw-branch-01",
            node_ipv4="10.10.1.1",
        )
        non_sic_target = GatewayCliTarget(
            mgmt_name="mds",
            domain_name="Branch",
            gateway_uid="gw-non-sic",
            gateway_name="gw-non-sic",
            gateway_type="raw_ssh",
            node_uid="gw-non-sic",
            node_name="gw-non-sic",
            node_ipv4="10.10.1.2",
            target_role="raw_ssh",
            is_sic_managed=False,
        )
        await assert_gateway_transport_port_conformance(
            lambda: CpridGatewayTransport(api=client.api, script_service=client.script_service),
            supported_target=cprid_target,
            unsupported_target=non_sic_target,
        )

    # 3. Defective transport swallowing CancelledError fails conformance
    class _BadCancelSwallowingTransport:
        name = "bad"

        def supports_target(self, target: GatewayCliTarget) -> bool:
            _ = target
            return True

        async def execute(self, target: GatewayCliTarget, script: str, **_kwargs: Any) -> GatewayCliResult:
            _ = (target, script)
            return GatewayCliResult(success=False, stdout="", stderr="swallowed", exit_code=1, executor="bad")

        async def close(self) -> None:
            return None

    with pytest.raises(AssertionError, match="swallowed asyncio.CancelledError"):
        await assert_gateway_transport_port_conformance(
            lambda: CliPortGatewayTransport(_ok_cli, name="ssh"),
            cancelling_factory=_BadCancelSwallowingTransport,
        )


@pytest.mark.spec("SCN-ITEST-048-2")
def test_ssh_host_key_verifier_conformance_builtin_and_negative(tmp_path: Path) -> None:
    def _write_known_hosts(path: Path, scn: SshHostKeyConformanceScenario) -> Path:
        host_token = scn.host if scn.port == 22 else f"[{scn.host}]:{scn.port}"
        key_line = scn.trusted_raw_key.decode("ascii")
        path.write_text(f"{host_token} {key_line}\n", encoding="utf-8")
        path.chmod(0o600)
        return path

    # 1. KnownHostsSshVerifier (strict)
    assert_ssh_host_key_verifier_conformance(
        lambda scn: KnownHostsSshVerifier(_write_known_hosts(tmp_path / "kh_known", scn)),
        mode="strict",
    )

    # 2. StrictSshHostKeyVerifier (strict via known_hosts and pinned_fingerprints)
    assert_ssh_host_key_verifier_conformance(
        lambda scn: StrictSshHostKeyVerifier(_write_known_hosts(tmp_path / "kh_strict", scn)),
        mode="strict",
    )
    assert_ssh_host_key_verifier_conformance(
        lambda scn: StrictSshHostKeyVerifier(
            known_hosts_path=None,
            pinned_fingerprints={f"{scn.host}:{scn.port}": scn.trusted_fingerprint},
        ),
        mode="strict",
        check_key_type_binding=False,
    )

    # 3. TofuSshHostKeyVerifier (tofu)
    assert_ssh_host_key_verifier_conformance(
        lambda _scn: TofuSshHostKeyVerifier(tmp_path / "kh_tofu"),
        mode="tofu",
    )

    # 4. Defective permissive verifier fails conformance
    class _AcceptAllVerifier:
        def verify(self, host: str, port: int, key_type: str, fingerprint: str, raw_key: bytes) -> None:
            _ = (host, port, key_type, fingerprint, raw_key)

    with pytest.raises(AssertionError, match="accepted a mismatched host key"):
        assert_ssh_host_key_verifier_conformance(lambda _scn: _AcceptAllVerifier(), mode="strict")
