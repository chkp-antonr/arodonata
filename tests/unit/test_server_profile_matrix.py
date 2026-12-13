"""Server-profile behavior tests and ALL_PROFILES journey matrix (`SCN-ITEST-040-*`, `SCN-ITEST-041-*`)."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings, SessionScope
from arodonata.adapters.checkpoint import AMgmtClient, TaskWaiter
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import (
    ApiTransport,
    PooledSocketEntry,
    RawHttpResponse,
    VerifiedConnectionPool,
)
from arodonata.core.context import SMC_USER_DOMAIN
from arodonata.cpcrud.models import Outcome
from arodonata.testing import (
    ALL_PROFILES,
    MDSM_DEFAULT,
    MDSM_NO_SHOW_OBJECTS,
    MDSM_R82_CHANGES,
    STANDALONE_SMS,
    STANDALONE_SMS_NO_SHOW_DOMAINS,
    ContractCheckingApiPort,
    FileReplayApiMock,
    ServerKind,
    ServerProfile,
)
from tests.unit._mock_helpers import mock_login

ALL_JOURNEYS: tuple[str, ...] = ("cold_start", "object_read", "cpcrud_write_publish", "change_report")


@asynccontextmanager
async def _open_replay_client(mock: FileReplayApiMock):
    """Connect a full `ArodonataClient` -> `AMgmtClient` -> `ApiTransport` stack to `mock` in-process."""
    port_adapter = ContractCheckingApiPort(mock)
    dummy_der = b"replay-matrix-cert"
    fp = hashlib.sha256(dummy_der).hexdigest()

    async def replay_sender(
        *,
        host: str,
        port: int,
        command: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        connect_timeout: float,
        read_timeout: float,
        reused_entry: PooledSocketEntry | None,
    ) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        _ = (url, connect_timeout, read_timeout)
        payload = json.loads(body.decode("utf-8")) if body else {}
        sid = headers.get("X-chkp-sid")
        res = await port_adapter.api_call("mds", command, payload, sid=sid, wait_for_task=False)
        if res.success:
            wire_body: dict[str, Any] = dict(res.data) if isinstance(res.data, Mapping) else {}
        else:
            wire_body = {"code": res.error_code or "generic_error", "message": res.error_message or "error"}
        entry = reused_entry or PooledSocketEntry(
            host=host,
            port=port,
            fingerprint=fp,
            protocol=object(),
            last_used_at=1.0,
        )
        return RawHttpResponse(status=res.status_code, body=json.dumps(wire_body).encode("utf-8")), entry

    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        persist_sid_cache=False,
        login_throttle_window=0.01,
    )
    trust_policy = TrustPolicy(mode="lab-memory", lab_env="1")
    transport = ApiTransport(
        settings=settings,
        trust_policy=trust_policy,
        connection_pool=VerifiedConnectionPool(),
        peer_cert_getter=lambda _h, _p: dummy_der,
        request_sender=replay_sender,
    )
    amgmt = AMgmtClient(
        settings=settings,
        transport=transport,
        trust_policy=trust_policy,
        task_waiter=TaskWaiter(task_timeout=10.0, initial_delay=0.001, max_delay=0.01),
    )
    async with ArodonataClient(settings=settings, api=amgmt, gateway_cli=mock.cli_mock) as client:
        yield client


def _target_domain(profile: ServerProfile) -> str:
    return SMC_USER_DOMAIN if profile.kind == ServerKind.SMS else profile.backing_domain


async def _run_cold_start_journey(profile: ServerProfile) -> FileReplayApiMock:
    mock = FileReplayApiMock(profile=profile)
    async with _open_replay_client(mock) as client:
        domains = await client.get_domains("mds", include_global=True)
        target_dom = _target_domain(profile)
        if profile.kind == ServerKind.SMS:
            assert [d.name for d in domains] == [SMC_USER_DOMAIN]
        else:
            dom_names = {d.name for d in domains}
            assert "Global" in dom_names
            assert profile.backing_domain in dom_names

        hosts = await client.get_hosts("mds", target_dom, cache_mode="smart")
        assert len(hosts) > 0

        if profile.kind == ServerKind.SMS:
            mock.assert_command_not_called("show-global-domain")
            login_calls = mock.get_calls(command="login")
            assert login_calls
            assert all("domain" not in (call.get("payload") or {}) for call in login_calls)
    return mock


async def _run_object_read_journey(profile: ServerProfile) -> FileReplayApiMock:
    mock = FileReplayApiMock(profile=profile)
    backing_dom = profile.backing_domain
    sample_host = str(mock._domain_data[backing_dom]["show-hosts"]["objects"][0]["name"])
    sample_svc = str(mock._domain_data[backing_dom]["show-services-tcp"]["objects"][0]["name"])
    target_dom = _target_domain(profile)

    async with _open_replay_client(mock) as client:
        if profile == MDSM_NO_SHOW_OBJECTS:
            res = await client.api_call("mds", "show-objects", {"limit": 1}, domain=target_dom)
            assert not res.success
            assert res.error_code == "generic_err_command_not_recognized"

        plan = await client.cpcrud.plan(
            {
                "mgmt_name": "mds",
                "domain": target_dom,
                "on_name_conflict": "reuse",
                "objects": [{"type": "host", "name": sample_host}],
                "services": [{"type": "service-tcp", "name": sample_svc}],
            }
        )
        assert not plan.has_errors, [a.error for a in plan.actions if a.error]
        assert [a.outcome for a in plan.actions] == [Outcome.UNCHANGED, Outcome.UNCHANGED]
        assert all(a.resolved_name for a in plan.actions)
    return mock


async def _run_cpcrud_write_publish_journey(profile: ServerProfile) -> FileReplayApiMock:
    mock = FileReplayApiMock(profile=profile)
    target_dom = _target_domain(profile)
    host_name = f"matrix_host_{profile.name}"

    async with _open_replay_client(mock) as client:
        plan = await client.cpcrud.plan(
            {
                "mgmt_name": "mds",
                "domain": target_dom,
                "on_name_conflict": "error",
                "objects": [{"type": "host", "name": host_name, "ipv4-address": "198.51.100.77"}],
            }
        )
        assert not plan.has_errors, [a.error for a in plan.actions if a.error]
        assert [a.outcome for a in plan.actions] == [Outcome.CREATE]
        report = await client.cpcrud.apply(plan, session_name=f"cpcrud-matrix-{profile.name}")
        assert report.success, [r.error for r in report.results if r.error]
        assert report.created_count == 1

        hosts = await client.get_hosts("mds", target_dom, names=[host_name], cache_mode="smart")
        assert [h.name for h in hosts] == [host_name]
    return mock


async def _collect_sample_change_report(
    profile: ServerProfile,
    *,
    tag: str | None = None,
) -> tuple[FileReplayApiMock, Any]:
    mock = FileReplayApiMock(profile=profile)
    backing_dom = profile.backing_domain
    target_dom = _target_domain(profile)
    existing_hosts = mock._domain_data[backing_dom]["show-hosts"]["objects"]
    edit_name = str(existing_hosts[0]["name"])
    label = tag or profile.name

    async with _open_replay_client(mock) as client:
        sid1, ip1 = await client.create_dedicated_session("mds", target_dom)
        del_name = f"matrix_del_{label}"
        r_seed = await client.api_call(
            "mds",
            "add-host",
            {"name": del_name, "ipv4-address": "198.51.100.88"},
            domain=target_dom,
            sid=sid1,
            server_ip=ip1,
        )
        assert r_seed.success
        r_pub1 = await client.api_call("mds", "publish", {}, domain=target_dom, sid=sid1, server_ip=ip1)
        assert r_pub1.success
        await client.logout_sid("mds", sid1, server_ip=ip1)

        sid2, ip2 = await client.create_dedicated_session("mds", target_dom)
        add_name = f"matrix_add_{label}"
        r_add = await client.api_call(
            "mds",
            "add-host",
            {"name": add_name, "ipv4-address": "198.51.100.89"},
            domain=target_dom,
            sid=sid2,
            server_ip=ip2,
        )
        assert r_add.success
        r_set = await client.api_call(
            "mds",
            "set-host",
            {"name": edit_name, "comments": f"updated-{label}"},
            domain=target_dom,
            sid=sid2,
            server_ip=ip2,
        )
        assert r_set.success
        r_del = await client.api_call(
            "mds",
            "delete-host",
            {"name": del_name},
            domain=target_dom,
            sid=sid2,
            server_ip=ip2,
        )
        assert r_del.success
        r_pub2 = await client.api_call("mds", "publish", {}, domain=target_dom, sid=sid2, server_ip=ip2)
        assert r_pub2.success
        pub_uid = str(mock._published_session_by_domain[backing_dom])
        await client.logout_sid("mds", sid2, server_ip=ip2)

        report = await client.collect_change_report(
            [SessionScope(mgmt_name="mds", domain=target_dom, session_uids=[pub_uid])]
        )
        assert len(report.sessions) == 1
        sess = report.sessions[0]
        ops = {(ch.operation, ch.name) for ch in sess.object_changes}
        assert ("added", add_name) in ops
        assert ("modified", edit_name) in ops
        assert ("deleted", del_name) in ops
        return mock, sess


def _assert_matrix_covers_all_profiles(
    parametrized_profiles: tuple[ServerProfile, ...],
    expected_profiles: tuple[ServerProfile, ...],
    journey_skips: Mapping[str, set[str]],
) -> None:
    """Verify exact coverage of `expected_profiles` and that no journey is skipped for all profiles."""
    missing = {p.name for p in expected_profiles} - {p.name for p in parametrized_profiles}
    extra = {p.name for p in parametrized_profiles} - {p.name for p in expected_profiles}
    assert not missing, f"Profile matrix missing coverage for: {sorted(missing)}"
    assert not extra, f"Profile matrix references unknown profiles: {sorted(extra)}"
    for journey in ALL_JOURNEYS:
        skipped = journey_skips.get(journey, set())
        assert len(skipped) < len(expected_profiles), f"Journey {journey!r} skipped for every profile"


@pytest.mark.spec("SCN-ITEST-040-1")
async def test_standalone_sms_rejects_domain_on_login() -> None:
    """SCN-ITEST-040-1: Standalone SMS fails login carrying `domain` without issuing SID and succeeds without it."""
    mock = FileReplayApiMock(profile=STANDALONE_SMS)
    bad = await mock.api_call(
        "sms",
        "login",
        {"user": "admin", "password": "mock-password", "domain": "Branch"},
    )
    assert not bad.success
    assert bad.status_code == 400
    assert bad.error_code == "generic_server_error"
    assert not (isinstance(bad.data, dict) and bad.data.get("sid"))
    assert len(mock._sid_bindings) == 0

    good = await mock.api_call("sms", "login", {"user": "admin", "password": "mock-password"})
    assert good.success
    assert isinstance(good.data, dict) and good.data.get("sid")


@pytest.mark.spec("SCN-ITEST-040-2")
async def test_standalone_sms_rejects_mdsm_only_commands() -> None:
    """SCN-ITEST-040-2: Standalone SMS returns live 404 codes for `show-global-domain` and `show-mdss`."""
    mock = FileReplayApiMock(profile=STANDALONE_SMS)
    login_res = await mock_login(mock, mgmt_name="sms", domain=None)
    assert login_res.success
    sid = str(login_res.data["sid"])

    for cmd, payload, expected_code in (
        ("show-global-domain", {"name": "Global"}, "generic_err_object_not_found"),
        ("show-mdss", {"limit": 10}, "generic_err_command_not_found"),
    ):
        res = await mock.api_call("sms", cmd, payload, sid=sid)
        assert not res.success
        assert res.status_code == 404
        assert res.error_code == expected_code


@pytest.mark.spec("SCN-ITEST-040-3")
@pytest.mark.parametrize(
    "profile",
    [STANDALONE_SMS, STANDALONE_SMS_NO_SHOW_DOMAINS],
    ids=lambda p: p.name,
)
async def test_sdk_cold_start_succeeds_against_both_standalone_profiles(profile: ServerProfile) -> None:
    """SCN-ITEST-040-3: Cold start returns single SMC User without show-global-domain or domain on login."""
    await _run_cold_start_journey(profile)


@pytest.mark.spec("SCN-ITEST-040-4")
def test_default_profile_and_api_version_shorthand_conflict_check() -> None:
    """SCN-ITEST-040-4: Default FileReplayApiMock uses MDSM_DEFAULT and validates conflicting api_version."""
    default_mock = FileReplayApiMock()
    assert default_mock.profile == MDSM_DEFAULT
    assert default_mock.api_version == MDSM_DEFAULT.api_version

    shorthand = FileReplayApiMock(api_version="v1.9")
    assert shorthand.api_version == "v1.9"
    assert shorthand.profile.kind == ServerKind.MDS

    same = FileReplayApiMock(profile=MDSM_NO_SHOW_OBJECTS, api_version="v1.9")
    assert same.profile == MDSM_NO_SHOW_OBJECTS

    with pytest.raises(ValueError, match="Conflicting api_version"):
        FileReplayApiMock(profile=MDSM_NO_SHOW_OBJECTS, api_version="v2.2")


@pytest.mark.spec("SCN-ITEST-041-1")
async def test_no_universal_show_objects_triggers_type_scoped_fallback() -> None:
    """SCN-ITEST-041-1: `NO_UNIVERSAL_SHOW_OBJECTS` rejects `show-objects` and resolves via typed commands."""
    mock = await _run_object_read_journey(MDSM_NO_SHOW_OBJECTS)
    mock.assert_command_called("show-host", domain=MDSM_NO_SHOW_OBJECTS.backing_domain)
    mock.assert_command_called("show-service-tcp", domain=MDSM_NO_SHOW_OBJECTS.backing_domain)


@pytest.mark.spec("SCN-ITEST-041-2")
async def test_r82_wrapped_show_changes_matches_default_report_objects() -> None:
    """SCN-ITEST-041-2: `MDSM_R82_CHANGES` emits `new-object`/`old-object` and yields identical change sets."""
    default_mock, default_sess = await _collect_sample_change_report(MDSM_DEFAULT, tag="shared")
    wrapped_mock, wrapped_sess = await _collect_sample_change_report(MDSM_R82_CHANGES, tag="shared")

    default_ops = {(c.operation, c.object_type, c.name) for c in default_sess.object_changes}
    wrapped_ops = {(c.operation, c.object_type, c.name) for c in wrapped_sess.object_changes}
    assert wrapped_ops == default_ops

    show_changes_tasks = [t for t in wrapped_mock._tasks.values() if t.get("task-name") == "show-changes"]
    assert show_changes_tasks
    changes = show_changes_tasks[-1]["task-details"][0]["changes"]
    assert changes
    assert "operations" not in changes[-1]
    assert all("new-object" in item for item in changes[-1]["added-objects"])
    assert all("old-object" in item and "new-object" in item for item in changes[-1]["modified-objects"])
    assert all("old-object" in item for item in changes[-1]["deleted-objects"])
    assert default_mock is not wrapped_mock


@pytest.mark.parametrize("profile", ALL_PROFILES, ids=lambda p: p.name)
async def test_matrix_journey_cold_start(profile: ServerProfile) -> None:
    """Journey 1 (cold start) passes for every shipped ServerProfile."""
    await _run_cold_start_journey(profile)


@pytest.mark.parametrize("profile", ALL_PROFILES, ids=lambda p: p.name)
async def test_matrix_journey_object_read(profile: ServerProfile) -> None:
    """Journey 2 (object + service read) passes for every shipped ServerProfile."""
    await _run_object_read_journey(profile)


@pytest.mark.parametrize("profile", ALL_PROFILES, ids=lambda p: p.name)
async def test_matrix_journey_cpcrud_write_publish(profile: ServerProfile) -> None:
    """Journey 3 (CPCRUD write + publish) passes for every shipped ServerProfile."""
    await _run_cpcrud_write_publish_journey(profile)


@pytest.mark.parametrize("profile", ALL_PROFILES, ids=lambda p: p.name)
async def test_matrix_journey_change_report(profile: ServerProfile) -> None:
    """Journey 4 (change report collection) passes for every shipped ServerProfile."""
    await _collect_sample_change_report(profile)


@pytest.mark.spec("SCN-ITEST-041-3")
def test_profile_matrix_exact_coverage_meta() -> None:
    """SCN-ITEST-041-3: Matrix covers ALL_PROFILES exactly and fails if a new unparametrized profile is added."""
    parametrized: set[str] = set()
    for fn in (
        test_matrix_journey_cold_start,
        test_matrix_journey_object_read,
        test_matrix_journey_cpcrud_write_publish,
        test_matrix_journey_change_report,
    ):
        for mark in getattr(fn, "pytestmark", []):
            if mark.name == "parametrize" and mark.args[0] == "profile":
                parametrized.update(p.name for p in mark.args[1])

    _assert_matrix_covers_all_profiles(
        tuple(p for p in ALL_PROFILES if p.name in parametrized),
        ALL_PROFILES,
        {},
    )

    dummy = ServerProfile(name="dummy_untested_profile", kind=ServerKind.MDS)
    with pytest.raises(AssertionError, match="dummy_untested_profile"):
        _assert_matrix_covers_all_profiles(ALL_PROFILES, (*ALL_PROFILES, dummy), {})


async def test_replay_mock_subclass_skipping_super_init_uses_safe_defaults() -> None:
    """Subclasses skipping `FileReplayApiMock.__init__` inherit safe class defaults and lazy checker."""

    class _BareSubclassMock(FileReplayApiMock):
        def __init__(self) -> None:
            self._sid_bindings = {}
            self._work_sessions = {}
            self._domain_data = {}
            self._show_domains = {"objects": []}
            self._show_global_domain = {}
            self._show_mdss = {"objects": []}
            self._tasks = {}
            self.api_call_counts = Counter()
            self.api_query_counts = Counter()
            self.command_counts = Counter()
            self.gateway_detail_queries = []
            self.call_log = []

    sub = _BareSubclassMock()
    assert sub.profile == MDSM_DEFAULT
    assert sub.api_version == MDSM_DEFAULT.api_version
    assert sub.enforce_api_contract is True

    res = await sub.api_call("mds", "show-api-versions", {})
    assert res.success
    assert res.data["current-version"] == MDSM_DEFAULT.api_version.lstrip("v")
