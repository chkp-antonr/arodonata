"""Unit tests for Check Point API request-contract validation (`arodonata.testing.contract`)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.ports import ApiPort
from arodonata.testing import (
    CONTRACT_WAIVERS,
    MOCK_EXTENSION_COMMANDS,
    ApiContractChecker,
    ApiContractViolationError,
    ContractCheckingApiPort,
)
from arodonata.testing.contract import active_contract_ports, prune_active_contract_ports


class _CannedApiDouble:
    """Minimal hand-written ApiPort double for wrapper pass-through and swallow tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any, dict[str, Any]]] = []
        self.queries: list[tuple[str, str, dict[str, Any]]] = []

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        self.calls.append((mgmt_name, command, payload, dict(kwargs)))
        return ApiCallResult(success=True, status_code=200, data={"ok": True})

    async def api_query(self, mgmt_name: str, command: str, **kwargs: Any) -> ApiQueryResult:
        self.queries.append((mgmt_name, command, dict(kwargs)))
        return ApiQueryResult(success=True, objects=[{"name": "h1"}], total=1)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        **_kwargs: Any,
    ) -> tuple[str, str]:
        _ = (mgmt_name, domain)
        return ("sid-1", "127.0.0.1")

    async def logout_sid(self, mgmt_name: str, sid: str, **_kwargs: Any) -> bool:
        _ = (mgmt_name, sid)
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        _ = logout
        return None


def test_registry_entries_require_non_empty_justifications() -> None:
    """Every entry in MOCK_EXTENSION_COMMANDS and CONTRACT_WAIVERS carries non-empty justification text."""
    assert MOCK_EXTENSION_COMMANDS
    for cmd, reason in MOCK_EXTENSION_COMMANDS.items():
        assert isinstance(cmd, str) and cmd.strip()
        assert isinstance(reason, str) and reason.strip()

    for key, reason in CONTRACT_WAIVERS.items():
        assert isinstance(key, tuple) and len(key) == 2
        assert all(isinstance(part, str) and part.strip() for part in key)
        assert isinstance(reason, str) and reason.strip()

    with pytest.raises(ValueError, match="non-empty justification"):
        ApiContractChecker(extension_commands={"custom-cmd": "   "})

    with pytest.raises(ValueError, match="non-empty justification"):
        ApiContractChecker(waivers={("show-sessions", "from"): ""})


def test_checker_covers_all_issue_codes_waivers_and_lru_cache() -> None:
    """ApiContractChecker reports every schema issue code, honors waivers, and bounds its LRU cache."""
    checker_v22 = ApiContractChecker(api_version="v2.2", max_cache_size=2)
    checker_v19 = ApiContractChecker(api_version="v1.9")

    # 1. unknown_command
    v_unknown_cmd = checker_v22.check("definitely-not-a-checkpoint-cmd", {})
    assert len(v_unknown_cmd) == 1
    assert v_unknown_cmd[0].code == "unknown_command"
    assert checker_v22.to_mock_error(v_unknown_cmd).error_code == "generic_err_command_not_recognized"

    # 2. unsupported_command_version
    v_unsup_cmd = checker_v19.check("activate-management-blade-trial-license", {})
    assert len(v_unsup_cmd) == 1
    assert v_unsup_cmd[0].code == "unsupported_command_version"
    assert checker_v19.to_mock_error(v_unsup_cmd).error_code == "generic_err_command_not_recognized"

    # 3. unknown_field
    v_unknown_field = checker_v22.check("show-sessions", {"from": "2026-01-01T00:00:00Z"})
    assert len(v_unknown_field) == 1
    assert v_unknown_field[0].code == "unknown_field"
    assert v_unknown_field[0].field == "from"
    err_unknown_field = checker_v22.to_mock_error(v_unknown_field)
    assert err_unknown_field.error_code == "generic_err_invalid_parameter_name"
    assert "Unrecognized parameter [from]" in (err_unknown_field.error_message or "")

    # 4. unsupported_field_version
    v_unsup_field = checker_v19.check("add-access-layer", {"name": "L1", "dynamic-layer": True})
    assert any(v.code == "unsupported_field_version" and v.field == "dynamic-layer" for v in v_unsup_field)

    # 5. missing_required_field
    v_missing_req = checker_v22.check("abort-get-interfaces", {})
    assert any(v.code == "missing_required_field" and v.field == "task-id" for v in v_missing_req)
    assert checker_v22.to_mock_error(v_missing_req).error_code == "generic_err_missing_required_parameters"

    # 6. missing_alternative_group
    v_missing_alt = checker_v22.check("show-global-domain", {})
    assert len(v_missing_alt) == 1
    assert v_missing_alt[0].code == "missing_alternative_group"
    assert checker_v22.to_mock_error(v_missing_alt).error_code == "generic_err_missing_required_parameters"

    # 7. conflicting_alternatives
    v_conflict = checker_v22.check("show-global-domain", {"uid": "u1", "name": "Global"})
    assert len(v_conflict) == 1
    assert v_conflict[0].code == "conflicting_alternatives"
    assert checker_v22.to_mock_error(v_conflict).error_code == "generic_err_invalid_parameter"

    # 8. invalid_type
    v_bad_type = checker_v22.check("show-sessions", {"limit": "not-an-int"})
    assert len(v_bad_type) == 1
    assert v_bad_type[0].code == "invalid_type"
    assert checker_v22.to_mock_error(v_bad_type).error_code == "generic_err_invalid_parameter"

    # 9. invalid_enum_value
    v_bad_enum = checker_v22.check("show-sessions", {"details-level": "bogus"})
    assert len(v_bad_enum) == 1
    assert v_bad_enum[0].code == "invalid_enum_value"
    assert checker_v22.to_mock_error(v_bad_enum).error_code == "generic_err_invalid_parameter"

    # Waiver lookup suppresses waived (command, field) violation
    waived_checker = ApiContractChecker(
        api_version="v2.2",
        waivers={("show-sessions", "from"): "Test waiver for unit verification."},
    )
    assert waived_checker.check("show-sessions", {"from": "2026-01-01T00:00:00Z"}) == ()

    # Bounded LRU cache never exceeds max_cache_size=2
    checker_v22.check("show-hosts", {"limit": 10})
    checker_v22.check("show-networks", {"limit": 10})
    checker_v22.check("show-groups", {"limit": 10})
    assert len(checker_v22._cache) == 2

    # Sensitive field errors do not leak raw payload values
    v_sensitive = checker_v22.check("login", {"user": "admin", "password": 12345})
    assert len(v_sensitive) == 1
    assert "12345" not in v_sensitive[0].message


@pytest.mark.spec("SCN-ITEST-037-2")
async def test_contract_checking_wrapper_passes_valid_traffic_unchanged(contract_checked: Any) -> None:
    """SCN-ITEST-037-2: Valid requests reach the wrapped ApiPort double unchanged with zero violations."""
    double = _CannedApiDouble()
    wrapped: ContractCheckingApiPort = contract_checked(double)
    assert isinstance(wrapped, ApiPort)

    call_res = await wrapped.api_call(
        "mds1",
        "login",
        {"user": "admin", "password": "secret"},
        domain="Branch",
        wait_for_task=False,
    )
    assert call_res.success is True
    assert call_res.data == {"ok": True}
    assert double.calls == [
        ("mds1", "login", {"user": "admin", "password": "secret"}, {"domain": "Branch", "wait_for_task": False})
    ]

    query_res = await wrapped.api_query("mds1", "show-hosts", domain="Branch", details_level="full", limit=50)
    assert query_res.success is True
    assert query_res.objects == [{"name": "h1"}]
    assert double.queries == [("mds1", "show-hosts", {"domain": "Branch", "details_level": "full", "limit": 50})]

    sid, ip = await wrapped.create_dedicated_session("mds1", "Branch")
    assert (sid, ip) == ("sid-1", "127.0.0.1")
    assert await wrapped.logout_sid("mds1", sid) is True
    await wrapped.close(logout=True)
    assert wrapped.violations == []

    # Invalid traffic raises ApiContractViolationError and records the violation without calling inner double
    with pytest.raises(ApiContractViolationError, match="show-sessions.from"):
        await wrapped.api_call("mds1", "show-sessions", {"from": "2026-01-01T00:00:00Z"})
    assert len(wrapped.violations) == 1

    # D4 regression: unknown attribute writes still delegate to the inner double while the
    # process-wide registry keeps the wrapper intact.
    wrapped.any_attr = "delegated"
    assert double.any_attr == "delegated"
    assert wrapped in active_contract_ports()

    # The intentional-violation self-test escape hatch drains recorded violations cleanly.
    drained = wrapped.acknowledge_violations()
    assert len(drained) == 1
    assert drained[0].command == "show-sessions"
    assert wrapped.violations == []


# Registry lifetime: pytest runs tests in definition order, so the observer executes right after
# the producer's teardown guard has audited and pruned its ports.
_PRUNE_PROBE_PORTS: list[ContractCheckingApiPort] = []


@pytest.mark.spec("SCN-ITEST-037-1")
async def test_registry_holds_test_owned_ports_during_test() -> None:
    """SCN-ITEST-037-1 companion: ports self-register and stay auditable until their audit runs."""
    port = ContractCheckingApiPort(_CannedApiDouble())
    _PRUNE_PROBE_PORTS.append(port)
    assert port in active_contract_ports()


@pytest.mark.spec("SCN-ITEST-037-1")
def test_registry_prunes_test_owned_ports_after_audit() -> None:
    """SCN-ITEST-037-1 companion: the teardown guard prunes audited ports so the registry stays bounded."""
    assert _PRUNE_PROBE_PORTS, "producer test must run first (definition order)"
    assert all(port not in active_contract_ports() for port in _PRUNE_PROBE_PORTS)
    # Pruning is idempotent and tolerant of unknown ports.
    prune_active_contract_ports(_PRUNE_PROBE_PORTS)


@pytest.mark.spec("SCN-ITEST-037-1")
def test_contract_checked_fixture_fails_teardown_even_when_sdk_swallows_error(tmp_path: Path) -> None:
    """SCN-ITEST-037-1: A schema-invalid request recorded by ContractCheckingApiPort fails at teardown."""
    repo_root = Path(__file__).resolve().parents[2]
    conftest_src = (repo_root / "tests" / "conftest.py").read_text(encoding="utf-8")
    (tmp_path / "conftest.py").write_text(conftest_src, encoding="utf-8")
    test_file = tmp_path / "test_swallowed_violation.py"
    test_file.write_text(
        """
import pytest
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import ApiContractViolationError


class _SilentDouble:
    async def api_call(self, mgmt_name, command, payload=None, **_kwargs):
        return ApiCallResult(success=True, status_code=200, data={})


@pytest.mark.asyncio
async def test_swallowed_contract_error(contract_checked):
    wrapped = contract_checked(_SilentDouble(), api_version="v2.2")
    try:
        await wrapped.api_call("mds1", "show-sessions", {"from": "2026-01-01T00:00:00Z"})
    except ApiContractViolationError:
        pass
""",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            str(test_file),
            "-o",
            "addopts=",
            "-o",
            "asyncio_mode=auto",
            "-p",
            "no:cacheprovider",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    combined = proc.stdout + "\n" + proc.stderr
    assert "show-sessions.from" in combined
    assert "unknown_field" in combined
    assert "v2.2" in combined


@pytest.mark.spec("SCN-ITEST-036-1")
async def test_replay_mock_rejects_unknown_parameter_without_mutating_state() -> None:
    """SCN-ITEST-036-1: Unknown request parameter is rejected like a live server without mutating state."""
    from arodonata.testing import FileReplayApiMock

    mock = FileReplayApiMock()
    login_res = await mock.api_call(
        "mds",
        "login",
        {"user": "admin", "password": "secret", "domain": "Branch"},
        domain="Branch",
    )
    assert login_res.success is True
    sid = str(login_res.data["sid"])
    snap_before = mock.snapshot_state()

    bad_res = await mock.api_call(
        "mds",
        "show-sessions",
        {"from": "2026-01-01T00:00:00Z"},
        domain="Branch",
        sid=sid,
    )
    assert bad_res.success is False
    assert bad_res.status_code == 400
    assert "Unrecognized parameter [from]" in (bad_res.error_message or "")
    assert set(mock._sid_bindings.keys()) == set(snap_before.sid_bindings.keys())
    assert mock._dirty_domains == snap_before.dirty_domains


@pytest.mark.spec("SCN-ITEST-036-2")
async def test_replay_mock_rejects_missing_required_selector_or_credential() -> None:
    """SCN-ITEST-036-2: Missing credentials on login or selector on show-global-domain are rejected."""
    from arodonata.testing import FileReplayApiMock

    mock = FileReplayApiMock()
    bad_login = await mock.api_call("mds", "login", {"user": "admin", "domain": "Branch"}, domain="Branch")
    assert bad_login.success is False
    assert bad_login.status_code == 400
    assert "sid" not in bad_login.data
    assert mock._sid_bindings == {}

    bad_global = await mock.api_call("mds", "show-global-domain", {}, domain="System Data")
    assert bad_global.success is False
    assert bad_global.status_code == 400

    api_key_login = await mock.api_call("mds", "login", {"api-key": "test-key", "domain": "Branch"}, domain="Branch")
    assert api_key_login.success is True
    assert "sid" in api_key_login.data

    # Waived bundled-index bugs: show-global-assignment by domain pair, and show-https-rule by name on v2.2
    checker_v22 = ApiContractChecker(api_version="v2.2")
    checker_v19 = ApiContractChecker(api_version="v1.9")
    assert checker_v22.check("show-global-assignment", {"dependent-domain": "Branch", "global-domain": "Global"}) == ()
    assert checker_v22.check("show-https-rule", {"layer": "Branch_HTTPS", "name": "R1"}) == ()
    assert any(
        v.code == "unsupported_field_version"
        for v in checker_v19.check("show-https-rule", {"layer": "Branch_HTTPS", "name": "R1"})
    )
    assert any(v.code == "missing_alternative_group" for v in checker_v22.check("show-https-rule", {"layer": "L"}))


@pytest.mark.spec("SCN-ITEST-036-3")
async def test_replay_mock_extension_commands_require_registry_entry() -> None:
    """SCN-ITEST-036-3: Commands outside the schema require a MOCK_EXTENSION_COMMANDS entry."""
    from arodonata.testing import FileReplayApiMock

    mock = FileReplayApiMock()
    login_res = await mock.api_call(
        "mds",
        "login",
        {"user": "admin", "password": "secret", "domain": "System Data"},
        domain="System Data",
    )
    assert login_res.success is True
    sid = str(login_res.data["sid"])

    # Registered mock extension command is dispatched
    ext_res = await mock.api_call(
        "mds",
        "assign-global-policy",
        {"dependent-domains": ["Branch"]},
        domain="System Data",
        sid=sid,
    )
    assert ext_res.success is True

    # Unlisted command outside the schema is rejected with generic_err_command_not_recognized
    unknown_res = await mock.api_call("mds", "unlisted-fake-command", {}, domain="System Data", sid=sid)
    assert unknown_res.success is False
    assert unknown_res.status_code == 400
    assert unknown_res.error_code == "generic_err_command_not_recognized"


@pytest.mark.spec("SCN-ITEST-036-4")
async def test_replay_mock_reported_api_version_matches_validated_version() -> None:
    """SCN-ITEST-036-4: show-api-versions and schema gate reflect the configured api_version."""
    from arodonata.testing import FileReplayApiMock

    mock_v19 = FileReplayApiMock(api_version="v1.9")
    ver_19 = await mock_v19.api_call("mds", "show-api-versions", {}, domain="System Data")
    assert ver_19.success is True
    assert ver_19.data["current-version"] == "1.9"
    assert ver_19.data["supported-versions"] == ["1.9"]

    login_19 = await mock_v19.api_call(
        "mds",
        "login",
        {"user": "admin", "password": "secret", "domain": "Branch"},
        domain="Branch",
    )
    sid_19 = str(login_19.data["sid"])
    v22_only_payload = {
        "name": "AppSite1",
        "primary-category": "Social Networking",
        "url-list": ["example.com"],
        "match-settings": {},
    }
    rejected_19 = await mock_v19.api_call(
        "mds",
        "add-application-site",
        v22_only_payload,
        domain="Branch",
        sid=sid_19,
    )
    assert rejected_19.success is False
    assert rejected_19.status_code == 400
    assert "Unrecognized parameter [match-settings]" in (rejected_19.error_message or "")

    mock_v22 = FileReplayApiMock(api_version="v2.2")
    ver_22 = await mock_v22.api_call("mds", "show-api-versions", {}, domain="System Data")
    assert ver_22.success is True
    assert ver_22.data["current-version"] == "2.2"
    assert "2.2" in ver_22.data["supported-versions"]

    login_22 = await mock_v22.api_call(
        "mds",
        "login",
        {"user": "admin", "password": "secret", "domain": "Branch"},
        domain="Branch",
    )
    sid_22 = str(login_22.data["sid"])
    accepted_22 = await mock_v22.api_call(
        "mds",
        "add-application-site",
        v22_only_payload,
        domain="Branch",
        sid=sid_22,
    )
    assert accepted_22.success is True

    # Snapshot/restore and reset preserve initial api_version and enforce_api_contract
    snap = mock_v19.snapshot_state()
    assert snap.api_version == "v1.9"
    assert snap.enforce_api_contract is True
    mock_v19.restore_state(snap)
    assert mock_v19.api_version == "v1.9"
    mock_v19.reset()
    assert mock_v19.api_version == "v1.9"


@pytest.mark.spec("SCN-ITEST-036-5")
async def test_replay_mock_lenient_mode_emits_deprecation_warning_and_dispatches_legacy() -> None:
    """SCN-ITEST-036-5: enforce_api_contract=False warns with removal release and keeps legacy dispatch."""
    from arodonata.testing import FileReplayApiMock

    with pytest.warns(DeprecationWarning, match=r"v2\.11\.0"):
        mock = FileReplayApiMock(enforce_api_contract=False)

    assert mock.enforce_api_contract is False
    legacy_login = await mock.api_call("mds", "login", {"user": "admin", "domain": "Branch"}, domain="Branch")
    assert legacy_login.success is True
    assert "sid" in legacy_login.data


@pytest.mark.spec("SCN-ITEST-037-3")
def test_contract_double_ratchet_rejects_new_unwrapped_double_class(tmp_path: Path) -> None:
    """SCN-ITEST-037-3: Per-class gate rejects an unwrapped double even when sibling doubles are wrapped."""
    from scripts.check_api_contract_doubles import BaselineEntry, write_baseline
    from scripts.check_api_contract_doubles import main as ratchet_main

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    # Mixed module: WrappedDouble is wrapped via the fixture; BareDouble has no wrapper evidence anywhere.
    (tests_dir / "test_mixed.py").write_text(
        "class WrappedDouble:\n"
        "    async def api_call(self, m, c, p=None, **kw): ...\n"
        "\n"
        "class BareDouble:\n"
        "    async def api_call(self, m, c, p=None, **kw): ...\n"
        "\n"
        "async def test_wrapped(contract_checked):\n"
        "    api = contract_checked(WrappedDouble())\n"
        "    assert api is not None\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline, [])

    proc = subprocess.run(
        [
            sys.executable,
            "scripts/check_api_contract_doubles.py",
            "--tests-root",
            str(tests_dir),
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "tests/test_mixed.py::BareDouble" in proc.stderr
    assert "WrappedDouble" not in proc.stderr

    # Baselining the unwrapped class with a written justification satisfies the gate.
    write_baseline(
        baseline,
        [BaselineEntry(module="tests/test_mixed.py", double="BareDouble", justification="fault-injection fake")],
    )
    assert (
        ratchet_main(["--tests-root", str(tests_dir), "--baseline", str(baseline), "--repo-root", str(tmp_path)]) == 0
    )


@pytest.mark.spec("SCN-ITEST-037-3")
def test_contract_double_ratchet_does_not_track_helper_indirection(tmp_path: Path) -> None:
    """SCN-ITEST-037-3: Return-value indirection through a helper function stays a finding (fail-closed)."""
    from scripts.check_api_contract_doubles import scan_unwrapped_double_classes

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_helper.py").write_text(
        "class HelperDouble:\n"
        "    async def api_call(self, m, c, p=None, **kw): ...\n"
        "\n"
        "def _make_double():\n"
        "    return HelperDouble()\n"
        "\n"
        "async def test_uses_helper(contract_checked):\n"
        "    return contract_checked(_make_double())\n",
        encoding="utf-8",
    )
    findings = scan_unwrapped_double_classes(tests_dir, repo_root=tmp_path)
    assert findings == ["tests/test_helper.py::HelperDouble"]


@pytest.mark.spec("SCN-ITEST-037-4")
def test_contract_double_ratchet_fails_on_stale_or_unjustified_baseline_entry(tmp_path: Path) -> None:
    """SCN-ITEST-037-4: Stale per-class entries and placeholder justifications fail the gate until fixed."""
    from scripts.check_api_contract_doubles import (
        PLACEHOLDER_JUSTIFICATION,
        BaselineEntry,
        load_baseline,
        write_baseline,
    )

    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    mod_file = tests_dir / "test_wrapped_now.py"
    mod_file.write_text(
        "async def test_ok(contract_checked):\n"
        "    class Double:\n"
        "        async def api_call(self, m, c, p=None): ...\n"
        "    _ = contract_checked(Double())\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline, [BaselineEntry(module="tests/test_wrapped_now.py", double="Double", justification="old")])

    # The double is now wrapped, so the per-class entry is stale and must shrink.
    proc = subprocess.run(
        [
            sys.executable,
            "scripts/check_api_contract_doubles.py",
            "--tests-root",
            str(tests_dir),
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "tests/test_wrapped_now.py::Double" in proc.stderr
    assert "Stale baseline entries" in proc.stderr

    # A baseline entry without a written justification fails closed even while the class is unwrapped.
    (tests_dir / "test_wrapped_now.py").write_text(
        "class Double:\n    async def api_call(self, m, c, p=None): ...\n",
        encoding="utf-8",
    )
    write_baseline(
        baseline,
        [BaselineEntry(module="tests/test_wrapped_now.py", double="Double", justification=PLACEHOLDER_JUSTIFICATION)],
    )
    proc_placeholder = subprocess.run(
        [
            sys.executable,
            "scripts/check_api_contract_doubles.py",
            "--tests-root",
            str(tests_dir),
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_placeholder.returncode != 0
    assert "missing a written justification" in proc_placeholder.stderr

    # An empty baseline passes cleanly once no unwrapped doubles remain.
    mod_file.write_text(
        "async def test_ok(contract_checked):\n"
        "    class Double:\n"
        "        async def api_call(self, m, c, p=None): ...\n"
        "    _ = contract_checked(Double())\n",
        encoding="utf-8",
    )
    write_baseline(baseline, [])
    proc_clean = subprocess.run(
        [
            sys.executable,
            "scripts/check_api_contract_doubles.py",
            "--tests-root",
            str(tests_dir),
            "--baseline",
            str(baseline),
            "--repo-root",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_clean.returncode == 0
    assert [entry.finding for entry in load_baseline(baseline)] == []
