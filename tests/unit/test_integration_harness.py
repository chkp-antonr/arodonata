"""Unit tests for the live integration test harness utilities (lab_env, run_lock, lab_ready, cp_revision)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from arodonata.core.models.common import ApiCallResult
from tests.integration.cp_revision import (
    REVERT_TIMEOUT_SECONDS,
    DomainBaseline,
    discard_open_sessions,
    revert_domain_to,
    snapshot_baseline,
    write_baseline_file,
)
from tests.integration.lab_env import (
    LabProfileMissing,
    allowed_test_domains,
    is_test_domain,
    load_lab_env,
)
from tests.integration.lab_ready import (
    LabNotReady,
    answered_by_api,
    wait_until_ready,
)
from tests.integration.run_lock import IntegrationRunLock, IntegrationRunLocked


class TestLabEnv:
    """Tests for ``tests.integration.lab_env``."""

    @pytest.mark.spec("SCN-ITEST-003-2")
    def test_load_lab_env_precedence(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("ARODONATA_LAB", raising=False)
        monkeypatch.delenv("API_MGMT", raising=False)
        monkeypatch.delenv("APIKEY", raising=False)
        monkeypatch.delenv("CPMDSH5_API_KEY", raising=False)
        monkeypatch.delenv("TEST_DOMAIN_A", raising=False)

        (tmp_path / ".env.test").write_text(
            "API_MGMT=10.0.0.1\nTEST_DOMAIN_A=DomA\nARODONATA_LAB=home\n",
            encoding="utf-8",
        )
        (tmp_path / ".env.secrets").write_text(
            "CPMDSH5_API_KEY=secret-home-key\nAPIKEY=default-key\n",
            encoding="utf-8",
        )
        (tmp_path / ".env.lab.home").write_text(
            "API_MGMT=192.168.5.140\nAPIKEY=${CPMDSH5_API_KEY}\n",
            encoding="utf-8",
        )

        active = load_lab_env(repo_root=tmp_path)
        assert active == "home"
        assert os.environ["API_MGMT"] == "192.168.5.140"
        assert os.environ["APIKEY"] == "secret-home-key"
        assert os.environ["TEST_DOMAIN_A"] == "DomA"

    @pytest.mark.spec("SCN-ITEST-003-3")
    def test_load_lab_env_missing_profile_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ARODONATA_LAB", "nonexistent")
        (tmp_path / ".env.test").write_text("API_MGMT=10.0.0.1\n", encoding="utf-8")

        with pytest.raises(LabProfileMissing, match="nonexistent"):
            load_lab_env(repo_root=tmp_path)

    def test_allowed_and_is_test_domain(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("ARODONATA_TEST_DOMAINS", raising=False)
        assert allowed_test_domains() is None
        assert is_test_domain("Domain4") is True
        assert is_test_domain("Global") is False

        monkeypatch.setenv("ARODONATA_TEST_DOMAINS", "General, Domain4, Domain5")
        assert allowed_test_domains() == {"General", "Domain4", "Domain5"}
        assert is_test_domain("Domain4") is True
        assert is_test_domain("T-Other") is False
        assert is_test_domain("Global") is False


class TestRunLock:
    """Tests for ``tests.integration.run_lock``."""

    def test_run_lock_contention(self, tmp_path: Path) -> None:
        lock_file = tmp_path / "integration.lock"
        lock1 = IntegrationRunLock(lock_file)
        lock2 = IntegrationRunLock(lock_file)

        lock1.acquire()
        try:
            with pytest.raises(IntegrationRunLocked, match="Another integration run holds"):
                lock2.acquire()
        finally:
            lock1.release()

        # After release, second lock can acquire cleanly
        lock2.acquire()
        lock2.release()


class TestLabReady:
    """Tests for ``tests.integration.lab_ready``."""

    def test_answered_by_api(self) -> None:
        assert answered_by_api(None) is False
        assert answered_by_api({}) is False
        assert answered_by_api({"raw_text": "<html>503</html>", "code": "http_503"}) is False
        assert answered_by_api({"current-version": "2.0"}) is True
        assert answered_by_api({"code": "generic_err_missing_required_header", "message": "Missing header"}) is True

    async def test_wait_until_ready_succeeds_after_retries(self) -> None:
        responses: list[dict[str, Any] | None] = [
            None,
            {"raw_text": "503"},
            {"code": "generic_err_unauthorized"},
        ]
        clock = [0.0]

        async def fake_probe(_ip: str) -> dict[str, Any] | None:
            return responses.pop(0)

        async def fake_sleep(dt: float) -> None:
            clock[0] += dt

        elapsed = await wait_until_ready(
            "192.0.2.1",
            timeout=30.0,
            interval=5.0,
            probe=fake_probe,
            monotonic=lambda: clock[0],
            sleep=fake_sleep,
        )
        assert elapsed == 10.0

    async def test_wait_until_ready_timeout_raises(self) -> None:
        clock = [0.0]

        async def fake_probe(_ip: str) -> dict[str, Any] | None:
            return None

        async def fake_sleep(dt: float) -> None:
            clock[0] += dt

        with pytest.raises(LabNotReady, match="not ready after 10s"):
            await wait_until_ready(
                "192.0.2.1",
                timeout=10.0,
                interval=5.0,
                probe=fake_probe,
                monotonic=lambda: clock[0],
                sleep=fake_sleep,
            )


class TestCpRevision:
    """Tests for ``tests.integration.cp_revision``."""

    async def test_snapshot_and_write_baseline(self, tmp_path: Path) -> None:
        client = AsyncMock()
        client.api_call.return_value = ApiCallResult(
            success=True,
            data={
                "objects": [
                    {
                        "uid": "sess-uid-123",
                        "name": "baseline-sess",
                        "publish-time": {"iso-8601": "2026-10-24T12:00:00Z"},
                    }
                ]
            },
        )
        snap = await snapshot_baseline(client, "mgmt1", "10.0.0.1", ["Domain4"])
        assert "Domain4" in snap.domains
        assert snap.domains["Domain4"].session_uid == "sess-uid-123"

        out_file = tmp_path / "cp_baseline.json"
        write_baseline_file(snap, out_file)
        assert out_file.exists()

    async def test_discard_open_sessions_only_dirty(self) -> None:
        client = AsyncMock()
        client.create_dedicated_session.return_value = ("ded-sid-1", "10.0.0.1")
        client.logout_sid.return_value = True
        client.api_call.side_effect = [
            ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {"uid": "clean-sess", "changes": 0, "locks": 0},
                        {"uid": "dirty-sess", "changes": 2, "locks": 1},
                    ]
                },
            ),
            ApiCallResult(success=True, data={}),
        ]
        count = await discard_open_sessions(client, "mgmt1", "Domain4")
        assert count == 1
        assert client.api_call.call_count == 2
        client.create_dedicated_session.assert_awaited_once()
        client.logout_sid.assert_awaited_once_with("mgmt1", "ded-sid-1", server_ip="10.0.0.1")

    async def test_revert_domain_to_noop_when_unchanged(self) -> None:
        client = AsyncMock()
        client.api_call.side_effect = [
            # show-sessions (open)
            ApiCallResult(success=True, data={"objects": []}),
            # show-sessions (published) -> matches baseline
            ApiCallResult(
                success=True,
                data={"objects": [{"uid": "sess-uid-123", "name": "base"}]},
            ),
        ]
        base = DomainBaseline(domain="Domain4", session_uid="sess-uid-123")
        reverted = await revert_domain_to(client, "mgmt1", base, force=False)
        assert reverted is False

    async def test_revert_domain_to_retries_on_lock(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from unittest.mock import MagicMock

        import tests.integration.cp_revision as cp_rev

        monkeypatch.setattr(cp_rev, "REVERT_LOCK_BACKOFF_SECONDS", 0.01)
        client = AsyncMock()
        client.invalidate_domain = MagicMock()
        client.create_dedicated_session.side_effect = [
            ("rev-sid-1", "10.0.0.1"),
            ("rev-sid-2", "10.0.0.1"),
        ]
        client.logout_sid.return_value = True
        client.api_call.side_effect = [
            # 1. discard_open_sessions -> show-sessions (open)
            ApiCallResult(success=True, data={"objects": []}),
            # 2. last_published_session -> show-sessions (published) -> head changed
            ApiCallResult(success=True, data={"objects": [{"uid": "new-head-456"}]}),
            # 3. revert-to-revision attempt 1 -> fails with lock
            ApiCallResult(
                success=False,
                status_code=400,
                error_code="generic_err_object_locked",
                error_message="Database is locked by another session",
                data={},
            ),
            # 4. discard_open_sessions inside retry -> show-sessions (open)
            ApiCallResult(success=True, data={"objects": []}),
            # 5. revert-to-revision attempt 2 -> succeeds
            ApiCallResult(success=True, data={"task-id": "task-1"}),
        ]
        base = DomainBaseline(domain="Domain4", session_uid="sess-uid-123")
        reverted = await revert_domain_to(client, "mgmt1", base, force=False)
        assert reverted is True
        assert client.api_call.call_count == 5
        assert client.create_dedicated_session.await_count == 2
        assert client.logout_sid.await_count == 2
        client.invalidate_domain.assert_called_once_with("mgmt1", "Domain4")
        assert REVERT_TIMEOUT_SECONDS == 900.0


def test_pytest_sh_and_conftest_spec_alignment() -> None:
    """Verify `pytest.sh`, `tests/integration/conftest.py`, and `examples/12_mcp_embedded.py`
    align with the `integration-testing-and-examples` specification (`W29`, `W30`, `I18`).
    """
    repo_root = Path(__file__).resolve().parents[2]
    pytest_sh = (repo_root / "pytest.sh").read_text(encoding="utf-8")
    assert "ARODONATA_TEST_BUCKET_PAUSE:-90" in pytest_sh
    assert "-o log_cli=true --log-cli-level=INFO" in pytest_sh

    conftest_src = (repo_root / "tests" / "integration" / "conftest.py").read_text(encoding="utf-8")
    assert "EXIT_LOCK_CONTENTION = 3" in conftest_src
    assert "EXIT_LAB_NOT_READY = 4" in conftest_src
    assert "EXIT_BASELINE_FAILURE = 5" in conftest_src
    assert "ARODONATA_TEST_READY_WAIT" in conftest_src
    assert "baseline-" in conftest_src

    ex12_src = (repo_root / "examples" / "12_mcp_embedded.py").read_text(encoding="utf-8")
    assert "host_authentication_middleware" in ex12_src
    assert "Authorization" in ex12_src


class TestReadOnlyLabHarness:
    """Tests for per-lab lock isolation and read-only lab guardrails."""

    @pytest.mark.spec("SCN-ITEST-004-3")
    def test_resolve_lock_file_per_lab_profile(self, tmp_path: Path) -> None:
        import hashlib

        from tests.integration.lab_env import resolve_lock_file

        def _digest(lab: str) -> str:
            return hashlib.sha256(lab.encode("utf-8")).hexdigest()[:8]

        assert resolve_lock_file(None, tmp_path) == tmp_path / "_tmp" / "integration.lock"
        assert resolve_lock_file("", tmp_path) == tmp_path / "_tmp" / "integration.lock"
        assert resolve_lock_file("home", tmp_path) == tmp_path / "_tmp" / f"integration.home.{_digest('home')}.lock"
        assert resolve_lock_file("ipv6", tmp_path) == tmp_path / "_tmp" / f"integration.ipv6.{_digest('ipv6')}.lock"
        assert resolve_lock_file("lab/with spaces", tmp_path) == tmp_path / "_tmp" / (
            f"integration.lab_with_spaces.{_digest('lab/with spaces')}.lock"
        )

        # Collision resistance: profiles sanitizing to the same name but differing raw keep distinct locks
        spaced = resolve_lock_file("lab with spaces", tmp_path)
        underscored = resolve_lock_file("lab_with_spaces", tmp_path)
        assert spaced != underscored
        # Determinism: the same profile always resolves to the same lock path
        assert resolve_lock_file("lab with spaces", tmp_path) == spaced
        assert resolve_lock_file("lab_with_spaces", tmp_path) == underscored

    @pytest.mark.spec("SCN-ITEST-005-3")
    async def test_readonly_lab_skips_baseline_snapshot_and_revert(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from tests.integration.lab_env import is_read_only_lab

        monkeypatch.setenv("ARODONATA_LAB_READ_ONLY", "true")
        assert is_read_only_lab() is True

        saved_env = os.environ.copy()
        try:
            import tests.integration.conftest as int_conftest
        finally:
            os.environ.clear()
            os.environ.update(saved_env)

        monkeypatch.setenv("ARODONATA_LAB_READ_ONLY", "true")
        monkeypatch.setattr(int_conftest, "snapshot_baseline", AsyncMock())
        monkeypatch.setattr(int_conftest, "restore_to_baseline", AsyncMock())

        gen = int_conftest.cp_baseline_snapshot.__wrapped__(  # type: ignore[attr-defined]
            db_engine=AsyncMock(),
            mgmt_name="10.192.11.200",
            mgmt_ip="10.192.11.200",
            api_key="dummy-key",
            sandbox_domains=["General"],
        )
        snap = await anext(gen)
        assert snap is None
        with pytest.raises(StopAsyncIteration):
            await anext(gen)
        int_conftest.snapshot_baseline.assert_not_awaited()
        int_conftest.restore_to_baseline.assert_not_awaited()

    @pytest.mark.spec("SCN-ITEST-029-1")
    async def test_readonly_guard_blocks_mutations_and_skips_cp_mutates(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from tests.integration.ro_guard import (
            ReadOnlyLabViolationError,
            ReadOnlyTransportGuard,
            install_readonly_transport_guard,
        )

        inner = AsyncMock(return_value=ApiCallResult(success=True, data={}))
        guard = ReadOnlyTransportGuard(inner, allow_ro_cprid=False)

        for allowed in (
            "show-hosts",
            "web_api/show-domains",
            "/web_api/show-gateways-and-servers",
            "login",
            "logout",
            "keepalive",
            "where-used",
        ):
            res = await guard("10.0.0.1", allowed, {})
            assert res.success is True

        assert inner.await_count == 7
        inner.reset_mock()

        for blocked in (
            "add-host",
            "set-host",
            "delete-host",
            "publish",
            "discard",
            "revert-to-revision",
            "install-policy",
            "verify-policy",
            "assign-global-assignment",
            "take-over-session",
            "switch-session",
        ):
            with pytest.raises(ReadOnlyLabViolationError):
                await guard("10.0.0.1", blocked, {})
        inner.assert_not_awaited()

        # Verify idempotent installation on a client stub
        class _TransportStub:
            def __init__(self) -> None:
                self.execute = inner

        class _AmgmtStub:
            def __init__(self) -> None:
                self.transport = _TransportStub()

        class _ClientStub:
            def __init__(self) -> None:
                self.amgmt = _AmgmtStub()

        stub = _ClientStub()
        install_readonly_transport_guard(stub, allow_ro_cprid=False)  # type: ignore[arg-type]
        assert isinstance(stub.amgmt.transport.execute, ReadOnlyTransportGuard)
        first_guard = stub.amgmt.transport.execute
        install_readonly_transport_guard(stub, allow_ro_cprid=True)  # type: ignore[arg-type]
        assert stub.amgmt.transport.execute is first_guard

        # Verify pytest_collection_modifyitems skips cp_mutates under ARODONATA_LAB_READ_ONLY=true
        saved_env = os.environ.copy()
        try:
            import tests.integration.conftest as int_conftest
        finally:
            os.environ.clear()
            os.environ.update(saved_env)

        monkeypatch.setenv("ARODONATA_LAB_READ_ONLY", "true")

        class _FakeItem:
            def __init__(self, fspath: str, has_mutates: bool) -> None:
                self.fspath = fspath
                self._has_mutates = has_mutates
                self.markers: list[Any] = []

            def add_marker(self, marker: Any) -> None:
                self.markers.append(marker)

            def get_closest_marker(self, name: str) -> Any:
                if name == "cp_mutates" and self._has_mutates:
                    return pytest.mark.cp_mutates
                return None

        mut_item = _FakeItem("/repo/tests/integration/b2/test_cpcrud_live.py", True)
        ro_item = _FakeItem("/repo/tests/integration/b8/test_inventory_readonly.py", False)
        items: list[Any] = [mut_item, ro_item]
        int_conftest.pytest_collection_modifyitems(items)
        assert any(getattr(m, "name", "") == "skip" for m in mut_item.markers)
        assert not any(getattr(m, "name", "") == "skip" for m in ro_item.markers)
        assert any(getattr(m, "name", "") == "bucket_8" for m in ro_item.markers)

    @pytest.mark.spec("SCN-ITEST-029-2")
    async def test_readonly_guard_gates_cprid_and_blocks_repo_script_writes(self) -> None:
        from tests.integration.ro_guard import ReadOnlyLabViolationError, ReadOnlyTransportGuard

        inner = AsyncMock(return_value=ApiCallResult(success=True, data={}))
        guard_no_cprid = ReadOnlyTransportGuard(inner, allow_ro_cprid=False)
        guard_cprid = ReadOnlyTransportGuard(inner, allow_ro_cprid=True)

        with pytest.raises(ReadOnlyLabViolationError):
            await guard_no_cprid("10.0.0.1", "run-script", {})
        inner.assert_not_awaited()

        res = await guard_cprid("10.0.0.1", "run-script", {})
        assert res.success is True
        inner.assert_awaited_once()

        for write_cmd in ("add-repository-script", "set-repository-script", "delete-repository-script"):
            with pytest.raises(ReadOnlyLabViolationError):
                await guard_cprid("10.0.0.1", write_cmd, {})

    @pytest.mark.spec("SCN-ITEST-029-3")
    def test_single_domain_profile_and_ipv6_env_compatibility(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("ARODONATA_LAB", raising=False)
        monkeypatch.delenv("TEST_DOMAIN_A", raising=False)
        monkeypatch.delenv("TEST_DOMAIN_B", raising=False)
        monkeypatch.delenv("ARODONATA_LAB_READ_ONLY", raising=False)

        (tmp_path / ".env.test").write_text(
            "API_MGMT=192.168.5.140\nTEST_DOMAIN_A=Domain4\nTEST_DOMAIN_B=Domain5\n",
            encoding="utf-8",
        )
        (tmp_path / ".env.secrets").write_text("CPMDS6_API_KEY=dummy-key\n", encoding="utf-8")
        (tmp_path / ".env.lab.ipv6").write_text(
            "API_MGMT=10.192.11.200\nTEST_DOMAIN_A=General\nTEST_DOMAIN_B=\nARODONATA_LAB_READ_ONLY=true\n",
            encoding="utf-8",
        )

        monkeypatch.setenv("ARODONATA_LAB", "ipv6")
        orig_env = os.environ.copy()
        try:
            active = load_lab_env(repo_root=tmp_path)
            assert active == "ipv6"
            assert os.environ["TEST_DOMAIN_A"] == "General"
            assert os.environ["TEST_DOMAIN_B"] == ""

            import tests.integration.conftest as int_conftest
        finally:
            os.environ.clear()
            os.environ.update(orig_env)

        monkeypatch.setenv("TEST_DOMAIN_A", "General")
        monkeypatch.setenv("TEST_DOMAIN_B", "")
        monkeypatch.delenv("ARODONATA_LAB_READ_ONLY", raising=False)
        assert int_conftest.sandbox_domains.__wrapped__("General") == ["General"]  # type: ignore[attr-defined]
        with pytest.raises(pytest.skip.Exception):
            int_conftest.test_domain_b.__wrapped__(None)  # type: ignore[attr-defined]

        # Also verify the real .env.lab.ipv6 in the repo keeps read-only flags set when present locally
        repo_root = Path(__file__).resolve().parents[2]
        ipv6_env_path = repo_root / ".env.lab.ipv6"
        if ipv6_env_path.exists():
            ipv6_env = ipv6_env_path.read_text(encoding="utf-8")
            assert "ARODONATA_LAB_READ_ONLY=true" in ipv6_env
            assert "TEST_DOMAIN_B=" in ipv6_env

    @pytest.mark.spec("SCN-ITEST-001-5")
    def test_pytest_sh_readonly_targets_and_invalid_exit(self) -> None:
        import subprocess

        repo_root = Path(__file__).resolve().parents[2]
        pytest_sh = (repo_root / "pytest.sh").read_text(encoding="utf-8")
        assert "BUCKETS=(1 2 3 4 5 6 7)" in pytest_sh
        assert "int-inventory)" in pytest_sh
        assert "bucket_8 and inventory" in pytest_sh
        assert "int-ro)" in pytest_sh
        assert "bucket_8 and read_only" in pytest_sh

        proc = subprocess.run(
            ["bash", str(repo_root / "pytest.sh"), "int-unknown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "int-8" in proc.stderr
        assert "int-inventory" in proc.stderr
        assert "int-ro" in proc.stderr

    def test_inventory_expectations_manifest_validation(self, tmp_path: Path) -> None:
        from arodonata.core.models.assets import Asset
        from tests.integration.b8.manifest import (
            load_inventory_expectations,
            validate_inventory_expectations,
        )

        manifest_file = tmp_path / "expectations.json"
        manifest_file.write_text(
            '{"gateways": ['
            '{"name": "gw-exl-01", "asset_role": "gateway", "platform_family": "elasticxl", '
            '"is_policy_target": true, "is_execution_target": true},'
            '{"name": "vgw-01", "asset_role": "virtual_system", "parent_name": "gw-exl-01", "domain_name": "General"}'
            "]}",
            encoding="utf-8",
        )
        expectations = load_inventory_expectations(manifest_file)
        assert len(expectations) == 2

        matching_assets = [
            Asset(
                uid="u1",
                name="gw-exl-01",
                type="simple-gateway",
                mgmt_name="mds6",
                domain_name="General",
                hardware="ElasticXL",
                asset_role="gateway",
                platform_family="elasticxl",
                is_policy_target=True,
                is_execution_target=True,
            ),
            Asset(
                uid="u2",
                name="vgw-01",
                type="CpmiVsNetobj",
                mgmt_name="mds6",
                domain_name="General",
                parent_uid="u1",
                parent_name="gw-exl-01",
                asset_role="virtual_system",
                platform_family="elasticxl",
                is_policy_target=True,
                is_execution_target=False,
            ),
        ]
        assert validate_inventory_expectations(matching_assets, expectations) == []

        mismatching_assets = [
            matching_assets[0].model_copy(update={"platform_family": "gaia"}),
        ]
        mismatches = validate_inventory_expectations(mismatching_assets, expectations)
        assert len(mismatches) == 2
        assert "platform_family='gaia'" in mismatches[0]
        assert "Expected gateway 'vgw-01'" in mismatches[1]


class TestRunnerCliOptionsAndSmokeRw:
    """Tests for `--lab`, help output, and `int-smoke-rw` in `./pytest.sh`."""

    @staticmethod
    def _make_stub_workspace(tmp_path: Path) -> tuple[Path, Path, Path]:
        import shutil
        import stat

        repo_root = Path(__file__).resolve().parents[2]
        dst_script = tmp_path / "pytest.sh"
        shutil.copy2(repo_root / "pytest.sh", dst_script)
        dst_script.chmod(dst_script.stat().st_mode | stat.S_IXUSR)

        for sub in ("tests/unit", *(f"tests/integration/b{i}" for i in range(1, 9))):
            (tmp_path / sub).mkdir(parents=True, exist_ok=True)
        (tmp_path / ".env.lab.home").write_text("API_MGMT=192.168.5.140\n", encoding="utf-8")
        (tmp_path / ".env.lab.ipv6").write_text("API_MGMT=10.192.11.200\n", encoding="utf-8")

        log_file = tmp_path / "uv_calls.log"
        log_file_posix = str(log_file).replace("\\", "/")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            f'#!/usr/bin/env bash\nprintf "%s|%s\\n" "${{ARODONATA_LAB:-}}" "$*" >> "{log_file_posix}"\nexit 0\n',
            encoding="utf-8",
        )
        uv_stub.chmod(0o755)
        return dst_script, bin_dir, log_file

    @pytest.mark.spec("SCN-ITEST-032-1")
    def test_lab_option_selects_profile_and_rejects_missing_or_unknown(self, tmp_path: Path) -> None:
        import subprocess

        script_path, bin_dir, log_file = self._make_stub_workspace(tmp_path)
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        env.pop("ARODONATA_LAB", None)

        res1 = subprocess.run(
            ["bash", str(script_path), "--lab", "home", "int-1", "-k", "login"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res1.returncode == 0

        res2 = subprocess.run(
            ["bash", str(script_path), "int-ro", "--lab=ipv6"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res2.returncode == 0

        calls = log_file.read_text(encoding="utf-8").splitlines()
        assert len(calls) == 2
        assert calls[0].startswith("home|run pytest ")
        assert "tests/integration/b1" in calls[0]
        assert "-m bucket_1" in calls[0]
        assert "-k login" in calls[0]
        assert calls[1].startswith("ipv6|run pytest ")
        assert "tests/integration/b8" in calls[1]
        assert "-m bucket_8 and read_only" in calls[1]

        log_file.unlink()
        for bad_args in (["--lab"], ["--lab="], ["--lab", "-v", "unit"], ["--lab", "nonexistent", "int-1"]):
            bad = subprocess.run(
                ["bash", str(script_path), *bad_args],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert bad.returncode == 2
            assert "Valid:" in bad.stderr
            assert "Usage:" in bad.stderr
            assert not log_file.exists()

    @pytest.mark.spec("SCN-ITEST-032-2")
    def test_help_and_invalid_parameters_print_full_usage_with_profiles(self, tmp_path: Path) -> None:
        import subprocess

        script_path, bin_dir, log_file = self._make_stub_workspace(tmp_path)
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

        for help_arg in ("--help", "-h", "help"):
            res = subprocess.run(
                ["bash", str(script_path), help_arg],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert res.returncode == 0
            for token in (
                "unit",
                "cov",
                "int-1",
                "int-8",
                "int-full",
                "int-inventory",
                "int-ro",
                "int-smoke-rw",
                "home",
                "ipv6",
            ):
                assert token in res.stdout
            assert not log_file.exists()

        for bad_arg in ("int-unknown", "--bogus"):
            bad = subprocess.run(
                ["bash", str(script_path), bad_arg],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            assert bad.returncode == 2
            assert "Valid: unit | cov | int-1 .. int-8 | int-full | int-inventory | int-ro | int-smoke-rw" in bad.stderr
            assert "Available lab profiles (.env.lab.*): home, ipv6" in bad.stderr
            assert "int-smoke-rw" in bad.stderr
            assert not log_file.exists()

    @pytest.mark.spec("SCN-ITEST-032-3")
    def test_int_smoke_rw_targets_core_rw_files_in_single_session(self, tmp_path: Path) -> None:
        import subprocess

        script_path, bin_dir, log_file = self._make_stub_workspace(tmp_path)
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        env.pop("ARODONATA_LAB", None)

        res = subprocess.run(
            ["bash", str(script_path), "--lab", "home", "int-smoke-rw", "-k", "auth"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert res.returncode == 0
        calls = log_file.read_text(encoding="utf-8").splitlines()
        assert len(calls) == 1
        call = calls[0]
        assert call.startswith("home|run pytest ")
        for token in (
            "-m integration",
            "tests/integration/b1/test_auth.py",
            "tests/integration/b1/test_session_lifecycle.py",
            "tests/integration/b2/test_cpcrud_live.py",
            "tests/integration/b3/test_publish_revert.py",
            "tests/integration/b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal",
            "-k auth",
        ):
            assert token in call
