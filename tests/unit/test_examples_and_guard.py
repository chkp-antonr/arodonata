"""Unit tests for hardened `examples/12_mcp_embedded.py` and `examples/_session_guard.py`."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import types
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.core.context import get_user_context
from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.common import ApiCallResult

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_example_module(name: str, rel_path: str) -> types.ModuleType:
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.spec("SCN-ITEST-027-1")
def test_example_12_requires_api_key_binds_credential_principal_and_defaults_cpcrud_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-027-1: Embedded MCP example fails fast without ACME_HOST_API_KEY and derives principal from credential."""
    # Prevent importing example_12 from polluting os.environ with repo .env* files across tests
    monkeypatch.setattr("dotenv.load_dotenv", lambda *_a, **_kw: False)
    mod = _load_example_module("example_12_under_test", "examples/12_mcp_embedded.py")

    src = (REPO_ROOT / "examples" / "12_mcp_embedded.py").read_text(encoding="utf-8")
    assert "acme-host-demo-token" not in src
    assert "hmac.compare_digest" in src

    monkeypatch.delenv("ACME_HOST_API_KEY", raising=False)
    monkeypatch.delenv("ACME_ENABLE_CPCRUD", raising=False)
    with pytest.raises(RuntimeError, match="ACME_HOST_API_KEY"):
        mod.load_host_api_key()
    with pytest.raises(RuntimeError, match="ACME_HOST_API_KEY"):
        mod.build_app()

    class _NoopApi:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            return ApiCallResult(success=True, data={"objects": []})

        async def close(self, *, logout: bool = True) -> None:
            return None

    monkeypatch.setenv("ACME_HOST_API_KEY", "super-secret-host-token-99")
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="cp-secret")
    client = ArodonataClient(settings=settings, api=_NoopApi())  # type: ignore[arg-type]
    app = mod.build_app(client=client)

    captured_principals: list[tuple[str | None, str | None]] = []

    @app.get("/whoami")
    async def whoami() -> dict[str, str | None]:
        ctx = get_user_context()
        pair = (ctx.user_id if ctx else None, ctx.client_id if ctx else None)
        captured_principals.append(pair)
        return {"user_id": pair[0], "client_id": pair[1]}

    # Place /whoami ahead of the catch-all app.mount("/", mcp_app)
    app.router.routes.insert(0, app.router.routes.pop())

    with TestClient(app) as http:
        assert http.get("/healthz", headers={"Host": "127.0.0.1:8000"}).status_code == 200
        assert http.get("/whoami", headers={"Host": "127.0.0.1:8000"}).status_code == 401
        assert (
            http.get(
                "/whoami",
                headers={"Host": "127.0.0.1:8000", "Authorization": "Bearer wrong-token"},
            ).status_code
            == 401
        )

        ok_resp = http.get(
            "/whoami",
            headers={
                "Host": "127.0.0.1:8000",
                "Authorization": "Bearer super-secret-host-token-99",
                "X-Client-ID": "spoofed-attacker-id",
            },
        )
        assert ok_resp.status_code == 200
        data = ok_resp.json()
        expected_principal = mod.derive_principal_from_key("super-secret-host-token-99")
        assert data["user_id"] == expected_principal
        assert data["client_id"] == expected_principal
        assert "spoofed-attacker-id" not in repr(data)

    # Verify build_app() creates MCP settings with cpcrud=False by default
    seen_cpcrud: list[bool] = []
    orig_create_mcp_server = mod.create_mcp_server

    def _spy_create_mcp_server(c: ArodonataClient, *, mcp_settings: Any = None, **kw: Any) -> Any:
        seen_cpcrud.append(bool(mcp_settings.cpcrud))
        return orig_create_mcp_server(c, mcp_settings=mcp_settings, **kw)

    monkeypatch.setattr(mod, "create_mcp_server", _spy_create_mcp_server)
    mod.build_app(client=client)
    assert seen_cpcrud == [False]


@pytest.mark.spec("SCN-ITEST-027-1")
@pytest.mark.asyncio
async def test_session_guard_atomic_permissions_symlink_json_and_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-027-1: _session_guard writes atomically (0700/0600), rejects symlinks/corrupt JSON, and locks."""
    guard = _load_example_module("_session_guard_wave17_test", "examples/_session_guard.py")

    guard_dir = tmp_path / "guard_dir"
    state_file = guard_dir / "session_guard_state.json"
    monkeypatch.setattr(guard, "STATE_FILE", state_file)

    # 1. Atomic write enforces 0700 directory and 0600 file
    guard._write_state_file("mds1", ["Corp"], {"Corp": {"uid": "u-1", "name": "rev-1"}})
    assert stat.S_IMODE(guard_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
    loaded = guard._load_and_validate_state("mds1", ["Corp"])
    assert loaded == {"Corp": {"uid": "u-1", "name": "rev-1"}}

    # 2. Invalid JSON fails closed with RuntimeError (never raw JSONDecodeError)
    state_file.write_text("{corrupted-json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Corrupt session guard state file"):
        guard._load_and_validate_state("mds1", ["Corp"])

    # 3. Symlinked state file is refused on both read and write
    state_file.unlink()
    real_target = tmp_path / "outside.json"
    real_target.write_text(json.dumps({"version": 1}), encoding="utf-8")
    state_file.symlink_to(real_target)
    with pytest.raises(RuntimeError, match="symlinked session guard"):
        guard._load_and_validate_state("mds1", ["Corp"])
    with pytest.raises(RuntimeError, match="symlinked session guard"):
        guard._write_state_file("mds1", ["Corp"], {})
    state_file.unlink()

    # 4. Concurrent lock contention fails closed with PID in error message
    class _FakeGuardClient:
        def invalidate_domain(self, _mgmt: str, _domain: str) -> None:
            return None

        async def api_call(self, *_args: Any, **_kwargs: Any) -> ApiCallResult:
            return ApiCallResult(success=True, data={"uid": "u-1", "name": "rev-1"})

        async def create_dedicated_session(self, *_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return ("sid-1", "10.0.0.1")

        async def logout_sid(self, *_args: Any, **_kwargs: Any) -> bool:
            return True

    fake_client: Any = _FakeGuardClient()
    async with guard.guarded_session(fake_client, "mds1", ["Corp"]):
        with pytest.raises(RuntimeError, match=f"holder_pid={os.getpid()}"):
            async with guard.guarded_session(fake_client, "mds1", ["Corp"]):
                pass


class _SweepFakeApi:
    """Fake `ApiPort` for the guard sweep: records discards/logouts and can interrupt `show-session`."""

    def __init__(self) -> None:
        self.discarded: list[str] = []
        self.logged_out: list[str] = []
        self.fail_show_session = False
        self.cancel_show_session = False
        self.identity_error_show_session = False

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
        return "sid-guard-1", "10.0.0.1"

    async def api_call(
        self, mgmt: str, cmd: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        if cmd == "show-sessions":
            return ApiCallResult(
                success=True,
                data={
                    "objects": [
                        {"uid": "uid-guard-own", "state": "network-lock", "changes": 1, "locks": 1},
                        {"uid": "uid-stale-1", "state": "open", "changes": 2, "locks": 0},
                        {"uid": "uid-published", "state": "published", "changes": 3, "locks": 1},
                        {"uid": "uid-clean", "state": "open", "changes": 0, "locks": 0},
                        {"uid": "", "state": "open", "changes": 5, "locks": 1},
                    ]
                },
            )
        if cmd == "show-session":
            if self.cancel_show_session:
                raise asyncio.CancelledError()
            if self.identity_error_show_session:
                raise ServerIdentityError("server identity probe failed")
            if self.fail_show_session:
                raise RuntimeError("show-session unavailable")
            return ApiCallResult(success=True, data={"uid": "uid-guard-own"})
        if cmd == "discard":
            self.discarded.append(str((payload or {}).get("uid") or ""))
            return ApiCallResult(success=True, data={})
        return ApiCallResult(success=True, data={})

    async def logout_sid(self, mgmt: str, sid: str, **kwargs: Any) -> bool:
        self.logged_out.append(sid)
        return True

    async def close(self, **kwargs: Any) -> None:
        return None


@pytest.mark.spec("SCN-ITEST-027-1")
async def test_session_guard_discard_sweep_excludes_own_uid_and_keeps_foreign(contract_checked: Any) -> None:
    """SCN-ITEST-027-1: the guard sweep excludes its own session by the uid resolved via show-session and still discards foreign stale sessions."""
    guard = _load_example_module("_session_guard_sweep", "examples/_session_guard.py")

    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["10.0.0.1"],
        api_key="secret",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )

    # Resolved own uid -> the guard's own session is never discarded; foreign stale sessions still are
    fake = _SweepFakeApi()
    client = ArodonataClient(settings, api=contract_checked(fake))  # type: ignore[arg-type]
    await client.initialize(run_startup_cleanup=False)
    try:
        await guard._discard_open_sessions(client, "mds1", "Corp")
    finally:
        await client.close(logout=False)
    assert fake.discarded == ["uid-stale-1"]

    # Fail-safe: unresolved own uid -> warn and rely on the changes/locks filter (sweep completes)
    fake2 = _SweepFakeApi()
    fake2.fail_show_session = True
    client2 = ArodonataClient(settings, api=contract_checked(fake2))  # type: ignore[arg-type]
    await client2.initialize(run_startup_cleanup=False)
    try:
        await guard._discard_open_sessions(client2, "mds1", "Corp")
    finally:
        await client2.close(logout=False)
    assert "uid-stale-1" in fake2.discarded
    assert "uid-guard-own" in fake2.discarded  # no uid exclusion possible; the filter is the only guard


@pytest.mark.spec("SCN-ITEST-027-1")
async def test_session_guard_sweep_interrupt_during_uid_lookup_still_logs_out(contract_checked: Any) -> None:
    """SCN-ITEST-027-1: a cancellation or ServerIdentityError during the uid lookup still reaches the logout finally (no leaked guard session)."""
    guard = _load_example_module("_session_guard_sweep_interrupt", "examples/_session_guard.py")
    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["10.0.0.1"],
        api_key="secret",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )

    for flag, exc_type in (
        ("cancel_show_session", asyncio.CancelledError),
        ("identity_error_show_session", ServerIdentityError),
    ):
        fake = _SweepFakeApi()
        setattr(fake, flag, True)
        client = ArodonataClient(settings, api=contract_checked(fake))  # type: ignore[arg-type]
        await client.initialize(run_startup_cleanup=False)
        try:
            with pytest.raises(exc_type):
                await guard._discard_open_sessions(client, "mds1", "Corp")
        finally:
            await client.close(logout=False)
        assert fake.logged_out == ["sid-guard-1"]
        assert fake.discarded == []


class _BaselineFakeClient:
    """Configurable fake client for the fail-closed baseline drills (SCN-ITEST-025-3)."""

    def __init__(self, *, fail_baseline: bool = False) -> None:
        self.fail_baseline = fail_baseline
        self.reverted: list[str] = []
        self.baseline_uids: dict[str, str] = {}

    def invalidate_domain(self, _mgmt: str, _domain: str) -> None:
        return None

    async def api_call(
        self, mgmt: str, cmd: str, payload: dict[str, Any] | None = None, **kwargs: Any
    ) -> ApiCallResult:
        if cmd == "show-last-published-session":
            domain = str(kwargs.get("domain") or "")
            if self.fail_baseline:
                return ApiCallResult(success=False, error_code="generic_err_generic", error_message="boom")
            uid = self.baseline_uids.get(domain, "u-current")
            return ApiCallResult(success=True, data={"uid": uid, "name": f"rev-{domain}"})
        if cmd == "show-sessions":
            return ApiCallResult(success=True, data={"objects": []})
        if cmd == "revert-to-revision":
            self.reverted.append(str((payload or {}).get("to-session") or ""))
            return ApiCallResult(success=True, data={"task-name": "task-1"})
        return ApiCallResult(success=True, data={})

    async def create_dedicated_session(self, *_args: Any, **_kwargs: Any) -> tuple[str, str]:
        return ("sid-1", "10.0.0.1")

    async def logout_sid(self, *_args: Any, **_kwargs: Any) -> bool:
        return True


@pytest.mark.spec("SCN-ITEST-025-3")
@pytest.mark.asyncio
async def test_last_published_session_fails_closed_on_unusable_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-025-3: baseline capture raises on unsuccessful calls, non-object payloads, and missing/empty uids."""
    guard = _load_example_module("_session_guard_failclosed", "examples/_session_guard.py")
    monkeypatch.setattr(guard, "STATE_FILE", tmp_path / "guard" / "session_guard_state.json")

    settings = ArodonataSettings(
        mgmt_names=["mds1"],
        mgmt_servers=["10.0.0.1"],
        api_key="secret",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
    )

    # Unsuccessful call -> RuntimeError naming the domain and Check Point error code
    failing = _BaselineFakeClient(fail_baseline=True)
    client = ArodonataClient(settings, api=failing)  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match=r"show-last-published-session failed for domain 'Corp'"):
        await guard._last_published_session(client, "mds1", "Corp")

    # Non-object payload (bypassing pydantic validation, as the guard treats port results as untrusted)
    class _NonDictResultClient:
        async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
            return ApiCallResult.model_construct(success=True, data=["not", "a", "dict"])  # type: ignore[arg-type]

    with pytest.raises(RuntimeError, match="non-object payload"):
        await guard._last_published_session(_NonDictResultClient(), "mds1", "Corp")  # type: ignore[arg-type]

    # Missing and empty uid both fail closed
    def _make_empty_uid_client(payload: dict[str, Any]) -> Any:
        class _EmptyUidClient:
            async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
                return ApiCallResult(success=True, data=dict(payload))

        return _EmptyUidClient()

    for uid_payload in ({}, {"uid": ""}, {"uid": None}):
        with pytest.raises(RuntimeError, match="lacks a non-empty uid"):
            await guard._last_published_session(_make_empty_uid_client(uid_payload), "mds1", "Corp")  # type: ignore[arg-type]

    # Valid payload still normalizes to the baseline record
    ok = _BaselineFakeClient()
    ok.baseline_uids["Corp"] = "u-ok"
    ok_client = ArodonataClient(settings, api=ok)  # type: ignore[arg-type]
    record = await guard._last_published_session(ok_client, "mds1", "Corp")
    assert record["uid"] == "u-ok"


@pytest.mark.spec("SCN-ITEST-025-3")
@pytest.mark.asyncio
async def test_guarded_session_aborts_before_yield_when_baseline_capture_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-025-3: a failed baseline capture aborts before yield and never persists STATE_FILE."""
    guard = _load_example_module("_session_guard_abort", "examples/_session_guard.py")
    state_file = tmp_path / "guard" / "session_guard_state.json"
    monkeypatch.setattr(guard, "STATE_FILE", state_file)

    client = _BaselineFakeClient(fail_baseline=True)
    with pytest.raises(RuntimeError, match="show-last-published-session failed"):
        async with guard.guarded_session(client, "mds1", ["Corp"]):  # type: ignore[arg-type]
            pytest.fail("guarded_session must not yield without a valid baseline")
    assert not state_file.exists()


@pytest.mark.spec("SCN-ITEST-025-3")
@pytest.mark.asyncio
async def test_restore_refusal_quarantines_legacy_state_file_and_next_run_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-025-3: a deterministically refused legacy baseline is quarantined (never unlinked) and the next run recovers."""
    guard = _load_example_module("_session_guard_quarantine", "examples/_session_guard.py")
    guard_dir = tmp_path / "guard"
    state_file = guard_dir / "session_guard_state.json"
    monkeypatch.setattr(guard, "STATE_FILE", state_file)

    # Legacy state file written by a pre-fix guard version with an empty-uid baseline entry
    guard._write_state_file("mds1", ["Corp"], {"Corp": {"uid": "", "name": ""}})

    failing = _BaselineFakeClient(fail_baseline=True)
    with pytest.raises(guard.BaselineRestoreRefused, match="Quarantined unusable recovery state"):
        async with guard.guarded_session(failing, "mds1", ["Corp"]):  # type: ignore[arg-type]
            pytest.fail("guarded_session must not yield after a refused restore")

    # STATE_FILE is gone from its canonical path but preserved under a quarantine name
    assert not state_file.exists()
    quarantined = sorted(guard_dir.glob("session_guard_state.failed-*.json"))
    assert len(quarantined) == 1
    preserved = json.loads(quarantined[0].read_text(encoding="utf-8"))
    assert preserved["baseline"] == {"Corp": {"uid": "", "name": ""}}

    # The next run starts fresh: valid capture, clean yield, and normal unlink at teardown
    healthy = _BaselineFakeClient()
    healthy.baseline_uids["Corp"] = "u-fresh"
    async with guard.guarded_session(healthy, "mds1", ["Corp"]):  # type: ignore[arg-type]
        pass
    assert not state_file.exists()
    assert len(list(guard_dir.glob("session_guard_state.failed-*.json"))) == 1


@pytest.mark.spec("SCN-ITEST-025-3")
@pytest.mark.asyncio
async def test_partial_restore_abort_preserves_state_file_without_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-ITEST-025-3: a transient capture failure mid-restore keeps already-reverted domains reverted but preserves STATE_FILE for retry."""
    guard = _load_example_module("_session_guard_partial", "examples/_session_guard.py")
    guard_dir = tmp_path / "guard"
    state_file = guard_dir / "session_guard_state.json"
    monkeypatch.setattr(guard, "STATE_FILE", state_file)

    legacy_baseline = {"D1": {"uid": "u-old-1", "name": "rev-1"}, "D2": {"uid": "u-old-2", "name": "rev-2"}}
    guard._write_state_file("mds1", ["D1", "D2"], legacy_baseline)

    client = _BaselineFakeClient()
    # D1 drifted (revert expected); D2's drift-check capture fails transiently -> plain RuntimeError
    client.baseline_uids = {"D1": "u-new-1"}
    original_api_call = client.api_call

    async def _d2_failing(mgmt: str, cmd: str, payload: dict[str, Any] | None = None, **kwargs: Any) -> ApiCallResult:
        if cmd == "show-last-published-session" and str(kwargs.get("domain") or "") == "D2":
            return ApiCallResult(success=False, error_code="generic_err_generic", error_message="timeout")
        return await original_api_call(mgmt, cmd, payload, **kwargs)

    client.api_call = _d2_failing  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="show-last-published-session failed for domain 'D2'"):
        async with guard.guarded_session(client, "mds1", ["D1", "D2"]):  # type: ignore[arg-type]
            pytest.fail("guarded_session must not yield after a failed restore")

    # D1 was reverted before the abort; STATE_FILE is preserved untouched and never quarantined
    assert client.reverted == ["u-old-1"]
    assert state_file.exists()
    preserved = json.loads(state_file.read_text(encoding="utf-8"))
    assert preserved["baseline"] == legacy_baseline
    assert list(guard_dir.glob("session_guard_state.failed-*.json")) == []
