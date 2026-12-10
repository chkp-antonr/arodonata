"""Unit tests for hardened `examples/12_mcp_embedded.py` and `examples/_session_guard.py`."""

from __future__ import annotations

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
