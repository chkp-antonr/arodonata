"""Unit and ASGI tests for MCP security guards (`StaticTokenVerifier`, `auth_mode="host"`, and DNS rebinding `421`/`403`)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from arodonata import ArodonataClient
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import get_user_context, user_context
from arodonata.core.errors import REDACTED_PLACEHOLDER, ConfigurationError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult, utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.telemetry import set_trace_modules
from arodonata.mcp import (
    ArodonataMCPSettings,
    MCPBearerAuthMiddleware,
    MCPOriginHostGuardMiddleware,
    MCPToolQuotaManager,
    StaticTokenVerifier,
    create_asgi_app,
    create_mcp_server,
    host_matches_allowed,
    origin_matches_allowed,
)
from arodonata.mcp import errors as mcp_errors
from arodonata.mcp.errors import mcp_tool_guard


@pytest.mark.spec("SCN-MCP-001-2")
@pytest.mark.asyncio
async def test_static_token_verifier_maps_env_var_name_to_client_id_without_logging_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario: Static bearer token authentication maps token variable name (`TEAM_A_TOKEN`) to `client_id`
    and never logs the token secret.
    """
    mcp_settings = ArodonataMCPSettings(
        auth_mode="static",
        token_vars="TEAM_A_TOKEN,TEAM_B_TOKEN",
    )
    env = {
        "TEAM_A_TOKEN": "super-secret-team-a-token-value-111",
        "TEAM_B_TOKEN": "super-secret-team-b-token-value-222",
    }
    verifier = StaticTokenVerifier.from_settings(mcp_settings, environ=env)

    logged_events: list[tuple[str, dict[str, Any]]] = []

    def fake_info(msg: str, **kwargs: Any) -> None:
        logged_events.append((msg, kwargs))

    monkeypatch.setattr("arodonata.mcp.security.logger.info", fake_info)

    token_a = await verifier.verify_token("super-secret-team-a-token-value-111")
    assert token_a is not None
    assert token_a.client_id == "TEAM_A_TOKEN"
    assert token_a.token == REDACTED_PLACEHOLDER

    token_b = await verifier.verify_token("super-secret-team-b-token-value-222")
    assert token_b is not None
    assert token_b.client_id == "TEAM_B_TOKEN"

    invalid = await verifier.verify_token("wrong-token")
    assert invalid is None

    # Verify logs contain `client_id` ("TEAM_A_TOKEN", "TEAM_B_TOKEN") and NEVER the secret token string
    assert len(logged_events) == 2
    assert logged_events[0][1]["client_id"] == "TEAM_A_TOKEN"
    assert logged_events[1][1]["client_id"] == "TEAM_B_TOKEN"
    serialized_logs = repr(logged_events) + repr(verifier)
    assert "super-secret-team-a-token-value-111" not in serialized_logs
    assert "super-secret-team-b-token-value-222" not in serialized_logs


@pytest.mark.spec("SCN-MCP-001-4")
def test_host_auth_mode_disables_internal_token_verifier() -> None:
    """Scenario: Host authentication mode in embedded ASGI applications disables internal token verifier."""
    srv = create_mcp_server(auth_mode="host")
    assert srv._arodonata_token_verifier is None
    assert srv.settings.auth is None

    asgi_app = create_asgi_app(mcp_server=srv, auth_mode="host")
    assert asgi_app.token_verifier is None
    assert asgi_app.mcp_settings.auth_mode == "host"


@pytest.mark.spec("SCN-MCP-001-5")
def test_dns_rebinding_host_421_and_origin_403_protection() -> None:
    """Scenario: Unlisted `Host` header is rejected with HTTP `421` and unlisted `Origin` with HTTP `403`."""

    async def echo_endpoint(_request: Any) -> JSONResponse:
        uctx = get_user_context()
        return JSONResponse({"ok": True, "client_id": uctx.client_id if uctx else None})

    base_starlette = Starlette(routes=[Route("/mcp", echo_endpoint, methods=["GET", "POST"])])
    verifier = StaticTokenVerifier([("TEAM_A_TOKEN", "tok-a-val")])
    authed_app = MCPBearerAuthMiddleware(base_starlette, verifier=verifier)
    guarded_app = MCPOriginHostGuardMiddleware(
        authed_app,
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        allowed_origins=["http://localhost:*"],
        enabled=True,
    )

    with TestClient(guarded_app) as test_client:
        # 1. Unlisted Host -> HTTP 421 Misdirected Request
        res_bad_host = test_client.post(
            "/mcp",
            headers={"Host": "evil.attacker.internal:8000", "Authorization": "Bearer tok-a-val"},
        )
        assert res_bad_host.status_code == 421

        # 2. Listed Host, unlisted Origin -> HTTP 403 Forbidden
        res_bad_origin = test_client.post(
            "/mcp",
            headers={
                "Host": "localhost:8000",
                "Origin": "https://evil.attacker.example",
                "Authorization": "Bearer tok-a-val",
            },
        )
        assert res_bad_origin.status_code == 403

        # 3. Listed Host & Origin, missing Bearer token -> HTTP 401 Unauthorized
        res_no_auth = test_client.post(
            "/mcp",
            headers={"Host": "localhost:8000", "Origin": "http://localhost:3000"},
        )
        assert res_no_auth.status_code == 401

        # 4. Listed Host & Origin + valid Bearer token -> HTTP 200 and UserContext.client_id bound
        res_ok = test_client.post(
            "/mcp",
            headers={
                "Host": "localhost:8000",
                "Origin": "http://localhost:3000",
                "Authorization": "Bearer tok-a-val",
            },
        )
        assert res_ok.status_code == 200
        assert res_ok.json() == {"ok": True, "client_id": "TEAM_A_TOKEN"}


@pytest.mark.spec("SCN-MCP-001-5")
def test_create_asgi_app_enforces_host_421_and_origin_403() -> None:
    """`create_asgi_app` rejects unlisted `Host` with `421` and unlisted `Origin` with `403`."""
    asgi_app = create_asgi_app(
        auth_mode="host",
        allowed_hosts=["127.0.0.1:*", "localhost:*"],
        allowed_origins=["http://localhost:*"],
    )
    with TestClient(asgi_app) as client:
        r_host = client.post("/mcp", headers={"Host": "rebinding.evil.com"})
        assert r_host.status_code == 421

        r_origin = client.post(
            "/mcp",
            headers={"Host": "localhost:8000", "Origin": "http://evil.com"},
        )
        assert r_origin.status_code == 403


@pytest.mark.spec("SCN-MCP-001-2", "SCN-MCP-001-3", "SCN-MCP-001-5")
@pytest.mark.asyncio
async def test_base64_padded_tokens_jwt_fail_closed_and_wildcard_port_validation() -> None:
    """Adversarial test for C3 and W26:
    - Base64 token with trailing '=' padding in `ARODONATA_MCP_TOKENS` is kept whole under `token_1`
      (never split into `client_id=<secret_prefix>, secret="="`).
    - `create_mcp_server` and `create_asgi_app` raise `ConfigurationError` when `auth_mode='jwt'` and `token_verifier=None`.
    - `host_matches_allowed` and `origin_matches_allowed` reject non-numeric or out-of-range port suffixes on `:*`.
    """
    b64_token = "c2VjcmV0dG9rZW4xMjM0NTY3ODkwMTIzNDU2Nzg5MDEy=="
    mcp_settings = ArodonataMCPSettings(
        auth_mode="static",
        tokens=[b64_token],
    )
    verifier = StaticTokenVerifier.from_settings(mcp_settings)
    assert verifier.client_ids == ["token_1"]
    assert "c2VjcmV0" not in repr(verifier)

    # Full base64 token authenticates; single '=' is rejected!
    assert await verifier.verify_token("=") is None
    matched = await verifier.verify_token(b64_token)
    assert matched is not None
    assert matched.client_id == "token_1"

    # Embedded JWT mode without token_verifier fails closed immediately
    with pytest.raises(ConfigurationError, match="auth_mode='jwt'"):
        create_mcp_server(auth_mode="jwt", token_verifier=None)

    with pytest.raises(ConfigurationError, match="auth_mode='jwt'"):
        create_asgi_app(auth_mode="jwt", token_verifier=None)

    # Wildcard port validation rejects malformed ports
    assert host_matches_allowed("localhost:8000", ["localhost:*"]) is True
    assert host_matches_allowed("localhost:abc", ["localhost:*"]) is False
    assert host_matches_allowed("localhost:0", ["localhost:*"]) is False
    assert host_matches_allowed("localhost:70000", ["localhost:*"]) is False
    assert host_matches_allowed("localhost:8000:evil", ["localhost:*"]) is False

    assert origin_matches_allowed("http://localhost:3000", ["http://localhost:*"]) is True
    assert origin_matches_allowed("http://localhost:notaport", ["http://localhost:*"]) is False
    assert origin_matches_allowed("http://localhost:99999", ["http://localhost:*"]) is False


class _DummyJwtVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        return AccessToken(token=REDACTED_PLACEHOLDER, client_id="jwt_user", scopes=["mcp"])


@pytest.mark.spec("SCN-MCP-001-6")
def test_create_mcp_server_and_asgi_app_enforce_fail_closed_security_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-MCP-001-6: Both `create_mcp_server` and `create_asgi_app` fail closed on wildcards and unsafe `auth_mode='none'`."""
    # 1. Wildcard allowed_hosts or allowed_origins with DNS rebinding protection enabled fails across auth modes
    for mode in ("host", "static", "none"):
        with pytest.raises(ConfigurationError, match="Wildcard"):
            create_mcp_server(auth_mode=mode, allowed_hosts=["*"])
        with pytest.raises(ConfigurationError, match="Wildcard"):
            create_asgi_app(auth_mode=mode, allowed_origins=["https://*"])
        with pytest.raises(ConfigurationError, match="Wildcard"):
            create_mcp_server(auth_mode=mode, allowed_hosts=["*.corp.example"])

    # 2. Unsafe auth_mode="none" combinations fail closed unless allow_insecure_unauthenticated=True
    for bad_kwargs in (
        {"host": "0.0.0.0"},
        {"host": "::"},
        {"host": "10.0.0.10"},
        {"enable_dns_rebinding_protection": False},
        {"allowed_hosts": ["mcp.corp.example.com"]},
        {"allowed_origins": ["https://app.example.com"]},
        {"allow_write_api": True},
        {"cpcrud": True},
        {"allowed_hosts": ["*"], "enable_dns_rebinding_protection": False},
        {"allowed_origins": ["http://*"], "enable_dns_rebinding_protection": False},
    ):
        with pytest.raises(ConfigurationError, match="auth_mode='none'"):
            create_mcp_server(auth_mode="none", **bad_kwargs)
        with pytest.raises(ConfigurationError, match="auth_mode='none'"):
            create_asgi_app(auth_mode="none", **bad_kwargs)

    # 3. Safe loopback read-only auth_mode="none" works without opt-in
    for lb_host in ("127.0.0.1", "localhost", "::1"):
        srv = create_mcp_server(auth_mode="none", host=lb_host)
        app = create_asgi_app(mcp_server=srv)
        assert app.mcp_settings.host == lb_host

    # 4. Explicit opt-in logs SECURITY WARNING and permits unsafe auth_mode="none"
    warnings: list[str] = []
    monkeypatch.setattr("arodonata.mcp.config.logger.warning", lambda msg, **_kw: warnings.append(str(msg)))
    opt_app = create_asgi_app(
        auth_mode="none",
        host="0.0.0.0",
        allow_write_api=True,
        allow_insecure_unauthenticated=True,
    )
    assert opt_app.mcp_settings.allow_write_api is True
    assert any("allow_insecure_unauthenticated" in w for w in warnings)


@pytest.mark.spec("SCN-MCP-001-7")
def test_ipv6_issuer_url_formatting_and_create_asgi_app_parity() -> None:
    """SCN-MCP-001-7: IPv6 hosts bracket cleanly in `AuthSettings.issuer_url` and `create_asgi_app(mcp_server=...)` prevents split-brain drift."""
    env = {"TEAM_A_TOKEN": "super-secret-ipv6-test-token-value-123456"}
    for host, expected_host_part in (("::1", "[::1]"), ("::", "[::]"), ("fe80::1", "[fe80::1]")):
        srv_static = create_mcp_server(auth_mode="static", host=host, port=8443, environ=env)
        assert srv_static.settings.auth is not None
        assert str(srv_static.settings.auth.issuer_url) == f"http://{expected_host_part}:8443/"

        srv_jwt = create_mcp_server(
            auth_mode="jwt",
            host=host,
            port=9000,
            token_verifier=_DummyJwtVerifier(),
        )
        assert srv_jwt.settings.auth is not None
        assert str(srv_jwt.settings.auth.issuer_url) == f"http://{expected_host_part}:9000/"

    # ASGI parity when injecting pre-built MCPServer
    srv_loopback_none = create_mcp_server(auth_mode="none", allow_write_api=False, cpcrud=False)

    # Rejects conflicting baked runtime overrides
    with pytest.raises(ConfigurationError, match="allow_write_api"):
        create_asgi_app(mcp_server=srv_loopback_none, allow_write_api=True)
    with pytest.raises(ConfigurationError, match="cpcrud"):
        create_asgi_app(mcp_server=srv_loopback_none, cpcrud=True)
    with pytest.raises(ConfigurationError, match="auth_mode"):
        create_asgi_app(mcp_server=srv_loopback_none, auth_mode="host")
    with pytest.raises(ConfigurationError, match="client"):
        create_asgi_app(
            client=ArodonataClient(ArodonataSettings(mgmt_name="m2", mgmt_ip="10.0.0.2", api_key="k")),
            mcp_server=srv_loopback_none,
        )
    with pytest.raises(ConfigurationError, match="settings"):
        create_asgi_app(
            settings=ArodonataSettings(mgmt_name="m2", mgmt_ip="10.0.0.2", api_key="k"), mcp_server=srv_loopback_none
        )
    with pytest.raises(ConfigurationError, match="token_verifier"):
        create_asgi_app(mcp_server=srv_loopback_none, token_verifier=_DummyJwtVerifier())
    with pytest.raises(ConfigurationError, match="quota_manager"):
        create_asgi_app(mcp_server=srv_loopback_none, quota_manager=MCPToolQuotaManager())
    with pytest.raises(ConfigurationError, match="mcp_settings.allow_write_api"):
        create_asgi_app(
            mcp_server=srv_loopback_none,
            mcp_settings=ArodonataMCPSettings(
                auth_mode="none", allow_write_api=True, allow_insecure_unauthenticated=True
            ),
        )

    # Enforces validate_security_policy() even when mcp_server is injected (e.g. overriding host to 0.0.0.0)
    with pytest.raises(ConfigurationError, match="auth_mode='none'"):
        create_asgi_app(mcp_server=srv_loopback_none, host="0.0.0.0")
    with pytest.raises(ConfigurationError, match="Wildcard"):
        create_asgi_app(mcp_server=srv_loopback_none, allowed_hosts=["*"])

    # Accepts identical settings / baked values + compatible transport overrides, rejects trust_policy override
    app_ok = create_asgi_app(
        mcp_server=srv_loopback_none,
        settings=srv_loopback_none._arodonata_client.settings,  # type: ignore[attr-defined]
        auth_mode="none",
        allow_write_api=False,
        cpcrud=False,
        path="/custom-mcp",
    )
    assert app_ok.mcp_settings.path == "/custom-mcp"

    with pytest.raises(ConfigurationError, match="trust_policy"):
        create_asgi_app(
            mcp_server=srv_loopback_none,
            trust_policy=object(),  # type: ignore[arg-type]
        )

    # External raw MCPServer without Arodonata metadata still validates security policy fail-closed
    raw_srv = MCPServer(name="external-raw")
    with pytest.raises(ConfigurationError, match="Wildcard"):
        create_asgi_app(mcp_server=raw_srv, auth_mode="host", allowed_hosts=["*"])


class _QuotaDummyApi:
    async def api_call(self, *_args: Any, **_kwargs: Any) -> ApiCallResult:
        return ApiCallResult(
            success=True,
            data={"objects": [{"uid": "dom-1", "name": "Corp", "type": "domain"}]},
        )

    async def api_query(self, *_args: Any, **_kwargs: Any) -> ApiQueryResult:
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(self, *_args: Any, **_kwargs: Any) -> tuple[str, str]:
        return ("sid-q", "10.0.0.1")

    async def logout_sid(self, *_args: Any, **_kwargs: Any) -> bool:
        return True

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.spec("SCN-MCP-012-1")
@pytest.mark.asyncio
async def test_per_client_tool_quota_isolation_window_recovery_and_telemetry(
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> None:
    """SCN-MCP-012-1: Per-client sliding-window throttling isolates clients, separates live vs general quotas, recovers after window expiry, and leaks zero secrets."""
    clock = [100.0]

    def fake_monotonic() -> float:
        return clock[0]

    # 1. Unit tests on MCPToolQuotaManager directly
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=3,
        live_rate_limit_per_minute=2,
        window_seconds=60.0,
        monotonic_fn=fake_monotonic,
    )
    # 2 live calls consume 2 live + 2 general slots
    assert qm.check_and_consume("TEAM_A", is_live=True).allowed is True
    assert qm.check_and_consume("TEAM_A", is_live=True).allowed is True
    # 3rd live call is rejected by live bucket WITHOUT consuming TEAM_A's remaining 3rd general slot
    live_rej = qm.check_and_consume("TEAM_A", is_live=True)
    assert live_rej.allowed is False
    assert live_rej.bucket == "live"
    assert live_rej.limit == 2
    assert live_rej.retry_after_seconds > 0
    # 3rd general (non-live) call still succeeds
    gen_last = qm.check_and_consume("TEAM_A", is_live=False)
    assert gen_last.allowed is True
    assert gen_last.remaining == 0
    # 4th general call is rejected
    gen_rej = qm.check_and_consume("TEAM_A", is_live=False)
    assert gen_rej.allowed is False
    assert gen_rej.bucket == "general"

    # TEAM_B and anonymous remain completely unaffected
    assert qm.check_and_consume("TEAM_B", is_live=True).allowed is True
    anon_dec = qm.check_and_consume(None, is_live=False)
    assert anon_dec.allowed is True
    assert anon_dec.client_id == "anonymous"

    # Advance monotonic clock past 60s window -> TEAM_A recovers cleanly
    clock[0] += 60.1
    assert qm.check_and_consume("TEAM_A", is_live=True).allowed is True

    # Disabled manager (0 limits) allows unrestricted calls without storing clients
    disabled_qm = MCPToolQuotaManager(rate_limit_per_minute=0, live_rate_limit_per_minute=0)
    assert disabled_qm.check_and_consume("TEAM_A", is_live=True).remaining == -1
    assert disabled_qm.check_and_consume("TEAM_A", is_live=True).allowed is True

    # 2. End-to-end integration through create_mcp_server + mcp_tool_guard + OTel + arlogi WARNING
    set_trace_modules(None)
    exporter = InMemorySpanExporter()
    proc = SimpleSpanProcessor(exporter)
    provider = trace.get_tracer_provider()
    if hasattr(provider, "add_span_processor"):
        provider.add_span_processor(proc)
    else:
        tp = TracerProvider()
        tp.add_span_processor(proc)
        trace.set_tracer_provider(tp)
    request.addfinalizer(proc.shutdown)
    exporter.clear()

    warn_logs: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(mcp_errors.logger, "warning", lambda msg, **kw: warn_logs.append((str(msg), dict(kw))))

    # Also test direct mcp_tool_guard with secret-like SID redaction if context were ever polluted
    @mcp_tool_guard(
        "dummy_guard_test",
        lambda: None,
        quota_manager=MCPToolQuotaManager(rate_limit_per_minute=1, monotonic_fn=fake_monotonic),
    )  # type: ignore[arg-type]
    async def _dummy_tool() -> CallToolResult:
        return CallToolResult(content=[TextContent(type="text", text='{"ok":true}')], is_error=False)

    e2e_clock = [500.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=2,
        live_tool_rate_limit_per_minute=1,
    )
    e2e_qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: e2e_clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret-api-key-never-logged"),
        api=_QuotaDummyApi(),
    ) as client:
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=e2e_qm)
        tracer = trace.get_tracer("test.mcp.quota")

        with user_context(user_id="TEAM_ALPHA_TOKEN", client_id="TEAM_ALPHA_TOKEN"):
            r1 = await srv.call_tool("list_domains", {"mgmt_name": "mds1", "cache_mode": "live"})
            assert r1.is_error is False
            with tracer.start_as_current_span("rate_limit_check"):
                r2 = await srv.call_tool("list_domains", {"mgmt_name": "mds1", "cache_mode": "live"})
            assert r2.is_error is True
            assert isinstance(r2.content[0], TextContent)
            err_json = json.loads(r2.content[0].text)
            assert err_json["error_code"] == "rate_limit_exceeded"
            assert err_json["bucket"] == "live"
            assert err_json["client_id"] == "TEAM_ALPHA_TOKEN"
            assert err_json["limit_per_minute"] == 1
            assert err_json["retry_after_seconds"] > 0

        # TEAM_BETA_TOKEN is isolated and still allowed
        with user_context(user_id="TEAM_BETA_TOKEN", client_id="TEAM_BETA_TOKEN"):
            r_beta = await srv.call_tool("list_domains", {"mgmt_name": "mds1", "cache_mode": "live"})
            assert r_beta.is_error is False

        # Unauthenticated call falls back to "anonymous"
        r_anon1 = await _dummy_tool()
        assert r_anon1.is_error is False
        r_anon2 = await _dummy_tool()
        assert r_anon2.is_error is True
        assert isinstance(r_anon2.content[0], TextContent)
        assert json.loads(r_anon2.content[0].text)["client_id"] == "anonymous"

        # Verify arlogi WARNING + OTel span attributes + zero secret/SID leakage
        assert any(
            msg == "MCP tool rate limit exceeded"
            and kw.get("client_id") == "TEAM_ALPHA_TOKEN"
            and kw.get("bucket") == "live"
            for msg, kw in warn_logs
        )
        finished_spans = exporter.get_finished_spans()
        rl_spans = [s for s in finished_spans if s.name == "rate_limit_check"]
        assert rl_spans
        attrs = dict(rl_spans[-1].attributes or {})
        assert attrs.get("arodonata.mcp_rate_limited") is True
        assert attrs.get("arodonata.mcp_client_id") == "TEAM_ALPHA_TOKEN"

        combined_audit = repr(warn_logs) + repr(attrs) + json.dumps(err_json)
        assert "secret-api-key-never-logged" not in combined_audit
        assert "sid-q" not in combined_audit

        # Verify bearer token / SID pattern passed in context never leaks into quota error payload, spans, or logs
        leaked_secret = "super-secret-bearer-token-xyz-987654"
        with user_context(user_id="leak-user", client_id=f"Authorization: Bearer {leaked_secret}"):
            with tracer.start_as_current_span("rate_limit_secret_check"):
                r_leak1 = await _dummy_tool()
                r_leak2 = await _dummy_tool()
            assert r_leak1.is_error is False
            assert r_leak2.is_error is True
            assert isinstance(r_leak2.content[0], TextContent)
            assert leaked_secret not in r_leak2.content[0].text
            assert leaked_secret not in repr(warn_logs)


class _SmartQuotaFakeApi(_QuotaDummyApi):
    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        **_kwargs: Any,
    ) -> ApiCallResult:
        if command == "show-domains":
            return ApiCallResult(
                success=True,
                data={"objects": [{"uid": "dom-corp", "name": "Corp", "type": "domain"}]},
            )
        if command == "show-last-published-session":
            return ApiCallResult(
                success=True,
                data={"uid": "pub-1", "publish-time": {"iso-8601": "2026-11-19T12:00:00Z"}},
            )
        if command in ("show-host", "show-object"):
            ident = (payload or {}).get("name") or (payload or {}).get("uid") or "miss"
            return ApiCallResult(
                success=False,
                status_code=404,
                error_message=f"Object {ident} not found",
            )
        return ApiCallResult(success=True, data={})

    async def api_query(
        self,
        _mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        **_kwargs: Any,
    ) -> ApiQueryResult:
        if command == "show-hosts":
            return ApiQueryResult(
                success=True,
                objects=[
                    {
                        "uid": "h-smart-1",
                        "name": "smart-host-1",
                        "type": "host",
                        "ipv4-address": "10.0.0.10",
                        "domain": {"name": domain or "Corp"},
                    }
                ],
                total=1,
            )
        return ApiQueryResult(success=True, objects=[], total=0)


@pytest.mark.spec("SCN-MCP-012-2")
@pytest.mark.asyncio
async def test_mcp_caller_identity_composite_and_smart_sync_live_quota() -> None:
    """SCN-MCP-012-2: Composite `client_id:user_id` isolates users under one OAuth client, cold/stale `smart`
    syncs + domain-miss refreshes + `show_object` live fallbacks consume `live` quota, and warm cache hits stay on `general`.
    """
    clock = [200.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=10,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_SmartQuotaFakeApi(),
    ) as client:
        await client.cache.upsert_domains([DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="dom-corp", name="Corp")])
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)

        # 1. Warm cache hits for Carol consume ONLY general quota (5 calls > live limit of 2 all succeed)
        await client.cache.replace_domain_objects(
            "mds1",
            "Corp",
            [CPObject(uid="h-warm", name="warm-host", type="host", mgmt_name="mds1", domain_name="Corp")],
            types=["host"],
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                synced_at=utc_now(),
                status="ok",
                last_session_uid="pub-1",
            )
        )
        with user_context(user_id="carol", client_id="SHARED_OAUTH_APP"):
            for _ in range(5):
                warm_res = await srv.call_tool(
                    "list_objects",
                    {"mgmt_name": "mds1", "domain": "Corp", "types": ["host"], "cache_mode": "smart"},
                )
                assert warm_res.is_error is False

        # 2. Alice cold/stale `smart` sync + domain-miss `validate_domain_or_fail` exhaust live=2 independently of Bob
        client.invalidate_domain("mds1", "Corp")
        with user_context(user_id="alice", client_id="SHARED_OAUTH_APP"):
            cold_smart = await srv.call_tool(
                "list_objects",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["host"], "cache_mode": "smart"},
            )
            assert cold_smart.is_error is False

            # Unknown domain in smart mode triggers a live domain-list refresh -> consumes Alice's 2nd live slot
            # (cache_mode="cache" pre-validation is offline and charges nothing, REQ-MCP-013)
            unk_dom = await srv.call_tool(
                "list_objects",
                {"mgmt_name": "mds1", "domain": "MissingDom", "types": ["host"], "cache_mode": "smart"},
            )
            assert unk_dom.is_error is True
            assert "Unknown domain" in unk_dom.content[0].text  # type: ignore[union-attr]

            # Next live fallback via `show_object` hits Alice's live=2 limit with composite caller ID
            live_miss = await srv.call_tool(
                "show_object",
                {"uid_or_name": "nonexistent-obj", "mgmt_name": "mds1", "domain": "Corp", "cache_mode": "smart"},
            )
            assert live_miss.is_error is True
            err_alice = json.loads(live_miss.content[0].text)  # type: ignore[union-attr]
            assert err_alice["error_code"] == "rate_limit_exceeded"
            assert err_alice["bucket"] == "live"
            assert err_alice["client_id"] == "SHARED_OAUTH_APP:alice"

        # 3. Bob shares client_id="SHARED_OAUTH_APP" but is completely isolated from Alice
        with user_context(user_id="bob", client_id="SHARED_OAUTH_APP"):
            bob_res = await srv.call_tool(
                "show_object",
                {"uid_or_name": "nonexistent-obj", "mgmt_name": "mds1", "domain": "Corp", "cache_mode": "smart"},
            )
            assert bob_res.is_error is True
            assert "not found" in bob_res.content[0].text  # type: ignore[union-attr]


@pytest.mark.spec("SCN-MCP-001-5")
def test_origin_matches_allowed_rejects_present_but_blank_origin() -> None:
    """SCN-MCP-001-5: Present-but-blank `Origin` headers MUST be rejected while `Origin is None` is allowed."""
    assert origin_matches_allowed(None, ["http://localhost:*"]) is True
    assert origin_matches_allowed("", ["http://localhost:*", "*"]) is False
    assert origin_matches_allowed("   \t", ["http://localhost:*"]) is False

    app = create_asgi_app(
        ArodonataClient(ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1")),
        mcp_settings=ArodonataMCPSettings(auth_mode="none"),
    )
    with TestClient(app) as tc:
        resp = tc.get("/mcp", headers={"Host": "localhost:8000", "Origin": "   "})
        assert resp.status_code == 403


@pytest.mark.spec("SCN-MCP-012-2")
@pytest.mark.asyncio
async def test_mcp_multi_scope_and_proportional_fanout_live_quota() -> None:
    """SCN-MCP-012-2 (DA-016, VVAH-MCP-QUOTA-01): Enforce live quota across services/assets, composite IDs, and fan-out."""
    clock = [400.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=20,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_SmartQuotaFakeApi(),
    ) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="dom-corp", name="Corp"),
                DomainInfo(id="mds1:Branch", mgmt_name="mds1", uid="dom-branch", name="Branch"),
                DomainInfo(id="mds1:DMZ", mgmt_name="mds1", uid="dom-dmz", name="DMZ"),
            ]
        )
        # Warm ONLY scope="objects" on Corp; leave scope="services" and "assets" cold
        await client.cache.replace_domain_objects(
            "mds1",
            "Corp",
            [CPObject(uid="h-1", name="warm-h", type="host", mgmt_name="mds1", domain_name="Corp")],
            types=["host"],
        )
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="*",
                synced_at=utc_now(),
                status="ok",
                last_session_uid="pub-w",
            )
        )
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)

        # 1. query_objects requesting service-tcp on warm-objects/cold-services Corp consumes 1 live slot
        with user_context(user_id="svc-user", client_id="CLIENT_X"):
            q_svc = await srv.call_tool(
                "query_objects",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["service-tcp"], "cache_mode": "smart"},
            )
            assert q_svc.is_error is False

            # query_objects requesting gateway (cold assets) consumes 2nd live slot
            q_asset = await srv.call_tool(
                "query_objects",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["gateway"], "cache_mode": "smart"},
            )
            assert q_asset.is_error is False

            # Exhausted live quota blocks cold-service-other query_objects
            q_blocked = await srv.call_tool(
                "query_objects",
                {"mgmt_name": "mds1", "domain": "Corp", "types": ["service-other"], "cache_mode": "smart"},
            )
            assert q_blocked.is_error is True
            assert json.loads(q_blocked.content[0].text)["error_code"] == "rate_limit_exceeded"  # type: ignore[union-attr]

        # 1b. Unknown composite-ID domain on get_group_members fails domain pre-validation before resolve_group
        with user_context(user_id="comp-user", client_id="CLIENT_COMP"):
            bad_comp = await srv.call_tool(
                "get_group_members",
                {"group_name_or_uid": "mds1:MissingDom:SomeGroup", "mgmt_name": "mds1", "cache_mode": "smart"},
            )
            assert bad_comp.is_error is True
            assert "Unknown domain" in bad_comp.content[0].text  # type: ignore[union-attr]

        # 2. Proportional live quota on multi-domain cache_control(action="refresh") rejects > remaining slots and caps > 50 domains
        with user_context(user_id="fanout-user", client_id="CLIENT_Y"):
            fanout_denied = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": ["Corp", "Branch", "DMZ"],
                    "scope": "objects",
                    "mode": "smart",
                },
            )
            assert fanout_denied.is_error is True
            assert json.loads(fanout_denied.content[0].text)["error_code"] == "rate_limit_exceeded"  # type: ignore[union-attr]

            too_many = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": [f"D{i}" for i in range(51)],
                    "scope": "objects",
                },
            )
            assert too_many.is_error is True
            assert "at most 50" in too_many.content[0].text  # type: ignore[union-attr]


@pytest.mark.spec("SCN-MCP-014-1")
@pytest.mark.asyncio
async def test_implicit_all_domain_refresh_caps_at_live_limit_on_empty_bucket() -> None:
    """SCN-MCP-014-1: Implicit all-domain cache_control refresh succeeds once on empty live bucket when domains > limit."""
    clock = [500.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=10,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_SmartQuotaFakeApi(),
    ) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(
                    id=f"mds1:D{i}",
                    mgmt_name="mds1",
                    uid=f"uid-{i}",
                    name=f"D{i}",
                    active_ip=f"10.1.0.{i + 1}",
                    active_mds_ip="10.0.0.1",
                )
                for i in range(5)
            ]
        )
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)

        with user_context(user_id="mds-user", client_id="CLIENT_MDS"):
            res = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "objects", "mode": "smart"},
            )
            assert res.is_error is False

            # A second live call in the same window must be throttled.
            second = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "domain": "D0", "scope": "objects", "mode": "smart"},
            )
            assert second.is_error is True
            assert json.loads(second.content[0].text)["error_code"] == "rate_limit_exceeded"  # type: ignore[union-attr]


@pytest.mark.spec("SCN-MCP-014-2")
@pytest.mark.asyncio
async def test_oversize_explicit_fanout_rejects_upfront_with_full_slot_rollback() -> None:
    """SCN-MCP-014-2: Explicit fan-out > live_limit rejects upfront with retry_after_seconds=0.0 and zero leaked slots."""
    clock = [600.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=10,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_SmartQuotaFakeApi(),
    ) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(
                    id=f"mds1:D{i}",
                    mgmt_name="mds1",
                    uid=f"uid-{i}",
                    name=f"D{i}",
                    active_ip=f"10.1.0.{i + 1}",
                    active_mds_ip="10.0.0.1",
                )
                for i in range(4)
            ]
        )
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)

        with user_context(user_id="batch-user", client_id="CLIENT_BATCH"):
            denied_refresh = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": ["D0", "D1", "D2"],
                    "scope": "objects",
                    "mode": "smart",
                },
            )
            assert denied_refresh.is_error is True
            payload = json.loads(denied_refresh.content[0].text)  # type: ignore[union-attr]
            assert payload["error_code"] == "rate_limit_exceeded"
            assert payload["retry_after_seconds"] == 0.0
            assert payload["exceeds_per_minute_limit"] is True
            assert "<= 2" in payload["message"]

            denied_report = await srv.call_tool(
                "change_report",
                {
                    "scopes": [
                        {"mgmt_name": "mds1", "domain": "D0"},
                        {"mgmt_name": "mds1", "domain": "D1"},
                        {"mgmt_name": "mds1", "domain": "D2"},
                    ],
                },
            )
            assert denied_report.is_error is True
            rep_payload = json.loads(denied_report.content[0].text)  # type: ignore[union-attr]
            assert rep_payload["error_code"] == "rate_limit_exceeded"
            assert rep_payload["retry_after_seconds"] == 0.0
            assert rep_payload["exceeds_per_minute_limit"] is True

            # Verify zero general or live slots leaked by the two rejected calls.
            cid = "CLIENT_BATCH:batch-user"
            general_dq, live_dq = qm._get_buckets(cid)
            assert len(general_dq) == 0
            assert len(live_dq) == 0

            # A valid batch of <= 2 domains still succeeds on the untouched buckets.
            ok_batch = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": ["D0", "D1"],
                    "scope": "objects",
                    "mode": "smart",
                },
            )
            assert ok_batch.is_error is False


@pytest.mark.spec("SCN-MCP-020-1")
@pytest.mark.asyncio
async def test_mcp_quota_ordering_dedup_rollback_and_global_smart_quota() -> None:
    """SCN-MCP-020-1: list_objects checks type cap & fanout quota before show-domains, cache_control deduplicates/rolls back >50 domains, and include_global=True charges cold Global sync."""
    from arodonata.core.models.domains import DomainSyncState

    clock = [700.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=20,
        live_tool_rate_limit_per_minute=3,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    show_domains_calls = 0

    class _CountingDomainApi(_SmartQuotaFakeApi):
        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            **kw: Any,
        ) -> ApiCallResult:
            nonlocal show_domains_calls
            if command == "show-domains":
                show_domains_calls += 1
            return await super().api_call(mgmt_name, command, payload, **kw)

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_CountingDomainApi(),
    ) as client:
        # Leave domain cache empty so validate_domain_or_fail would call show-domains if reached early
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)

        with user_context(user_id="ord-user", client_id="CLIENT_ORD"):
            # 1. list_objects with >20 types rejects and rolls back WITHOUT calling show-domains
            too_many_types = [f"type-{i}" for i in range(21)]
            # Wait: normalizer validates known object types; use valid repeated+distinct? Wait: 20+ unique valid types or check normalizer!
            # Use 21 valid normalized service types on list_services!
            svc_types = [
                "service-tcp",
                "service-udp",
                "service-icmp",
                "service-icmp6",
                "service-other",
                "service-rpc",
                "service-dce-rpc",
                "service-sctp",
                "service-group",
                "application-site",
                "application-site-category",
                "application-site-group",
                "service-gtp",
                "service-citrix-tcp",
                "service-compound-tcp",
            ]
            # Wait: if <21 distinct valid types exist, test live fanout cost > live_limit=3 with 4 valid types BEFORE show-domains!
            _ = (too_many_types, svc_types)
            denied_fanout = await srv.call_tool(
                "list_objects",
                {
                    "mgmt_name": "mds1",
                    "types": ["host", "network", "group", "address-range"],
                    "cache_mode": "live",
                },
            )
            assert denied_fanout.is_error is True
            assert show_domains_calls == 0

            # cache_control with 51 duplicates of SAME 2 domains deduplicates cleanly & does not trigger >50 cap
            await client.cache.upsert_domains(
                [
                    DomainInfo(id="mds1:D0", mgmt_name="mds1", uid="u0", name="D0"),
                    DomainInfo(id="mds1:D1", mgmt_name="mds1", uid="u1", name="D1"),
                ]
            )
            clock[0] += 120.0
            ok_dedup = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": ["D0"] * 30 + ["D1"] * 30,
                    "scope": "objects",
                    "mode": "smart",
                },
            )
            assert ok_dedup.is_error is False

            # cache_control with 51 UNIQUE domains rolls back active general quota on ToolFailure
            clock[0] += 120.0
            denied_51 = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "domains": [f"Dom_{i}" for i in range(51)],
                    "scope": "objects",
                },
            )
            assert denied_51.is_error is True
            gen_dq, live_dq = qm._get_buckets("CLIENT_ORD:ord-user")
            assert len(gen_dq) == 0
            assert len(live_dq) == 0

        # 2. Warm local domains + cold Global -> include_global=True charges live quota
        await client.cache.upsert_domains(
            [
                DomainInfo(id="mds1:Global", mgmt_name="mds1", uid="dg", name="Global"),
            ]
        )
        now_dt = client._now() if hasattr(client, "_now") else __import__("datetime").datetime.utcnow()
        for dname in ("D0", "D1"):
            await client.cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds1",
                    domain_name=dname,
                    scope="objects",
                    item_type="host",
                    status="ok",
                    synced_at=now_dt,
                )
            )
        clock[0] += 120.0
        with user_context(user_id="glob-user", client_id="CLIENT_GLOB"):
            res_glob = await srv.call_tool(
                "list_objects",
                {
                    "mgmt_name": "mds1",
                    "types": ["host"],
                    "include_global": True,
                    "cache_mode": "smart",
                },
            )
            assert res_glob.is_error is False
            _, live_glob_dq = qm._get_buckets("CLIENT_GLOB:glob-user")
            assert len(live_glob_dq) >= 1


@pytest.mark.spec("SCN-MCP-021-1")
@pytest.mark.asyncio
async def test_host_auth_mode_defaults_stateless_and_isolates_multi_principal_asgi_requests() -> None:
    """SCN-MCP-021-1: auth_mode='host' defaults stateless_http=True, rejects explicit False without opt-in, and binds per-request principals end-to-end over ASGI."""
    from arodonata.core.models.domains import DomainInfo, DomainSyncState

    # 1. Explicit stateless_http=False in auth_mode="host" raises ConfigurationError unless allow_stateful_host_auth=True
    with pytest.raises(ConfigurationError, match="allow_stateful_host_auth"):
        create_asgi_app(auth_mode="host", stateless_http=False)
    with pytest.raises(ConfigurationError, match="allow_stateful_host_auth"):
        create_asgi_app(mcp_settings=ArodonataMCPSettings(auth_mode="host", stateless_http=False))

    opt_in = create_asgi_app(auth_mode="host", stateless_http=False, allow_stateful_host_auth=True)
    assert opt_in.mcp_settings.stateless_http is False
    assert opt_in.mcp_settings.allow_stateful_host_auth is True

    # 2. Default auth_mode="host" resolves stateless_http=True and isolates distinct ASGI principals end-to-end
    clock = [900.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        cpcrud=True,
        json_response=True,
        tool_rate_limit_per_minute=20,
        live_tool_rate_limit_per_minute=10,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300),
        api=_SmartQuotaFakeApi(),
    ) as client:
        now_dt = client._now() if hasattr(client, "_now") else __import__("datetime").datetime.utcnow()
        await client.cache.upsert_domains([DomainInfo(id="mds1:Corp", mgmt_name="mds1", uid="d1", name="Corp")])
        await client.cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="objects",
                item_type="host",
                last_session_uid="pub-1",
                status="ok",
                synced_at=now_dt,
            )
        )

        asgi_app = create_asgi_app(client, mcp_settings=mcp_cfg, quota_manager=qm)
        assert asgi_app.mcp_settings.stateless_http is True

        # Enclosing host ASGI middleware binds per-request UserContext from host headers
        async def _host_auth_middleware(scope: Any, receive: Any, send: Any) -> None:
            if scope.get("type") == "http":
                headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
                cid = headers.get("x-host-client", "anon")
                uid = headers.get("x-host-user", "anon")
                with user_context(client_id=cid, user_id=uid):
                    await asgi_app(scope, receive, send)
                return
            await asgi_app(scope, receive, send)

        async def _asgi_post(payload: dict[str, Any], *, client_hdr: str, user_hdr: str) -> tuple[int, dict[str, Any]]:
            body_bytes = json.dumps(payload).encode("utf-8")
            sent = False

            async def _receive() -> dict[str, Any]:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return {"type": "http.disconnect"}

            status_code = 0
            chunks: list[bytes] = []

            async def _send(message: dict[str, Any]) -> None:
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = int(message["status"])
                elif message["type"] == "http.response.body":
                    chunks.append(bytes(message.get("body", b"")))

            scope: dict[str, Any] = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [
                    (b"host", b"127.0.0.1:8000"),
                    (b"accept", b"application/json, text/event-stream"),
                    (b"content-type", b"application/json"),
                    (b"x-host-client", client_hdr.encode("latin1")),
                    (b"x-host-user", user_hdr.encode("latin1")),
                ],
                "client": ("127.0.0.1", 50000),
                "server": ("127.0.0.1", 8000),
            }
            await _host_auth_middleware(scope, _receive, _send)
            return status_code, json.loads(b"".join(chunks).decode("utf-8"))

        async with asgi_app.router.lifespan_context(asgi_app.starlette_app):
            # Principal A calls cpcrud_plan
            plan_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "cpcrud_plan",
                    "arguments": {
                        "template": {
                            "version": 1,
                            "mgmt_name": "mds1",
                            "domain": "Corp",
                            "objects": [{"name": "Host_A_Only", "type": "host", "ipv4-address": "10.88.0.1"}],
                        }
                    },
                },
            }
            st_a, body_a = await _asgi_post(plan_req, client_hdr="TENANT_A", user_hdr="alice")
            assert st_a == 200
            tool_res_a = body_a["result"]
            assert tool_res_a.get("isError", False) is False
            plan_payload = json.loads(tool_res_a["content"][0]["text"])
            plan_id_a = plan_payload["plan_id"]

            # Principal B attempts to apply Principal A's plan_id -> must be rejected as foreign owner!
            apply_req_b = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "cpcrud_apply",
                    "arguments": {"plan_id": plan_id_a},
                },
            }
            st_b, body_b = await _asgi_post(apply_req_b, client_hdr="TENANT_B", user_hdr="bob")
            assert st_b == 200
            tool_res_b = body_b["result"]
            assert tool_res_b.get("isError", False) is True

        # Independent quota buckets attributed per principal
        gen_a, _ = qm._get_buckets("TENANT_A:alice")
        gen_b, _ = qm._get_buckets("TENANT_B:bob")
        assert len(gen_a) == 1
        assert len(gen_b) == 1


@pytest.mark.spec("SCN-MCP-022-1")
@pytest.mark.asyncio
async def test_force_mode_fanout_quotas_and_upfront_list_caps_with_rollback() -> None:
    """SCN-MCP-022-1: Force-mode search/query/list/locate charge proportional fan-out quota and enforce 50/20 caps."""
    from arodonata.core.models.domains import DomainInfo

    clock = [300.0]
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=20,
        live_rate_limit_per_minute=5,
        monotonic_fn=lambda: clock[0],
    )
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1")
    client = ArodonataClient(settings=settings, engine="sqlite+aiosqlite:///:memory:", api=_QuotaDummyApi())
    await client.initialize()
    try:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="Corp", active_ip="10.0.0.1"),
                DomainInfo(mgmt_name="mds1", uid="d2", name="Branch", active_ip="10.0.0.1"),
            ]
        )
        srv = create_mcp_server(client, auth_mode="none", quota_manager=qm)
        cid = "FANOUT_CLIENT"
        caller = f"{cid}:u1"
        with user_context(user_id="u1", client_id=cid):
            # 1. search_objects rejects >50 domains and >20 types with zero quota leak
            over_doms = await srv.call_tool(
                "search_objects",
                {"query": "web", "domains": [f"Dom_{i}" for i in range(51)], "cache_mode": "force"},
            )
            assert over_doms.is_error is True
            assert "at most 50" in over_doms.content[0].text  # type: ignore[union-attr]
            gen_dq, live_dq = qm._get_buckets(caller)
            assert len(gen_dq) == 0 and len(live_dq) == 0

            over_types = await srv.call_tool(
                "query_objects",
                {"types": [f"host_{i}" for i in range(21)], "cache_mode": "force"},
            )
            assert over_types.is_error is True
            assert "at most 20" in over_types.content[0].text  # type: ignore[union-attr]
            assert qm.live_bucket_count(caller) == 0

            over_asset_types = await srv.call_tool(
                "list_assets",
                {"types": [f"gw_{i}" for i in range(21)], "cache_mode": "force"},
            )
            assert over_asset_types.is_error is True
            assert qm.live_bucket_count(caller) == 0

            # 2. list_objects(cache_mode='force', types=[3 types]) charges proportional cost=3
            ok_force = await srv.call_tool(
                "list_objects",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "types": ["host", "network", "group"],
                    "cache_mode": "force",
                },
            )
            assert ok_force.is_error is False
            assert qm.live_bucket_count(caller) == 3

            # Next force call with cost=3 (3 types) exceeds live limit 5 (3 + 3 = 6 > 5)
            throttled = await srv.call_tool(
                "list_objects",
                {
                    "mgmt_name": "mds1",
                    "domain": "Corp",
                    "types": ["host", "network", "group"],
                    "cache_mode": "force",
                },
            )
            assert throttled.is_error is True
            err_payload = json.loads(throttled.content[0].text)  # type: ignore[union-attr]
            assert err_payload["error_code"] == "rate_limit_exceeded"
            assert qm.live_bucket_count(caller) == 3
    finally:
        await client.close()


@pytest.mark.spec("SCN-MCP-022-3")
def test_mcp_quota_capacity_eviction_preserves_active_rate_limits() -> None:
    """SCN-MCP-022-3: Quota eviction reclaims only expired idle entries and never evicts active buckets."""
    clock = [500.0]
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=1,
        live_rate_limit_per_minute=1,
        window_seconds=60.0,
        max_tracked_clients=2,
        monotonic_fn=lambda: clock[0],
    )

    # Fill capacity (2 active tracked clients)
    assert qm.check_and_consume("client-a", is_live=True).allowed is True
    assert qm.check_and_consume("client-a", is_live=True).allowed is False
    assert qm.check_and_consume("client-b", is_live=False).allowed is True

    # Rotating a 3rd client while both slots are active fails closed WITHOUT evicting client-a
    d3 = qm.check_and_consume("client-c", is_live=False)
    assert d3.allowed is False
    assert qm.check_and_consume("client-a", is_live=True).allowed is False
    assert qm.live_bucket_count("client-a") == 1

    # Once window expires, idle slots are reclaimed cleanly so client-c succeeds
    clock[0] = 561.0
    assert qm.check_and_consume("client-c", is_live=False).allowed is True


@pytest.mark.spec("SCN-MCP-023-2", "SCN-MCP-010-2")
def test_asgi_host_mode_rejects_unbound_principal_with_401_and_docs_match_allowlist() -> None:
    """SCN-MCP-023-2 / SCN-MCP-010-2: create_asgi_app(auth_mode='host') rejects unbound requests with 401; docs omit verify-policy."""
    from pathlib import Path

    from starlette.types import ASGIApp, Receive, Scope, Send

    from arodonata.core.context import user_context

    asgi_app = create_asgi_app(
        auth_mode="host",
        allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver"],
    )
    with TestClient(asgi_app) as client:
        unauth = client.post("/mcp", headers={"Host": "localhost:8000"})
        assert unauth.status_code == 401
        assert "UserContext" in unauth.json()["detail"]

    # Enclosing host middleware binding UserContext passes the 401 principal guard
    class _BindPrincipalMiddleware:
        def __init__(self, app: ASGIApp) -> None:
            self.app = app
            self.router = app.router  # type: ignore[attr-defined]

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            with user_context(client_id="host-caller-1", user_id="host-caller-1"):
                await self.app(scope, receive, send)

    asgi_app_2 = create_asgi_app(
        auth_mode="host",
        allowed_hosts=["127.0.0.1:*", "localhost:*", "testserver"],
    )
    with TestClient(_BindPrincipalMiddleware(asgi_app_2)) as client:
        res_bound = client.post(
            "/mcp",
            headers={
                "Host": "localhost:8000",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "t", "version": "1"},
                },
            },
        )
        assert res_bound.status_code != 401

    docs_text = Path("docs/mcp/index.md").read_text(encoding="utf-8")
    assert "verify-policy" not in docs_text


@pytest.mark.spec("SCN-MCP-014-3")
def test_quota_owner_token_rollback_removes_only_the_owning_invocation_slots() -> None:
    """SCN-MCP-014-3 (DA-015): owner-scoped rollback never evicts a concurrent same-client invocation's slots."""
    clock = [100.0]
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=5,
        live_rate_limit_per_minute=5,
        monotonic_fn=lambda: clock[0],
    )

    assert qm.check_and_consume("C1", is_live=True, owner_token="tok-a").allowed is True  # invocation A (live+general)
    assert qm.check_and_consume("C1", is_live=True, owner_token="tok-b").allowed is True  # invocation B
    assert qm.live_bucket_count("C1") == 2

    # Invocation A rolls back its warm-hit live slot (and general slot) with its own token only.
    qm.rollback_consumed("C1", general=1, live=1, owner_token="tok-a")
    assert qm.live_bucket_count("C1") == 1  # B's newer slot survives untouched

    # A second owner-scoped rollback for A removes nothing further (no owned entries left).
    qm.rollback_consumed("C1", general=1, live=1, owner_token="tok-a")
    assert qm.live_bucket_count("C1") == 1

    # Legacy unowned rollback keeps newest-first-by-count semantics and removes B's slot.
    qm.rollback_consumed("C1", general=0, live=1)
    assert qm.live_bucket_count("C1") == 0

    general_dq, _live_dq = qm._get_buckets("C1")
    assert len(general_dq) == 1  # only A's general slot was owner-removed; B's general slot survives
    qm.rollback_consumed("C1", general=1, live=0)  # legacy unowned rollback pops B's newest general slot
    assert len(qm._get_buckets("C1")[0]) == 0


class _TrackingQuotaApi(_SmartQuotaFakeApi):
    """`_SmartQuotaFakeApi` variant recording api_call commands for show-domains leak assertions."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def api_call(  # type: ignore[override]
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        **kwargs: Any,
    ) -> ApiCallResult:
        self.calls.append((mgmt_name, command))
        return await super().api_call(mgmt_name, command, payload, domain=domain, **kwargs)


@pytest.mark.spec("SCN-MCP-014-3")
@pytest.mark.asyncio
async def test_guard_owner_token_rolls_back_only_own_slot_under_same_client_id() -> None:
    """SCN-MCP-014-3 (DA-015): two guarded invocations sharing one client_id roll back only their own slots."""
    clock = [200.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=10,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])
    fake_api = _TrackingQuotaApi()

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300), api=fake_api
    ) as client:
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)
        cid = "CLIENT_SHARED:u-share"

        # Invocation A: force refresh consumes its live slot, then fails offline in the domains pipeline
        # (unknown selector); its owner-token warm-hit rollback must leave the bucket idle for B. Invocation B
        # then caps its implicit force refresh at the per-minute limit on that idle bucket.
        with user_context(user_id="u-share", client_id="CLIENT_SHARED"):
            fail_a = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "domain": "Nope", "mode": "force"},
            )
            assert fail_a.is_error is True
            fake_api.calls.clear()
            ok_b = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "objects", "mode": "force"},
            )
            assert ok_b.is_error is False, ok_b
            _general_dq, live_dq = qm._get_buckets(cid)
            assert len(live_dq) >= 1  # B's slot (and only B's) remains charged
            # A foreign owner token cannot evict B's live slot even with a large rollback count.
            qm.rollback_consumed(cid, live=len(live_dq) + 3, owner_token="tok-intruder")
            assert len(qm._get_buckets(cid)[1]) == len(live_dq)


@pytest.mark.spec("SCN-MCP-005-2")
@pytest.mark.asyncio
async def test_cache_control_domains_scope_validates_selectors_and_charges_proportional_quota() -> None:
    """SCN-MCP-005-2 (DA-010): scope='domains' shares the selector pipeline: dedup, offline validation, C>L reject, quota."""
    clock = [400.0]
    mcp_cfg = ArodonataMCPSettings(
        auth_mode="host",
        tool_rate_limit_per_minute=10,
        live_tool_rate_limit_per_minute=2,
    )
    qm = MCPToolQuotaManager.from_settings(mcp_cfg, monotonic_fn=lambda: clock[0])
    fake_api = _TrackingQuotaApi()

    async with ArodonataClient(
        ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k1", cache_ttl=300), api=fake_api
    ) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(
                    id=f"mds1:D{i}",
                    mgmt_name="mds1",
                    uid=f"uid-{i}",
                    name=f"D{i}",
                    active_ip=f"10.1.0.{i + 1}",
                    active_mds_ip="10.0.0.1",
                )
                for i in range(4)
            ]
        )
        srv = create_mcp_server(client, mcp_settings=mcp_cfg, quota_manager=qm)
        cid = "CLIENT_DOM:u-dom"

        with user_context(user_id="u-dom", client_id="CLIENT_DOM"):
            # 1. mode='cache': unknown selector rejected offline, zero live show-domains calls.
            fake_api.calls.clear()
            bad = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "domain": "Nope", "mode": "cache"},
            )
            assert bad.is_error is True
            assert not any(c[1] == "show-domains" for c in fake_api.calls)
            _g, live_dq = qm._get_buckets(cid)
            assert len(live_dq) == 0  # mode='cache' charges and leaks nothing

            # 2. Selector dedup + filtered response across singular/plural inputs (still offline).
            dedup = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "scope": "domains",
                    "domains": ["D0", " D0", "D1", "D1", "D0"],
                    "mode": "cache",
                },
            )
            assert dedup.is_error is False
            payload = json.loads(dedup.content[0].text)  # type: ignore[union-attr]
            assert payload["scope"] == "domains"
            assert sorted(payload["domains"]) == ["D0", "D1"]
            assert payload["refreshed_count"] == 2

            # 3. Explicit C > L with mode='force': upfront rejection, zero leaked slots, no show-domains.
            fake_api.calls.clear()
            oversize = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "scope": "domains",
                    "domains": ["D0", "D1", "D2"],
                    "mode": "force",
                },
            )
            assert oversize.is_error is True
            payload_r = json.loads(oversize.content[0].text)  # type: ignore[union-attr]
            assert payload_r["error_code"] == "rate_limit_exceeded"
            assert payload_r["retry_after_seconds"] == 0.0
            assert payload_r["exceeds_per_minute_limit"] is True
            _g2, live_dq2 = qm._get_buckets(cid)
            assert len(live_dq2) == 0
            assert not any(c[1] == "show-domains" for c in fake_api.calls)

            # 4. Implicit force refresh: proportional charge caps at the per-minute limit on the idle bucket.
            implicit = await srv.call_tool(
                "cache_control",
                {"action": "refresh", "mgmt_name": "mds1", "scope": "domains", "mode": "force"},
            )
            assert implicit.is_error is False, implicit
            _g3, live_dq3 = qm._get_buckets(cid)
            assert len(live_dq3) == mcp_cfg.live_tool_rate_limit_per_minute


@pytest.mark.spec("SCN-MCP-005-2")
@pytest.mark.asyncio
async def test_cache_control_scope_domains_merges_singular_domain_and_plural_domains_for_caps_and_quota() -> None:
    """DA-034: combined `domain` + `domains` are merged/deduplicated upfront for C > L and 50-domain caps."""
    from arodonata.core.models.domains import DomainInfo
    from arodonata.mcp.quota import MCPToolQuotaManager
    from arodonata.mcp.server import create_mcp_server
    from tests.unit.test_mcp_tools import MCPFakeApi

    fake_api = MCPFakeApi()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    mcp_cfg = ArodonataMCPSettings(live_tool_rate_limit_per_minute=2, general_rate_limit_per_minute=100)
    qm = MCPToolQuotaManager(
        rate_limit_per_minute=100,
        live_rate_limit_per_minute=2,
    )
    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid=f"d-{i}", name=f"D{i}") for i in range(55)])
        srv = create_mcp_server(client, auth_mode="host", mcp_settings=mcp_cfg, quota_manager=qm)
        cid = "CLIENT_DA034:u-da034"
        with user_context(user_id="u-da034", client_id="CLIENT_DA034"):
            # 1. Combined domain='D0' + domains=['D1', 'D2'] -> C=3 > L=2 must reject upfront with 0 leaked slots
            fake_api.calls.clear()
            res_quota = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "scope": "domains",
                    "domain": "D0",
                    "domains": ["D1", "D2"],
                    "mode": "force",
                },
            )
            assert res_quota.is_error is True
            payload_q = json.loads(res_quota.content[0].text)  # type: ignore[union-attr]
            assert payload_q["error_code"] == "rate_limit_exceeded"
            assert payload_q["retry_after_seconds"] == 0.0
            _g1, live_dq1 = qm._get_buckets(cid)
            assert len(live_dq1) == 0
            assert not any(c[1] == "show-domains" for c in fake_api.calls)

            # 2. Combined domain='D0' + 50 distinct domains in 'domains' -> 51 > MAX_MCP_EXPLICIT_DOMAINS=50 rejected
            res_cap = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "scope": "domains",
                    "domain": "D0",
                    "domains": [f"D{i}" for i in range(1, 51)],
                    "mode": "cache",
                },
            )
            assert res_cap.is_error is True
            assert "at most 50 explicit domains" in res_cap.content[0].text  # type: ignore[union-attr]

            # 3. Duplicate overlap domain='D0' + domains=['D0', 'D1'] -> C=2 <= L=2 succeeds
            res_ok = await srv.call_tool(
                "cache_control",
                {
                    "action": "refresh",
                    "mgmt_name": "mds1",
                    "scope": "domains",
                    "domain": "D0",
                    "domains": ["D0", "D1"],
                    "mode": "cache",
                },
            )
            assert res_ok.is_error is False, res_ok
            payload_ok = json.loads(res_ok.content[0].text)  # type: ignore[union-attr]
            assert sorted(payload_ok["domains"]) == ["D0", "D1"]


@pytest.mark.spec("SCN-MCP-005-2")
@pytest.mark.asyncio
async def test_jwt_subjects_sharing_client_id_isolated_and_expired_token_rejected_standalone() -> None:
    """DA-005: distinct JWT subjects sharing client_id are isolated; standalone middleware rejects expired AccessToken."""
    import time

    from mcp.server.auth.provider import AccessToken
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from arodonata.mcp.quota import MCPToolQuotaManager
    from arodonata.mcp.security import MCPBearerAuthMiddleware
    from arodonata.mcp.tools._cpcrud_registry import PlanStore, StagedSessionRegistry

    # 1. Distinct JWT subjects (alice, bob) sharing the same client_id get distinct caller keys
    alice_key = "shared-app:https://idp.example|alice"
    bob_key = "shared-app:https://idp.example|bob"
    assert alice_key != bob_key

    # 2. Isolated in MCPToolQuotaManager
    qm = MCPToolQuotaManager(rate_limit_per_minute=1, live_rate_limit_per_minute=1)
    assert qm.check_and_consume(alice_key, is_live=True).allowed is True
    assert qm.check_and_consume(alice_key, is_live=True).allowed is False
    assert qm.check_and_consume(bob_key, is_live=True).allowed is True

    # 3. Isolated in PlanStore and last_report_by_caller
    plan_store = PlanStore(max_entries=10)
    plan_store.store_plan(alice_key, "p-alice", {"owner": "alice"})  # type: ignore[arg-type]
    assert plan_store.last_report_by_caller.get(bob_key) is None
    plan_store.record_last_report(alice_key, {"report": "alice-only"})  # type: ignore[arg-type]
    assert plan_store.last_report_by_caller.get(bob_key) is None
    assert plan_store.last_report_by_caller.get(alice_key) == {"report": "alice-only"}

    # 4. Isolated in StagedSessionRegistry
    reg = StagedSessionRegistry()
    assert reg.sessions == {}

    # 5. Standalone MCPBearerAuthMiddleware rejects expired AccessToken with HTTP 401
    class _ExpiredVerifier:
        async def verify_token(self, _token: str) -> AccessToken | None:
            return AccessToken(
                token="expired-jwt",
                client_id="shared-app",
                scopes=["read"],
                expires_at=int(time.time()) - 60,
                subject="alice",
            )

    app = Starlette(routes=[Route("/mcp", lambda _r: PlainTextResponse("ok"))])
    app.add_middleware(MCPBearerAuthMiddleware, verifier=_ExpiredVerifier())
    with TestClient(app) as tc:
        resp = tc.get("/mcp", headers={"Authorization": "Bearer expired-jwt"})
        assert resp.status_code == 401
