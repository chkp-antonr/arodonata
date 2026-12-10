"""MCP server and embeddable ASGI application factories (`create_mcp_server`, `create_asgi_app`)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from arodonata.client import TrustPolicy

import arlogi
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.types import ASGIApp, Receive, Scope, Send

from arodonata import __version__
from arodonata.client import ArodonataClient
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import get_user_context
from arodonata.core.errors import ConfigurationError
from arodonata.core.primitives import format_host_attr_for_url
from arodonata.mcp.config import ArodonataMCPSettings, MCPAuthMode
from arodonata.mcp.prompts import register_mcp_prompts
from arodonata.mcp.quota import MCPToolQuotaManager
from arodonata.mcp.security import (
    MCPBearerAuthMiddleware,
    MCPOriginHostGuardMiddleware,
    StaticTokenVerifier,
)
from arodonata.mcp.tools import register_mcp_tools

logger = arlogi.get_logger(__name__)

_BAKED_SERVER_SETTINGS_FIELDS: tuple[str, ...] = (
    "auth_mode",
    "allow_write_api",
    "cpcrud",
    "tool_rate_limit_per_minute",
    "live_tool_rate_limit_per_minute",
)


def _build_issuer_url(host: str, port: int) -> AnyHttpUrl:
    """Format `http://<host>:<port>` with bracketed IPv6 literals for Pydantic `AnyHttpUrl`."""
    return AnyHttpUrl(f"http://{format_host_attr_for_url(host)}:{port}")


def _resolve_mcp_settings(
    mcp_settings: ArodonataMCPSettings | None = None,
    *,
    auth_mode: MCPAuthMode | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allow_write_api: bool | None = None,
    cpcrud: bool | None = None,
    path: str | None = None,
    host: str | None = None,
    port: int | None = None,
    enable_dns_rebinding_protection: bool | None = None,
    allow_insecure_unauthenticated: bool | None = None,
    allow_stateful_host_auth: bool | None = None,
    json_response: bool | None = None,
    stateless_http: bool | None = None,
) -> ArodonataMCPSettings:
    base = mcp_settings.model_copy(deep=True) if mcp_settings is not None else ArodonataMCPSettings()
    explicit_stateless = (stateless_http is not None) or (
        "stateless_http" in (mcp_settings.model_fields_set if mcp_settings is not None else base.model_fields_set)
    )
    if auth_mode is not None:
        base.auth_mode = auth_mode
    if allowed_hosts is not None:
        base.allowed_hosts = list(allowed_hosts)
    if allowed_origins is not None:
        base.allowed_origins = list(allowed_origins)
    if allow_write_api is not None:
        base.allow_write_api = allow_write_api
    if cpcrud is not None:
        base.cpcrud = cpcrud
    if path is not None:
        base.path = path if path.startswith("/") else f"/{path}"
    if host is not None:
        base.host = host
    if port is not None:
        base.port = port
    if enable_dns_rebinding_protection is not None:
        base.enable_dns_rebinding_protection = enable_dns_rebinding_protection
    if allow_insecure_unauthenticated is not None:
        base.allow_insecure_unauthenticated = allow_insecure_unauthenticated
    if allow_stateful_host_auth is not None:
        base.allow_stateful_host_auth = allow_stateful_host_auth
    if json_response is not None:
        base.json_response = json_response
    if stateless_http is not None:
        base.stateless_http = stateless_http
    elif base.auth_mode == "host" and not explicit_stateless:
        base.stateless_http = True
    return base


def _validate_injected_server_compatibility(
    mcp_server: MCPServer,
    base_mcp: ArodonataMCPSettings,
    *,
    client: ArodonataClient | None,
    settings: ArodonataSettings | None,
    trust_policy: TrustPolicy | None,
    mcp_settings: ArodonataMCPSettings | None,
    auth_mode: MCPAuthMode | None,
    token_verifier: TokenVerifier | None,
    allow_write_api: bool | None,
    cpcrud: bool | None,
    quota_manager: MCPToolQuotaManager | None,
) -> None:
    """Reject runtime overrides passed to `create_asgi_app(mcp_server=...)` that conflict with baked server state."""
    baked_client = getattr(mcp_server, "_arodonata_client", None)
    if client is not None and baked_client is not None and client is not baked_client:
        raise ConfigurationError(
            "create_asgi_app received a 'client' instance that differs from the client bound to 'mcp_server'."
        )
    if settings is not None:
        baked_settings = getattr(baked_client, "settings", None)
        if baked_settings is None or settings != baked_settings:
            raise ConfigurationError(
                "create_asgi_app cannot apply conflicting 'settings' to a pre-constructed 'mcp_server'; "
                "pass 'settings' to create_mcp_server() or omit 'mcp_server'."
            )
    if trust_policy is not None and baked_client is not None:
        raise ConfigurationError(
            "create_asgi_app cannot apply 'trust_policy' to a pre-constructed 'mcp_server'; "
            "pass 'trust_policy' to create_mcp_server() or omit 'mcp_server'."
        )

    baked_verifier = getattr(mcp_server, "_arodonata_token_verifier", None)
    if token_verifier is not None and token_verifier is not baked_verifier:
        raise ConfigurationError(
            "create_asgi_app received a 'token_verifier' that differs from the verifier bound to 'mcp_server'."
        )

    baked_quota = getattr(mcp_server, "_arodonata_quota_manager", None)
    if quota_manager is not None and quota_manager is not baked_quota:
        raise ConfigurationError(
            "create_asgi_app received a 'quota_manager' that differs from the quota manager bound to 'mcp_server'."
        )

    conflicts: list[str] = []
    if auth_mode is not None and auth_mode != base_mcp.auth_mode:
        conflicts.append(f"auth_mode ({auth_mode!r} != {base_mcp.auth_mode!r})")
    if allow_write_api is not None and allow_write_api != base_mcp.allow_write_api:
        conflicts.append(f"allow_write_api ({allow_write_api!r} != {base_mcp.allow_write_api!r})")
    if cpcrud is not None and cpcrud != base_mcp.cpcrud:
        conflicts.append(f"cpcrud ({cpcrud!r} != {base_mcp.cpcrud!r})")
    if mcp_settings is not None:
        for field_name in _BAKED_SERVER_SETTINGS_FIELDS:
            override_val = getattr(mcp_settings, field_name)
            baked_val = getattr(base_mcp, field_name)
            if override_val != baked_val:
                conflicts.append(f"mcp_settings.{field_name} ({override_val!r} != {baked_val!r})")

    if conflicts:
        raise ConfigurationError(
            "create_asgi_app received runtime overrides conflicting with pre-constructed 'mcp_server' "
            f"settings: {', '.join(conflicts)}. Pass consistent configuration to create_mcp_server() instead."
        )


class MCPHostPrincipalGuardMiddleware:
    """Fail-closed ASGI middleware for `auth_mode='host'` rejecting requests missing an enclosing `UserContext` principal."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") == "http":
            ctx = get_user_context()
            has_client = bool(ctx is not None and ctx.client_id and ctx.client_id.strip())
            has_user = bool(ctx is not None and ctx.user_id and ctx.user_id.strip())
            if not (has_client or has_user):
                body = json.dumps({"detail": "Unauthorized: host middleware must bind UserContext"}).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


class ArodonataASGIApp:
    """ASGI wrapper combining `MCPOriginHostGuardMiddleware`, optional `MCPBearerAuthMiddleware`,
    and the underlying `Starlette` Streamable-HTTP MCP application (preserving its `router.lifespan_context`).
    """

    def __init__(
        self,
        *,
        starlette_app: Any,
        guarded_app: ASGIApp,
        mcp_server: MCPServer,
        client: ArodonataClient,
        mcp_settings: ArodonataMCPSettings,
        token_verifier: TokenVerifier | None,
    ) -> None:
        self.starlette_app = starlette_app
        self.app = guarded_app
        self.mcp_server = mcp_server
        self.client = client
        self.mcp_settings = mcp_settings
        self.token_verifier = token_verifier
        self.router = starlette_app.router

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)


def create_mcp_server(
    client: ArodonataClient | None = None,
    *,
    settings: ArodonataSettings | None = None,
    trust_policy: TrustPolicy | None = None,
    mcp_settings: ArodonataMCPSettings | None = None,
    auth_mode: MCPAuthMode | None = None,
    token_verifier: TokenVerifier | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allow_write_api: bool | None = None,
    cpcrud: bool | None = None,
    host: str | None = None,
    port: int | None = None,
    enable_dns_rebinding_protection: bool | None = None,
    allow_insecure_unauthenticated: bool | None = None,
    allow_stateful_host_auth: bool | None = None,
    stateless_http: bool | None = None,
    quota_manager: MCPToolQuotaManager | None = None,
    environ: dict[str, str] | None = None,
) -> MCPServer:
    """Create and configure an `MCPServer` instance wired to `ArodonataClient`.

    Enforces `ArodonataMCPSettings.validate_security_policy()` fail-closed prior to tool registration.
    When `auth_mode="host"` is specified for embedding inside an authenticating ASGI host,
    Arodonata disables its internal token verifier (`token_verifier=None`), defaults `stateless_http=True`,
    and relies on the enclosing ASGI host middleware for request authentication.
    """
    eff_mcp = _resolve_mcp_settings(
        mcp_settings,
        auth_mode=auth_mode,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        allow_write_api=allow_write_api,
        cpcrud=cpcrud,
        host=host,
        port=port,
        enable_dns_rebinding_protection=enable_dns_rebinding_protection,
        allow_insecure_unauthenticated=allow_insecure_unauthenticated,
        allow_stateful_host_auth=allow_stateful_host_auth,
        stateless_http=stateless_http,
    )

    eff_verifier: TokenVerifier | None = None
    eff_auth_settings: AuthSettings | None = None

    if eff_mcp.auth_mode in ("host", "none"):
        eff_verifier = None
        eff_auth_settings = None
    elif eff_mcp.auth_mode == "static":
        eff_verifier = (
            token_verifier
            if token_verifier is not None
            else StaticTokenVerifier.from_settings(eff_mcp, environ=environ)
        )
        eff_auth_settings = AuthSettings(
            issuer_url=_build_issuer_url(eff_mcp.host, eff_mcp.port),
            resource_server_url=None,
            required_scopes=["mcp"],
        )
    elif eff_mcp.auth_mode == "jwt":
        eff_verifier = token_verifier
        if eff_verifier is not None:
            eff_auth_settings = AuthSettings(
                issuer_url=_build_issuer_url(eff_mcp.host, eff_mcp.port),
                resource_server_url=None,
                required_scopes=["mcp"],
            )

    eff_mcp.validate_security_policy(
        standalone=False,
        has_token_verifier=(eff_verifier is not None),
        environ=environ,
    )

    owns_client = client is None
    eff_client = client if client is not None else ArodonataClient(settings=settings, trust_policy=trust_policy)
    eff_quota_manager = quota_manager if quota_manager is not None else MCPToolQuotaManager.from_settings(eff_mcp)

    @asynccontextmanager
    async def _server_lifespan(_srv: MCPServer[Any]) -> AsyncIterator[dict[str, Any]]:
        if not eff_client.db.is_initialized:
            await eff_client.initialize(run_startup_cleanup=False)
        try:
            yield {"client": eff_client}
        finally:
            if owns_client:
                await eff_client.close()

    server = MCPServer(
        name=eff_mcp.server_name,
        title="Arodonata Check Point MCP Server",
        description="Async-first Check Point Security Management & MDSM Model Context Protocol Server",
        version=__version__,
        lifespan=_server_lifespan,
        auth=eff_auth_settings,
        token_verifier=eff_verifier,
    )

    register_mcp_tools(server, lambda: eff_client, eff_mcp, quota_manager=eff_quota_manager)
    register_mcp_prompts(server)

    # Attach metadata for inspection and create_asgi_app parity validation
    server._arodonata_client = eff_client  # type: ignore[attr-defined]
    server._arodonata_mcp_settings = eff_mcp  # type: ignore[attr-defined]
    server._arodonata_token_verifier = eff_verifier  # type: ignore[attr-defined]
    server._arodonata_owns_client = owns_client  # type: ignore[attr-defined]
    server._arodonata_quota_manager = eff_quota_manager  # type: ignore[attr-defined]
    return server


def create_asgi_app(
    client: ArodonataClient | None = None,
    *,
    mcp_server: MCPServer | None = None,
    settings: ArodonataSettings | None = None,
    trust_policy: TrustPolicy | None = None,
    mcp_settings: ArodonataMCPSettings | None = None,
    auth_mode: MCPAuthMode | None = None,
    token_verifier: TokenVerifier | None = None,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allow_write_api: bool | None = None,
    cpcrud: bool | None = None,
    path: str | None = None,
    host: str | None = None,
    port: int | None = None,
    enable_dns_rebinding_protection: bool | None = None,
    allow_insecure_unauthenticated: bool | None = None,
    allow_stateful_host_auth: bool | None = None,
    json_response: bool | None = None,
    stateless_http: bool | None = None,
    quota_manager: MCPToolQuotaManager | None = None,
    environ: dict[str, str] | None = None,
) -> ArodonataASGIApp:
    """Create a Streamable-HTTP ASGI application ready for `uvicorn` or Starlette/FastAPI mounting.

    Enforces:
    - Unified `validate_security_policy()` parity whether `mcp_server` is constructed internally
      or injected externally (rejecting conflicting baked settings on an injected `mcp_server`
      with `ConfigurationError`).
    - DNS rebinding protection (`Host` not in `allowed_hosts` -> HTTP `421`).
    - Browser `Origin` header validation (`Origin` not in `allowed_origins` -> HTTP `403`).
    - Static/JWT bearer token verification (`auth_mode="static"` / `"jwt"`) binding `client_id`
      in `UserContext`, or pass-through in `auth_mode="host"`. In `auth_mode="host"`, the enclosing
      ASGI middleware must bind `UserContext` on every request, and `create_asgi_app()` defaults
      `stateless_http=True` (rejecting explicit `stateless_http=False` unless
      `allow_stateful_host_auth=True`).
    """
    if mcp_server is not None:
        baked_mcp: ArodonataMCPSettings | None = getattr(mcp_server, "_arodonata_mcp_settings", None)
        if baked_mcp is not None:
            _validate_injected_server_compatibility(
                mcp_server,
                baked_mcp,
                client=client,
                settings=settings,
                trust_policy=trust_policy,
                mcp_settings=mcp_settings,
                auth_mode=auth_mode,
                token_verifier=token_verifier,
                allow_write_api=allow_write_api,
                cpcrud=cpcrud,
                quota_manager=quota_manager,
            )
            eff_mcp = _resolve_mcp_settings(
                mcp_settings if mcp_settings is not None else baked_mcp,
                allowed_hosts=allowed_hosts,
                allowed_origins=allowed_origins,
                path=path,
                host=host,
                port=port,
                enable_dns_rebinding_protection=enable_dns_rebinding_protection,
                allow_insecure_unauthenticated=allow_insecure_unauthenticated,
                allow_stateful_host_auth=allow_stateful_host_auth,
                json_response=json_response,
                stateless_http=stateless_http,
            )
            eff_client: ArodonataClient = mcp_server._arodonata_client  # type: ignore[attr-defined]
            eff_verifier: TokenVerifier | None = (
                None
                if eff_mcp.auth_mode in ("host", "none")
                else getattr(mcp_server, "_arodonata_token_verifier", None)
            )
        else:
            eff_mcp = _resolve_mcp_settings(
                mcp_settings,
                auth_mode=auth_mode,
                allowed_hosts=allowed_hosts,
                allowed_origins=allowed_origins,
                allow_write_api=allow_write_api,
                cpcrud=cpcrud,
                path=path,
                host=host,
                port=port,
                enable_dns_rebinding_protection=enable_dns_rebinding_protection,
                allow_insecure_unauthenticated=allow_insecure_unauthenticated,
                allow_stateful_host_auth=allow_stateful_host_auth,
                json_response=json_response,
                stateless_http=stateless_http,
            )
            eff_client = client if client is not None else ArodonataClient(settings=settings, trust_policy=trust_policy)
            if eff_mcp.auth_mode in ("host", "none"):
                eff_verifier = None
            elif eff_mcp.auth_mode == "static":
                eff_verifier = (
                    token_verifier
                    if token_verifier is not None
                    else StaticTokenVerifier.from_settings(eff_mcp, environ=environ)
                )
            else:
                eff_verifier = token_verifier

        if eff_mcp.auth_mode == "static" and eff_verifier is None:
            raise ConfigurationError("auth_mode='static' requires a token verifier when building an ASGI app.")

        eff_mcp.validate_security_policy(
            standalone=False,
            has_token_verifier=(eff_verifier is not None),
            environ=environ,
        )
        srv = mcp_server
    else:
        eff_mcp = _resolve_mcp_settings(
            mcp_settings,
            auth_mode=auth_mode,
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            allow_write_api=allow_write_api,
            cpcrud=cpcrud,
            path=path,
            host=host,
            port=port,
            enable_dns_rebinding_protection=enable_dns_rebinding_protection,
            allow_insecure_unauthenticated=allow_insecure_unauthenticated,
            allow_stateful_host_auth=allow_stateful_host_auth,
            json_response=json_response,
            stateless_http=stateless_http,
        )
        srv = create_mcp_server(
            client,
            settings=settings,
            trust_policy=trust_policy,
            mcp_settings=eff_mcp,
            token_verifier=token_verifier,
            stateless_http=eff_mcp.stateless_http,
            allow_stateful_host_auth=eff_mcp.allow_stateful_host_auth,
            quota_manager=quota_manager,
            environ=environ,
        )
        eff_client = srv._arodonata_client  # type: ignore[attr-defined]
        eff_verifier = srv._arodonata_token_verifier  # type: ignore[attr-defined]

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=eff_mcp.enable_dns_rebinding_protection,
        allowed_hosts=list(eff_mcp.allowed_hosts),
        allowed_origins=list(eff_mcp.allowed_origins),
    )

    starlette_app = srv.streamable_http_app(
        streamable_http_path=eff_mcp.path,
        json_response=eff_mcp.json_response,
        stateless_http=eff_mcp.stateless_http,
        transport_security=transport_security,
        host=eff_mcp.host,
    )

    inner_app: ASGIApp = starlette_app
    if eff_mcp.auth_mode in ("static", "jwt") and eff_verifier is not None:
        inner_app = MCPBearerAuthMiddleware(inner_app, verifier=eff_verifier)
    elif eff_mcp.auth_mode == "host":
        inner_app = MCPHostPrincipalGuardMiddleware(inner_app)

    guarded_app: ASGIApp = MCPOriginHostGuardMiddleware(
        inner_app,
        allowed_hosts=eff_mcp.allowed_hosts,
        allowed_origins=eff_mcp.allowed_origins,
        enabled=eff_mcp.enable_dns_rebinding_protection,
    )

    return ArodonataASGIApp(
        starlette_app=starlette_app,
        guarded_app=guarded_app,
        mcp_server=srv,
        client=eff_client,
        mcp_settings=eff_mcp,
        token_verifier=eff_verifier,
    )


__all__ = [
    "ArodonataASGIApp",
    "create_asgi_app",
    "create_mcp_server",
]
