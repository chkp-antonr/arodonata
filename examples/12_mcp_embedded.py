"""Example 12 — Embedding Arodonata's MCP server inside a FastAPI application (`create_asgi_app`).

Run:
    ACME_HOST_API_KEY="replace-with-strong-secret" uv run examples/12_mcp_embedded.py

Then connect an MCP client to `http://127.0.0.1:8000/mcp`.
Demonstrates:
1. Requiring explicit host credentials (`ACME_HOST_API_KEY`) without hardcoded fallback secrets.
2. Deriving caller principals from the validated credential with constant-time comparison (`hmac.compare_digest`).
3. Wrapping `create_mcp_server(..., auth_mode="host")` in `create_asgi_app` with `cpcrud=False` by default.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from dotenv import load_dotenv

load_dotenv(".env.lib", override=False)
load_dotenv(".env.secrets", override=False)

import uvicorn  # noqa: E402
from fastapi import FastAPI, Request, Response  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from arodonata import ArodonataClient, ArodonataSettings, user_context  # noqa: E402
from arodonata.mcp import ArodonataMCPSettings, create_asgi_app, create_mcp_server  # noqa: E402


def load_host_api_key() -> str:
    """Return the required host bearer token from `ACME_HOST_API_KEY`, failing closed when unset."""
    api_key = os.environ.get("ACME_HOST_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "ACME_HOST_API_KEY environment variable is required to start the embedded MCP server; "
            "refusing to start with a default token."
        )
    return api_key


def derive_principal_from_key(api_key: str) -> str:
    """Derive a stable, non-spoofable caller principal identifier from a validated bearer credential."""
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
    return f"acme-key-{digest}"


def build_app(
    *,
    host_api_key: str | None = None,
    client: ArodonataClient | None = None,
    cpcrud: bool | None = None,
) -> FastAPI:
    """Construct the hardened FastAPI application wrapping Arodonata's host-mode MCP ASGI app."""
    expected_key = load_host_api_key() if host_api_key is None else host_api_key.strip()
    if not expected_key:
        raise RuntimeError("host_api_key must not be empty.")

    eff_client = client if client is not None else ArodonataClient(settings=ArodonataSettings())
    eff_cpcrud = (
        os.environ.get("ACME_ENABLE_CPCRUD", "").strip().lower() in ("1", "true", "yes")
        if cpcrud is None
        else bool(cpcrud)
    )
    mcp_settings = ArodonataMCPSettings(
        server_name="acme-firewall-assistant",
        auth_mode="host",
        port=8000,
        path="/mcp",
        cpcrud=eff_cpcrud,
    )
    mcp_server = create_mcp_server(eff_client, mcp_settings=mcp_settings)

    @mcp_server.tool(
        name="acme_change_ticket",
        description="Look up the ACME change ticket that introduced a firewall rule (demo stub).",
    )
    async def acme_change_ticket(rule_uid: str) -> dict[str, str]:
        """Return a demo change ticket reference for `rule_uid`."""
        return {"rule_uid": rule_uid, "ticket": "CHG-2026-0001"}

    mcp_app = create_asgi_app(eff_client, mcp_server=mcp_server, mcp_settings=mcp_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """Initialize ArodonataClient and the Streamable-HTTP MCP router lifespan."""
        async with eff_client, mcp_app.router.lifespan_context(mcp_app.starlette_app):
            yield

    app = FastAPI(title="ACME Firewall Assistant (Arodonata v2 MCP)", lifespan=lifespan)

    @app.middleware("http")
    async def host_authentication_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Enclosing ASGI host authentication middleware required when `auth_mode='host'` (`I18`)."""
        if request.url.path == "/healthz":
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        provided_token = auth_header[len("Bearer ") :].strip()
        if not provided_token or not hmac.compare_digest(
            provided_token.encode("utf-8"),
            expected_key.encode("utf-8"),
        ):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)

        # Principal is bound strictly from the verified credential; untrusted headers such as X-Client-ID are ignored.
        principal = derive_principal_from_key(expected_key)
        with user_context(user_id=principal, client_id=principal):
            return await call_next(request)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        """Health check endpoint."""
        return {"status": "ok"}

    app.mount("/", mcp_app)
    return app


if __name__ == "__main__":
    uvicorn.run(build_app(), host="127.0.0.1", port=8000)
