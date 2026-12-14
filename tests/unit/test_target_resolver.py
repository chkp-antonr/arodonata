"""Unit tests for target resolver DNS candidate ordering."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import pytest

from arodonata.adapters.checkpoint import target_resolver
from arodonata.core.config import ServerEndpointConfig
from arodonata.core.models.domains import DomainInfo


@pytest.mark.spec("SCN-TRANS-014-2")
async def test_dual_stack_dns_pinning_preserves_getaddrinfo_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """SCN-TRANS-014-2: DNS pinning preserves getaddrinfo() candidate order rather than lexicographical sort."""
    loop = asyncio.get_running_loop()

    async def _fake_getaddrinfo(
        host: str,
        port: Any,
        *,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list[Any]:
        _ = (host, port, family, type, proto, flags)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 0, 0, 0)),
        ]

    monkeypatch.setattr(loop, "getaddrinfo", _fake_getaddrinfo)

    resolved = await target_resolver._resolve_hostname_ips("mgmt.dual.local")
    assert resolved == ["203.0.113.5", "2001:db8::5"]

    target_ip, mds_ip, port = await target_resolver.resolve_default_target_ips(
        "mgmt.dual.local",
        "mgmt.dual.local",
        443,
    )
    assert (target_ip, mds_ip, port) == ("203.0.113.5", "203.0.113.5", 443)

    endpoint = ServerEndpointConfig(name="mds1", host="mgmt.dual.local", port=443)

    async def _collect(_mgmt: str, _ep: str) -> tuple[set[str], list[DomainInfo]]:
        return ({"203.0.113.5", "2001:db8::5"}, [])

    async def _refresh(_mgmt: str, _dom: str) -> DomainInfo | None:
        return None

    exp_target, exp_mds, exp_port = await target_resolver.validate_explicit_server_ip(
        mgmt_name="mds1",
        domain=None,
        explicit_server_ip="mgmt.dual.local",
        endpoint=endpoint,
        collect_hosts_fn=_collect,
        refresh_domain_fn=_refresh,
    )
    assert (exp_target, exp_mds, exp_port) == ("203.0.113.5", "203.0.113.5", 443)


@pytest.mark.spec("SCN-SESS-027-1")
@pytest.mark.asyncio
async def test_validate_explicit_server_ip_rejects_blank_and_handles_ipv6_literal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-027-1: Blank explicit_server_ip fails fast and IPv6 endpoint.host is treated as IP literal."""
    from arodonata.core.errors import ValidationError

    endpoint = ServerEndpointConfig(name="mds1", host="2001:db8::1", port=443)

    async def _collect(_mgmt: str, _ep: str) -> tuple[set[str], list[DomainInfo]]:
        return ({"2001:db8::1"}, [])

    async def _refresh(_mgmt: str, _dom: str) -> DomainInfo | None:
        return None

    for bad_ip in ("", "   "):
        with pytest.raises(ValidationError, match="explicit_server_ip"):
            await target_resolver.validate_explicit_server_ip(
                mgmt_name="mds1",
                domain=None,
                explicit_server_ip=bad_ip,
                endpoint=endpoint,
                collect_hosts_fn=_collect,
                refresh_domain_fn=_refresh,
            )

    # IPv6 literal endpoint.host must not invoke DNS resolution
    async def _no_dns(*_args: Any, **_kwargs: Any) -> list[str]:  # pragma: no cover
        raise AssertionError("DNS resolution must not be called for IPv6 literal endpoint.host")

    monkeypatch.setattr(target_resolver, "_resolve_hostname_ips", _no_dns)
    resolved = await target_resolver.validate_explicit_server_ip(
        mgmt_name="mds1",
        domain=None,
        explicit_server_ip="2001:db8::1",
        endpoint=endpoint,
        collect_hosts_fn=_collect,
        refresh_domain_fn=_refresh,
    )
    assert resolved == ("2001:db8::1", "2001:db8::1", 443)
