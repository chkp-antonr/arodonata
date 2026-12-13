"""Public SSRF / peer-IP validation and hostname-to-IP pinning policy (`PeerAddressPolicy`)."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Any

from arodonata.core.errors import ConfigurationError, PeerAddressBlockedError
from arodonata.core.primitives import canonicalize_host

PeerIpValidator = Callable[[str, str, int], bool | None]
"""Callback `(peer_ip, host, port) -> bool | None`: `True` or `None` allows (for raise-on-deny validators); `False` or any raised `Exception` rejects fail-closed with `PeerAddressBlockedError`."""


def normalize_peer_ip(raw_ip: str) -> str:
    """Normalize an IPv4/IPv6 literal, stripping `%scope` suffixes and unwrapping IPv4-mapped IPv6."""
    if not isinstance(raw_ip, str):
        raise ValueError(f"Expected IP literal string, got {type(raw_ip).__name__}.")
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0].strip()
    if not cleaned:
        raise ValueError("IP address literal cannot be blank.")
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def is_normalized_ip_literal(raw_host: str) -> bool:
    """Return `True` if `raw_host` parses as a valid IPv4/IPv6 literal (including scoped/mapped forms)."""
    try:
        normalize_peer_ip(raw_host)
        return True
    except ValueError:
        return False


def _normalize_host_key(raw_host: str) -> str:
    """Normalize a hostname (stripping trailing FQDN dots) or IP literal into canonical key form."""
    if is_normalized_ip_literal(raw_host):
        return normalize_peer_ip(raw_host)
    return canonicalize_host(raw_host).rstrip(".")


class PeerAddressPolicy:
    """Immutable, hashable peer-IP SSRF guard and hostname-to-IP pinning policy.

    Enforces:
    - Construction-time validation and normalization of `pinned_ips` (stripping `%scope`
      suffixes and unwrapping IPv4-mapped IPv6 addresses to IPv4).
    - Zero-DNS resolution for pinned hostnames (`resolve_pinned_ips`).
    - Optional fail-closed rejection of unpinned hostnames (`require_pinned_hostnames=True`)
      and unpinned IP literals (`require_pinned_ips=True`).
    - Fail-closed `peer_ip_validator(peer_ip, host, port)` enforcement wrapping rejections
      into `PeerAddressBlockedError(ServerIdentityError)` while propagating `BaseException`
      (such as `asyncio.CancelledError`) unmodified.
    """

    __slots__ = (
        "_all_pinned_ips",
        "_peer_ip_validator",
        "_pinned_entries",
        "_pinned_map",
        "_pinned_view",
        "_require_pinned_hostnames",
        "_require_pinned_ips",
    )

    _all_pinned_ips: frozenset[str]
    _peer_ip_validator: PeerIpValidator | None
    _pinned_entries: tuple[tuple[str, tuple[str, ...]], ...]
    _pinned_map: dict[str, tuple[str, ...]]
    _pinned_view: Mapping[str, tuple[str, ...]]
    _require_pinned_hostnames: bool
    _require_pinned_ips: bool

    def __init__(
        self,
        *,
        peer_ip_validator: PeerIpValidator | None = None,
        pinned_ips: Mapping[str, Sequence[str]] | None = None,
        require_pinned_hostnames: bool = False,
        require_pinned_ips: bool = False,
    ) -> None:
        if peer_ip_validator is not None and not callable(peer_ip_validator):
            raise ConfigurationError("PeerAddressPolicy 'peer_ip_validator' must be callable or None.")
        if pinned_ips is not None and not isinstance(pinned_ips, Mapping):
            raise ConfigurationError("PeerAddressPolicy 'pinned_ips' must be a mapping of host -> sequence of IPs.")

        normalized_map: dict[str, tuple[str, ...]] = {}
        all_ips: set[str] = set()
        if pinned_ips:
            for raw_host, raw_ips in pinned_ips.items():
                if not isinstance(raw_host, str) or not raw_host.strip():
                    raise ConfigurationError(f"Invalid blank host key in PeerAddressPolicy.pinned_ips: {raw_host!r}.")
                canon_host = _normalize_host_key(raw_host)
                if not canon_host:
                    raise ConfigurationError(f"Invalid blank host key in PeerAddressPolicy.pinned_ips: {raw_host!r}.")
                if isinstance(raw_ips, (str, bytes)) or not isinstance(raw_ips, Sequence):
                    raise ConfigurationError(
                        f"PeerAddressPolicy.pinned_ips[{raw_host!r}] must be a non-empty sequence of IP strings, "
                        f"got {type(raw_ips).__name__}."
                    )
                deduped: list[str] = []
                for raw_ip in raw_ips:
                    try:
                        canon_ip = normalize_peer_ip(raw_ip)
                    except ValueError as exc:
                        raise ConfigurationError(
                            f"Invalid IP literal {raw_ip!r} in PeerAddressPolicy.pinned_ips[{raw_host!r}]: {exc}"
                        ) from exc
                    if canon_ip not in deduped:
                        deduped.append(canon_ip)
                        all_ips.add(canon_ip)
                if not deduped:
                    raise ConfigurationError(
                        f"PeerAddressPolicy.pinned_ips[{raw_host!r}] must contain at least one valid IP address."
                    )
                if canon_host in normalized_map:
                    merged = list(normalized_map[canon_host])
                    for ip_item in deduped:
                        if ip_item not in merged:
                            merged.append(ip_item)
                    normalized_map[canon_host] = tuple(merged)
                else:
                    normalized_map[canon_host] = tuple(deduped)

        pinned_entries = tuple(sorted(normalized_map.items()))
        object.__setattr__(self, "_peer_ip_validator", peer_ip_validator)
        object.__setattr__(self, "_pinned_entries", pinned_entries)
        object.__setattr__(self, "_pinned_map", normalized_map)
        object.__setattr__(self, "_pinned_view", MappingProxyType(normalized_map))
        object.__setattr__(self, "_all_pinned_ips", frozenset(all_ips))
        object.__setattr__(self, "_require_pinned_hostnames", bool(require_pinned_hostnames))
        object.__setattr__(self, "_require_pinned_ips", bool(require_pinned_ips))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"PeerAddressPolicy is immutable; cannot set attribute {name!r}.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"PeerAddressPolicy is immutable; cannot delete attribute {name!r}.")

    @property
    def peer_ip_validator(self) -> PeerIpValidator | None:
        """Optional peer-IP validation callback `(peer_ip, host, port) -> bool | None`."""
        return self._peer_ip_validator

    @property
    def pinned_ips(self) -> Mapping[str, tuple[str, ...]]:
        """Read-only mapping of canonical host keys to ordered canonical IP literal tuples."""
        return self._pinned_view

    @property
    def require_pinned_hostnames(self) -> bool:
        """When `True`, non-IP hostnames absent from `pinned_ips` fail closed before DNS resolution."""
        return self._require_pinned_hostnames

    @property
    def require_pinned_ips(self) -> bool:
        """When `True`, every resolved or literal peer IP must appear in the union of `pinned_ips` values."""
        return self._require_pinned_ips

    @property
    def has_ip_checks(self) -> bool:
        """Return `True` if this policy enforces per-IP rules beyond hostname pinning."""
        return self._peer_ip_validator is not None or self._require_pinned_ips

    def resolve_pinned_ips(self, host: str) -> tuple[str, ...] | None:
        """Return ordered canonical pinned IPs for `host`, or `None` if `host` has no explicit pin."""
        if not host or not host.strip():
            return None
        canon_host = _normalize_host_key(host)
        return self._pinned_map.get(canon_host)

    def check_hostname_pin_requirement(
        self,
        host: str,
        *,
        port: int = 443,
        known_sids: Sequence[str] | None = None,
    ) -> tuple[str, ...] | None:
        """Return pinned IPs for `host`, or fail closed if `host` is an unpinned hostname under strict pinning."""
        if not host or not host.strip():
            raise PeerAddressBlockedError(
                "Target host cannot be blank. No request was sent.",
                host=host,
                port=port,
                known_sids=known_sids,
            )
        if is_normalized_ip_literal(host):
            return self.resolve_pinned_ips(host)
        canon_host = _normalize_host_key(host)
        pinned = self._pinned_map.get(canon_host)
        if pinned is not None:
            return pinned
        if self._require_pinned_hostnames:
            raise PeerAddressBlockedError(
                f"Refusing unpinned hostname {canon_host!r} under PeerAddressPolicy(require_pinned_hostnames=True). "
                "No request was sent.",
                host=canon_host,
                port=port,
                known_sids=known_sids,
            )
        return None

    def validate_peer_ip(
        self,
        peer_ip: str,
        *,
        host: str,
        port: int = 443,
        known_sids: Sequence[str] | None = None,
    ) -> str:
        """Validate `peer_ip` for logical `(host, port)` and return canonicalized IP or raise `PeerAddressBlockedError`."""
        try:
            canon_ip = normalize_peer_ip(peer_ip)
        except ValueError as exc:
            raise PeerAddressBlockedError(
                f"Invalid peer IP address {peer_ip!r} for {host}:{port}: {exc}. No request was sent.",
                host=host,
                peer_ip=str(peer_ip),
                port=port,
                known_sids=known_sids,
            ) from exc

        host_is_ip = is_normalized_ip_literal(host)
        canon_host = _normalize_host_key(host)

        if not host_is_ip:
            pinned = self._pinned_map.get(canon_host)
            if pinned is not None:
                if canon_ip not in pinned:
                    raise PeerAddressBlockedError(
                        f"Peer IP {canon_ip!r} is not in pinned IPs for hostname {canon_host!r}. No request was sent.",
                        host=canon_host,
                        peer_ip=canon_ip,
                        port=port,
                        known_sids=known_sids,
                    )
            elif self._require_pinned_hostnames:
                raise PeerAddressBlockedError(
                    f"Refusing unpinned hostname {canon_host!r} under "
                    "PeerAddressPolicy(require_pinned_hostnames=True). No request was sent.",
                    host=canon_host,
                    peer_ip=canon_ip,
                    port=port,
                    known_sids=known_sids,
                )

        if self._require_pinned_ips and canon_ip not in self._all_pinned_ips:
            raise PeerAddressBlockedError(
                f"Peer IP {canon_ip!r} for {canon_host}:{port} is not in the pinned IP allowlist "
                "(require_pinned_ips=True). No request was sent.",
                host=canon_host,
                peer_ip=canon_ip,
                port=port,
                known_sids=known_sids,
            )

        if self._peer_ip_validator is not None:
            try:
                allowed = self._peer_ip_validator(canon_ip, canon_host, int(port))
            except PeerAddressBlockedError:
                raise
            except Exception as exc:
                raise PeerAddressBlockedError(
                    f"Peer IP {canon_ip!r} for {canon_host}:{port} rejected by peer_ip_validator "
                    f"({type(exc).__name__}). No request was sent.",
                    host=canon_host,
                    peer_ip=canon_ip,
                    port=port,
                    known_sids=known_sids,
                ) from exc
            # Intentional contract for downstream raise-on-deny validators (e.g. MMP_v2):
            # returning None means allowed; only explicit False or a raised Exception rejects.
            if allowed is not None and allowed is not True:
                raise PeerAddressBlockedError(
                    f"Peer IP {canon_ip!r} for {canon_host}:{port} rejected by peer_ip_validator. No request was sent.",
                    host=canon_host,
                    peer_ip=canon_ip,
                    port=port,
                    known_sids=known_sids,
                )

        return canon_ip

    def _key(self) -> tuple[Any, ...]:
        return (
            self._peer_ip_validator,
            self._pinned_entries,
            self._require_pinned_hostnames,
            self._require_pinned_ips,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PeerAddressPolicy):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __repr__(self) -> str:
        return (
            f"PeerAddressPolicy(pinned_hosts={len(self._pinned_entries)}, "
            f"has_validator={self._peer_ip_validator is not None}, "
            f"require_pinned_hostnames={self._require_pinned_hostnames}, "
            f"require_pinned_ips={self._require_pinned_ips})"
        )


def resolve_peer_address_policy(
    *policies: PeerAddressPolicy | None,
) -> PeerAddressPolicy | None:
    """Resolve a single effective `PeerAddressPolicy` from multiple sources, raising `ConfigurationError` on conflict."""
    resolved: PeerAddressPolicy | None = None
    for candidate in policies:
        if candidate is None:
            continue
        if not isinstance(candidate, PeerAddressPolicy):
            raise ConfigurationError(f"Expected PeerAddressPolicy or None, got {type(candidate).__name__}.")
        if resolved is None:
            resolved = candidate
        elif resolved != candidate:
            raise ConfigurationError(
                "Conflicting PeerAddressPolicy instances supplied across TrustPolicy, ApiTransport, or Client."
            )
    return resolved


__all__ = [
    "PeerAddressPolicy",
    "PeerIpValidator",
    "is_normalized_ip_literal",
    "normalize_peer_ip",
    "resolve_peer_address_policy",
]
