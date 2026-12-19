"""Typed representation and single classifier for Check Point domain/server targets.

All other session, routing, and domain-discovery modules operate on `DomainTarget` rather
than comparing domain strings against reserved literals (`"Global"`, `"System Data"`,
`"SMC User"`) or `"smc:"` UID prefixes directly.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from arodonata.core.context import SMC_USER_DOMAIN, SYSTEM_DOMAIN_KEY
from arodonata.core.models.domains import DomainInfo

_GLOBAL_DOMAIN_NAME = "Global"
_GLOBAL_DOMAIN_TYPE = "global"
_GLOBAL_UID_PREFIX = "global:"
_SMS_UID_PREFIX = "smc:"


class ServerKind(StrEnum):
    """Management server architecture inferred from cached domains or replay profiles."""

    MDS = "mds"
    SMS = "sms"


@dataclass(frozen=True, slots=True)
class SystemData:
    """MDS System Data or connection-level system authentication context."""


@dataclass(frozen=True, slots=True)
class GlobalDomain:
    """MDS Global domain context."""


@dataclass(frozen=True, slots=True)
class Cma:
    """Named MDS Customer Management Add-on (CMA) domain."""

    name: str


@dataclass(frozen=True, slots=True)
class SmsLocal:
    """Standalone SmartCenter / SMS local policy database."""


DomainTarget = SystemData | GlobalDomain | Cma | SmsLocal


def classify_domain_info(info: DomainInfo) -> DomainTarget:
    """Classify a persisted or discovered `DomainInfo` row into its canonical `DomainTarget`."""
    if info.name == SYSTEM_DOMAIN_KEY:
        return SystemData()
    if (
        info.is_global
        or info.domain_type == _GLOBAL_DOMAIN_TYPE
        or info.name == _GLOBAL_DOMAIN_NAME
        or info.uid.startswith(_GLOBAL_UID_PREFIX)
    ):
        return GlobalDomain()
    if info.uid.startswith(_SMS_UID_PREFIX):
        return SmsLocal()
    return Cma(name=info.name)


def classify_domain_key(dom_key: str, cached: Sequence[DomainInfo] | None) -> DomainTarget:
    """Classify normalized domain key `dom_key` using `cached` domains as server-kind context.

    Rules, in order (D2):
    1. Empty/whitespace-only or system key -> `SystemData()`
    2. Matching cached row by name -> `classify_domain_info(row)`
    3. No cached domains at all and name is `SMC_USER_DOMAIN` -> `SmsLocal()` (cold-start preservation)
    4. Name `"Global"` -> `GlobalDomain()`
    5. Otherwise -> `Cma(name=clean)`
    """
    clean = dom_key.strip()
    if not clean or clean == SYSTEM_DOMAIN_KEY:
        return SystemData()
    if cached:
        for row in cached:
            if row.name == clean:
                return classify_domain_info(row)
    elif clean == SMC_USER_DOMAIN:
        return SmsLocal()
    if clean == _GLOBAL_DOMAIN_NAME:
        return GlobalDomain()
    return Cma(name=clean)


def server_kind(cached: Sequence[DomainInfo]) -> ServerKind | None:
    """Infer server kind from cached `DomainInfo` rows (`None` when cache is empty)."""
    if not cached:
        return None
    if any(row.uid.startswith(_SMS_UID_PREFIX) for row in cached):
        return ServerKind.SMS
    return ServerKind.MDS


__all__ = [
    "Cma",
    "DomainTarget",
    "GlobalDomain",
    "ServerKind",
    "SmsLocal",
    "SystemData",
    "classify_domain_info",
    "classify_domain_key",
    "server_kind",
]
