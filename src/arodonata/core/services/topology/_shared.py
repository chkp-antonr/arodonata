"""Shared loggers, constants, internal models, and synchronization primitives for topology modules."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import os
import threading
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol
from weakref import WeakKeyDictionary

import arlogi

from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.assets import POLICY_TARGET_ROLES, Asset, classify_asset_role
from arodonata.core.models.common import CacheMode
from arodonata.core.models.domains import RefreshOutcome
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import (
    AntiSpoofingMode,
    ConfidenceDelta,
    GatewayCliTarget,
    RouteCollectionOutcome,
    TopologyDiagnosticSeverity,
    TopologyDiscrepancy,
    TopologyDiscrepancyType,
    TopologyZone,
)
from arodonata.core.ports import (
    AssetCachePort,
    DomainCachePort,
    GatewayCliCallable,
    GatewayCliPort,
    ObjectCachePort,
    RulebaseCachePort,
    SyncStatePort,
    TopologyCachePort,
)
from arodonata.core.primitives import MAX_IPV4_INT, normalize_str_sequence
from arodonata.core.services.sync_coordinator import resolve_loop_state

# Shared logger instances preserved at canonical legacy logger names so monkeypatching methods on
# `topology_service.logger` (for example `monkeypatch.setattr(topology_service.logger, "warning", ...)`)
# intercepts log calls emitted across topology submodules. `route_logger` is exported as
# `route_collector.logger` for shim compatibility.
logger = arlogi.get_logger("arodonata.core.services.topology_service")
route_logger = arlogi.get_logger("arodonata.core.services.route_collector")

TOPOLOGY_OBJECT_LOOKUP_CONCURRENCY = 8
_TOPOLOGY_OBJECT_SYNC_TYPES: tuple[str, ...] = ("group", "network", "host", "address-range")

_TOPOLOGY_EXECUTOR_LOCK = threading.Lock()
_TOPOLOGY_EXECUTOR: ThreadPoolExecutor | None = None


def _reset_topology_executor_in_child() -> None:
    """Reset inherited parent executor references after fork so child processes recreate fresh workers."""
    global _TOPOLOGY_EXECUTOR, _TOPOLOGY_EXECUTOR_LOCK
    _TOPOLOGY_EXECUTOR = None
    _TOPOLOGY_EXECUTOR_LOCK = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_topology_executor_in_child)


def _get_topology_executor() -> ThreadPoolExecutor:
    """Lazily create the bounded 2-worker topology CPU executor on first offload."""
    global _TOPOLOGY_EXECUTOR
    if _TOPOLOGY_EXECUTOR is None:
        with _TOPOLOGY_EXECUTOR_LOCK:
            if _TOPOLOGY_EXECUTOR is None:
                _TOPOLOGY_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="arodonata-topo")
    return _TOPOLOGY_EXECUTOR


async def run_in_topology_executor[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a CPU-bound topology function on the dedicated lazy executor with ContextVars propagated."""
    loop = asyncio.get_running_loop()
    ctx = contextvars.copy_context()
    call = functools.partial(fn, *args, **kwargs)
    return await loop.run_in_executor(_get_topology_executor(), ctx.run, call)


def _make_discrepancy(
    gw_asset: Asset,
    *,
    discrepancy_type: TopologyDiscrepancyType,
    severity: TopologyDiagnosticSeverity,
    interface_name: str,
    cidr_or_range: str,
    static_sources: Sequence[str],
    route_sources: Sequence[str],
    message: str,
    routed_interface_name: str | None = None,
    annotation_disposition: Any = None,
    suppressed_by_annotation: bool = False,
    confidence_delta: float = 0.0,
    member_details: dict[str, Any] | None = None,
) -> TopologyDiscrepancy:
    """Build a `TopologyDiscrepancy` with shared gateway identity fields."""
    return TopologyDiscrepancy(
        mgmt_name=gw_asset.mgmt_name,
        domain_name=gw_asset.domain_name,
        gateway_id=gw_asset.id,
        gateway_asset_id=gw_asset.asset_id,
        gateway_uid=gw_asset.uid,
        gateway_name=gw_asset.name,
        gateway_type=gw_asset.type,
        discrepancy_type=discrepancy_type,
        severity=severity,
        interface_name=interface_name,
        routed_interface_name=routed_interface_name,
        cidr_or_range=cidr_or_range,
        static_sources=list(static_sources),
        route_sources=list(route_sources),
        annotation_disposition=annotation_disposition,
        suppressed_by_annotation=suppressed_by_annotation,
        confidence_delta=confidence_delta,
        member_details=member_details or {},
        message=message,
    )


RepositoryScriptArgsCallable = Callable[[GatewayCliTarget, int | None], Sequence[str] | str | None]

POLICY_GATEWAY_TYPES: frozenset[str] = frozenset(
    {
        "simple-gateway",
        "gateway",
        "CpmiGatewayPlain",
        "CpmiHostCkp",
        "simple-cluster",
        "cluster",
        "CpmiGatewayCluster",
        "virtual-system",
        "vs-netobj",
        "CpmiVsNetobj",
        "CpmiVsClusterNetobj",
    }
)

EXCLUDED_GATEWAY_TYPES: frozenset[str] = frozenset(
    {
        "cluster-member",
        "vsx-cluster-member",
        "CpmiClusterMember",
        "CpmiVsxClusterMember",
        "vsx-gateway",
        "vsx-cluster",
        "CpmiVsxNetobj",
        "CpmiVsxClusterNetobj",
        "checkpoint-host",
        "mds",
        "interoperable-device",
    }
)


def is_policy_enforcing_gateway(asset: Asset) -> bool:
    """Return `True` if `asset` is a policy-enforcing gateway, cluster, or VSX Virtual System."""
    return classify_asset_role(asset) in POLICY_TARGET_ROLES


def _normalize_gateway_filter_tokens(gateways: Sequence[str] | str | None) -> list[str]:
    """Normalize gateway filter tokens (UIDs, names, or composite IDs) into lowercase strings."""
    return normalize_str_sequence(gateways, lowercase=True)


def _matches_gateway_filter(asset: Asset, tokens: set[str]) -> bool:
    """Return `True` if `tokens` is empty or matches any canonical identifier of `asset`."""
    if not tokens:
        return True
    return bool(
        tokens.intersection(
            {
                asset.uid.lower(),
                asset.name.lower(),
                asset.id.lower(),
                asset.asset_id.lower(),
            }
        )
    )


@dataclass(frozen=True)
class _NormalizedInterface:
    """Internal normalized representation of a gateway/cluster/VS network interface."""

    interface_name: str
    ipv4_address: str | None
    mask_length: int | None
    is_external: bool
    leads_to_dmz: bool
    behind_mode: str
    specific_network_ref: str | None
    specific_network_uid: str | None
    specific_inline_cidr: str | None
    has_explicit_topology: bool
    anti_spoofing_mode: AntiSpoofingMode = "unknown"
    ipv6_address: str | None = None
    ipv6_mask_length: int | None = None
    specific_inline_cidrs: tuple[str, ...] = ()


def _is_routing_defined_behind_mode(behind_mode: str | None) -> bool:
    """Return `True` iff SmartConsole `behind_mode` explicitly specifies routing-defined topology."""
    mode = (behind_mode or "").strip().lower()
    if not mode or "not defined" in mode:
        return False
    return "routing" in mode or "defined by routes" in mode or mode in ("routes", "route")


def _is_routing_defined_interface(nif: _NormalizedInterface | None) -> bool:
    """Return `True` iff `nif` is a non-external interface with routing-defined `behind_mode`."""
    return (
        nif is not None
        and not bool(getattr(nif, "is_external", False))
        and _is_routing_defined_behind_mode(nif.behind_mode)
    )


@dataclass(frozen=True)
class _ResolvedEndpointInterval:
    """Resolved query IPv4 or IPv6 interval derived from a caller-supplied source or destination string."""

    query_raw: str
    cidr_or_range: str
    ip_first_int: int
    ip_last_int: int
    ip_version: Literal[4, 6] = 4

    def __post_init__(self) -> None:
        if self.ip_version == 4 and (":" in self.cidr_or_range or self.ip_last_int > MAX_IPV4_INT):
            object.__setattr__(self, "ip_version", 6)


@dataclass(frozen=True)
class _InterfaceMatch:
    """Resolution of a single query interval onto a gateway interface."""

    interface_name: str
    topology_zone: TopologyZone
    matched_cidr: str
    source_type: str
    source_ref: str
    confidence: float = 1.0
    is_standby_path: bool = False
    confidence_factors: tuple[ConfidenceDelta, ...] = ()
    warnings: tuple[str, ...] = ()
    matched_ip_version: Literal[4, 6] | None = None
    matched_lo: int | None = None
    matched_hi: int | None = None


@dataclass(frozen=True)
class _ExpandedPolicyRule:
    """Cached Access or NAT rule with resolved explicit IPv4 source and destination intervals."""

    rule_kind: str
    rule_uid: str
    rule_label: str
    package_names: tuple[str, ...]
    install_on_tokens: frozenset[str]
    is_gateway_specific_target: bool
    source_intervals: tuple[_ResolvedEndpointInterval, ...]
    destination_intervals: tuple[_ResolvedEndpointInterval, ...]


@dataclass(slots=True)
class _LoopTopologyState:
    """Event-loop-bound single-flight maps, semaphores, and physical node locks for `TopologyService`."""

    refresh_flights: dict[tuple[Any, ...], asyncio.Future[RefreshOutcome]] = field(default_factory=dict)
    route_collect_flights: dict[tuple[Any, ...], asyncio.Future[RouteCollectionOutcome]] = field(default_factory=dict)
    route_collect_sems: dict[tuple[str, int], asyncio.Semaphore] = field(default_factory=dict)
    route_ssh_sems: dict[int, asyncio.Semaphore] = field(default_factory=dict)
    route_node_locks: dict[tuple[str, str], asyncio.Lock] = field(default_factory=dict)


class _ProcessTopologyRegistry:
    """Process-wide synchronization state shared across `TopologyService` instances attached to the same DB engine."""

    def __init__(self) -> None:
        self._loop_states: WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopTopologyState] = WeakKeyDictionary()
        self._fallback_loop_states: dict[int, _LoopTopologyState] = {}

    def state(self) -> _LoopTopologyState:
        """Return the event-loop-local `_LoopTopologyState` for the running loop."""
        return resolve_loop_state(self._loop_states, self._fallback_loop_states, _LoopTopologyState)


_PROCESS_TOPOLOGY_REGISTRIES: WeakKeyDictionary[Any, _ProcessTopologyRegistry] = WeakKeyDictionary()


async def _run_single_flight[T](
    flights: dict[tuple[Any, ...], asyncio.Future[T]],
    flight_key: tuple[Any, ...],
    *,
    can_coalesce: bool,
    is_reusable: Callable[[T], bool],
    clone_result: Callable[[T], T],
    work: Callable[[], Awaitable[T]],
) -> T:
    """Coalesce identical concurrent calls while preserving caller cancellation (`CancelledError`)."""
    loop = asyncio.get_running_loop()
    my_future: asyncio.Future[T] | None = None
    if can_coalesce:
        while True:
            existing = flights.get(flight_key)
            if existing is None:
                my_future = loop.create_future()
                flights[flight_key] = my_future
                break
            try:
                shared_outcome = await asyncio.shield(existing)
            except ServerIdentityError:
                raise
            except asyncio.CancelledError:
                cur_task = asyncio.current_task()
                if not existing.done() or (cur_task is not None and cur_task.cancelling() > 0):
                    raise
                continue
            except Exception:
                continue
            if is_reusable(shared_outcome):
                return clone_result(shared_outcome)

    try:
        outcome = await work()
        if my_future is not None and not my_future.done():
            my_future.set_result(outcome)
        return outcome
    except BaseException as exc:
        if my_future is not None and not my_future.done():
            my_future.set_exception(exc)
            my_future.exception()  # Mark retrieved so asyncio does not log unhandled future warnings
        raise
    finally:
        if my_future is not None and flights.get(flight_key) is my_future:
            flights.pop(flight_key, None)


class _TopologyServiceCachePort(
    DomainCachePort,
    ObjectCachePort,
    AssetCachePort,
    TopologyCachePort,
    RulebaseCachePort,
    SyncStatePort,
    Protocol,
):
    """Cache capabilities required by `TopologyService`."""


class _RefreshTopologyFn(Protocol):
    """Callback protocol matching `TopologyService.refresh_topology`."""

    async def __call__(
        self,
        *,
        mgmt_name: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        collect_routes: bool = False,
        include_global: bool = False,
        mode: CacheMode = "smart",
        cache_ttl: float | None = None,
        cprid_script_mode: CpridScriptMode | None = None,
        repository_script_name: str | None = None,
        repository_script_args_fn: RepositoryScriptArgsCallable | None = None,
    ) -> RefreshOutcome: ...


class _CollectRoutesFn(Protocol):
    """Callback protocol matching `TopologyService.collect_gateway_routes`."""

    async def __call__(
        self,
        mgmt_name: str | None = None,
        domain: str | None = None,
        *,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        include_global: bool = True,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        fallback_to_cprid: bool = True,
        timeout: float = 30.0,
        concurrency: int | None = None,
        cprid_script_mode: CpridScriptMode | None = None,
        repository_script_name: str | None = None,
        repository_script_args_fn: RepositoryScriptArgsCallable | None = None,
    ) -> RouteCollectionOutcome: ...
