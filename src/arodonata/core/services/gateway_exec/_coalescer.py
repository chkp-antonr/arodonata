"""Shared VSX/SMO node coalescer isolating cross-domain SSH flights from domain-scoped CPRID fallback."""

from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from arodonata.core.context import normalize_domain_key
from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.topology import GatewayCliTarget


def target_node_key(target: GatewayCliTarget) -> str:
    """Compute the physical chassis/node coalescing identifier for `target`."""
    return str(target.node_uid or target.node_ipv4 or target.node_name or target.gateway_uid)


def target_execution_domain(target: GatewayCliTarget) -> str:
    """Return the physical CPRID execution domain (`node_domain_name`) with `domain_name` fallback."""
    return (target.node_domain_name or "").strip() or target.domain_name


def exec_domain_key(target: GatewayCliTarget) -> str:
    """Return the normalized CPRID execution-domain key for `target`."""
    return normalize_domain_key(target_execution_domain(target))


def is_vs_target(target: GatewayCliTarget) -> bool:
    """Return `True` when `target` addresses a non-zero Virtual System / VSNext VGW."""
    return (target.vsid is not None and int(target.vsid) > 0) or bool(target.vs_name and target.vs_name.strip())


@dataclass(frozen=True, slots=True)
class CoalescedFlightPayload[T]:
    """Completed leader flight result annotated with transport scope for safe follower reuse."""

    value: T
    leader_domain_key: str
    used_cprid: bool = False


class VsxNodeCoalescer[T]:
    """Single-flight VSX/SMO coalescer keeping SSH cross-domain and CPRID strictly domain-scoped."""

    def __init__(
        self,
        targets: Sequence[GatewayCliTarget],
        *,
        cross_domain_ssh: bool,
    ) -> None:
        self._cross_domain_ssh = cross_domain_ssh
        self._ssh_counts: Counter[tuple[str, str]] = Counter((t.mgmt_name, target_node_key(t)) for t in targets)
        self._domain_counts: Counter[tuple[str, str, str]] = Counter(
            (t.mgmt_name, exec_domain_key(t), target_node_key(t)) for t in targets
        )
        self._ssh_locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        self._ssh_flights: dict[tuple[str, str], asyncio.Future[CoalescedFlightPayload[T]]] = {}
        self._cprid_locks: dict[tuple[str, str, str], asyncio.Lock] = defaultdict(asyncio.Lock)
        self._cprid_flights: dict[tuple[str, str, str], asyncio.Future[CoalescedFlightPayload[T]]] = {}

    def ssh_target_count(self, target: GatewayCliTarget) -> int:
        return self._ssh_counts[(target.mgmt_name, target_node_key(target))]

    def domain_target_count(self, target: GatewayCliTarget) -> int:
        return self._domain_counts[(target.mgmt_name, exec_domain_key(target), target_node_key(target))]

    def should_coalesce_ssh(self, target: GatewayCliTarget) -> bool:
        return self._cross_domain_ssh and is_vs_target(target) and self.ssh_target_count(target) > 1

    async def _run_flight[K](
        self,
        key: K,
        locks: dict[K, asyncio.Lock],
        flights: dict[K, asyncio.Future[CoalescedFlightPayload[T]]],
        *,
        leader_fn: Callable[[], Awaitable[CoalescedFlightPayload[T]]],
        handle_payload: Callable[[CoalescedFlightPayload[T]], Awaitable[T]],
        on_leader_error: Callable[[BaseException], T],
        reclaim_on_failed_future: bool = True,
    ) -> T:
        fut: asyncio.Future[CoalescedFlightPayload[T]] | None = None
        is_leader = False
        async with locks[key]:
            existing = flights.get(key)
            if existing is None or (
                reclaim_on_failed_future
                and existing.done()
                and (existing.cancelled() or existing.exception() is not None)
            ):
                fut = asyncio.get_running_loop().create_future()
                flights[key] = fut
                is_leader = True
            else:
                fut = existing

        if not is_leader:
            try:
                payload = await asyncio.shield(fut)
            except ServerIdentityError:
                raise
            except asyncio.CancelledError as exc:
                cur_task = asyncio.current_task()
                if cur_task is not None and cur_task.cancelling() > 0:
                    raise
                return on_leader_error(exc)
            except Exception as exc:
                return on_leader_error(exc)
            return await handle_payload(payload)

        try:
            payload = await leader_fn()
        except BaseException as exc:
            if not fut.done():
                if isinstance(exc, asyncio.CancelledError):
                    fut.set_exception(RuntimeError("Coalescing leader flight was cancelled"))
                else:
                    fut.set_exception(exc)
                _ = fut.exception()
            raise
        if not fut.done():
            fut.set_result(payload)
        return payload.value

    async def run_ssh_flight(
        self,
        target: GatewayCliTarget,
        *,
        leader_fn: Callable[[], Awaitable[CoalescedFlightPayload[T]]],
        follower_fn: Callable[[CoalescedFlightPayload[T]], Awaitable[T]],
        cprid_fallback_fn: Callable[[], Awaitable[T]],
        on_leader_error: Callable[[BaseException], T],
        reclaim_on_failed_future: bool = True,
    ) -> T:
        """Coalesce an SSH-primary VSX flight across domains, isolating CPRID fallback per execution domain."""
        dom_key = exec_domain_key(target)

        async def _handle(payload: CoalescedFlightPayload[T]) -> T:
            if payload.used_cprid and payload.leader_domain_key != dom_key:
                return await cprid_fallback_fn()
            return await follower_fn(payload)

        return await self._run_flight(
            (target.mgmt_name, target_node_key(target)),
            self._ssh_locks,
            self._ssh_flights,
            leader_fn=leader_fn,
            handle_payload=_handle,
            on_leader_error=on_leader_error,
            reclaim_on_failed_future=reclaim_on_failed_future,
        )

    async def run_domain_cprid_flight(
        self,
        target: GatewayCliTarget,
        *,
        leader_fn: Callable[[], Awaitable[CoalescedFlightPayload[T]]],
        follower_fn: Callable[[CoalescedFlightPayload[T]], Awaitable[T]],
        on_leader_error: Callable[[BaseException], T],
        reclaim_on_failed_future: bool = True,
    ) -> T:
        """Coalesce an execution-domain-scoped CPRID flight keyed by `(mgmt_name, exec_domain_key, node_key)`."""
        return await self._run_flight(
            (target.mgmt_name, exec_domain_key(target), target_node_key(target)),
            self._cprid_locks,
            self._cprid_flights,
            leader_fn=leader_fn,
            handle_payload=follower_fn,
            on_leader_error=on_leader_error,
            reclaim_on_failed_future=reclaim_on_failed_future,
        )


__all__ = [
    "CoalescedFlightPayload",
    "VsxNodeCoalescer",
    "exec_domain_key",
    "is_vs_target",
    "target_execution_domain",
    "target_node_key",
]
