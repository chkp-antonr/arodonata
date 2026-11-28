"""Process-wide and event-loop-scoped synchronization registries (`registry.py`)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from weakref import WeakKeyDictionary

from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.common import CacheMode


@dataclass
class _InFlightDomainSync:
    """In-process single-flight state for an active `(mgmt_name, domain_name, scope)` synchronization."""

    mode: CacheMode
    effective_ttl: float = 0.0
    done: asyncio.Event = field(default_factory=asyncio.Event)
    completed_ok: bool = False
    verified_remote: bool = False
    covered_types: frozenset[str] = field(default_factory=frozenset)
    invalidation_at_start: tuple[datetime | None, int] = (None, 0)
    identity_error: ServerIdentityError | None = None


def resolve_engine_registry[T](
    cache: Any,
    registries: WeakKeyDictionary[Any, T],
    fallback: T,
    factory: Callable[[], T],
) -> T:
    """Resolve process-wide state keyed weakly by the shared database engine exposed by `cache`."""
    db_obj = getattr(cache, "db", None)
    target = getattr(db_obj, "engine", None) or db_obj
    if target is None:
        return fallback
    try:
        reg = registries.get(target)
        if reg is None:
            reg = factory()
            registries[target] = reg
        return reg
    except TypeError:
        return fallback


def resolve_loop_state[T](
    loop_states: WeakKeyDictionary[asyncio.AbstractEventLoop, T],
    fallback_by_id: dict[int, T],
    factory: Callable[[], T],
) -> T:
    """Resolve per-event-loop state weakly keyed by the running loop so closed loops are pruned automatically."""
    loop = asyncio.get_running_loop()
    try:
        state = loop_states.get(loop)
        if state is None:
            state = factory()
            loop_states[loop] = state
        return state
    except TypeError:
        loop_id = id(loop)
        state = fallback_by_id.get(loop_id)
        if state is None:
            state = factory()
            fallback_by_id[loop_id] = state
        return state


@dataclass(slots=True)
class _LoopSyncState:
    """Event-loop-bound semaphores and single-flight markers for `_ProcessSyncRegistry`."""

    mds_semaphores: dict[tuple[str, int], asyncio.Semaphore] = field(default_factory=dict)
    in_flight: dict[str, _InFlightDomainSync] = field(default_factory=dict)


class _ProcessSyncRegistry:
    """Process-wide synchronization state shared by coordinators attached to the same database engine."""

    def __init__(self) -> None:
        self._loop_states: WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopSyncState] = WeakKeyDictionary()
        self._fallback_loop_states: dict[int, _LoopSyncState] = {}

    def _state(self) -> _LoopSyncState:
        return resolve_loop_state(self._loop_states, self._fallback_loop_states, _LoopSyncState)

    def get_mds_semaphore(self, mds_key: str, limit: int) -> asyncio.Semaphore:
        state = self._state()
        eff_limit = max(1, limit)
        key = (mds_key, eff_limit)
        sem = state.mds_semaphores.get(key)
        if sem is None:
            sem = asyncio.Semaphore(eff_limit)
            state.mds_semaphores[key] = sem
        return sem

    def get_in_flight(self, lock_key: str) -> _InFlightDomainSync | None:
        return self._state().in_flight.get(lock_key)

    def set_in_flight(self, lock_key: str, flight: _InFlightDomainSync) -> None:
        self._state().in_flight[lock_key] = flight

    def clear_in_flight(self, lock_key: str, flight: _InFlightDomainSync) -> None:
        in_flight = self._state().in_flight
        if in_flight.get(lock_key) is flight:
            in_flight.pop(lock_key, None)


_PROCESS_SYNC_REGISTRIES: WeakKeyDictionary[Any, _ProcessSyncRegistry] = WeakKeyDictionary()
_HELD_MDS_PERMITS: ContextVar[frozenset[tuple[int, str]]] = ContextVar(
    "arodonata_held_mds_permits",
    default=frozenset(),
)

__all__ = [
    "_HELD_MDS_PERMITS",
    "_PROCESS_SYNC_REGISTRIES",
    "_InFlightDomainSync",
    "_LoopSyncState",
    "_ProcessSyncRegistry",
    "resolve_engine_registry",
    "resolve_loop_state",
]
