"""Unified domain synchronization coordinator (`DomainSyncCoordinator`).

Backward-compatible re-export shim preserving all imports and `@traced` telemetry
from `arodonata.core.services.sync`.
"""

from __future__ import annotations

from arodonata.core.models.common import parse_cp_publish_timestamp
from arodonata.core.services.sync.coordinator import DomainSyncCoordinator
from arodonata.core.services.sync.invalidation import SyncInvalidationMixin
from arodonata.core.services.sync.probe import DomainProbeResult, DomainSyncHandler, logger
from arodonata.core.services.sync.registry import (
    _HELD_MDS_PERMITS,
    _PROCESS_SYNC_REGISTRIES,
    _InFlightDomainSync,
    _LoopSyncState,
    _ProcessSyncRegistry,
    resolve_engine_registry,
    resolve_loop_state,
)

__all__ = [
    "DomainProbeResult",
    "DomainSyncCoordinator",
    "DomainSyncHandler",
    "SyncInvalidationMixin",
    "_HELD_MDS_PERMITS",
    "_PROCESS_SYNC_REGISTRIES",
    "_InFlightDomainSync",
    "_LoopSyncState",
    "_ProcessSyncRegistry",
    "logger",
    "parse_cp_publish_timestamp",
    "resolve_engine_registry",
    "resolve_loop_state",
]
