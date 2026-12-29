"""Unified domain synchronization coordinator (`DomainSyncCoordinator`)."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import suppress as _suppress
from datetime import datetime
from typing import Any

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import LockAcquisitionError, ServerIdentityError, redact_sid
from arodonata.core.events import (
    DomainSyncCompletedEvent,
    DomainSyncFailedEvent,
    DomainSyncSkippedEvent,
    DomainSyncStartedEvent,
    SyncCompletedEvent,
    SyncProgressEvent,
    SyncStartedEvent,
)
from arodonata.core.models.common import CacheMode, SyncScope, to_naive_utc, utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState, RefreshOutcome, resolve_domain_mds_host
from arodonata.core.ports import ApiPort, LockPort
from arodonata.core.primitives import canonicalize_host
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.sync.invalidation import SyncInvalidationMixin
from arodonata.core.services.sync.probe import (
    DomainProbeResult,
    DomainSyncHandler,
    _SyncCoordinatorCachePort,
    collect_discovery_failures,
    collect_known_sids,
    logger,
    probe_domain_staleness,
    resolve_target_domains,
    verify_session_clean,
)
from arodonata.core.services.sync.registry import (
    _HELD_MDS_PERMITS,
    _PROCESS_SYNC_REGISTRIES,
    _InFlightDomainSync,
    _ProcessSyncRegistry,
    resolve_engine_registry,
)
from arodonata.core.telemetry import traced

_SYNC_MODULE = "arodonata.core.services.sync_coordinator"

# DA-008 (SCN-CACHE-024-4): bounded in-lock failure-recording hold and short TTL for the guarded
# post-release re-acquisition of the same domain-sync distributed lock key.
_IN_LOCK_FAILURE_RECORD_TIMEOUT_SECONDS = 5.0
_FAILURE_RECORD_LOCK_TTL_SECONDS = 30.0


class _MidFlightLockLostError(LockAcquisitionError):
    """Internal marker for distributed lock loss after acquisition (records domain failure, not skip)."""


class DomainSyncCoordinator(SyncInvalidationMixin):
    """Coordinates bounded per-MDS-member domain synchronization, locking, and staleness probes."""

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        api: ApiPort,
        cache: _SyncCoordinatorCachePort,
        lock_port: LockPort,
        domain_service: DomainService,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._api = api
        self._cache = cache
        self._lock_port = lock_port
        self._domain_service = domain_service
        self._now: Callable[[], datetime] = lambda: to_naive_utc(now_fn())
        self._invalidated_at: dict[tuple[str, str], datetime] = {}
        self._invalidated_seq: dict[tuple[str, str], int] = {}
        self._invalidation_counter: int = 0
        self._slice_synced_seq: dict[tuple[str, str, str, str], int] = {}
        self._fallback_registry = _ProcessSyncRegistry()

    @property
    def lock_port(self) -> LockPort:
        """Distributed `LockPort` used by this coordinator."""
        return self._lock_port

    def _get_sync_registry(self) -> _ProcessSyncRegistry:
        """Return the process-wide `_ProcessSyncRegistry` shared across coordinators using the same DB engine."""
        return resolve_engine_registry(
            self._cache,
            _PROCESS_SYNC_REGISTRIES,
            self._fallback_registry,
            _ProcessSyncRegistry,
        )

    async def _collect_known_sids(self, mgmt_name: str | None = None) -> list[str]:
        """Collect active cached SIDs from `arodonata_sid_cache` for strict error redaction (`W22`)."""
        return await collect_known_sids(self._cache, mgmt_name=mgmt_name, api=self._api)

    def invalidate_domain(self, mgmt_name: str, domain_name: str | None = None) -> None:
        """Invalidate freshness memo for `(mgmt_name, domain_name)` (or all domains on `mgmt_name` if None)."""
        self._invalidation_counter += 1
        inv_ts = self._now()
        if domain_name is None or not domain_name.strip():
            key = (mgmt_name, "*")
            self._invalidated_at[key] = inv_ts
            self._invalidated_seq[key] = self._invalidation_counter
            self._domain_service.tracker.invalidate(mgmt_name)
        else:
            key = (mgmt_name, domain_name.strip())
            self._invalidated_at[key] = inv_ts
            self._invalidated_seq[key] = self._invalidation_counter

    async def resolve_target_domains(
        self,
        *,
        mgmt_name: str | None = None,
        domains: Sequence[str] | str | None = None,
        include_global: bool = False,
        mode: CacheMode = "smart",
    ) -> list[DomainInfo]:
        """Resolve the list of `DomainInfo` targets for a synchronization run."""
        return await resolve_target_domains(
            settings=self._settings,
            cache=self._cache,
            domain_service=self._domain_service,
            now_fn=self._now,
            mgmt_name=mgmt_name,
            domains=domains,
            include_global=include_global,
            mode=mode,
        )

    async def collect_discovery_failures(
        self,
        *,
        scope: SyncScope,
        mgmt_name: str | None,
        domains: Sequence[str] | str | None,
        target_domains: list[DomainInfo],
        mode: CacheMode,
    ) -> tuple[dict[str, str], list[DomainSyncFailedEvent]]:
        """Collect per-server domain-discovery failures for an already-resolved target domain set."""
        return await collect_discovery_failures(
            cache=self._cache,
            domain_service=self._domain_service,
            scope=scope,
            mgmt_name=mgmt_name,
            domains=domains,
            target_domains=target_domains,
            mode=mode,
        )

    @traced(module=_SYNC_MODULE)
    async def verify_session_clean(self, mgmt_name: str, domain_name: str) -> None:
        """Verify that the shared read session for `(mgmt_name, domain_name)` has no uncommitted changes."""
        await verify_session_clean(
            api=self._api,
            cache=self._cache,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
        )

    @traced(module=_SYNC_MODULE)
    async def probe_domain_staleness(
        self,
        domain: DomainInfo,
        *,
        scope: SyncScope,
        item_types: Sequence[str],
        mode: CacheMode = "smart",
        cache_ttl: float | None = None,
    ) -> DomainProbeResult:
        """Determine which `item_types` are stale for `domain` under `scope` and `mode`."""
        return await probe_domain_staleness(
            api=self._api,
            cache=self._cache,
            settings=self._settings,
            now_fn=self._now,
            effective_invalidation_fn=self._effective_invalidation,
            is_slice_invalidated_fn=self.is_slice_invalidated,
            record_slice_synced_fn=self._record_slice_synced,
            domain=domain,
            scope=scope,
            item_types=item_types,
            mode=mode,
            cache_ttl=cache_ttl,
        )

    def _can_reuse_in_flight(
        self,
        existing_flight: _InFlightDomainSync,
        *,
        mgmt_name: str,
        domain_name: str,
        req_types_set: frozenset[str],
        mode: CacheMode,
        eff_ttl: float,
    ) -> bool:
        """Return `True` if a completed in-flight sync satisfies this waiter's mode, TTL, and invalidation state."""
        if not existing_flight.completed_ok:
            return False
        if not req_types_set.issubset(existing_flight.covered_types):
            return False
        if self._effective_invalidation(mgmt_name, domain_name) != existing_flight.invalidation_at_start:
            return False
        if mode == "force" and existing_flight.mode != "force":
            return False
        return existing_flight.verified_remote or (
            mode != "force" and existing_flight.mode != "cache" and existing_flight.effective_ttl <= eff_ttl
        )

    @staticmethod
    def _format_lock_skip_details(
        lock_exc: LockAcquisitionError,
        *,
        reason: str,
        waited_seconds: float = 0.0,
    ) -> dict[str, Any]:
        """Build structured diagnostic details for lock-contention and cross-worker coalescing skip events."""
        details: dict[str, Any] = {"reason": reason}
        if lock_exc.holder_owner_id is not None:
            details["holder_owner_id"] = lock_exc.holder_owner_id
        if lock_exc.holder_expires_at is not None:
            details["holder_expires_at"] = f"{to_naive_utc(lock_exc.holder_expires_at).isoformat()}Z"
        if lock_exc.requester_owner_id is not None:
            details["requester_owner_id"] = lock_exc.requester_owner_id
        if waited_seconds > 0.0:
            details["waited_seconds"] = round(waited_seconds, 3)
        return details

    async def _check_cross_worker_fresh(
        self,
        *,
        dom: DomainInfo,
        scope: SyncScope,
        type_list: list[str],
        mode: CacheMode,
        eff_ttl: float,
        probe: DomainProbeResult | None,
        wait_started_at: datetime,
    ) -> bool:
        """Return `True` if another worker committed fresh `status='ok'` sync state for all `type_list` slices."""
        if mode not in ("smart", "smart-fast") or not type_list:
            return False
        now = self._now()
        for item_type in type_list:
            st = await self._cache.get_sync_state(dom.mgmt_name, dom.name, scope, item_type)
            if st is None or st.status != "ok" or st.synced_at is None:
                return False
            if self.is_slice_invalidated(dom.mgmt_name, dom.name, scope, item_type, st.synced_at):
                return False
            if probe is not None and probe.remote_published_at is not None:
                if st.last_published_at is None or st.last_published_at < probe.remote_published_at:
                    return False
                if (
                    st.last_published_at == probe.remote_published_at
                    and probe.remote_session_uid is not None
                    and st.last_session_uid != probe.remote_session_uid
                ):
                    return False
            elif probe is not None and probe.remote_session_uid is not None:
                if st.last_session_uid != probe.remote_session_uid:
                    return False
            else:
                fresh_by_wait = st.synced_at >= wait_started_at
                fresh_by_ttl = eff_ttl > 0 and (now - st.synced_at).total_seconds() < eff_ttl
                if not (fresh_by_wait or fresh_by_ttl):
                    return False
        return True

    async def _run_locked_domain_sync(
        self,
        *,
        dom: DomainInfo,
        scope: SyncScope,
        lock_key: str,
        lock_ttl_seconds: float,
        probe: DomainProbeResult,
        handler: DomainSyncHandler,
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
        record_failure: Callable[[Exception], Awaitable[None]] | None = None,
        failure_ctx: dict[str, bool] | None = None,
    ) -> int:
        """Execute `handler` under distributed `LockPort` with periodic lock renewal and lock-loss abort."""
        dom_label = f"{dom.mgmt_name}:{dom.name}"
        async with self._lock_port.lock(lock_key, ttl_seconds=lock_ttl_seconds) as owner_id:
            await emit(
                DomainSyncStartedEvent(
                    scope=scope,
                    mgmt_name=dom.mgmt_name,
                    domain=dom.name,
                    item_type=",".join(probe.stale_types),
                    message=f"Synchronizing {dom_label} ({', '.join(probe.stale_types)}).",
                )
            )
            heartbeat_interval = max(0.05, float(lock_ttl_seconds) / 3.0)
            heartbeat_error: Exception | None = None

            async def _run_handler() -> int:
                await self.verify_session_clean(dom.mgmt_name, dom.name)
                return await handler(probe, emit)

            handler_task: asyncio.Task[int] = asyncio.create_task(_run_handler())

            async def _heartbeat_loop() -> None:
                nonlocal heartbeat_error
                while True:
                    await asyncio.sleep(heartbeat_interval)
                    try:
                        renewed = await self._lock_port.renew(
                            lock_key,
                            ttl_seconds=lock_ttl_seconds,
                            owner_id=owner_id,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        heartbeat_error = exc
                        handler_task.cancel()
                        return
                    if not renewed:
                        heartbeat_error = _MidFlightLockLostError(
                            f"Lost distributed sync lock {lock_key!r} mid-flight (owner={owner_id!r})."
                        )
                        handler_task.cancel()
                        return

            hb_task = asyncio.create_task(_heartbeat_loop())
            try:
                result = await handler_task
                if heartbeat_error is not None:
                    raise heartbeat_error
                return result
            except asyncio.CancelledError:
                if heartbeat_error is not None:
                    raise heartbeat_error from None
                raise
            except ServerIdentityError:
                # ADR-011: never suppress or record around `ServerIdentityError`; the server identity is
                # unverifiable, so it propagates immediately without persisting `status="failed"` or
                # emitting a `DomainSyncFailedEvent`.
                raise
            except Exception as exc:
                if heartbeat_error is None and record_failure is not None:
                    # DA-008 (SCN-CACHE-024-4): record the failure while still holding the distributed
                    # lock so a competing worker cannot interpose a newer `status="ok"` slice between
                    # this failure and its persistence. Bounded so a slow write can never extend the
                    # hold enough to trip this worker's own heartbeat renewal; on any recording error
                    # the outer guarded post-release path still records the failure.
                    with _suppress(Exception):
                        await asyncio.wait_for(
                            record_failure(exc),
                            timeout=_IN_LOCK_FAILURE_RECORD_TIMEOUT_SECONDS,
                        )
                        if failure_ctx is not None:
                            failure_ctx["recorded"] = True
                raise
            finally:
                hb_task.cancel()
                with _suppress(asyncio.CancelledError, Exception):
                    await hb_task
                if not handler_task.done():
                    handler_task.cancel()
                    with _suppress(asyncio.CancelledError, Exception):
                        await handler_task

    async def _record_domain_failure(
        self,
        *,
        dom: DomainInfo,
        scope: SyncScope,
        failed_types: Sequence[str],
        exc: Exception,
        state_lock: asyncio.Lock,
        failed_domains: dict[str, str],
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
        failure_run_started_at: datetime | None = None,
        distributed_lock_key: str | None = None,
    ) -> None:
        """Persist `status='failed'` only for failed item types while preserving cached rows and sibling fresh slices."""
        dom_label = f"{dom.mgmt_name}:{dom.name}"
        known_sids = await self._collect_known_sids(dom.mgmt_name)
        err_str = redact_sid(str(exc), known_sids=known_sids)
        async with state_lock:
            failed_domains[dom_label] = err_str

        async def _persist_failed_slices() -> None:
            for item_type in failed_types:
                prev = await self._cache.get_sync_state(dom.mgmt_name, dom.name, scope, item_type)
                # DA-008 (SCN-CACHE-024-4): never regress a newer `status="ok"` slice committed by
                # another worker after this failing run started. Single-worker failure recording is
                # unchanged because a solo worker's prior `ok` rows always carry an older `synced_at`.
                if (
                    failure_run_started_at is not None
                    and prev is not None
                    and prev.status == "ok"
                    and prev.synced_at is not None
                    and prev.synced_at >= failure_run_started_at
                ):
                    logger.debug(
                        f"Skipping failed sync-state write for {dom_label}/{scope}/{item_type}: "
                        f'a newer status="ok" slice (synced_at={prev.synced_at.isoformat()}Z) was '
                        f"committed after this run started at {failure_run_started_at.isoformat()}Z.",
                        mgmt_name=dom.mgmt_name,
                        domain=dom.name,
                        scope=scope,
                        item_type=item_type,
                    )
                    continue
                await self._cache.upsert_sync_state(
                    DomainSyncState(
                        mgmt_name=dom.mgmt_name,
                        domain_name=dom.name,
                        scope=scope,
                        item_type=item_type,
                        last_published_at=prev.last_published_at if prev else None,
                        last_session_uid=prev.last_session_uid if prev else None,
                        synced_at=prev.synced_at if prev else None,
                        status="failed",
                        object_count=prev.object_count if prev else 0,
                        last_error=err_str,
                    )
                )

        if distributed_lock_key is not None:
            # DA-008: make the read-compare-upsert atomic against any worker currently syncing the
            # same slice by re-acquiring the same distributed lock key with zero wait. Contention
            # means another worker owns the slice outcome, so the state write is skipped while the
            # failure stays visible in `failed_domains` and the emitted `DomainSyncFailedEvent`.
            try:
                async with self._lock_port.lock(distributed_lock_key, ttl_seconds=_FAILURE_RECORD_LOCK_TTL_SECONDS):
                    await _persist_failed_slices()
            except LockAcquisitionError as lock_exc:
                logger.debug(
                    f"Skipping failed sync-state persistence for {dom_label}/{scope}: "
                    f"distributed lock {distributed_lock_key!r} is held by another worker ({lock_exc}).",
                    mgmt_name=dom.mgmt_name,
                    domain=dom.name,
                    scope=scope,
                )
        else:
            await _persist_failed_slices()
        await emit(
            DomainSyncFailedEvent(
                scope=scope,
                mgmt_name=dom.mgmt_name,
                domain=dom.name,
                error=err_str,
                message=f"Failed to synchronize {dom_label}: {err_str}",
            )
        )

    def _mark_flight_completed(
        self,
        my_flight: _InFlightDomainSync | None,
        dom: DomainInfo,
        probe: DomainProbeResult | None,
        req_types_set: frozenset[str],
    ) -> None:
        """Mark `my_flight` completed if the domain was not invalidated during `probe`."""
        if (
            my_flight is not None
            and probe is not None
            and self._effective_invalidation(dom.mgmt_name, dom.name) == probe.invalidation_at_start
        ):
            my_flight.completed_ok = True
            my_flight.verified_remote = probe.verified_remote
            my_flight.covered_types = req_types_set
            my_flight.invalidation_at_start = probe.invalidation_at_start

    async def _emit_lock_skip(
        self,
        *,
        dom: DomainInfo,
        dom_label: str,
        scope: SyncScope,
        item_type: str,
        message: str,
        state_lock: asyncio.Lock,
        skipped_domains: list[str],
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
        lock_exc: LockAcquisitionError | None = None,
        reason: str = "lock_held",
        waited_seconds: float = 0.0,
    ) -> None:
        """Record a skipped domain and emit `DomainSyncSkippedEvent` with optional lock-contention metadata."""
        async with state_lock:
            skipped_domains.append(dom_label)
        details = (
            self._format_lock_skip_details(lock_exc, reason=reason, waited_seconds=waited_seconds)
            if lock_exc is not None
            else {}
        )
        await emit(
            DomainSyncSkippedEvent(
                scope=scope,
                mgmt_name=dom.mgmt_name,
                domain=dom.name,
                item_type=item_type,
                message=message,
                details=details,
            )
        )

    async def _record_sync_exception(
        self,
        *,
        dom: DomainInfo,
        scope: SyncScope,
        probe: DomainProbeResult | None,
        type_list: list[str],
        exc: Exception,
        state_lock: asyncio.Lock,
        failed_domains: dict[str, str],
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
        failure_run_started_at: datetime | None = None,
        distributed_lock_key: str | None = None,
    ) -> None:
        """Extract affected slice types and record a domain sync failure."""
        failed_types = list(probe.stale_types) if (probe is not None and probe.stale_types) else type_list
        await self._record_domain_failure(
            dom=dom,
            scope=scope,
            failed_types=failed_types,
            exc=exc,
            state_lock=state_lock,
            failed_domains=failed_domains,
            emit=emit,
            failure_run_started_at=failure_run_started_at,
            distributed_lock_key=distributed_lock_key,
        )

    async def _poll_cross_worker_lock(
        self,
        *,
        dom: DomainInfo,
        dom_label: str,
        scope: SyncScope,
        lock_key: str,
        lock_ttl_seconds: float,
        type_list: list[str],
        req_types_set: frozenset[str],
        mode: CacheMode,
        eff_ttl: float,
        probe: DomainProbeResult | None,
        my_flight: _InFlightDomainSync | None,
        wait_budget: float,
        wait_deadline: float,
        wait_started_at: datetime,
        last_lock_exc: LockAcquisitionError,
        state_lock: asyncio.Lock,
        skipped_domains: list[str],
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
    ) -> tuple[bool, bool, LockAcquisitionError]:
        """Poll outside the per-MDS semaphore until the remote lock clears or another worker finishes."""
        poll_step = 0.05
        lock_cleared = False
        while True:
            remaining = wait_deadline - time.monotonic()
            if remaining <= 0.0:
                break
            await asyncio.sleep(min(poll_step, remaining))
            poll_step = min(1.0, poll_step * 1.5)

            if await self._check_cross_worker_fresh(
                dom=dom,
                scope=scope,
                type_list=type_list,
                mode=mode,
                eff_ttl=eff_ttl,
                probe=probe,
                wait_started_at=wait_started_at,
            ):
                self._mark_flight_completed(my_flight, dom, probe, req_types_set)
                waited = max(0.0, wait_budget - max(0.0, wait_deadline - time.monotonic()))
                await self._emit_lock_skip(
                    dom=dom,
                    dom_label=dom_label,
                    scope=scope,
                    item_type=",".join(probe.stale_types) if (probe and probe.stale_types) else "*",
                    message=f"Domain {dom_label} was synchronized by another worker; skipping.",
                    state_lock=state_lock,
                    skipped_domains=skipped_domains,
                    emit=emit,
                    lock_exc=last_lock_exc,
                    reason="coalesced_cross_worker",
                    waited_seconds=waited,
                )
                return True, False, last_lock_exc

            try:
                async with self._lock_port.lock(lock_key, ttl_seconds=lock_ttl_seconds):
                    lock_cleared = True
            except LockAcquisitionError as probe_exc:
                last_lock_exc = probe_exc
                continue
            if lock_cleared:
                return False, True, last_lock_exc

        return False, False, last_lock_exc

    async def _sync_single_domain(
        self,
        *,
        dom: DomainInfo,
        mds_key: str,
        sem: asyncio.Semaphore,
        is_reentrant: bool,
        scope: SyncScope,
        type_list: list[str],
        req_types_set: frozenset[str],
        handler: DomainSyncHandler,
        mode: CacheMode,
        cache_ttl: float | None,
        eff_ttl: float,
        lock_ttl_seconds: float,
        sync_registry: _ProcessSyncRegistry,
        state_lock: asyncio.Lock,
        refreshed_domains: list[str],
        skipped_domains: list[str],
        failed_domains: dict[str, str],
        total_items_box: list[int],
        emit: Callable[[SyncProgressEvent], Awaitable[None]],
    ) -> None:
        """Synchronize one domain with single-flight coalescing, MDS permit gating, and failure recording."""
        dom_label = f"{dom.mgmt_name}:{dom.name}"
        lock_key = f"sync:{dom.mgmt_name}:{dom.name}:{scope}"
        # DA-008 (SCN-CACHE-024-4): run start anchors the "newer ok survives" guard, and `failure_ctx`
        # tracks whether the failure was already recorded while still holding the distributed lock.
        run_started_at = self._now()
        failure_ctx: dict[str, bool] = {}

        my_flight: _InFlightDomainSync | None = None
        if mode != "cache":
            while True:
                existing_flight = sync_registry.get_in_flight(lock_key)
                if existing_flight is None:
                    my_flight = _InFlightDomainSync(mode=mode, effective_ttl=eff_ttl)
                    sync_registry.set_in_flight(lock_key, my_flight)
                    break
                await existing_flight.done.wait()
                if existing_flight.identity_error is not None:
                    raise existing_flight.identity_error
                if self._can_reuse_in_flight(
                    existing_flight,
                    mgmt_name=dom.mgmt_name,
                    domain_name=dom.name,
                    req_types_set=req_types_set,
                    mode=mode,
                    eff_ttl=eff_ttl,
                ):
                    await self._emit_lock_skip(
                        dom=dom,
                        dom_label=dom_label,
                        scope=scope,
                        item_type=",".join(type_list) if type_list else "*",
                        message=f"Domain {dom_label} was synchronized by an in-flight request; skipping.",
                        state_lock=state_lock,
                        skipped_domains=skipped_domains,
                        emit=emit,
                    )
                    return

        probe: DomainProbeResult | None = None
        wait_budget = float(self._settings.sync_lock_wait_timeout)
        wait_deadline: float | None = None
        wait_started_at: datetime | None = None
        last_lock_exc: LockAcquisitionError | None = None
        try:
            while True:
                need_cross_worker_wait = False
                async with sem:
                    permit_token = (
                        None
                        if is_reentrant
                        else _HELD_MDS_PERMITS.set(_HELD_MDS_PERMITS.get() | {(id(sync_registry), mds_key)})
                    )
                    try:
                        try:
                            probe = await self.probe_domain_staleness(
                                dom,
                                scope=scope,
                                item_types=type_list,
                                mode=mode,
                                cache_ttl=cache_ttl,
                            )
                            if not probe.is_stale:
                                self._mark_flight_completed(my_flight, dom, probe, req_types_set)
                                if last_lock_exc is not None:
                                    waited = (
                                        max(0.0, wait_budget - max(0.0, wait_deadline - time.monotonic()))
                                        if wait_deadline is not None
                                        else 0.0
                                    )
                                    await self._emit_lock_skip(
                                        dom=dom,
                                        dom_label=dom_label,
                                        scope=scope,
                                        item_type=",".join(probe.fresh_types) if probe.fresh_types else "*",
                                        message=f"Domain {dom_label} was synchronized by another worker; skipping.",
                                        state_lock=state_lock,
                                        skipped_domains=skipped_domains,
                                        emit=emit,
                                        lock_exc=last_lock_exc,
                                        reason="coalesced_cross_worker",
                                        waited_seconds=waited,
                                    )
                                else:
                                    await self._emit_lock_skip(
                                        dom=dom,
                                        dom_label=dom_label,
                                        scope=scope,
                                        item_type=",".join(probe.fresh_types) if probe.fresh_types else "*",
                                        message=f"Domain {dom_label} is fresh; skipping.",
                                        state_lock=state_lock,
                                        skipped_domains=skipped_domains,
                                        emit=emit,
                                    )
                                return

                            if probe.probe_error is not None:
                                raise probe.probe_error

                            async def _record_in_lock_failure(
                                exc: Exception,
                                _probe: DomainProbeResult | None = probe,
                            ) -> None:
                                await self._record_sync_exception(
                                    dom=dom,
                                    scope=scope,
                                    probe=_probe,
                                    type_list=type_list,
                                    exc=exc,
                                    state_lock=state_lock,
                                    failed_domains=failed_domains,
                                    emit=emit,
                                    failure_run_started_at=run_started_at,
                                    distributed_lock_key=None,
                                )

                            count = await self._run_locked_domain_sync(
                                dom=dom,
                                scope=scope,
                                lock_key=lock_key,
                                lock_ttl_seconds=lock_ttl_seconds,
                                probe=probe,
                                handler=handler,
                                emit=emit,
                                record_failure=_record_in_lock_failure,
                                failure_ctx=failure_ctx,
                            )

                            if self._effective_invalidation(dom.mgmt_name, dom.name) == probe.invalidation_at_start:
                                self._record_slice_synced(
                                    dom.mgmt_name,
                                    dom.name,
                                    scope,
                                    probe.stale_types,
                                    target_seq=probe.invalidation_seq_at_start,
                                )
                                self._mark_flight_completed(my_flight, dom, probe, req_types_set)

                            async with state_lock:
                                refreshed_domains.append(dom_label)
                                total_items_box[0] += count

                            await emit(
                                DomainSyncCompletedEvent(
                                    scope=scope,
                                    mgmt_name=dom.mgmt_name,
                                    domain=dom.name,
                                    item_type=",".join(probe.stale_types),
                                    processed=count,
                                    total=count,
                                    message=f"Synchronized {count} {scope} item(s) for {dom_label}.",
                                )
                            )
                            return
                        except ServerIdentityError as id_exc:
                            if my_flight is not None:
                                my_flight.identity_error = id_exc
                            raise
                        except _MidFlightLockLostError as exc:
                            await self._record_sync_exception(
                                dom=dom,
                                scope=scope,
                                probe=probe,
                                type_list=type_list,
                                exc=exc,
                                state_lock=state_lock,
                                failed_domains=failed_domains,
                                emit=emit,
                                failure_run_started_at=run_started_at,
                                distributed_lock_key=lock_key,
                            )
                            return
                        except LockAcquisitionError as exc:
                            last_lock_exc = exc
                            now_mono = time.monotonic()
                            if wait_budget > 0.0 and not is_reentrant:
                                if wait_deadline is None:
                                    wait_deadline = now_mono + wait_budget
                                    wait_started_at = self._now()
                                if now_mono < wait_deadline:
                                    need_cross_worker_wait = True
                            if not need_cross_worker_wait:
                                waited = (
                                    max(0.0, wait_budget - max(0.0, wait_deadline - now_mono))
                                    if wait_deadline is not None
                                    else 0.0
                                )
                                await self._emit_lock_skip(
                                    dom=dom,
                                    dom_label=dom_label,
                                    scope=scope,
                                    item_type=",".join(probe.stale_types) if (probe and probe.stale_types) else "*",
                                    message=f"Domain {dom_label} sync lock is held by another worker; skipping ({exc}).",
                                    state_lock=state_lock,
                                    skipped_domains=skipped_domains,
                                    emit=emit,
                                    lock_exc=exc,
                                    reason="lock_held",
                                    waited_seconds=waited,
                                )
                                return
                        except Exception as exc:
                            if not failure_ctx.get("recorded"):
                                await self._record_sync_exception(
                                    dom=dom,
                                    scope=scope,
                                    probe=probe,
                                    type_list=type_list,
                                    exc=exc,
                                    state_lock=state_lock,
                                    failed_domains=failed_domains,
                                    emit=emit,
                                    failure_run_started_at=run_started_at,
                                    distributed_lock_key=lock_key,
                                )
                            return
                    finally:
                        if permit_token is not None:
                            _HELD_MDS_PERMITS.reset(permit_token)

                assert wait_deadline is not None and wait_started_at is not None and last_lock_exc is not None
                try:
                    coalesced, lock_cleared, last_lock_exc = await self._poll_cross_worker_lock(
                        dom=dom,
                        dom_label=dom_label,
                        scope=scope,
                        lock_key=lock_key,
                        lock_ttl_seconds=lock_ttl_seconds,
                        type_list=type_list,
                        req_types_set=req_types_set,
                        mode=mode,
                        eff_ttl=eff_ttl,
                        probe=probe,
                        my_flight=my_flight,
                        wait_budget=wait_budget,
                        wait_deadline=wait_deadline,
                        wait_started_at=wait_started_at,
                        last_lock_exc=last_lock_exc,
                        state_lock=state_lock,
                        skipped_domains=skipped_domains,
                        emit=emit,
                    )
                except ServerIdentityError as id_exc:
                    if my_flight is not None:
                        my_flight.identity_error = id_exc
                    raise
                except Exception as exc:
                    await self._record_sync_exception(
                        dom=dom,
                        scope=scope,
                        probe=probe,
                        type_list=type_list,
                        exc=exc,
                        state_lock=state_lock,
                        failed_domains=failed_domains,
                        emit=emit,
                        failure_run_started_at=run_started_at,
                        distributed_lock_key=lock_key,
                    )
                    return

                if coalesced:
                    return
                if lock_cleared:
                    continue

                await self._emit_lock_skip(
                    dom=dom,
                    dom_label=dom_label,
                    scope=scope,
                    item_type=",".join(probe.stale_types) if (probe and probe.stale_types) else "*",
                    message=f"Domain {dom_label} sync lock is held by another worker; skipping ({last_lock_exc}).",
                    state_lock=state_lock,
                    skipped_domains=skipped_domains,
                    emit=emit,
                    lock_exc=last_lock_exc,
                    reason="lock_held",
                    waited_seconds=wait_budget,
                )
                return
        finally:
            if my_flight is not None:
                sync_registry.clear_in_flight(lock_key, my_flight)
                my_flight.done.set()

    async def stream_ensure(
        self,
        *,
        scope: SyncScope,
        item_types: Sequence[str],
        handler: DomainSyncHandler,
        mgmt_name: str | None = None,
        domains: Sequence[str] | str | None = None,
        include_global: bool = False,
        mode: CacheMode = "smart",
        cache_ttl: float | None = None,
        lock_ttl_seconds: float = 300.0,
    ) -> AsyncIterator[SyncProgressEvent]:
        """Stream `SyncProgressEvent` items while synchronizing target domains concurrently per MDS member."""
        target_domains = await self.resolve_target_domains(
            mgmt_name=mgmt_name,
            domains=domains,
            include_global=include_global,
            mode=mode,
        )
        type_list = list(item_types)
        eff_ttl = float(cache_ttl) if cache_ttl is not None else float(self._settings.cache_ttl)

        started_msg = f"Starting {scope} sync (mode={mode}) across {len(target_domains)} domain(s)."
        logger.debug(
            started_msg,
            scope=scope,
            mgmt_name=mgmt_name,
            mode=mode,
            domain_count=len(target_domains),
        )
        yield SyncStartedEvent(
            scope=scope,
            mgmt_name=mgmt_name,
            message=started_msg,
            total=len(target_domains),
            details={
                "mode": mode,
                "item_types": type_list,
                "domain_count": len(target_domains),
            },
        )

        failed_domains, discovery_fail_events = await collect_discovery_failures(
            cache=self._cache,
            domain_service=self._domain_service,
            scope=scope,
            mgmt_name=mgmt_name,
            domains=domains,
            target_domains=target_domains,
            mode=mode,
        )
        for fail_ev in discovery_fail_events:
            yield fail_ev

        if not target_domains:
            empty_msg = (
                f"Completed {scope} sync: 0 refreshed, 0 skipped, {len(failed_domains)} failed."
                if failed_domains
                else f"Completed {scope} sync: 0 domains targeted."
            )
            logger.debug(
                empty_msg,
                scope=scope,
                mgmt_name=mgmt_name,
                refreshed=0,
                skipped=0,
                failed=len(failed_domains),
            )
            yield SyncCompletedEvent(
                scope=scope,
                mgmt_name=mgmt_name,
                message=empty_msg,
                processed=0,
                total=0,
                details={
                    "refreshed_domains": [],
                    "skipped_domains": [],
                    "failed_domains": dict(failed_domains),
                    "total_items": 0,
                },
            )
            return

        mds_groups: dict[str, list[DomainInfo]] = defaultdict(list)
        for dom in target_domains:
            ep = self._settings.servers.get(dom.mgmt_name)
            fallback_host = ep.host if ep is not None else dom.mgmt_name
            mds_key = canonicalize_host(resolve_domain_mds_host(dom, fallback_host))
            mds_groups[mds_key].append(dom)

        per_mds_concurrency = self._settings.domain_sync_concurrency
        sync_registry = self._get_sync_registry()
        req_types_set = frozenset(type_list)
        queue: asyncio.Queue[SyncProgressEvent | None] = asyncio.Queue()

        refreshed_domains: list[str] = []
        skipped_domains: list[str] = []
        total_items_box = [0]
        state_lock = asyncio.Lock()

        async def _emit(ev: SyncProgressEvent) -> None:
            ev_mgmt = getattr(ev, "mgmt_name", mgmt_name)
            ev_dom = getattr(ev, "domain", None)
            if isinstance(ev, DomainSyncFailedEvent):
                logger.warning(ev.message, scope=scope, mgmt_name=ev_mgmt, domain=ev_dom, error=ev.error)
            else:
                logger.debug(ev.message, scope=scope, mgmt_name=ev_mgmt, domain=ev_dom)
            await queue.put(ev)

        async def _run_mds_group(mds_key: str, group_domains: list[DomainInfo]) -> None:
            is_reentrant = (id(sync_registry), mds_key) in _HELD_MDS_PERMITS.get()
            sem = (
                asyncio.Semaphore(1) if is_reentrant else sync_registry.get_mds_semaphore(mds_key, per_mds_concurrency)
            )
            try:
                async with asyncio.TaskGroup() as tg:
                    for d in group_domains:
                        tg.create_task(
                            self._sync_single_domain(
                                dom=d,
                                mds_key=mds_key,
                                sem=sem,
                                is_reentrant=is_reentrant,
                                scope=scope,
                                type_list=type_list,
                                req_types_set=req_types_set,
                                handler=handler,
                                mode=mode,
                                cache_ttl=cache_ttl,
                                eff_ttl=eff_ttl,
                                lock_ttl_seconds=lock_ttl_seconds,
                                sync_registry=sync_registry,
                                state_lock=state_lock,
                                refreshed_domains=refreshed_domains,
                                skipped_domains=skipped_domains,
                                failed_domains=failed_domains,
                                total_items_box=total_items_box,
                                emit=_emit,
                            )
                        )
            except* ServerIdentityError as eg:
                raise eg.exceptions[0] from None

        async def _coordinator_runner() -> None:
            try:
                try:
                    async with asyncio.TaskGroup() as tg:
                        for mds_key, group in mds_groups.items():
                            tg.create_task(_run_mds_group(mds_key, group))
                except* ServerIdentityError as eg:
                    raise eg.exceptions[0] from None
            finally:
                await queue.put(None)

        runner_task = asyncio.create_task(_coordinator_runner())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
            await runner_task
        finally:
            if not runner_task.done():
                runner_task.cancel()
                with _suppress(asyncio.CancelledError, Exception):
                    await runner_task

        total_items = total_items_box[0]
        completed_msg = (
            f"Completed {scope} sync: {len(refreshed_domains)} refreshed, "
            f"{len(skipped_domains)} skipped, {len(failed_domains)} failed."
        )
        logger.debug(
            completed_msg,
            scope=scope,
            mgmt_name=mgmt_name,
            refreshed=len(refreshed_domains),
            skipped=len(skipped_domains),
            failed=len(failed_domains),
            total_items=total_items,
        )

        yield SyncCompletedEvent(
            scope=scope,
            mgmt_name=mgmt_name,
            processed=total_items,
            total=total_items,
            message=completed_msg,
            details={
                "refreshed_domains": list(refreshed_domains),
                "skipped_domains": list(skipped_domains),
                "failed_domains": dict(failed_domains),
                "total_items": total_items,
            },
        )

    @traced(module=_SYNC_MODULE)
    async def ensure(
        self,
        *,
        scope: SyncScope,
        item_types: Sequence[str],
        handler: DomainSyncHandler,
        mgmt_name: str | None = None,
        domains: Sequence[str] | str | None = None,
        include_global: bool = False,
        mode: CacheMode = "smart",
        cache_ttl: float | None = None,
        lock_ttl_seconds: float = 300.0,
    ) -> RefreshOutcome:
        """Synchronize target domains and return the aggregated `RefreshOutcome`."""
        refreshed_domains: list[str] = []
        skipped_domains: list[str] = []
        failed_domains: dict[str, str] = {}
        total_items = 0

        async for event in self.stream_ensure(
            scope=scope,
            item_types=item_types,
            handler=handler,
            mgmt_name=mgmt_name,
            domains=domains,
            include_global=include_global,
            mode=mode,
            cache_ttl=cache_ttl,
            lock_ttl_seconds=lock_ttl_seconds,
        ):
            if isinstance(event, SyncCompletedEvent):
                refreshed_domains = list(event.details.get("refreshed_domains") or [])
                skipped_domains = list(event.details.get("skipped_domains") or [])
                failed_domains = dict(event.details.get("failed_domains") or {})
                total_items = int(event.details.get("total_items") or 0)

        return RefreshOutcome(
            scope=scope,
            refreshed_domains=refreshed_domains,
            skipped_domains=skipped_domains,
            failed_domains=failed_domains,
            total_items=total_items,
        )


__all__ = [
    "DomainProbeResult",
    "DomainSyncCoordinator",
    "DomainSyncHandler",
]
