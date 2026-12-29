"""Domain staleness probing, session cleanliness verification, and discovery helpers (`probe.py`)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime
from typing import Protocol

import arlogi

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import get_write_session
from arodonata.core.errors import (
    DirtySessionError,
    InvalidCredentialsError,
    ServerIdentityError,
    redact_sid,
)
from arodonata.core.events import DomainSyncFailedEvent, SyncProgressEvent
from arodonata.core.models.common import CacheMode, SyncScope, parse_cp_publish_timestamp
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.core.ports import ApiPort, DomainCachePort, SidCachePort, SyncStatePort
from arodonata.core.primitives import normalize_str_sequence
from arodonata.core.services.domain_service import SYSTEM_DOMAIN_KEY, DomainService
from arodonata.core.telemetry import span_attrs

logger = arlogi.get_logger("arodonata.core.services.sync_coordinator")


class _SyncCoordinatorCachePort(DomainCachePort, SidCachePort, SyncStatePort, Protocol):
    """Cache capabilities required by `DomainSyncCoordinator`."""


class DomainProbeResult:
    """Result of probing a single `(mgmt_name, domain_name)` for staleness across `item_types`."""

    def __init__(
        self,
        *,
        mgmt_name: str,
        domain: DomainInfo,
        stale_types: list[str],
        fresh_types: list[str],
        existing_states: dict[str, DomainSyncState],
        remote_published_at: datetime | None = None,
        remote_session_uid: str | None = None,
        probe_error: Exception | None = None,
        probe_started_at: datetime | None = None,
        invalidation_seq_at_start: int = 0,
        invalidation_at_start: tuple[datetime | None, int] = (None, 0),
        verified_remote: bool = False,
    ) -> None:
        self.mgmt_name = mgmt_name
        self.domain = domain
        self.stale_types = stale_types
        self.fresh_types = fresh_types
        self.existing_states = existing_states
        self.remote_published_at = remote_published_at
        self.remote_session_uid = remote_session_uid
        self.probe_error = probe_error
        self.probe_started_at = probe_started_at
        self.invalidation_seq_at_start = invalidation_seq_at_start
        self.invalidation_at_start = invalidation_at_start
        self.verified_remote = verified_remote

    @property
    def is_stale(self) -> bool:
        """Return `True` if any requested `item_type` is stale or the probe failed."""
        return bool(self.stale_types) or self.probe_error is not None


DomainSyncHandler = Callable[
    [DomainProbeResult, Callable[[SyncProgressEvent], Awaitable[None]]],
    Awaitable[int],
]


def collect_active_write_sids(
    mgmt_name: str | None = None,
    *,
    extra_sids: Sequence[str] | None = None,
) -> list[str]:
    """Collect active management-server `WriteSession` SIDs and caller-supplied SIDs for redaction."""
    collected: list[str] = []
    seen: set[str] = set()

    def _add(sid: str | None) -> None:
        if sid and sid not in seen:
            seen.add(sid)
            collected.append(sid)

    active_ws = get_write_session(mgmt_name=mgmt_name)
    if active_ws is not None:
        _add(active_ws.sid)
    if extra_sids:
        for sid in extra_sids:
            _add(sid)
    return collected


async def collect_known_sids(
    cache: SidCachePort | object | None,
    mgmt_name: str | None = None,
    *,
    extra_sids: Sequence[str] | None = None,
    api: object | None = None,
) -> list[str]:
    """Collect active cached SIDs, server-scoped write SIDs, and extra SIDs for strict error redaction (`W22`)."""
    collected: list[str] = []
    seen: set[str] = set()

    def _add(sid: str | None) -> None:
        if sid and sid not in seen:
            seen.add(sid)
            collected.append(sid)

    list_sids_fn = getattr(cache, "list_sids", None) if cache is not None else None
    if callable(list_sids_fn):
        try:
            entries = await list_sids_fn(mgmt_name=mgmt_name)
            for entry in entries:
                _add(getattr(entry, "sid", None))
        except Exception:
            pass
    list_known_fn = getattr(api, "list_known_sids", None) if api is not None else None
    if callable(list_known_fn):
        try:
            for sid in await list_known_fn(mgmt_name=mgmt_name):
                _add(sid)
        except Exception:
            pass
    for sid in collect_active_write_sids(mgmt_name=mgmt_name, extra_sids=extra_sids):
        _add(sid)
    return collected


async def resolve_target_domains(
    *,
    settings: ArodonataSettings,
    cache: _SyncCoordinatorCachePort,
    domain_service: DomainService,
    now_fn: Callable[[], datetime],
    mgmt_name: str | None = None,
    domains: Sequence[str] | str | None = None,
    include_global: bool = False,
    mode: CacheMode = "smart",
) -> list[DomainInfo]:
    """Resolve the list of `DomainInfo` targets for a synchronization run."""
    domain_names: list[str] | None = normalize_str_sequence(domains) if domains is not None else None

    want_global = include_global or (domain_names is not None and "Global" in domain_names)
    dom_mode: CacheMode = "cache" if mode == "cache" else "smart"
    all_domains = await domain_service.get_domains(
        mgmt_name=mgmt_name,
        include_global=want_global,
        cache_mode=dom_mode,
    )

    # In cache mode, if no domains were discovered yet but explicit domain names were passed,
    # synthesize lightweight DomainInfo placeholders so cached object queries still work.
    # DA-018 (SCN-CACHE-030-1): Placeholder synthesis is restricted to `mode == "cache"` so live-sync
    # modes (`smart`, `smart-fast`, `force`) never fabricate domains after a cold discovery failure.
    if mode == "cache" and not all_domains and domain_names:
        target_mgmts = domain_service.resolve_mgmt_names(mgmt_name)
        synthesized: list[DomainInfo] = []
        for m_name in target_mgmts:
            ep = settings.servers.get(m_name)
            host = ep.host if ep is not None else None
            for d_name in domain_names:
                cached_dom = await cache.get_domain(m_name, d_name)
                if cached_dom is not None:
                    synthesized.append(cached_dom)
                else:
                    synthesized.append(
                        DomainInfo(
                            mgmt_name=m_name,
                            uid=f"domain:{m_name}:{d_name}",
                            name=d_name,
                            active_ip=host,
                            active_mds_ip=host,
                            is_global=(d_name == "Global"),
                        )
                    )
        return synthesized

    if domain_names is not None:
        name_set = set(domain_names)
        matched = [d for d in all_domains if d.name in name_set]
        if not name_set.issubset({d.name for d in matched}) and mode != "cache":
            target_mgmts = domain_service.resolve_mgmt_names(mgmt_name)
            now = now_fn()
            should_force_retry = False
            for m_name in target_mgmts:
                failed_at = domain_service._tracker.last_failed_at(m_name)
                if failed_at is not None and abs((now - failed_at).total_seconds()) <= 5.0:
                    continue
                dom_sync = await cache.get_sync_state(m_name, SYSTEM_DOMAIN_KEY, "domains", "*")
                if (
                    failed_at is None
                    and dom_sync is not None
                    and dom_sync.status == "failed"
                    and dom_sync.synced_at is not None
                    and abs((now - dom_sync.synced_at).total_seconds()) <= 5.0
                ):
                    continue
                should_force_retry = True
                break
            if should_force_retry:
                all_domains = await domain_service.get_domains(
                    mgmt_name=mgmt_name,
                    include_global=want_global,
                    cache_mode="force",
                )
                matched = [d for d in all_domains if d.name in name_set]
        return matched

    return all_domains


async def verify_session_clean(
    *,
    api: ApiPort,
    cache: SidCachePort,
    mgmt_name: str,
    domain_name: str,
) -> None:
    """Verify that the shared read session for `(mgmt_name, domain_name)` has no uncommitted changes."""
    span_attrs(mgmt_name=mgmt_name, domain=domain_name)
    res = await api.api_call(
        mgmt_name,
        "show-session",
        {},
        domain=domain_name,
    )
    if not res.success:
        known_sids = await collect_known_sids(cache, mgmt_name, api=api)
        safe_err = redact_sid(
            res.error_message or f"show-session failed with HTTP {res.status_code}",
            known_sids=known_sids,
        )
        raise DirtySessionError(f"Failed to verify session cleanliness on {mgmt_name!r} ({domain_name!r}): {safe_err}")

    data = res.data if isinstance(res.data, dict) else {}
    locks = int(data.get("locks") or 0)
    changes = int(data.get("changes") or 0)
    unpub_changes = int(data.get("number-of-published-changes") or 0)

    if locks != 0 or changes != 0 or unpub_changes != 0:
        raise DirtySessionError(
            f"Shared session on {mgmt_name!r} ({domain_name!r}) is dirty "
            f"(locks={locks}, changes={changes}, number-of-published-changes={unpub_changes}). "
            "Refusing to overwrite shared cache from a dirty session."
        )


async def probe_domain_staleness(
    *,
    api: ApiPort,
    cache: _SyncCoordinatorCachePort,
    settings: ArodonataSettings,
    now_fn: Callable[[], datetime],
    effective_invalidation_fn: Callable[[str, str | None], tuple[datetime | None, int]],
    is_slice_invalidated_fn: Callable[[str, str, str, str, datetime | None], bool],
    record_slice_synced_fn: Callable[..., None],
    domain: DomainInfo,
    scope: SyncScope,
    item_types: Sequence[str],
    mode: CacheMode = "smart",
    cache_ttl: float | None = None,
) -> DomainProbeResult:
    """Determine which `item_types` are stale for `domain` under `scope` and `mode`."""
    mgmt_name = domain.mgmt_name
    dom_name = domain.name
    type_list = list(item_types)
    span_attrs(
        mgmt_name=mgmt_name,
        domain=dom_name,
        scope=scope,
        mode=mode,
        item_types=type_list,
    )

    existing_states: dict[str, DomainSyncState] = {}
    for item_type in type_list:
        st = await cache.get_sync_state(mgmt_name, dom_name, scope, item_type)
        if st is not None:
            existing_states[item_type] = st

    if mode == "cache":
        inv_start = effective_invalidation_fn(mgmt_name, dom_name)
        return DomainProbeResult(
            mgmt_name=mgmt_name,
            domain=domain,
            stale_types=[],
            fresh_types=type_list,
            existing_states=existing_states,
            invalidation_seq_at_start=inv_start[1],
            invalidation_at_start=inv_start,
        )

    now = now_fn()
    eff_ttl = float(cache_ttl) if cache_ttl is not None else float(settings.cache_ttl)

    if mode in ("smart", "smart-fast") and eff_ttl > 0:
        all_within_ttl = True
        for item_type in type_list:
            st = existing_states.get(item_type)
            if st is None or st.status != "ok" or st.synced_at is None:
                all_within_ttl = False
                break
            if is_slice_invalidated_fn(mgmt_name, dom_name, scope, item_type, st.synced_at):
                all_within_ttl = False
                break
            age = (now - st.synced_at).total_seconds()
            if age >= eff_ttl:
                all_within_ttl = False
                break
        if all_within_ttl:
            inv_start = effective_invalidation_fn(mgmt_name, dom_name)
            return DomainProbeResult(
                mgmt_name=mgmt_name,
                domain=domain,
                stale_types=[],
                fresh_types=type_list,
                existing_states=existing_states,
                probe_started_at=now,
                invalidation_seq_at_start=inv_start[1],
                invalidation_at_start=inv_start,
            )

    probe_started_at = now
    inv_before = effective_invalidation_fn(mgmt_name, dom_name)
    inv_seq_before = inv_before[1]

    try:
        res = await api.api_call(
            mgmt_name,
            "show-last-published-session",
            {},
            domain=dom_name,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        return DomainProbeResult(
            mgmt_name=mgmt_name,
            domain=domain,
            stale_types=type_list,
            fresh_types=[],
            existing_states=existing_states,
            probe_error=exc,
            probe_started_at=probe_started_at,
            invalidation_seq_at_start=inv_seq_before,
            invalidation_at_start=inv_before,
        )

    if not res.success:
        err_msg = res.error_message or f"show-last-published-session failed with HTTP {res.status_code}"
        err_code = (res.error_code or "").lower()
        is_never_published = "no published session" in err_msg.lower() or "generic_err_object_not_found" in err_code
        if not is_never_published:
            probe_exc: Exception
            if "credential" in err_msg.lower() or "authentication" in err_msg.lower():
                probe_exc = InvalidCredentialsError(err_msg)
            else:
                probe_exc = RuntimeError(err_msg)
            return DomainProbeResult(
                mgmt_name=mgmt_name,
                domain=domain,
                stale_types=type_list,
                fresh_types=[],
                existing_states=existing_states,
                probe_error=probe_exc,
                probe_started_at=probe_started_at,
                invalidation_seq_at_start=inv_seq_before,
                invalidation_at_start=inv_before,
            )
        data = {}
    else:
        data = res.data if isinstance(res.data, dict) else {}
    remote_pub_at = parse_cp_publish_timestamp(data.get("publish-time") or data.get("last-modify-time"))
    remote_uid_raw = data.get("uid")
    remote_uid = str(remote_uid_raw) if isinstance(remote_uid_raw, str) and remote_uid_raw else None

    if mode == "force":
        return DomainProbeResult(
            mgmt_name=mgmt_name,
            domain=domain,
            stale_types=type_list,
            fresh_types=[],
            existing_states=existing_states,
            remote_published_at=remote_pub_at,
            remote_session_uid=remote_uid,
            probe_started_at=probe_started_at,
            invalidation_seq_at_start=inv_seq_before,
            invalidation_at_start=inv_before,
            verified_remote=True,
        )

    stale_types: list[str] = []
    fresh_types: list[str] = []

    for item_type in type_list:
        st = existing_states.get(item_type)
        if st is None:
            stale_types.append(item_type)
            continue
        if st.status != "ok":
            can_recover_failed = (
                st.last_published_at is not None
                and st.object_count > 0
                and "dirty" not in (st.last_error or "").lower()
            )
            if not can_recover_failed:
                stale_types.append(item_type)
                continue

        if remote_pub_at is not None:
            if st.last_published_at is None or st.last_published_at != remote_pub_at:
                stale_types.append(item_type)
                continue
            if remote_uid is not None and st.last_session_uid != remote_uid:
                stale_types.append(item_type)
                continue
        elif remote_uid is not None:
            if st.last_session_uid != remote_uid:
                stale_types.append(item_type)
                continue
        else:
            if st.last_published_at is not None or st.last_session_uid is not None:
                stale_types.append(item_type)
                continue

        fresh_types.append(item_type)

    invalidated_mid_probe = effective_invalidation_fn(mgmt_name, dom_name) != inv_before
    if fresh_types and not invalidated_mid_probe:
        verified_at = probe_started_at
        for f_type in fresh_types:
            st = existing_states[f_type]
            await cache.touch_sync_state_verified(
                mgmt_name,
                dom_name,
                scope,
                f_type,
                verified_at=verified_at,
                expected_status=st.status,
                expected_published_at=st.last_published_at,
                expected_session_uid=st.last_session_uid,
                new_published_at=remote_pub_at if remote_pub_at is not None else st.last_published_at,
                new_session_uid=remote_uid if remote_uid is not None else st.last_session_uid,
            )
        record_slice_synced_fn(mgmt_name, dom_name, scope, fresh_types, target_seq=inv_seq_before)

    return DomainProbeResult(
        mgmt_name=mgmt_name,
        domain=domain,
        stale_types=stale_types,
        fresh_types=fresh_types,
        existing_states=existing_states,
        remote_published_at=remote_pub_at,
        remote_session_uid=remote_uid,
        probe_started_at=probe_started_at,
        invalidation_seq_at_start=inv_seq_before,
        invalidation_at_start=inv_before,
        verified_remote=True,
    )


async def collect_discovery_failures(
    *,
    cache: _SyncCoordinatorCachePort,
    domain_service: DomainService,
    scope: SyncScope,
    mgmt_name: str | None,
    domains: Sequence[str] | str | None,
    target_domains: list[DomainInfo],
    mode: CacheMode,
) -> tuple[dict[str, str], list[DomainSyncFailedEvent]]:
    """Collect per-server domain-discovery failures when `mode != 'cache'`."""
    failed_domains: dict[str, str] = {}
    events: list[DomainSyncFailedEvent] = []
    if mode == "cache":
        return failed_domains, events

    explicit_dom_names: set[str] | None = (
        (set(normalize_str_sequence(domains)) or None) if domains is not None else None
    )
    # DA-018 (SCN-CACHE-030-1): Synthesized placeholder rows (`uid == f"domain:{mgmt_name}:{name}"`)
    # never count as cleanly resolved explicit domains, so a failed System Data discovery surfaces.
    matched_dom_names = {d.name for d in target_domains if d.uid != f"domain:{d.mgmt_name}:{d.name}"}
    all_explicit_resolved = explicit_dom_names is not None and explicit_dom_names.issubset(matched_dom_names)
    if all_explicit_resolved:
        return failed_domains, events

    target_mgmts = domain_service.resolve_mgmt_names(mgmt_name)
    for m_name in target_mgmts:
        dom_sync = await cache.get_sync_state(m_name, SYSTEM_DOMAIN_KEY, "domains", "*")
        if dom_sync is not None and dom_sync.status == "failed":
            known_sids = await collect_known_sids(cache, m_name, api=getattr(domain_service, "_api", None))
            err_str = redact_sid(
                dom_sync.last_error or f"Domain discovery failed on {m_name}",
                known_sids=known_sids,
            )
            dom_label = f"{m_name}:{SYSTEM_DOMAIN_KEY}"
            failed_domains[dom_label] = err_str
            fail_ev = DomainSyncFailedEvent(
                scope=scope,
                mgmt_name=m_name,
                domain=SYSTEM_DOMAIN_KEY,
                error=err_str,
                message=f"Failed to synchronize {dom_label}: {err_str}",
            )
            logger.warning(
                fail_ev.message,
                scope=scope,
                mgmt_name=m_name,
                domain=SYSTEM_DOMAIN_KEY,
                error=err_str,
            )
            events.append(fail_ev)
    return failed_domains, events


__all__ = [
    "DomainProbeResult",
    "DomainSyncHandler",
    "_SyncCoordinatorCachePort",
    "collect_active_write_sids",
    "collect_discovery_failures",
    "collect_known_sids",
    "logger",
    "probe_domain_staleness",
    "resolve_target_domains",
    "verify_session_clean",
]
