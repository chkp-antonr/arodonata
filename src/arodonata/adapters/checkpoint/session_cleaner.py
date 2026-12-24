"""Stale and abandoned Check Point Web API session cleaner (`SessionCleaner`)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

from arodonata.adapters.checkpoint.rate_limiter import RateLimiter
from arodonata.adapters.checkpoint.target_resolver import logger
from arodonata.adapters.checkpoint.transport import ApiTransport
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import AuthContext, get_auth_context, normalize_domain_key
from arodonata.core.errors import (
    ApiTimeoutError,
    AuthenticationError,
    MissingConfigurationError,
    RateLimitTimeoutError,
    ServerIdentityError,
    TransportError,
    ValidationError,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.domains import SIDCacheEntry
from arodonata.core.ports import SidCachePort
from arodonata.core.telemetry import span_attrs, traced

if TYPE_CHECKING:
    from arodonata.adapters.checkpoint.sessions import LoginCoordinator


def _safe_int(value: Any) -> int | None:
    """Coerce an integer or integer string, returning `None` for booleans or malformed values."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            # DA-012 (SCN-SESS-022-4): a blank counter is unknown, not zero; unknown counters must
            # never qualify a session as discardable.
            return None
        try:
            return int(cleaned)
        except ValueError:
            return None
    return None


class SessionCleaner:
    """Cleans up stale or abandoned Check Point API sessions on startup and max-sessions refusal.

    Invariants:
    - Opens a temporary read-write cleanup session, discards only Arodonata-owned sessions
      with `changes == 0` and `locks == 0`, and ALWAYS logs out that temporary read-write
      session via `logout_sid` without ever seeding a read-write SID into `arodonata_sid_cache`.
    - When `ArodonataClient` / `AMgmtClient` enters in `"dynamic"` auth mode before any
      administrator credentials have been supplied, startup session cleanup is skipped
      without raising an authentication error.
    """

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        login_coordinator: LoginCoordinator,
        transport: ApiTransport,
        cache: SidCachePort,
        rate_limiter: RateLimiter,
    ) -> None:
        self._settings = settings
        self._login_coordinator = login_coordinator
        self._transport = transport
        self._cache = cache
        self._rate_limiter = rate_limiter
        self._startup_tasks: set[asyncio.Task[Any]] = set()

    @property
    def startup_tasks(self) -> set[asyncio.Task[Any]]:
        """Currently running startup cleanup tasks."""
        return set(self._startup_tasks)

    def _is_cold_dynamic_mode(self, *, auth: AuthContext | None = None) -> bool:
        """Return `True` when dynamic auth mode has no explicit, contextual, or provider credentials."""
        return (
            self._settings.auth_mode == "dynamic"
            and auth is None
            and get_auth_context() is None
            and not self._login_coordinator.has_dynamic_auth_provider()
        )

    def schedule_startup_cleanup(self) -> list[asyncio.Task[bool]]:
        """Schedule startup stale-session cleanup for all configured servers when static credentials exist."""
        if self._is_cold_dynamic_mode():
            return []

        tasks: list[asyncio.Task[bool]] = []
        for mgmt_name in self._settings.servers:
            if not self._login_coordinator.has_static_credentials(mgmt_name):
                continue
            task = asyncio.create_task(self.cleanup_server_sessions(mgmt_name))
            self._startup_tasks.add(task)

            def _on_startup_done(t: asyncio.Task[bool], server: str = mgmt_name) -> None:
                self._startup_tasks.discard(t)
                if not t.cancelled():
                    exc = t.exception()
                    if exc is not None:
                        logger.warning(
                            f"Startup session cleanup failed for '{server}': {exc}",
                            mgmt_name=server,
                        )

            task.add_done_callback(_on_startup_done)
            tasks.append(task)
        return tasks

    @traced
    async def run_startup_cleanup(self) -> dict[str, bool]:
        """Run startup session cleanup across all configured servers (skipping in cold dynamic mode)."""
        if self._is_cold_dynamic_mode():
            span_attrs(startup_cleanup_skipped=True, reason="dynamic_auth_mode")
            return {}

        outcomes: dict[str, bool] = {}
        for mgmt_name in self._settings.servers:
            if not self._login_coordinator.has_static_credentials(mgmt_name):
                continue
            outcomes[mgmt_name] = await self.cleanup_server_sessions(mgmt_name)
        return outcomes

    @staticmethod
    def _is_discardable(
        sess_obj: Mapping[str, Any],
        *,
        self_uid: str | None,
        identity: str,
        cached_by_uid: Mapping[str, SIDCacheEntry],
        is_fresh_fn: Callable[[SIDCacheEntry], bool],
    ) -> tuple[bool, SIDCacheEntry | None]:
        """Return `(True, cached_entry)` when `sess_obj` is an Arodonata-owned clean stale session."""
        target_uid = sess_obj.get("uid")
        if not isinstance(target_uid, str) or not target_uid or target_uid == self_uid:
            return False, None
        app_name = str(sess_obj.get("application") or "").strip().lower()
        sess_name = str(sess_obj.get("session-name") or "").strip().lower()
        if not (app_name == "arodonata" or sess_name.startswith("arodonata")):
            return False, None
        # DA-012 (SCN-SESS-022-4): missing, `bool`, or malformed `changes`/`locks` are treated as
        # unknown (`None`) and therefore NOT discardable; only explicit integer `0` qualifies.
        changes = _safe_int(sess_obj.get("changes"))
        locks = _safe_int(sess_obj.get("locks"))
        if changes != 0 or locks != 0:
            return False, None
        cached_entry = cached_by_uid.get(target_uid)
        if cached_entry is not None and (is_fresh_fn(cached_entry) or cached_entry.auth_identity != identity):
            return False, None
        return True, cached_entry

    async def _fetch_sessions_page(
        self,
        *,
        mgmt_name: str,
        dom_key: str,
        pinned_ip: str,
        mds_ip: str,
        port: int,
        sid: str,
        tls_identity_host: str | None,
        page_limit: int,
        offset: int,
    ) -> ApiCallResult | None:
        """Fetch one `show-sessions` page, logging redacted warnings and returning `None` on failure."""
        try:
            async with self._rate_limiter.slot(mds_ip):
                res = await self._transport.execute(
                    pinned_ip,
                    "show-sessions",
                    {
                        "details-level": "standard",
                        "limit": page_limit,
                        "offset": offset,
                        "view-published-sessions": False,
                    },
                    port=port,
                    sid=sid,
                    timeout=self._settings.api_timeout,
                    tls_identity_host=tls_identity_host,
                )
        except ServerIdentityError:
            raise
        except (TransportError, ApiTimeoutError, ValidationError, RateLimitTimeoutError) as exc:
            logger.warning(
                f"Session cleanup aborted during show-sessions on '{mgmt_name}:{dom_key}': "
                f"{redact_sid(str(exc), (sid,))}",
                mgmt_name=mgmt_name,
                domain=dom_key,
            )
            return None
        if not res.success:
            err_text = redact_sid(res.error_message or f"HTTP {res.status_code}", (sid,))
            logger.warning(
                f"Session cleanup aborted on '{mgmt_name}:{dom_key}': show-sessions failed ({err_text}).",
                mgmt_name=mgmt_name,
                domain=dom_key,
                error_code=res.error_code,
            )
            return None
        return res

    async def _discard_and_evict(
        self,
        *,
        mgmt_name: str,
        dom_key: str,
        pinned_ip: str,
        mds_ip: str,
        port: int,
        sid: str,
        tls_identity_host: str | None,
        target_uid: str,
        cached_entry: SIDCacheEntry | None,
    ) -> None:
        """Discard one stale session UID and evict its cache row only when discard succeeds."""
        logger.debug(
            f"Discarding stale session uid={target_uid} on '{mgmt_name}:{dom_key}'.",
            mgmt_name=mgmt_name,
            domain=dom_key,
            session_uid=target_uid,
        )
        try:
            async with self._rate_limiter.slot(mds_ip):
                discard_res = await self._transport.execute(
                    pinned_ip,
                    "discard",
                    {"uid": target_uid},
                    port=port,
                    sid=sid,
                    timeout=self._settings.api_timeout,
                    tls_identity_host=tls_identity_host,
                )
        except ServerIdentityError:
            raise
        except (TransportError, ApiTimeoutError, RateLimitTimeoutError) as exc:
            logger.warning(
                f"Failed to discard stale session uid={target_uid} on '{mgmt_name}:{dom_key}': "
                f"{redact_sid(str(exc), (sid,))}",
                mgmt_name=mgmt_name,
                domain=dom_key,
                session_uid=target_uid,
            )
            return

        if not discard_res.success:
            err_msg = redact_sid(discard_res.error_message or f"HTTP {discard_res.status_code}", (sid,))
            logger.warning(
                f"Failed to discard stale session uid={target_uid} on '{mgmt_name}:{dom_key}': {err_msg}",
                mgmt_name=mgmt_name,
                domain=dom_key,
                session_uid=target_uid,
                error_code=discard_res.error_code,
            )
            return

        if cached_entry is not None:
            logged_out = False
            if cached_entry.sid:
                try:
                    logged_out = await self._login_coordinator.logout_sid(
                        cached_entry.mgmt_name,
                        cached_entry.sid,
                        server_ip=cached_entry.server_ip,
                    )
                except ServerIdentityError:
                    raise
                except Exception:
                    logged_out = False
            if not logged_out:
                await self._login_coordinator.evict_cached_sid(
                    cached_entry.mgmt_name,
                    cached_entry.domain_name,
                    auth_identity=cached_entry.auth_identity,
                    row_id=cached_entry.id or None,
                )

    @traced
    async def cleanup_server_sessions(
        self,
        mgmt_name: str,
        *,
        domain: str | None = None,
        auth: AuthContext | None = None,
    ) -> bool:
        """Inspect open Web API sessions on `mgmt_name` and discard stale/abandoned sessions."""
        if self._is_cold_dynamic_mode(auth=auth):
            return False

        dom_key = normalize_domain_key(domain)
        self._login_coordinator.get_server_endpoint(mgmt_name)
        span_attrs(mgmt_name=mgmt_name, domain=dom_key)

        try:
            resolved_auth = await self._login_coordinator.resolve_credentials(
                mgmt_name,
                domain,
                explicit_auth=auth,
            )
        except (AuthenticationError, MissingConfigurationError) as exc:
            logger.warning(
                f"Session cleanup skipped for '{mgmt_name}:{dom_key}': {exc}",
                mgmt_name=mgmt_name,
                domain=dom_key,
            )
            return False
        identity = resolved_auth.identity_key_for(self._settings.sid_cache_encryption_key)

        # Open a dedicated session to inspect/discard stale sessions (never recurse on max-sessions)
        try:
            (
                sid,
                server_ip,
                session_uid,
            ) = await self._login_coordinator.create_dedicated_session(
                mgmt_name,
                domain,
                auth=resolved_auth,
                session_name="arodonata-session-cleaner",
                allow_max_sessions_cleanup=False,
            )
        except ServerIdentityError:
            raise
        except (
            AuthenticationError,
            TransportError,
            ApiTimeoutError,
            ValidationError,
            RateLimitTimeoutError,
        ) as exc:
            logger.warning(
                f"Session cleanup skipped for '{mgmt_name}:{dom_key}': {exc}",
                mgmt_name=mgmt_name,
                domain=dom_key,
            )
            return False

        max_cleanup_pages = 200
        page_limit = 100
        offset = 0
        seen_uids: set[str] = set()

        try:
            pinned = await self._login_coordinator.resolve_pinned_target(
                mgmt_name,
                domain,
                explicit_server_ip=server_ip,
                sid=sid,
            )
            pinned_ip, mds_ip, port, tls_identity_host = (
                pinned.target_ip,
                pinned.mds_ip,
                pinned.port,
                pinned.tls_identity_host,
            )
            cached_sids = await self._login_coordinator.list_cached_sids(mgmt_name=mgmt_name)
            cached_by_uid = {entry.session_uid: entry for entry in cached_sids if entry.session_uid}

            discard_targets: list[tuple[str, SIDCacheEntry | None]] = []
            truncated = False
            completed_pages = False

            for _page_idx in range(max_cleanup_pages):
                res = await self._fetch_sessions_page(
                    mgmt_name=mgmt_name,
                    dom_key=dom_key,
                    pinned_ip=pinned_ip,
                    mds_ip=mds_ip,
                    port=port,
                    sid=sid,
                    tls_identity_host=tls_identity_host,
                    page_limit=page_limit,
                    offset=offset,
                )
                if res is None:
                    truncated = True
                    break

                raw_total = res.data.get("total")
                total_sessions = (
                    int(raw_total)
                    if isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0
                    else None
                )
                sessions_list = res.data.get("objects")
                if not isinstance(sessions_list, list) or not sessions_list:
                    # DA-012 (SCN-SESS-024-4): an empty page terminates discovery legitimately only
                    # when no server total is known or unique coverage already reached it; an empty
                    # page below the advertised total is truncation, not completion.
                    if total_sessions is None or len(seen_uids) >= total_sessions:
                        completed_pages = True
                    else:
                        logger.warning(
                            f"Session cleanup truncated on '{mgmt_name}:{dom_key}': empty show-sessions page "
                            f"at offset {offset} with only {len(seen_uids)} of total {total_sessions} sessions seen.",
                            mgmt_name=mgmt_name,
                            domain=dom_key,
                            offset=offset,
                        )
                        truncated = True
                    break

                new_unique = 0
                for sess_obj in sessions_list:
                    if not isinstance(sess_obj, dict):
                        continue
                    target_uid = sess_obj.get("uid")
                    if isinstance(target_uid, str) and target_uid:
                        if target_uid in seen_uids:
                            continue
                        seen_uids.add(target_uid)
                        new_unique += 1
                    else:
                        new_unique += 1
                    should_discard, cached_entry = self._is_discardable(
                        sess_obj,
                        self_uid=session_uid,
                        identity=identity,
                        cached_by_uid=cached_by_uid,
                        is_fresh_fn=self._login_coordinator.is_sid_entry_fresh,
                    )
                    if should_discard and isinstance(target_uid, str):
                        discard_targets.append((target_uid, cached_entry))

                if new_unique == 0:
                    logger.warning(
                        f"Session cleanup truncated on '{mgmt_name}:{dom_key}': duplicate show-sessions page at offset {offset}.",
                        mgmt_name=mgmt_name,
                        domain=dom_key,
                        offset=offset,
                    )
                    truncated = True
                    break

                offset += len(sessions_list)
                if total_sessions is not None:
                    if offset >= total_sessions:
                        # DA-012 (SCN-SESS-024-4): offset-based termination must still reconcile unique
                        # UID coverage against the advertised total before declaring completion.
                        if len(seen_uids) >= total_sessions:
                            completed_pages = True
                        else:
                            logger.warning(
                                f"Session cleanup truncated on '{mgmt_name}:{dom_key}': pagination reached offset "
                                f"{offset} but only {len(seen_uids)} unique of total {total_sessions} sessions were seen.",
                                mgmt_name=mgmt_name,
                                domain=dom_key,
                                offset=offset,
                            )
                            truncated = True
                        break
                elif len(sessions_list) < page_limit:
                    completed_pages = True
                    break

            if not completed_pages and not truncated:
                logger.warning(
                    f"Session cleanup truncated on '{mgmt_name}:{dom_key}': reached {max_cleanup_pages}-page ceiling at offset {offset}.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                    offset=offset,
                )
                truncated = True

            if not completed_pages:
                if discard_targets:
                    # DA-012 / DA-017 (SCN-SESS-024-4): discards are the dangerous direction – when
                    # session discovery was incomplete (including 200-page ceiling exhaustion), skip
                    # every discard so partially observed ownership can never lead to discarding a
                    # session whose full context was missed.
                    logger.warning(
                        f"Suppressing {len(discard_targets)} session discard(s) on '{mgmt_name}:{dom_key}': "
                        "show-sessions discovery was incomplete.",
                        mgmt_name=mgmt_name,
                        domain=dom_key,
                        suppressed_discards=len(discard_targets),
                    )
                return False

            for target_uid, cached_entry in discard_targets:
                await self._discard_and_evict(
                    mgmt_name=mgmt_name,
                    dom_key=dom_key,
                    pinned_ip=pinned_ip,
                    mds_ip=mds_ip,
                    port=port,
                    sid=sid,
                    tls_identity_host=tls_identity_host,
                    target_uid=target_uid,
                    cached_entry=cached_entry,
                )

            return True
        finally:
            await asyncio.shield(self._login_coordinator.logout_sid(mgmt_name, sid, server_ip=server_ip))

    async def drain_startup_tasks(self, timeout: float = 5.0) -> None:
        """Wait up to `timeout` seconds for any background startup cleanup tasks to finish."""
        pending = [t for t in self._startup_tasks if not t.done()]
        if not pending:
            return
        _done, still_pending = await asyncio.wait(pending, timeout=timeout)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)


__all__ = ["SessionCleaner"]
