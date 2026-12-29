"""Staged session verification, provenance checking, and adoption (`arodonata.cpcrud._executor_staged`)."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

import arlogi

from arodonata.core.context import (
    AuthContext,
    UserContext,
    WriteSession,
    get_auth_context,
    get_user_context,
    normalize_domain_key,
    shielded_best_effort,
)
from arodonata.core.errors import CacheError, ServerIdentityError, SessionStateError, ValidationError, redact_sid
from arodonata.core.models.common import ApiCallResult
from arodonata.core.ports import ApiPort
from arodonata.cpcrud._executor_helpers import (
    _discard_and_logout_staged_info,
    _resolve_executor_owner_key,
    _select_staged_eviction_key,
)
from arodonata.cpcrud.models import DomainStamp, StagedSessionInfo

if TYPE_CHECKING:
    from arodonata.cpcrud._executor_lifecycle import StagedRegistryGuard

logger = arlogi.get_logger(__name__)


async def _verify_direct_sid(
    api: ApiPort,
    mgmt_name: str,
    domain: str | None,
    *,
    session_uid: str,
    candidate_sid: str,
    candidate_ip: str | None,
    expected_name_clean: str | None,
    current_user: str = "",
    allow_foreign: bool,
) -> tuple[str | None, str | None, ApiCallResult] | None:
    """Verify whether `candidate_sid` already points to an open, eligible `session_uid`."""
    try:
        verify_res = await api.api_call(
            mgmt_name,
            "show-session",
            {},
            domain=domain or None,
            sid=candidate_sid,
            server_ip=candidate_ip,
        )
        if verify_res.success and isinstance(verify_res.data, dict):
            s_uid = str(verify_res.data.get("uid") or "").strip()
            s_state = str(verify_res.data.get("state") or "").strip().lower()
            has_pub = bool(verify_res.data.get("publish-time"))
            if s_uid == session_uid:
                if s_state in ("published", "discarded") or has_pub:
                    return (
                        None,
                        None,
                        ApiCallResult(
                            success=False,
                            status_code=400,
                            error_code="session_not_open",
                            error_message=f"Staged session {session_uid} is already {s_state or 'published'}.",
                        ),
                    )
                if not allow_foreign:
                    if expected_name_clean is not None:
                        v_name = (
                            str(verify_res.data.get("name") or verify_res.data.get("session-name") or "")
                            .strip()
                            .lower()
                        )
                        if v_name != expected_name_clean:
                            return (
                                None,
                                None,
                                ApiCallResult(
                                    success=False,
                                    status_code=403,
                                    error_code="foreign_session_refused",
                                    error_message=(
                                        f"Refusing to adopt session {session_uid}: session name {v_name!r} "
                                        f"does not match expected_session_name {expected_name_clean!r}."
                                    ),
                                ),
                            )
                    s_user = str(verify_res.data.get("user-name") or verify_res.data.get("user") or "").strip().lower()
                    if current_user and s_user and current_user != s_user:
                        return (
                            None,
                            None,
                            ApiCallResult(
                                success=False,
                                status_code=403,
                                error_code="foreign_session_refused",
                                error_message=(
                                    f"Refusing to adopt foreign session {session_uid}: "
                                    f"session user {s_user!r} does not match current_user {current_user!r}."
                                ),
                            ),
                        )
                return candidate_sid, candidate_ip, verify_res
    except (ServerIdentityError, ValidationError):
        raise
    except Exception as exc:
        logger.warning(
            "Direct staged SID verification failed",
            mgmt_name=mgmt_name,
            session_uid=session_uid,
            error=redact_sid(str(exc), known_sids=[candidate_sid] if candidate_sid else None),
        )
    return None


async def _inspect_and_verify_provenance(
    api: ApiPort,
    mgmt_name: str,
    domain: str | None,
    *,
    session_uid: str,
    fresh_sid: str,
    fresh_ip: str,
    resolved_auth: AuthContext | None,
    staged_entry: StagedSessionInfo | None,
    expected_name_clean: str | None,
    allow_foreign: bool,
    known_sids: list[str],
) -> tuple[str | None, ApiCallResult | None]:
    """Inspect helper session identity and target `session_uid` provenance before takeover.

    Returns `(initial_uid, failure_result)`. Caller handles shielded `logout_sid` on `fresh_sid`
    whenever adoption does not complete.
    """
    initial_uid: str | None = None
    current_user: str = (
        resolved_auth.username.strip().lower() if resolved_auth is not None and resolved_auth.username else ""
    )
    try:
        self_res = await api.api_call(
            mgmt_name,
            "show-session",
            {},
            domain=domain or None,
            sid=fresh_sid,
            server_ip=fresh_ip,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=known_sids)
        return (
            None,
            ApiCallResult(
                success=False,
                status_code=500,
                error_message=f"Failed to inspect helper session: {safe_err}",
                error_code="session_inspect_failed",
            ),
        )
    if self_res.success and isinstance(self_res.data, dict):
        raw_init_uid = str(self_res.data.get("uid") or "").strip()
        if raw_init_uid:
            initial_uid = raw_init_uid
        raw_self_user = str(self_res.data.get("user-name") or self_res.data.get("user") or "").strip().lower()
        if raw_self_user:
            current_user = raw_self_user
    elif not self_res.success:
        safe_err = redact_sid(
            self_res.error_message or self_res.error_code or "Unable to inspect helper session",
            known_sids=known_sids,
        )
        return None, self_res.model_copy(update={"error_message": safe_err})
    try:
        info_res = await api.api_call(
            mgmt_name,
            "show-session",
            {"uid": session_uid},
            domain=domain or None,
            sid=fresh_sid,
            server_ip=fresh_ip,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=known_sids)
        return (
            None,
            ApiCallResult(
                success=False,
                status_code=500,
                error_message=f"Failed to inspect staged session {session_uid}: {safe_err}",
                error_code="session_inspect_failed",
            ),
        )

    if not info_res.success or not isinstance(info_res.data, dict):
        safe_err = redact_sid(
            info_res.error_message or info_res.error_code or f"Unable to inspect session {session_uid}",
            known_sids=known_sids,
        )
        return None, info_res.model_copy(update={"error_message": safe_err})

    s_data = info_res.data
    s_state = str(s_data.get("state") or "").strip().lower()
    has_pub = bool(s_data.get("publish-time"))
    if s_state in ("published", "discarded") or has_pub:
        return (
            None,
            ApiCallResult(
                success=False,
                status_code=400,
                error_code="session_not_open",
                error_message=f"Staged session {session_uid} is already {s_state or 'published'}.",
            ),
        )

    s_name = str(s_data.get("name") or s_data.get("session-name") or "").strip().lower()
    s_desc = str(s_data.get("description") or s_data.get("session-description") or "").strip().lower()
    s_app = str(s_data.get("application") or "").strip().lower()
    s_user = str(s_data.get("user-name") or s_data.get("user") or "").strip().lower()

    name_matches_expected = expected_name_clean is not None and s_name == expected_name_clean
    if expected_name_clean is not None and not name_matches_expected and not allow_foreign:
        return (
            None,
            ApiCallResult(
                success=False,
                status_code=403,
                error_code="foreign_session_refused",
                error_message=(
                    f"Refusing to adopt session {session_uid}: session name {s_name!r} "
                    f"does not match expected_session_name {expected_name_clean!r}."
                ),
            ),
        )

    is_web_api_app = s_app in ("web_api", "arodonata", "")
    has_known_identities = bool(current_user and s_user)
    known_creator_mismatch = has_known_identities and current_user != s_user
    same_creator = has_known_identities and current_user == s_user
    is_arodonata_tagged = (
        staged_entry is not None or s_name.startswith("arodonata") or s_app == "arodonata" or "arodonata" in s_desc
    )
    is_own_web_session = is_web_api_app and not known_creator_mismatch and (same_creator or is_arodonata_tagged)
    is_trusted_session = allow_foreign or (
        is_web_api_app
        and (name_matches_expected or (not known_creator_mismatch and (staged_entry is not None or is_own_web_session)))
    )
    if not is_trusted_session:
        return (
            None,
            ApiCallResult(
                success=False,
                status_code=403,
                error_code="foreign_session_refused",
                error_message=(
                    f"Refusing to adopt foreign or non-Web-API session {session_uid} "
                    f"(name={s_name!r}, application={s_app!r}, user={s_user!r}, current_user={current_user!r})."
                ),
            ),
        )

    return initial_uid, None


async def _takeover_or_switch_session(
    api: ApiPort,
    mgmt_name: str,
    domain: str | None,
    *,
    session_uid: str,
    fresh_sid: str,
    fresh_ip: str,
    initial_uid: str | None,
    force_disconnect: bool,
    known_sids: list[str],
) -> tuple[str | None, str | None, ApiCallResult]:
    """Execute non-disruptive `take-over-session` (with `switch-session` fallback) and discard helper session."""
    takeover_payload: dict[str, Any] = {"uid": session_uid}
    if force_disconnect:
        takeover_payload["disconnect-active-session"] = True
    switch_payload: dict[str, Any] = {"uid": session_uid}

    try:
        take_res = await api.api_call(
            mgmt_name,
            "take-over-session",
            takeover_payload,
            domain=domain or None,
            sid=fresh_sid,
            server_ip=fresh_ip,
        )
        if not take_res.success:
            sw_res = await api.api_call(
                mgmt_name,
                "switch-session",
                switch_payload,
                domain=domain or None,
                sid=fresh_sid,
                server_ip=fresh_ip,
            )
            if sw_res.success:
                take_res = sw_res
            else:
                take_err = take_res.error_message or take_res.error_code or f"HTTP {take_res.status_code}"
                sw_err = sw_res.error_message or sw_res.error_code or f"HTTP {sw_res.status_code}"
                combined_err = f"take-over-session failed ({take_err}); switch-session fallback failed ({sw_err})"
                take_res = take_res.model_copy(update={"error_message": combined_err})
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=known_sids)
        return (
            None,
            None,
            ApiCallResult(
                success=False,
                status_code=500,
                error_message=f"Failed to take over staged session {session_uid}: {safe_err}",
                error_code="takeover_failed",
            ),
        )

    if not take_res.success:
        safe_err = redact_sid(
            take_res.error_message or take_res.error_code or "take-over-session failed",
            known_sids=known_sids,
        )
        return None, None, take_res.model_copy(update={"error_message": safe_err})

    if initial_uid and initial_uid != session_uid:
        try:
            await api.api_call(
                mgmt_name,
                "discard",
                {"uid": initial_uid},
                domain=domain or None,
                sid=fresh_sid,
                server_ip=fresh_ip,
            )
        except ServerIdentityError:
            raise
        except Exception as exc:
            logger.warning(
                "Helper session discard after staged takeover failed",
                mgmt_name=mgmt_name,
                session_uid=session_uid,
                error=redact_sid(str(exc), known_sids=known_sids),
            )

    return fresh_sid, fresh_ip, take_res


async def adopt_staged_session(
    *,
    api: ApiPort,
    staged_registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
    mgmt_name: str,
    domain: str | None,
    session_uid: str,
    sid: str | None = None,
    server_ip: str | None = None,
    auth: AuthContext | None = None,
    user: UserContext | None = None,
    force_disconnect: bool = False,
    expected_session_name: str | None = None,
    allow_foreign: bool = False,
    pre_takeover_check: Callable[[], Awaitable[ApiCallResult | None]] | None = None,
) -> tuple[str | None, str | None, ApiCallResult]:
    """Adopt ownership of `session_uid` via direct SID reuse or verified `take-over-session`."""
    resolved_auth = auth or get_auth_context()
    resolved_user = user or get_user_context()
    caller_owner_key = _resolve_executor_owner_key(resolved_auth, resolved_user, api=api)
    current_user = (
        resolved_auth.username.strip().lower() if resolved_auth is not None and resolved_auth.username else ""
    )
    dom_key = normalize_domain_key(domain)
    staged_entry = staged_registry.get((mgmt_name, dom_key, session_uid))

    staged_owner_mismatch = staged_entry is not None and staged_entry.owner_key != caller_owner_key
    if staged_owner_mismatch and not allow_foreign:
        return (
            None,
            None,
            ApiCallResult(
                success=False,
                status_code=403,
                error_code="foreign_session_refused",
                error_message=(
                    f"Refusing to adopt staged session {session_uid}: owned by another caller (allow_foreign=False)."
                ),
            ),
        )

    owned_staged_entry = None if staged_owner_mismatch else staged_entry
    candidate_sid = sid or (owned_staged_entry.sid if owned_staged_entry is not None else None)
    candidate_ip = server_ip or (owned_staged_entry.server_ip if owned_staged_entry is not None else None)
    expected_name_clean = (
        expected_session_name.strip().lower() if expected_session_name and expected_session_name.strip() else None
    )

    if candidate_sid:
        direct_outcome = await _verify_direct_sid(
            api,
            mgmt_name,
            domain,
            session_uid=session_uid,
            candidate_sid=candidate_sid,
            candidate_ip=candidate_ip,
            expected_name_clean=expected_name_clean,
            current_user=current_user,
            allow_foreign=allow_foreign,
        )
        if direct_outcome is not None:
            if direct_outcome[2].success and pre_takeover_check is not None:
                pre_failure = await pre_takeover_check()
                if pre_failure is not None:
                    return None, None, pre_failure
            return direct_outcome

    try:
        fresh_sid, fresh_ip = await api.create_dedicated_session(
            mgmt_name,
            domain or None,
            auth=resolved_auth,
            session_name="arodonata-cpcrud-adopt",
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        safe_err = redact_sid(str(exc), known_sids=[candidate_sid] if candidate_sid else None)
        return (
            None,
            None,
            ApiCallResult(
                success=False,
                status_code=500,
                error_message=f"Failed to open session for staged takeover: {safe_err}",
                error_code="session_open_failed",
            ),
        )

    known_sids = [s for s in (candidate_sid, fresh_sid) if s]
    adopted = False
    try:
        initial_uid, failure_res = await _inspect_and_verify_provenance(
            api,
            mgmt_name,
            domain,
            session_uid=session_uid,
            fresh_sid=fresh_sid,
            fresh_ip=fresh_ip,
            resolved_auth=resolved_auth,
            staged_entry=owned_staged_entry,
            expected_name_clean=expected_name_clean,
            allow_foreign=allow_foreign,
            known_sids=known_sids,
        )
        if failure_res is not None:
            return None, None, failure_res

        if pre_takeover_check is not None:
            pre_failure = await pre_takeover_check()
            if pre_failure is not None:
                return None, None, pre_failure

        adopt_sid, adopt_ip, adopt_res = await _takeover_or_switch_session(
            api,
            mgmt_name,
            domain,
            session_uid=session_uid,
            fresh_sid=fresh_sid,
            fresh_ip=fresh_ip,
            initial_uid=initial_uid,
            force_disconnect=force_disconnect,
            known_sids=known_sids,
        )
        if adopt_sid is not None and adopt_res.success:
            adopted = True
        return adopt_sid, adopt_ip, adopt_res
    finally:
        if not adopted:
            await shielded_best_effort(
                api.logout_sid(mgmt_name, fresh_sid, server_ip=fresh_ip),
                label="cpcrud_staged.logout_fresh_sid",
                known_sids=[fresh_sid] if fresh_sid else known_sids,
            )


async def _register_staged_session(
    api: ApiPort,
    mgmt_name: str,
    dom_name: str,
    dom_key: str,
    ws: WriteSession,
    eff_session_name: str,
    staged_sessions: list[StagedSessionInfo],
    staged_registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
    stamp: DomainStamp | None = None,
    owner_key: str = "",
    cleaned_up_ref: list[bool] | None = None,
    staged_guard: StagedRegistryGuard | None = None,
) -> tuple[str, str]:
    """Query `show-session` (retrying once) and register `StagedSessionInfo`, failing closed if `session_uid` is missing."""
    session_uid: str | None = (
        ws.session_uid.strip() if isinstance(ws.session_uid, str) and ws.session_uid.strip() else None
    )
    resolved_name = eff_session_name
    last_err: str | None = None
    if not session_uid:
        for _attempt in range(2):
            try:
                s_info = await api.api_call(
                    mgmt_name,
                    "show-session",
                    {},
                    domain=dom_name or None,
                    sid=ws.sid,
                    server_ip=ws.server_ip,
                )
                if s_info.success and isinstance(s_info.data, dict):
                    s_uid_val = s_info.data.get("uid")
                    if isinstance(s_uid_val, str) and s_uid_val.strip():
                        session_uid = s_uid_val.strip()
                        if not resolved_name and isinstance(s_info.data.get("name"), str):
                            resolved_name = str(s_info.data["name"])
                        break
                    last_err = "show-session response omitted session uid"
                else:
                    last_err = redact_sid(
                        str(s_info.error_message or s_info.error_code or f"HTTP {s_info.status_code}"),
                        known_sids=[ws.sid],
                    )
            except ServerIdentityError:
                raise
            except Exception as exc:
                last_err = redact_sid(str(exc), known_sids=[ws.sid])

    if not session_uid:
        untrackable = StagedSessionInfo(
            mgmt_name=mgmt_name,
            domain_name=dom_name,
            sid=ws.sid,
            server_ip=ws.server_ip,
            session_uid=None,
            session_name=resolved_name,
            owner_key=owner_key,
        )
        try:
            await _discard_and_logout_staged_info(api, untrackable)
        finally:
            if cleaned_up_ref is not None:
                cleaned_up_ref[0] = True
        reason = redact_sid(last_err or "session_uid unavailable", known_sids=[ws.sid])
        raise SessionStateError(
            f"Failed to recover session_uid for staged CPCRUD session on {mgmt_name}:{dom_name}: {reason}"
        )

    staged_info = StagedSessionInfo(
        mgmt_name=mgmt_name,
        domain_name=dom_name,
        sid=ws.sid,
        server_ip=ws.server_ip,
        session_uid=session_uid,
        session_name=resolved_name,
        baseline_readable=bool(stamp is not None and stamp.readable),
        baseline_session_uid=stamp.last_session_uid if stamp is not None else None,
        baseline_published_at=stamp.last_published_at if stamp is not None else None,
        owner_key=owner_key,
    )
    st_key = (mgmt_name, dom_key, session_uid)
    if staged_guard is not None:
        await staged_guard.register_and_evict(
            api,
            staged_registry,
            staged_sessions,
            st_key,
            staged_info,
            owner_key,
            cleaned_up_ref,
        )
    else:
        staged_sessions.append(staged_info)
        staged_registry.pop(st_key, None)
        staged_registry[st_key] = staged_info
        evicted_fallback: list[StagedSessionInfo] = []
        overflow_rejected = False
        while len(staged_registry) > 256:
            evict_key = _select_staged_eviction_key(staged_registry, owner_key, exclude_key=st_key)
            if evict_key is None:
                staged_registry.pop(st_key, None)
                if staged_sessions and staged_sessions[-1] is staged_info:
                    staged_sessions.pop()
                overflow_rejected = True
                break
            evicted_fallback.append(staged_registry.pop(evict_key))
        if overflow_rejected:
            try:
                await _discard_and_logout_staged_info(api, staged_info)
            finally:
                if cleaned_up_ref is not None:
                    cleaned_up_ref[0] = True
            raise CacheError(
                "Executor staged session registry is full (256 distinct single-session callers); "
                "publish or discard an existing staged session before staging another."
            )
        try:
            for ev_info in evicted_fallback:
                await _discard_and_logout_staged_info(api, ev_info)
        except BaseException:
            if staged_registry.get(st_key) is staged_info:
                staged_registry.pop(st_key, None)
                if staged_sessions and staged_sessions[-1] is staged_info:
                    staged_sessions.pop()
            staged_info.clear_sid()
            raise
    return session_uid, resolved_name
