"""Cancel-resilient cleanup subsystem: shielded step helpers and the `run_write_session_lifecycle` / `open_api_write_session` lifecycles."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any

from arodonata.core._context import logger, normalize_domain_key
from arodonata.core._context.auth import AuthContext, UserContext, get_user_context
from arodonata.core._context.overlay import SessionOverlay
from arodonata.core._context.write_session import (
    PublishOutcomeKind,
    WriteSession,
    WriteSessionState,
    classify_publish_outcome,
    write_session_context,
)
from arodonata.core.errors import ServerIdentityError, SessionError, redact_sid
from arodonata.core.models.common import ApiCallResult

if TYPE_CHECKING:
    from arodonata.core.ports import ApiPort


async def _await_shielded_step[T](
    awaitable: Awaitable[T],
    *,
    known_sids: Sequence[str] | None = None,
    label: str | None = None,
    timeout: float | None = 30.0,
) -> tuple[T | None, asyncio.CancelledError | None]:
    """Await a cleanup coroutine to completion under cancel protection and deadline bound."""
    task = asyncio.ensure_future(awaitable)
    pending_cancel: asyncio.CancelledError | None = None
    loop = asyncio.get_running_loop()
    deadline = (loop.time() + timeout) if timeout is not None else None
    while not task.done():
        remaining: float | None = None
        if deadline is not None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                task.cancel()
                try:
                    await asyncio.wait({task}, timeout=0.05)
                except asyncio.CancelledError as drain_exc:
                    # A cancellation arriving during the drain window must be captured (at most
                    # one) and re-raised by the caller's finally chain – never silently dropped
                    # (REQ-SESS-028 / SCN-SESS-028-3 cancel-resilient cleanup).
                    if pending_cancel is None:
                        pending_cancel = drain_exc
                if task.done() and not task.cancelled():
                    task.exception()
                desc = label or "Shielded cleanup"
                logger.warning(f"{desc} timed out after {timeout}s during shielded cleanup.")
                return None, pending_cancel
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=remaining)
            break
        except TimeoutError:
            task.cancel()
            try:
                await asyncio.wait({task}, timeout=0.05)
            except asyncio.CancelledError as drain_exc:
                if pending_cancel is None:
                    pending_cancel = drain_exc
            if task.done() and not task.cancelled():
                task.exception()
            desc = label or "Shielded cleanup"
            logger.warning(f"{desc} timed out after {timeout}s during shielded cleanup.")
            return None, pending_cancel
        except asyncio.CancelledError as exc:
            if pending_cancel is None:
                pending_cancel = exc
        except ServerIdentityError:
            raise
        except Exception as exc:
            desc = label or "Shielded cleanup"
            logger.warning(
                f"{desc} failed: {redact_sid(str(exc), known_sids=known_sids)}",
                error_type=type(exc).__name__,
            )
            return None, pending_cancel
    try:
        return task.result(), pending_cancel
    except asyncio.CancelledError as exc:
        return None, pending_cancel or exc
    except ServerIdentityError:
        raise
    except Exception as exc:
        desc = label or "Shielded cleanup"
        logger.warning(
            f"{desc} failed: {redact_sid(str(exc), known_sids=known_sids)}",
            error_type=type(exc).__name__,
        )
        return None, pending_cancel


async def shielded_best_effort[T](
    awaitable: Awaitable[T],
    *,
    known_sids: Sequence[str] | None = None,
    label: str | None = None,
) -> T | None:
    """Await a cleanup coroutine under `asyncio.shield`, logging non-identity failures visibly."""
    res, pending_cancel = await _await_shielded_step(awaitable, known_sids=known_sids, label=label)
    if pending_cancel is not None:
        raise pending_cancel
    return res


async def run_cancel_resilient_cleanup(
    *steps: tuple[str, Callable[[], Awaitable[Any]]],
    known_sids: Sequence[str] | None = None,
) -> None:
    """Execute cleanup steps sequentially under shield so `CancelledError` never skips later steps or detaches tasks."""
    pending_identity_err: ServerIdentityError | None = None
    pending_cancel: asyncio.CancelledError | None = None
    for label, step_fn in steps:
        try:
            _, step_cancel = await _await_shielded_step(step_fn(), known_sids=known_sids, label=label)
            if step_cancel is not None and pending_cancel is None:
                pending_cancel = step_cancel
        except ServerIdentityError as exc:
            if pending_identity_err is None:
                pending_identity_err = exc
    if pending_identity_err is not None:
        raise pending_identity_err
    if pending_cancel is not None:
        raise pending_cancel


async def _discard_write_session_best_effort(
    ws: WriteSession,
    api_call_fn: Callable[..., Awaitable[ApiCallResult]],
    *,
    domain: str | None,
    label: str,
) -> None:
    """Invoke `discard` under shielded completion, marking `ws.mark_discarded()` only on confirmed success."""
    if not ws.sid:
        return
    known = [ws.sid]
    res, pending_cancel = await _await_shielded_step(
        api_call_fn(
            ws.mgmt_name,
            "discard",
            {},
            domain=domain,
            sid=ws.sid,
            server_ip=ws.server_ip,
        ),
        label=label,
        known_sids=known,
    )
    if res is not None and res.success:
        ws.mark_discarded()
    elif res is not None:
        detail = redact_sid(res.error_message or f"status={res.status_code}", known_sids=known)
        logger.warning(
            f"{label} failed on '{ws.mgmt_name}:{ws.domain_name}': {detail}",
            mgmt_name=ws.mgmt_name,
            domain=ws.domain_name,
            error_code=res.error_code,
        )
    if pending_cancel is not None:
        raise pending_cancel


async def _guarded_discard_capture(
    ws: WriteSession,
    api_call_fn: Callable[..., Awaitable[ApiCallResult]],
    *,
    domain: str | None,
    label: str,
    suppressing_exc: BaseException | None = None,
) -> tuple[asyncio.CancelledError | None, ServerIdentityError | None]:
    """Run one shielded exit discard, capturing its cancellation/identity error and always clearing the overlay.

    Unifies the four formerly duplicated discard blocks of `run_write_session_lifecycle()`
    (`DA-032`): each caller merges the returned `(cancel, identity_err)` into its own
    `pending_cancel` / `pending_identity_err` slots with its historical precedence. A
    cancellation already represented by `suppressing_exc` (the in-flight exception being
    handled by the caller) is not recaptured, so the same cancellation is never
    double-counted while re-raising it.
    """
    captured_cancel: asyncio.CancelledError | None = None
    captured_identity: ServerIdentityError | None = None
    try:
        await _discard_write_session_best_effort(ws, api_call_fn, domain=domain, label=label)
    except asyncio.CancelledError as cancel_exc:
        if suppressing_exc is None or not isinstance(suppressing_exc, asyncio.CancelledError):
            captured_cancel = cancel_exc
    except ServerIdentityError as id_exc:
        captured_identity = id_exc
    finally:
        ws.overlay.clear()
    return captured_cancel, captured_identity


@asynccontextmanager
async def run_write_session_lifecycle(
    ws: WriteSession,
    *,
    api_call_fn: Callable[..., Awaitable[ApiCallResult]],
    logout_fn: Callable[..., Awaitable[Any]],
    domain: str | None = None,
    publish_on_exit: bool = True,
    discard_on_exit: bool = True,
    on_domain_invalidated: Callable[[str, str | None], None] | None = None,
) -> AsyncIterator[WriteSession]:
    """Bind `ws` to `contextvars`, auto-discard/publish per exit mode, and always run cancel-resilient logout."""
    mgmt_name = ws.mgmt_name
    dom_key = ws.domain_name
    known = [ws.sid] if ws.sid else None
    pending_cancel: asyncio.CancelledError | None = None
    pending_identity_err: ServerIdentityError | None = None
    try:
        with write_session_context(ws):
            try:
                yield ws
            except BaseException as block_exc:
                if ws.state == WriteSessionState.ACTIVE and not ws.exit_auto_actions_suppressed:
                    cancel, id_err = await _guarded_discard_capture(
                        ws,
                        api_call_fn,
                        domain=domain,
                        label="write_session.discard_on_error",
                        suppressing_exc=block_exc,
                    )
                    if pending_cancel is None and cancel is not None:
                        pending_cancel = cancel
                    if id_err is not None:
                        pending_identity_err = id_err
                if pending_identity_err is not None and not isinstance(block_exc, ServerIdentityError):
                    raise pending_identity_err from block_exc
                raise

            if ws.state == WriteSessionState.ACTIVE and not ws.exit_auto_actions_suppressed:
                if publish_on_exit:
                    if ws.last_checkpoint == "published" and not ws.has_uncommitted_writes:
                        ws.mark_published()
                    elif ws.last_checkpoint == "discarded" and not ws.has_uncommitted_writes:
                        ws.mark_discarded()
                    else:
                        try:
                            pub_res = await api_call_fn(
                                mgmt_name,
                                "publish",
                                {},
                                domain=domain,
                                sid=ws.sid,
                                server_ip=ws.server_ip,
                                wait_for_task=True,
                            )
                        except BaseException as pub_exc:
                            outcome = classify_publish_outcome(pub_exc)
                            if outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
                                ws.mark_publish_indeterminate()
                                if on_domain_invalidated is not None:
                                    on_domain_invalidated(mgmt_name, domain)
                            elif not isinstance(pub_exc, ServerIdentityError):
                                cancel, id_err = await _guarded_discard_capture(
                                    ws,
                                    api_call_fn,
                                    domain=domain,
                                    label="write_session.discard_on_publish_error",
                                    suppressing_exc=pub_exc,
                                )
                                if cancel is not None:
                                    pending_cancel = cancel
                                if id_err is not None:
                                    pending_identity_err = id_err
                            if pending_identity_err is not None and not isinstance(pub_exc, ServerIdentityError):
                                raise pending_identity_err from pub_exc
                            raise

                        pub_outcome = classify_publish_outcome(pub_res)
                        if pub_outcome == PublishOutcomeKind.PUBLISHED:
                            ws.mark_published()
                            if on_domain_invalidated is not None:
                                on_domain_invalidated(mgmt_name, domain)
                        elif pub_outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE):
                            ws.mark_publish_indeterminate()
                            if on_domain_invalidated is not None:
                                on_domain_invalidated(mgmt_name, domain)
                            raise SessionError(
                                f"Publish outcome indeterminate on {mgmt_name!r} ({dom_key!r}): "
                                f"{pub_res.error_message or pub_res.error_code or 'publish indeterminate'}",
                                known_sids=known,
                            )
                        else:
                            cancel, id_err = await _guarded_discard_capture(
                                ws,
                                api_call_fn,
                                domain=domain,
                                label="write_session.discard_on_publish_failure",
                            )
                            if cancel is not None:
                                pending_cancel = cancel
                            if id_err is not None:
                                pending_identity_err = id_err
                            if pending_identity_err is not None:
                                raise pending_identity_err
                            raise SessionError(
                                f"Failed to publish WriteSession on {mgmt_name!r} ({dom_key!r}): "
                                f"{pub_res.error_message or 'publish failed'}",
                                known_sids=known,
                            )
                else:
                    if ws.has_uncommitted_writes and discard_on_exit:
                        cancel, id_err = await _guarded_discard_capture(
                            ws,
                            api_call_fn,
                            domain=domain,
                            label="write_session.discard_on_dirty_exit",
                        )
                        if cancel is not None:
                            pending_cancel = cancel
                        if id_err is not None:
                            pending_identity_err = id_err
                        if pending_identity_err is not None:
                            raise pending_identity_err
                    elif ws.last_checkpoint == "published" and not ws.has_uncommitted_writes:
                        ws.mark_published()
                    elif ws.last_checkpoint == "discarded" and not ws.has_uncommitted_writes:
                        ws.mark_discarded()
    finally:
        ws.overlay.clear()
        logout_identity_err: ServerIdentityError | None = None
        logout_cancel: asyncio.CancelledError | None = None
        try:
            if ws.sid:
                _, logout_cancel = await _await_shielded_step(
                    logout_fn(mgmt_name, ws.sid, server_ip=ws.server_ip),
                    label="write_session.logout",
                    known_sids=known,
                )
        except ServerIdentityError as exc:
            logout_identity_err = exc
        finally:
            ws.clear_sid()
        if logout_identity_err is not None:
            raise logout_identity_err
        if pending_identity_err is not None:
            raise pending_identity_err
        if logout_cancel is not None:
            raise logout_cancel
        if pending_cancel is not None:
            raise pending_cancel


@asynccontextmanager
async def open_api_write_session(
    api: ApiPort,
    mgmt_name: str,
    domain: str | None = None,
    *,
    auth: AuthContext | None = None,
    user: UserContext | None = None,
    session_name: str | None = None,
    session_description: str | None = None,
    session_uid: str | None = None,
    publish_on_exit: bool = True,
    discard_on_exit: bool = True,
    on_domain_invalidated: Callable[[str, str | None], None] | None = None,
) -> AsyncIterator[WriteSession]:
    """Open an isolated `WriteSession` directly against an `ApiPort` with discard/publish/logout lifecycle.

    When `session_uid` is omitted it is resolved best-effort via a no-`uid` `show-session` self-query
    (EA-050) **inside** the lifecycle-protected region, so cancellation during resolution still runs
    shielded logout + `clear_sid()`; any failure keeps `None` (previous behavior) and never raises.
    """
    dom_key = normalize_domain_key(domain)
    resolved_user = user or get_user_context()
    eff_name = session_name or (resolved_user.session_name if resolved_user else None)
    eff_desc = session_description or (resolved_user.session_description if resolved_user else None)

    sid, server_ip = await api.create_dedicated_session(
        mgmt_name,
        domain,
        auth=auth,
        session_name=eff_name,
        session_description=eff_desc,
    )
    ws = WriteSession(
        mgmt_name=mgmt_name,
        domain_name=dom_key,
        sid=sid,
        server_ip=server_ip,
        session_uid=session_uid,
        session_name=eff_name,
        auth=auth,
        user=resolved_user,
        overlay=SessionOverlay(mgmt_name, dom_key),
    )
    async with run_write_session_lifecycle(
        ws,
        api_call_fn=api.api_call,
        logout_fn=api.logout_sid,
        domain=domain,
        publish_on_exit=publish_on_exit,
        discard_on_exit=discard_on_exit,
        on_domain_invalidated=on_domain_invalidated,
    ) as bound_ws:
        if bound_ws.session_uid is None:
            try:
                uid_res = await api.api_call(
                    mgmt_name,
                    "show-session",
                    {},
                    domain=domain,
                    sid=sid,
                    server_ip=server_ip,
                    wait_for_task=False,
                )
                raw_uid = uid_res.data.get("uid") if uid_res.success else None
                if raw_uid is not None and str(raw_uid).strip():
                    bound_ws.session_uid = str(raw_uid)
                else:
                    # Unresolved uid hint: warn for both the error-result shape (success=False)
                    # and the missing-uid shape (EA-050) so operators get a signal either way.
                    logger.warning(
                        "show-session uid hint unavailable; in-block manual self-discard with explicit uid "
                        "will not checkpoint on this WriteSession.",
                        mgmt_name=mgmt_name,
                        domain=dom_key,
                        error_type=uid_res.error_code if not uid_res.success else "uid_absent",
                        detail=redact_sid(uid_res.error_message or "", known_sids=[sid]),
                    )
            except ServerIdentityError:
                # ADR-011: never suppress ServerIdentityError; the lifecycle finally block still runs
                # shielded logout + clear_sid() before the error propagates.
                raise
            except Exception as exc:
                logger.warning(
                    "show-session uid hint unavailable; in-block manual self-discard with explicit uid "
                    "will not checkpoint on this WriteSession.",
                    mgmt_name=mgmt_name,
                    domain=dom_key,
                    error_type=type(exc).__name__,
                    detail=redact_sid(str(exc), known_sids=[sid]),
                )
        yield bound_ws
