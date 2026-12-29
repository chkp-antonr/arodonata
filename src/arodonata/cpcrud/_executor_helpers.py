"""Shared command allowlist, domain-head, and retry-folding helpers (`arodonata.cpcrud._executor_helpers`)."""

from __future__ import annotations

from collections import OrderedDict, defaultdict
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

import arlogi
from pydantic import SecretStr

from arodonata.core.context import (
    _PEPPER_UNSET,
    AuthContext,
    PublishOutcomeKind,
    UserContext,
    _PepperUnsetType,
    classify_publish_outcome,
    run_cancel_resilient_cleanup,
)
from arodonata.core.errors import ServerIdentityError, ValidationError, redact_sid
from arodonata.core.events import CPCRUDActionEvent, CPCRUDCompletedEvent, CPCRUDEvent
from arodonata.core.models.common import ApiCallResult, to_naive_utc
from arodonata.core.ports import ApiPort
from arodonata.cpcrud._state_reader_constants import fetch_domain_stamp
from arodonata.cpcrud.models import (
    ActionResult,
    ApplyReport,
    DomainStamp,
    Outcome,
    PlannedAction,
    StagedSessionInfo,
)
from arodonata.cpcrud.state_reader import OBJECT_ITEM_TYPES, SERVICE_ITEM_TYPES

EXECUTABLE_RULE_TYPES: frozenset[str] = frozenset(
    {
        "access-rule",
        "nat-rule",
        "https-rule",
        "threat-rule",
    }
)

ALLOWED_COMMAND_MAP: dict[tuple[str, Outcome], str] = {
    **{(t, Outcome.CREATE): f"add-{t}" for t in OBJECT_ITEM_TYPES | SERVICE_ITEM_TYPES | EXECUTABLE_RULE_TYPES},
    **{(t, Outcome.UPDATE): f"set-{t}" for t in OBJECT_ITEM_TYPES | SERVICE_ITEM_TYPES | EXECUTABLE_RULE_TYPES},
    **{(t, Outcome.DELETE): f"delete-{t}" for t in OBJECT_ITEM_TYPES | SERVICE_ITEM_TYPES | EXECUTABLE_RULE_TYPES},
}


def _extract_sid_pepper_from_api(api: Any) -> SecretStr | str | None | _PepperUnsetType:
    """Return `settings.sid_cache_encryption_key` when `api` exposes settings, else `_PEPPER_UNSET`."""
    if api is None:
        return _PEPPER_UNSET
    settings = getattr(api, "settings", None)
    if settings is None:
        settings = getattr(api, "_settings", None)
    if settings is not None and hasattr(settings, "sid_cache_encryption_key"):
        val: SecretStr | str | None = settings.sid_cache_encryption_key
        return val
    return _PEPPER_UNSET


def _resolve_executor_owner_key(
    resolved_auth: AuthContext | None,
    resolved_user: UserContext | None,
    *,
    api: Any = None,
    sid_cache_encryption_key: SecretStr | str | None | _PepperUnsetType = _PEPPER_UNSET,
) -> str:
    """Derive a non-colliding staged-session owner key from both `AuthContext` and `UserContext`."""
    pepper = (
        _extract_sid_pepper_from_api(api)
        if isinstance(sid_cache_encryption_key, _PepperUnsetType)
        else sid_cache_encryption_key
    )
    auth_key = resolved_auth.identity_key_for(pepper) if resolved_auth is not None else ""
    user_key = ""
    if resolved_user is not None:
        cid = (
            resolved_user.client_id.strip()
            if isinstance(resolved_user.client_id, str) and resolved_user.client_id.strip()
            else ""
        )
        uid = (
            resolved_user.user_id.strip()
            if isinstance(resolved_user.user_id, str) and resolved_user.user_id.strip()
            else ""
        )
        user_key = (cid if cid == uid else f"{cid}:{uid}") if cid and uid else cid or uid
    if auth_key and user_key:
        return f"{auth_key}|{user_key}"
    return auth_key or user_key


def resolve_allowlisted_command(action: PlannedAction) -> str:
    """Derive the canonical Web API write command for `action` from the strict `(object_type, outcome)` allowlist."""
    expected = ALLOWED_COMMAND_MAP.get((action.object_type, action.outcome))
    if expected is None:
        raise ValidationError(
            f"Unsupported CPCRUD action pair ({action.object_type!r}, {action.outcome.value!r}) for action {action.action_id!r}."
        )
    if action.command and action.command != expected:
        raise ValidationError(
            f"PlannedAction.command {action.command!r} disagrees with allowlisted command {expected!r} "
            f"for ({action.object_type!r}, {action.outcome.value!r})."
        )
    return expected


def _is_domain_head_stale(
    stamp: DomainStamp | None,
    current_uid: str | None,
    current_published_at: datetime | None,
    head_readable: bool,
) -> bool:
    """Return `True` if a domain's current published head cannot be read or drifted since `stamp`."""
    if not head_readable or stamp is None or not stamp.readable:
        return True
    if stamp.last_session_uid is not None:
        if current_uid != stamp.last_session_uid:
            return True
    elif current_uid is not None:
        return True

    if stamp.last_published_at is not None:
        return to_naive_utc(current_published_at) != to_naive_utc(stamp.last_published_at)
    return current_published_at is not None


async def check_current_domain_head(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    known_sids: Sequence[str] | None = None,
) -> tuple[bool, str | None, datetime | None, str | None]:
    """Read `show-last-published-session` and return `(readable, uid, published_at, error)`."""
    stamp = await fetch_domain_stamp(api, mgmt_name, domain_name, known_sids=known_sids)
    return stamp.readable, stamp.last_session_uid, stamp.last_published_at, stamp.error


def _make_action_result_and_event(
    act: PlannedAction,
    *,
    outcome: Outcome,
    success: bool,
    command: str | None = None,
    target_uid: str | None = None,
    response_data: dict[str, Any] | None = None,
    message: str = "",
    error: str | None = None,
) -> tuple[ActionResult, CPCRUDActionEvent]:
    """Construct paired `ActionResult` and `CPCRUDActionEvent` models for an executor step."""
    res_item = ActionResult(
        action_id=act.action_id,
        mgmt_name=act.mgmt_name,
        domain_name=act.domain_name,
        operation=act.operation,
        object_type=act.object_type,
        name=act.name,
        resolved_name=act.resolved_name,
        target_uid=target_uid if target_uid is not None else act.target_uid,
        planned_outcome=act.outcome,
        outcome=outcome,
        status=outcome.value,
        success=success,
        command=command if command is not None else act.command,
        response_data=response_data or {},
        prior_state=act.prior_state,
        message=message,
        error=error,
    )
    event = CPCRUDActionEvent(
        phase="action_completed" if success else "action_failed",
        mgmt_name=act.mgmt_name,
        domain=act.domain_name or None,
        action_id=act.action_id,
        operation=act.operation,
        object_type=act.object_type,
        object_name=act.name,
        outcome=outcome.value,
        error=error,
        message=message,
    )
    return res_item, event


def _record_runtime_failure(
    act: PlannedAction,
    runtime_failed_names: set[str],
    runtime_failed_ids: set[str],
) -> None:
    """Record failed action IDs and entity names so downstream steps skip dependent mutations."""
    if not act.object_type.endswith("-rule"):
        if act.requested_name:
            runtime_failed_names.add(act.requested_name)
        if act.name:
            runtime_failed_names.add(act.name)
    runtime_failed_ids.add(act.action_id)


def _extract_published_session_uid(pub_data: dict[str, Any]) -> str | None:
    """Extract the published session UID from a direct `publish` payload or a polled `show-task` payload."""
    direct_uid = pub_data.get("uid")
    if isinstance(direct_uid, str) and direct_uid.strip():
        return direct_uid.strip()

    tasks = pub_data.get("tasks")
    if isinstance(tasks, list):
        for task in tasks:
            if not isinstance(task, dict):
                continue
            details = task.get("task-details")
            if not isinstance(details, list):
                continue
            for detail in details:
                if not isinstance(detail, dict):
                    continue
                rev = detail.get("revision")
                if isinstance(rev, str) and rev.strip():
                    return rev.strip()
                if isinstance(rev, dict):
                    rev_uid = rev.get("uid")
                    if isinstance(rev_uid, str) and rev_uid.strip():
                        return rev_uid.strip()
                for resp_key in ("publishResponse", "publish-Response"):
                    resp_block = detail.get(resp_key)
                    if isinstance(resp_block, dict):
                        block_uid = resp_block.get("uid")
                        if isinstance(block_uid, str) and block_uid.strip():
                            return block_uid.strip()
                sess_uid = detail.get("session-uid")
                if isinstance(sess_uid, str) and sess_uid.strip():
                    return sess_uid.strip()
    return None


def _fold_retry_report(cumulative: ApplyReport, retry_rep: ApplyReport) -> None:
    """Fold a retry pass's `ApplyReport` into the cumulative `ApplyReport`."""
    cumulative.retry_passes += 1
    cumulative.retry_reports.append(retry_rep)
    cumulative.completed_at = retry_rep.completed_at

    retry_by_id = {r.action_id: r for r in retry_rep.results}
    cumulative.results = [retry_by_id.get(r.action_id, r) for r in cumulative.results]

    for dom in retry_rep.published_domains:
        if dom not in cumulative.published_domains:
            cumulative.published_domains.append(dom)
    for s_dom in retry_rep.stale_domains:
        if s_dom not in cumulative.stale_domains:
            cumulative.stale_domains.append(s_dom)
    cumulative.published_sessions.update(retry_rep.published_sessions)
    cumulative.staged_sessions.extend(retry_rep.staged_sessions)
    for warn in retry_rep.warnings:
        if warn not in cumulative.warnings:
            cumulative.warnings.append(warn)


def _select_staged_eviction_key(
    staged_registry: OrderedDict[tuple[str, str, str], StagedSessionInfo],
    owner_key: str,
    *,
    exclude_key: tuple[str, str, str] | None = None,
    exclude_keys: set[tuple[str, str, str]] | frozenset[tuple[str, str, str]] = frozenset(),
) -> tuple[str, str, str] | None:
    """Pick the LRU staged session to evict while protecting single-session peer callers (`DA-033`) and in-flight keys."""
    if owner_key:
        for k, entry in staged_registry.items():
            if k != exclude_key and k not in exclude_keys and entry.owner_key == owner_key:
                return k
    owner_counts: dict[str, int] = defaultdict(int)
    for k, entry in staged_registry.items():
        if k != exclude_key and k not in exclude_keys:
            owner_counts[entry.owner_key] += 1
    for k, entry in staged_registry.items():
        if k != exclude_key and k not in exclude_keys and owner_counts.get(entry.owner_key, 0) > 1:
            return k
    return None


logger = arlogi.get_logger(__name__)


async def _discard_and_logout_staged_info(api: ApiPort, info: StagedSessionInfo) -> None:
    """Cancel-resilient discard, logout, and SID redaction cleanup for an evicted staged session (`DA-009`)."""
    eff_sid = info.sid
    if not eff_sid:
        return

    async def _discard_step() -> bool:
        try:
            res = await api.api_call(
                info.mgmt_name,
                "discard",
                {},
                domain=info.domain_name or None,
                sid=eff_sid,
                server_ip=info.server_ip or None,
            )
        except ServerIdentityError:
            raise
        except Exception as exc:
            logger.warning(
                f"Staged session discard error on '{info.mgmt_name}:{info.domain_name}': "
                f"{redact_sid(str(exc), known_sids=[eff_sid])}",
                mgmt_name=info.mgmt_name,
                domain=info.domain_name,
            )
            return True
        if res is None or not res.success:
            err_msg = (
                redact_sid(res.error_message or f"HTTP {res.status_code}", known_sids=[eff_sid])
                if res is not None
                else "discard call returned None"
            )
            logger.warning(
                f"Staged session discard failed on '{info.mgmt_name}:{info.domain_name}': {err_msg}",
                mgmt_name=info.mgmt_name,
                domain=info.domain_name,
            )
        return True

    async def _logout_step() -> bool:
        try:
            await api.logout_sid(info.mgmt_name, eff_sid, server_ip=info.server_ip or None)
        except ServerIdentityError:
            raise
        except Exception as exc:
            logger.warning(
                f"Staged session logout error on '{info.mgmt_name}:{info.domain_name}': "
                f"{redact_sid(str(exc), known_sids=[eff_sid])}",
                mgmt_name=info.mgmt_name,
                domain=info.domain_name,
            )
        return True

    try:
        await run_cancel_resilient_cleanup(
            (f"cpcrud_staged.discard {info.mgmt_name}:{info.domain_name}", _discard_step),
            (f"cpcrud_staged.logout_sid {info.mgmt_name}:{info.domain_name}", _logout_step),
            known_sids=[eff_sid],
        )
    finally:
        info.clear_sid()


def _record_batch_uniform_outcome(
    dom_actions: list[PlannedAction],
    results_by_id: dict[str, ActionResult],
    events: list[CPCRUDEvent],
    *,
    outcome: Outcome | None = None,
    message: str | None = None,
    error: str | None = None,
) -> None:
    """Emit uniform `ActionResult` and `CPCRUDEvent` items when a batch ends before executing writes."""
    for act in dom_actions:
        eff_outcome = outcome if outcome is not None else act.outcome
        is_ok = outcome is None and eff_outcome in (Outcome.UNCHANGED, Outcome.REUSE, Outcome.SKIPPED)
        res_item, ev = _make_action_result_and_event(
            act,
            outcome=eff_outcome,
            success=is_ok,
            message=message if message is not None else act.message,
            error=error if error is not None else act.error,
        )
        results_by_id[act.action_id] = res_item
        events.append(ev)


def _build_discard_failure_details(
    mgmt_name: str,
    dom_name: str,
    ws_sid: str | None,
    res: Any,
    *,
    events: list[CPCRUDEvent] | None,
    warnings: list[str] | None,
) -> tuple[str, str]:
    """Redact SIDs from a failed discard result and append warning string and `CPCRUDEvent` if provided."""
    known = [ws_sid] if ws_sid else None
    err_msg = (
        redact_sid(res.error_message or f"HTTP {res.status_code}", known_sids=known)
        if res is not None
        else "discard failed or timed out"
    )
    warn_msg = f"Discard failed on '{mgmt_name}:{dom_name}': {err_msg}"
    if warnings is not None:
        warnings.append(warn_msg)
    if events is not None:
        events.append(
            CPCRUDEvent(
                event_type="cpcrud_warning",
                phase="failed",
                mgmt_name=mgmt_name,
                domain=dom_name or None,
                message=warn_msg,
                error=err_msg,
            )
        )
    return warn_msg, err_msg


def build_staged_failure_events(
    *,
    mgmt_name: str,
    domain: str | None,
    error: str,
    message: str,
) -> tuple[CPCRUDActionEvent, CPCRUDCompletedEvent]:
    """Build paired failure action + completed events for staged session operations."""
    return (
        CPCRUDActionEvent(
            phase="failed",
            mgmt_name=mgmt_name,
            domain=domain or None,
            outcome=Outcome.ERROR.value,
            error=error,
            message=message,
        ),
        CPCRUDCompletedEvent(
            phase="failed",
            mgmt_name=mgmt_name,
            domain=domain or None,
            succeeded_count=0,
            failed_count=1,
            skipped_count=0,
            error=error,
            message=message,
        ),
    )


def is_indeterminate_publish(exc_or_result: BaseException | ApiCallResult) -> bool:
    """Return `True` when `classify_publish_outcome()` marks `exc_or_result` indeterminate or partial."""
    return classify_publish_outcome(exc_or_result) in (
        PublishOutcomeKind.INDETERMINATE,
        PublishOutcomeKind.PARTIAL_FAILURE,
    )


def safe_invalidate_domain(
    invalidate_domain: Callable[[str, str | None], None] | None,
    mgmt_name: str,
    domain: str | None,
    *,
    known_sids: list[str],
    context: str,
) -> None:
    """Invoke `invalidate_domain` best-effort so callback errors never mask publish outcomes or cancellation."""
    if invalidate_domain is None:
        return
    try:
        invalidate_domain(mgmt_name, domain)
    except Exception as inv_exc:
        arlogi.get_logger("arodonata.cpcrud.executor").warning(
            f"Failed to invalidate domain cache after {context}.",
            extra={
                "mgmt_name": mgmt_name,
                "domain": domain,
                "error": redact_sid(str(inv_exc), known_sids=known_sids),
            },
        )
