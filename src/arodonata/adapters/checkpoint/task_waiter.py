"""Self-managed asynchronous Check Point server task polling (`TaskWaiter`).

Polls `show-task` with exponential backoff (`2s` up to `10s`) within `task_timeout`,
tolerates up to 5 consecutive transient poll errors, and returns `ApiCallResult(success=True)`
only when every task reaches a status in the explicit success allowlist (`succeeded`).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from enum import StrEnum
from typing import Any, assert_never

from arodonata.core.errors import (
    ApiTimeoutError,
    ServerIdentityError,
    TaskPollError,
    TaskTimeoutError,
    TransportError,
    redact_sid,
)
from arodonata.core.models.common import ApiCallResult
from arodonata.core.telemetry import span_attrs, traced

TASK_SUCCESS_STATUSES: frozenset[str] = frozenset({"succeeded"})
TASK_FAILURE_STATUSES: frozenset[str] = frozenset(
    {
        "failed",
        "partially succeeded",
        "aborted",
    }
)
TASK_IN_PROGRESS_STATUSES: frozenset[str] = frozenset(
    {
        "in progress",
        "pending",
        "initializing",
        "queued",
    }
)


class TaskStatusKind(StrEnum):
    """Closed algebraic status classification for Check Point `show-task` entries."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    IN_PROGRESS = "in_progress"
    UNKNOWN = "unknown"


def classify_task_status(task: Mapping[str, Any]) -> TaskStatusKind:
    """Classify a `show-task` entry deterministically into `TaskStatusKind`."""
    status = str(task.get("status") or "").strip().lower()
    if status in TASK_SUCCESS_STATUSES:
        return TaskStatusKind.SUCCEEDED
    if status in TASK_FAILURE_STATUSES:
        return TaskStatusKind.FAILED
    if status in TASK_IN_PROGRESS_STATUSES:
        return TaskStatusKind.IN_PROGRESS
    progress = task.get("progress-percentage")
    if not isinstance(progress, bool) and isinstance(progress, (int, float)) and 0 <= progress < 100:
        return TaskStatusKind.IN_PROGRESS
    return TaskStatusKind.UNKNOWN


DEFAULT_INITIAL_DELAY: float = 2.0
DEFAULT_MAX_DELAY: float = 10.0
DEFAULT_BACKOFF_FACTOR: float = 1.5
MAX_CONSECUTIVE_POLL_ERRORS: int = 5


def extract_task_ids(data: dict[str, Any]) -> list[str]:
    """Extract all `task-id` strings from a Check Point API response dictionary."""
    if not isinstance(data, dict):
        return []
    task_ids: list[str] = []
    direct_id = data.get("task-id")
    if isinstance(direct_id, str) and direct_id.strip():
        task_ids.append(direct_id.strip())

    tasks_list = data.get("tasks")
    if isinstance(tasks_list, list):
        for entry in tasks_list:
            if isinstance(entry, dict):
                tid = entry.get("task-id")
                if isinstance(tid, str) and tid.strip() and tid.strip() not in task_ids:
                    task_ids.append(tid.strip())
            elif isinstance(entry, str) and entry.strip() and entry.strip() not in task_ids:
                task_ids.append(entry.strip())
    return task_ids


def _extract_task_error_summary(tasks: list[dict[str, Any]]) -> str:
    """Build a concise human-readable error message from failed/partial `show-task` entries."""
    messages: list[str] = []
    for task in tasks:
        task_name = str(task.get("task-name") or task.get("task-id") or "task")
        status = str(task.get("status") or "unknown")
        details = task.get("task-details")
        detail_msgs: list[str] = []
        if isinstance(details, list):
            for item in details:
                if isinstance(item, dict):
                    msg = (
                        item.get("statusDescription")
                        or item.get("fault-message")
                        or item.get("error-message")
                        or item.get("message")
                    )
                    if isinstance(msg, str) and msg.strip():
                        detail_msgs.append(msg.strip())
        comments = task.get("comments")
        if isinstance(comments, str) and comments.strip() and not detail_msgs:
            detail_msgs.append(comments.strip())
        if detail_msgs:
            messages.append(f"{task_name} ({status}): {'; '.join(detail_msgs)}")
        else:
            messages.append(f"{task_name} finished with status {status!r}")
    return "; ".join(messages) if messages else "Server task did not succeed."


PollCallable = Callable[[dict[str, Any]], Awaitable[ApiCallResult]]


def _is_permanent_task_not_found(poll_res: ApiCallResult) -> bool:
    """Return `True` only when `show-task` returned HTTP 404 or 4xx `generic_err_object_not_found`."""
    if poll_res.status_code == 404:
        return True
    if 400 <= poll_res.status_code < 500:
        return (poll_res.error_code or "").strip().lower() == "generic_err_object_not_found"
    return False


class TaskWaiter:
    """Polls Check Point `show-task` until all tasks reach a terminal state."""

    def __init__(
        self,
        *,
        task_timeout: float = 900.0,
        initial_delay: float = DEFAULT_INITIAL_DELAY,
        max_delay: float = DEFAULT_MAX_DELAY,
        backoff_factor: float = DEFAULT_BACKOFF_FACTOR,
        max_consecutive_errors: int = MAX_CONSECUTIVE_POLL_ERRORS,
        monotonic_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._task_timeout = float(task_timeout)
        self._initial_delay = float(initial_delay)
        self._max_delay = float(max_delay)
        self._backoff_factor = float(backoff_factor)
        self._max_consecutive_errors = int(max_consecutive_errors)
        self._monotonic = monotonic_fn
        self._sleep = sleep_fn

    @property
    def task_timeout(self) -> float:
        """Default task timeout budget in seconds."""
        return self._task_timeout

    @traced
    async def wait_for_tasks(
        self,
        task_ids: list[str] | str,
        poll_fn: PollCallable,
        *,
        timeout: float | None = None,
        initial_result: ApiCallResult | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> ApiCallResult:
        """Poll `show-task` via `poll_fn` until all `task_ids` complete.

        Args:
            task_ids: One or more Check Point `task-id` strings.
            poll_fn: Async callable executing `show-task` with the given payload.
            timeout: Optional override for `task_timeout`.
            initial_result: Optional initial `ApiCallResult` that returned the task IDs.
        """
        ids = [task_ids] if isinstance(task_ids, str) else list(task_ids)
        ids = [t.strip() for t in ids if t and t.strip()]
        if not ids:
            return initial_result or ApiCallResult(success=True, data={})

        budget = float(timeout) if timeout is not None else self._task_timeout
        deadline = self._monotonic() + budget
        delay = self._initial_delay
        consecutive_errors = 0
        polls = 0
        primary_task_id = ids[0]

        span_attrs(task_ids=ids, task_timeout=budget)

        while True:
            now = self._monotonic()
            remaining = deadline - now
            if remaining <= 0:
                raise TaskTimeoutError(
                    f"Server task(s) {ids} did not complete within task_timeout={budget}s (polls={polls}).",
                    known_sids=known_sids,
                )

            sleep_duration = (
                min(delay, remaining * 0.5) if (polls == 0 and delay >= remaining) else min(delay, remaining)
            )
            if sleep_duration > 0:
                await self._sleep(sleep_duration)

            woke_at = self._monotonic()
            stall_overshoot = woke_at - (now + sleep_duration)
            if woke_at >= deadline and (stall_overshoot > 0.5 or (polls > 0 and woke_at > deadline)):
                raise TaskTimeoutError(
                    f"Server task(s) {ids} did not complete within task_timeout={budget}s (polls={polls}).",
                    known_sids=known_sids,
                )

            polls += 1
            poll_payload: dict[str, Any] = {
                "task-id": ids[0] if len(ids) == 1 else ids,
                "details-level": "full",
            }

            try:
                poll_res = await poll_fn(poll_payload)
            except ServerIdentityError:
                # Never retry TLS identity errors
                raise
            except (ApiTimeoutError, TransportError, OSError) as exc:
                consecutive_errors += 1
                if consecutive_errors >= self._max_consecutive_errors:
                    raise TaskPollError(
                        f"Task polling for {ids} failed after {consecutive_errors} consecutive transport errors: {exc}",
                        known_sids=known_sids,
                    ) from exc
                delay = min(self._max_delay, delay * self._backoff_factor)
                continue

            if not poll_res.success:
                if _is_permanent_task_not_found(poll_res):
                    raise TaskPollError(
                        f"Task polling for {ids} failed permanently (not found): "
                        f"{poll_res.error_message or f'HTTP {poll_res.status_code}'}. "
                        "Task may still be running on the server; do not resend mutations.",
                        known_sids=known_sids,
                    )
                consecutive_errors += 1
                if consecutive_errors >= self._max_consecutive_errors:
                    raise TaskPollError(
                        f"Task polling for {ids} failed after {consecutive_errors} consecutive poll failures: "
                        f"{poll_res.error_message or f'HTTP {poll_res.status_code}'}",
                        known_sids=known_sids,
                    )
                delay = min(self._max_delay, delay * self._backoff_factor)
                continue

            tasks_raw = poll_res.data.get("tasks")
            task_dicts = [t for t in tasks_raw if isinstance(t, dict)] if isinstance(tasks_raw, list) else []
            if not task_dicts:
                consecutive_errors += 1
                if consecutive_errors >= self._max_consecutive_errors:
                    raise TaskPollError(
                        f"Task polling for {ids} returned empty or malformed 'tasks' payload "
                        f"{consecutive_errors} consecutive times.",
                        known_sids=known_sids,
                    )
                delay = min(self._max_delay, delay * self._backoff_factor)
                continue

            # Valid show-task response resets consecutive error counter
            consecutive_errors = 0

            any_in_progress = False
            any_failed_or_unknown = False
            first_bad_status: str | None = None
            for task_obj in task_dicts:
                kind = classify_task_status(task_obj)
                match kind:
                    case TaskStatusKind.SUCCEEDED:
                        pass
                    case TaskStatusKind.IN_PROGRESS:
                        any_in_progress = True
                    case TaskStatusKind.FAILED | TaskStatusKind.UNKNOWN:
                        any_failed_or_unknown = True
                        if first_bad_status is None:
                            raw_st = str(task_obj.get("status") or "").strip().lower()
                            first_bad_status = raw_st or "unknown"
                    case unreachable:
                        assert_never(unreachable)

            if any_in_progress:
                delay = min(self._max_delay, delay * self._backoff_factor)
                continue

            if any_failed_or_unknown:
                error_summary = redact_sid(_extract_task_error_summary(task_dicts), known_sids=known_sids)
                returned_ids = {
                    str(t.get("task-id")).strip()
                    for t in task_dicts
                    if isinstance(t.get("task-id"), str) and str(t.get("task-id")).strip()
                }
                missing_ids = (
                    [tid for tid in ids if tid not in returned_ids]
                    if (len(ids) > 1 and returned_ids) or len(task_dicts) < len(ids)
                    else []
                )
                if missing_ids:
                    result_data = dict(poll_res.data)
                    result_data["pending_task_ids"] = missing_ids
                    indeterminate_msg = redact_sid(
                        f"{error_summary} (pending/absent task IDs: {missing_ids}; do not resend mutations)",
                        known_sids=known_sids,
                    )
                    span_attrs(task_polls=polls, task_status="partial_failure_indeterminate")
                    return ApiCallResult(
                        success=False,
                        status_code=poll_res.status_code,
                        data=result_data,
                        error_message=indeterminate_msg,
                        error_code="task_partial_failure_indeterminate",
                        task_id=primary_task_id,
                    )

                failed_status = first_bad_status or "failed"
                span_attrs(task_polls=polls, task_status=failed_status)
                return ApiCallResult(
                    success=False,
                    status_code=poll_res.status_code,
                    data=poll_res.data,
                    error_message=error_summary,
                    error_code=f"task_{failed_status.replace(' ', '_')}",
                    task_id=primary_task_id,
                )

            # DA-002: a success-count match is not sufficient coverage. Require every requested ID to be
            # explicitly present among the succeeded entries so duplicate entries for one ID or unrelated
            # task IDs cannot fake completion (SCN-TRANS-005-4). Missing coverage keeps polling with
            # backoff and fails closed via TaskTimeoutError; INV-TASK-001 fast-fail/indeterminate paths above
            # stay unchanged.
            succeeded_ids = {
                str(t.get("task-id")).strip()
                for t in task_dicts
                if isinstance(t.get("task-id"), str) and str(t.get("task-id")).strip()
            }
            if len(ids) > 1:
                uncovered_ids = [tid for tid in ids if tid not in succeeded_ids]
            else:
                # Single requested ID: a returned entry carrying a `task-id` must match the request;
                # legacy single-item responses omitting `task-id` stay accepted for compatibility.
                uncovered_ids = [ids[0]] if succeeded_ids and succeeded_ids != {ids[0]} else []
            if uncovered_ids or len(task_dicts) < len(ids):
                delay = min(self._max_delay, delay * self._backoff_factor)
                continue

            span_attrs(task_polls=polls, task_status="succeeded")
            return ApiCallResult(
                success=True,
                status_code=poll_res.status_code,
                data=poll_res.data,
                task_id=primary_task_id,
            )


__all__ = [
    "DEFAULT_BACKOFF_FACTOR",
    "DEFAULT_INITIAL_DELAY",
    "DEFAULT_MAX_DELAY",
    "MAX_CONSECUTIVE_POLL_ERRORS",
    "TASK_FAILURE_STATUSES",
    "TASK_IN_PROGRESS_STATUSES",
    "TASK_SUCCESS_STATUSES",
    "TaskStatusKind",
    "TaskWaiter",
    "classify_task_status",
    "extract_task_ids",
]
