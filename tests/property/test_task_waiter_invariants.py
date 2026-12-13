"""Property-based fault-injection invariants for `TaskWaiter` (`INV-TASK-001..002`)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.adapters.checkpoint.task_waiter import TaskStatusKind, TaskWaiter, classify_task_status
from arodonata.core.errors import ApiTimeoutError, CertificateMismatchError, TaskPollError, TaskTimeoutError
from arodonata.core.models.common import ApiCallResult
from tests.property.strategies import run_async_isolated

_POLL_STEP_KINDS = (
    "in_progress",
    "succeeded",
    "failed",
    "partially_succeeded",
    "aborted",
    "unknown_terminal",
    "unknown_with_progress",
    "http_404",
    "obj_not_found_400",
    "transient_503",
    "transient_timeout",
    "malformed_empty",
    "malformed_nondict",
    "server_identity_error",
    "cancelled_error",
)


@pytest.mark.property
@pytest.mark.spec("SCN-TRANS-019-3")
@pytest.mark.invariant("INV-TASK-001", "INV-TASK-002")
@given(
    task_ids=st.sampled_from((["t-1"], ["t-1", "t-2"])),
    steps=st.lists(st.sampled_from(_POLL_STEP_KINDS), min_size=1, max_size=12),
    partial_missing_peer=st.booleans(),
    max_consecutive_errors=st.integers(min_value=1, max_value=5),
    secret_sid=st.text(
        alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
        min_size=12,
        max_size=24,
    ),
)
def test_task_waiter_poll_fault_injection_invariants(
    task_ids: list[str],
    steps: list[str],
    partial_missing_peer: bool,
    max_consecutive_errors: int,
    secret_sid: str,
) -> None:
    """INV-TASK-001/002: Fast-fail 404/identity errors, bounded retries, partial failure metadata, and SID redaction."""

    async def _run() -> None:
        now_box = [0.0]

        async def _fake_sleep(dur: float) -> None:
            now_box[0] += dur

        waiter = TaskWaiter(
            task_timeout=10_000.0,
            initial_delay=1.0,
            max_delay=4.0,
            backoff_factor=2.0,
            max_consecutive_errors=max_consecutive_errors,
            monotonic_fn=lambda: now_box[0],
            sleep_fn=_fake_sleep,
        )

        # Extend with a terminal success sentinel so finite sequences always terminate cleanly unless raised/failed
        sequence = list(steps) + ["succeeded"]
        idx = 0
        consecutive_transient = 0
        first_fail_reason: str | None = None

        async def _poll(_payload: dict[str, Any]) -> ApiCallResult:
            nonlocal idx, consecutive_transient, first_fail_reason
            kind = sequence[idx]
            idx += 1

            match kind:
                case "server_identity_error":
                    if first_fail_reason is None:
                        first_fail_reason = "identity"
                    raise CertificateMismatchError(f"mismatch sid={secret_sid}")
                case "cancelled_error":
                    if first_fail_reason is None:
                        first_fail_reason = "cancelled"
                    raise asyncio.CancelledError
                case "http_404":
                    if first_fail_reason is None:
                        first_fail_reason = "not_found"
                    return ApiCallResult(success=False, status_code=404, error_message=f"404 sid={secret_sid}")
                case "obj_not_found_400":
                    if first_fail_reason is None:
                        first_fail_reason = "not_found"
                    return ApiCallResult(
                        success=False,
                        status_code=400,
                        error_code="generic_err_object_not_found",
                        error_message=f"Requested object not found sid={secret_sid}",
                    )
                case "transient_timeout":
                    consecutive_transient += 1
                    raise ApiTimeoutError(f"read timeout sid={secret_sid}", phase="read")
                case "transient_503":
                    consecutive_transient += 1
                    return ApiCallResult(success=False, status_code=503, error_message=f"503 sid={secret_sid}")
                case "malformed_empty":
                    consecutive_transient += 1
                    return ApiCallResult(success=True, data={"tasks": []})
                case "malformed_nondict":
                    consecutive_transient += 1
                    return ApiCallResult(success=True, data={"tasks": ["garbage"]})
                case _:
                    consecutive_transient = 0

            def _make_entry(tid: str, status_val: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
                entry: dict[str, Any] = {
                    "task-id": tid,
                    "status": status_val,
                    "comments": f"msg sid={secret_sid}",
                }
                if extra:
                    entry.update(extra)
                return entry

            if kind == "in_progress":
                return ApiCallResult(
                    success=True,
                    data={"tasks": [_make_entry(tid, "in progress", {"progress-percentage": 25}) for tid in task_ids]},
                )
            if kind == "unknown_with_progress":
                return ApiCallResult(
                    success=True,
                    data={
                        "tasks": [_make_entry(tid, "custom-running", {"progress-percentage": 50}) for tid in task_ids]
                    },
                )
            if kind == "succeeded":
                return ApiCallResult(
                    success=True,
                    data={"tasks": [_make_entry(tid, "succeeded", {"progress-percentage": 100}) for tid in task_ids]},
                )

            # Terminal failure or unknown terminal status
            status_text = {
                "failed": "failed",
                "partially_succeeded": "partially succeeded",
                "aborted": "aborted",
                "unknown_terminal": "mystery-terminal-state",
            }[kind]
            extra = {"progress-percentage": True} if kind == "unknown_terminal" else {"progress-percentage": 100}
            if len(task_ids) > 1 and partial_missing_peer:
                entries = [_make_entry(task_ids[0], status_text, extra)]
            else:
                entries = [_make_entry(tid, status_text, extra) for tid in task_ids]
            return ApiCallResult(success=True, data={"tasks": entries})

        try:
            result = await waiter.wait_for_tasks(task_ids, _poll, known_sids=(secret_sid,))
        except asyncio.CancelledError:
            assert sequence[idx - 1] == "cancelled_error"
            return
        except CertificateMismatchError as exc:
            assert sequence[idx - 1] == "server_identity_error"
            assert secret_sid not in str(exc)
            return
        except TaskPollError as exc:
            assert secret_sid not in str(exc)
            trigger = sequence[idx - 1]
            assert trigger in (
                "http_404",
                "obj_not_found_400",
                "transient_503",
                "transient_timeout",
                "malformed_empty",
                "malformed_nondict",
            )
            if trigger in ("http_404", "obj_not_found_400"):
                # Failed fast without waiting for max_consecutive_errors
                assert consecutive_transient < max_consecutive_errors
            else:
                assert consecutive_transient == max_consecutive_errors
            return
        except TaskTimeoutError as exc:
            assert secret_sid not in str(exc)
            return

        assert secret_sid not in (result.error_message or "")
        returned_kind = sequence[idx - 1]
        if returned_kind == "succeeded":
            assert result.success is True
        else:
            assert result.success is False
            assert returned_kind in ("failed", "partially_succeeded", "aborted", "unknown_terminal")
            if len(task_ids) > 1 and partial_missing_peer:
                assert result.error_code == "task_partial_failure_indeterminate"
                assert result.data["pending_task_ids"] == ["t-2"]

        # Direct sanity check on TaskStatusKind exhaustiveness for boolean progress values
        assert classify_task_status({"status": "mystery", "progress-percentage": True}) is TaskStatusKind.UNKNOWN

    run_async_isolated(_run)
