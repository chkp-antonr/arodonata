"""Unit tests for `TaskWaiter` (`src/arodonata/adapters/checkpoint/task_waiter.py`)."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata.adapters.checkpoint.task_waiter import TaskWaiter, extract_task_ids
from arodonata.core.errors import (
    ApiTimeoutError,
    CertificateMismatchError,
    TaskPollError,
    TaskTimeoutError,
)
from arodonata.core.models.common import ApiCallResult


class FakeClockAndSleep:
    def __init__(self, initial: float = 0.0) -> None:
        self.now = initial
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, duration: float) -> None:
        self.sleeps.append(duration)
        self.now += duration


@pytest.mark.spec("SCN-TRANS-005-1")
async def test_successful_task_completion_returns_final_show_task_response() -> None:
    """Scenario: Successful task completion returns final show-task response."""
    clock = FakeClockAndSleep()
    waiter = TaskWaiter(
        task_timeout=120.0,
        initial_delay=2.0,
        max_delay=10.0,
        backoff_factor=2.0,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )

    responses = [
        ApiCallResult(
            success=True,
            data={"tasks": [{"task-id": "t-1", "status": "in progress", "progress-percentage": 30}]},
        ),
        ApiCallResult(
            success=True,
            data={"tasks": [{"task-id": "t-1", "status": "in progress", "progress-percentage": 80}]},
        ),
        ApiCallResult(
            success=True,
            data={
                "tasks": [
                    {
                        "task-id": "t-1",
                        "task-name": "Publish session",
                        "status": "succeeded",
                        "progress-percentage": 100,
                    }
                ]
            },
        ),
    ]
    idx = 0

    async def poll_fn(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal idx
        res = responses[idx]
        idx += 1
        return res

    task_ids = extract_task_ids({"task-id": "t-1"})
    assert task_ids == ["t-1"]

    final = await waiter.wait_for_tasks(task_ids, poll_fn)
    assert final.success is True
    assert final.task_id == "t-1"
    assert final.data["tasks"][0]["status"] == "succeeded"
    assert clock.sleeps == [2.0, 4.0, 8.0]


@pytest.mark.spec("SCN-TRANS-005-2")
async def test_failed_or_partially_succeeded_task_returns_success_false_without_raising() -> None:
    """Scenario: Failed or partially succeeded task returns success=False without raising."""
    clock = FakeClockAndSleep()
    waiter = TaskWaiter(monotonic_fn=clock.monotonic, sleep_fn=clock.sleep)

    for terminal_status in ("failed", "partially succeeded"):

        async def poll_fn(
            _payload: dict[str, Any],
            _status: str = terminal_status,
        ) -> ApiCallResult:
            return ApiCallResult(
                success=True,
                data={
                    "tasks": [
                        {
                            "task-id": "t-fail",
                            "task-name": "Install Policy",
                            "status": _status,
                            "progress-percentage": 100,
                            "task-details": [{"statusDescription": "Gateway unreachable"}],
                        }
                    ]
                },
            )

        res = await waiter.wait_for_tasks("t-fail", poll_fn)
        assert res.success is False
        assert res.data["tasks"][0]["status"] == terminal_status
        assert res.error_message is not None
        assert "Gateway unreachable" in res.error_message


@pytest.mark.spec("SCN-TRANS-005-3")
async def test_tolerance_of_transient_poll_failures_and_limits() -> None:
    """Scenario: Tolerance of transient poll failures (< 5 succeeds, 5 raises TaskPollError, timeout raises TaskTimeoutError)."""
    # 1. 4 consecutive transient errors followed by success -> succeeds!
    clock1 = FakeClockAndSleep()
    waiter1 = TaskWaiter(
        task_timeout=300.0,
        monotonic_fn=clock1.monotonic,
        sleep_fn=clock1.sleep,
    )
    attempts = 0

    async def poll_recover(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal attempts
        attempts += 1
        if attempts <= 4:
            raise ApiTimeoutError("Transient read timeout", phase="read")
        return ApiCallResult(
            success=True,
            data={"tasks": [{"task-id": "t-rec", "status": "succeeded", "progress-percentage": 100}]},
        )

    res = await waiter1.wait_for_tasks("t-rec", poll_recover)
    assert res.success is True
    assert attempts == 5

    # 2. 5 consecutive transient errors -> raises TaskPollError
    clock2 = FakeClockAndSleep()
    waiter2 = TaskWaiter(
        task_timeout=300.0,
        monotonic_fn=clock2.monotonic,
        sleep_fn=clock2.sleep,
    )

    async def poll_always_fails(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=False, status_code=503, error_message="Service unavailable")

    with pytest.raises(TaskPollError, match="5 consecutive"):
        await waiter2.wait_for_tasks("t-err", poll_always_fails)

    # 3. Expiration of task_timeout -> raises TaskTimeoutError (subclass of TimeoutError)
    clock3 = FakeClockAndSleep()
    waiter3 = TaskWaiter(
        task_timeout=15.0,
        initial_delay=2.0,
        max_delay=10.0,
        monotonic_fn=clock3.monotonic,
        sleep_fn=clock3.sleep,
    )

    async def poll_forever(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(
            success=True,
            data={"tasks": [{"task-id": "t-slow", "status": "in progress", "progress-percentage": 10}]},
        )

    with pytest.raises(TaskTimeoutError) as timeout_exc:
        await waiter3.wait_for_tasks("t-slow", poll_forever)
    assert isinstance(timeout_exc.value, TimeoutError)

    # 4. ServerIdentityError is NEVER retried
    identity_calls = 0

    async def poll_identity_error(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal identity_calls
        identity_calls += 1
        raise CertificateMismatchError("Certificate mismatch. No request was sent.")

    with pytest.raises(CertificateMismatchError):
        await waiter3.wait_for_tasks("t-id", poll_identity_error)
    assert identity_calls == 1


@pytest.mark.spec("SCN-TRANS-017-2")
async def test_task_status_kind_classification_and_unknown_terminal_failure() -> None:
    """SCN-TRANS-017-2: TaskStatusKind handles known statuses, non-bool 0..99 progress fallback, and unknown fail-closed."""
    from arodonata.adapters.checkpoint.task_waiter import TaskStatusKind, classify_task_status

    assert classify_task_status({"status": "Succeeded"}) is TaskStatusKind.SUCCEEDED
    assert classify_task_status({"status": "failed"}) is TaskStatusKind.FAILED
    assert classify_task_status({"status": "partially succeeded"}) is TaskStatusKind.FAILED
    assert classify_task_status({"status": "aborted"}) is TaskStatusKind.FAILED
    assert classify_task_status({"status": "queued"}) is TaskStatusKind.IN_PROGRESS
    assert classify_task_status({"status": "custom-waiting", "progress-percentage": 0}) is TaskStatusKind.IN_PROGRESS
    assert classify_task_status({"status": "", "progress-percentage": 42.5}) is TaskStatusKind.IN_PROGRESS
    assert classify_task_status({"status": "weird-status", "progress-percentage": True}) is TaskStatusKind.UNKNOWN
    assert classify_task_status({"status": "weird-status", "progress-percentage": -1}) is TaskStatusKind.UNKNOWN
    assert classify_task_status({"status": "weird-status", "progress-percentage": 100}) is TaskStatusKind.UNKNOWN
    assert classify_task_status({"status": ""}) is TaskStatusKind.UNKNOWN

    clock = FakeClockAndSleep()
    waiter = TaskWaiter(monotonic_fn=clock.monotonic, sleep_fn=clock.sleep)

    async def _poll_unknown(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(
            success=True,
            data={"tasks": [{"task-id": "t-unk", "status": "custom-terminal", "progress-percentage": 100}]},
        )

    res = await waiter.wait_for_tasks("t-unk", _poll_unknown)
    assert res.success is False
    assert res.error_code == "task_custom-terminal"


@pytest.mark.spec("SCN-TRANS-019-1", "SCN-TRANS-019-2", "SCN-TRANS-019-3")
async def test_task_waiter_fast_fail_404_partial_failure_redaction_and_edge_cases() -> None:
    """SCN-TRANS-019-1/2/3: Fast-fail 404, partial multi-task failure, SID redaction, CancelledError, stall_overshoot, and malformed payloads."""
    import asyncio

    secret_sid = "task_waiter_secret_sid_777"

    # 1. 404 / generic_err_object_not_found fails fast on attempt 1 (EA-T2)
    for err_res in (
        ApiCallResult(success=False, status_code=404, error_message=f"Not found sid={secret_sid}"),
        ApiCallResult(
            success=False,
            status_code=400,
            error_code="generic_err_object_not_found",
            error_message="Requested object [t-missing] not found",
        ),
    ):
        clock = FakeClockAndSleep()
        waiter = TaskWaiter(monotonic_fn=clock.monotonic, sleep_fn=clock.sleep)
        calls = 0

        async def _poll_404(_payload: dict[str, Any], _res: ApiCallResult = err_res) -> ApiCallResult:
            nonlocal calls
            calls += 1
            return _res

        with pytest.raises(TaskPollError, match="permanently") as exc_404:
            await waiter.wait_for_tasks("t-missing", _poll_404, known_sids=(secret_sid,))
        assert calls == 1
        assert "do not resend mutations" in str(exc_404.value)
        assert secret_sid not in str(exc_404.value)

    # 1b. Transient 503 whose proxy message contains 'not found' still retries cleanly
    clock_503 = FakeClockAndSleep()
    waiter_503 = TaskWaiter(monotonic_fn=clock_503.monotonic, sleep_fn=clock_503.sleep)
    calls_503 = 0

    async def _poll_503_then_ok(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal calls_503
        calls_503 += 1
        if calls_503 == 1:
            return ApiCallResult(success=False, status_code=503, error_message="upstream not found")
        return ApiCallResult(success=True, data={"tasks": [{"task-id": "t-ok", "status": "succeeded"}]})

    res_503 = await waiter_503.wait_for_tasks("t-ok", _poll_503_then_ok)
    assert res_503.success is True and calls_503 == 2

    # 2. Multi-task partial failure: t-1 failed + t-2 absent -> immediate indeterminate failure with pending_task_ids
    clock2 = FakeClockAndSleep()
    waiter2 = TaskWaiter(task_timeout=600.0, monotonic_fn=clock2.monotonic, sleep_fn=clock2.sleep)
    calls2 = 0

    async def _poll_partial_missing(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal calls2
        calls2 += 1
        return ApiCallResult(
            success=True,
            data={
                "tasks": [
                    {
                        "task-id": "t-1",
                        "task-name": "Install Policy",
                        "status": "failed",
                        "task-details": [{"statusDescription": f"Failed for sid={secret_sid}"}],
                    }
                ]
            },
        )

    res_partial = await waiter2.wait_for_tasks(["t-1", "t-2"], _poll_partial_missing, known_sids=(secret_sid,))
    assert calls2 == 1
    assert res_partial.success is False
    assert res_partial.error_code == "task_partial_failure_indeterminate"
    assert res_partial.data["pending_task_ids"] == ["t-2"]
    assert secret_sid not in (res_partial.error_message or "")

    # 3. Multi-task partial failure: t-1 failed + t-2 in progress -> waits for t-2 to finish, then returns failed
    clock3 = FakeClockAndSleep()
    waiter3 = TaskWaiter(task_timeout=600.0, monotonic_fn=clock3.monotonic, sleep_fn=clock3.sleep)
    polls3 = [
        ApiCallResult(
            success=True,
            data={
                "tasks": [
                    {"task-id": "t-1", "status": "failed", "comments": f"bad sid={secret_sid}"},
                    {"task-id": "t-2", "status": "in progress", "progress-percentage": 50},
                ]
            },
        ),
        ApiCallResult(
            success=True,
            data={
                "tasks": [
                    {"task-id": "t-1", "status": "failed", "comments": f"bad sid={secret_sid}"},
                    {"task-id": "t-2", "status": "succeeded", "progress-percentage": 100},
                ]
            },
        ),
    ]
    idx3 = 0

    async def _poll_wait_peer(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal idx3
        res = polls3[idx3]
        idx3 += 1
        return res

    res_both = await waiter3.wait_for_tasks(["t-1", "t-2"], _poll_wait_peer, known_sids=(secret_sid,))
    assert idx3 == 2
    assert res_both.success is False
    assert res_both.error_code == "task_failed"
    assert secret_sid not in (res_both.error_message or "")

    # 4. Malformed 'tasks' payloads (non-dict entries / empty list) count toward max_consecutive_errors
    clock4 = FakeClockAndSleep()
    waiter4 = TaskWaiter(max_consecutive_errors=2, monotonic_fn=clock4.monotonic, sleep_fn=clock4.sleep)

    async def _poll_malformed(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"tasks": ["not-a-dict"]})

    with pytest.raises(TaskPollError, match="empty or malformed"):
        await waiter4.wait_for_tasks("t-bad", _poll_malformed)

    # 5. stall_overshoot > 0.5s past deadline triggers TaskTimeoutError before polling
    now_box = [0.0]

    async def _stalling_sleep(dur: float) -> None:
        now_box[0] += dur + 2.0

    waiter_stall = TaskWaiter(task_timeout=1.0, monotonic_fn=lambda: now_box[0], sleep_fn=_stalling_sleep)
    poll_called = False

    async def _never_called(_payload: dict[str, Any]) -> ApiCallResult:
        nonlocal poll_called
        poll_called = True
        return ApiCallResult(success=True, data={})

    with pytest.raises(TaskTimeoutError):
        await waiter_stall.wait_for_tasks("t-stall", _never_called)
    assert poll_called is False

    # 6. asyncio.CancelledError propagates unmodified
    async def _cancelling_poll(_payload: dict[str, Any]) -> ApiCallResult:
        raise asyncio.CancelledError

    waiter_cancel = TaskWaiter(monotonic_fn=clock4.monotonic, sleep_fn=clock4.sleep)
    with pytest.raises(asyncio.CancelledError):
        await waiter_cancel.wait_for_tasks("t-cancel", _cancelling_poll)


@pytest.mark.spec("SCN-TRANS-005-4")
async def test_all_succeeded_responses_without_requested_id_coverage_fail_closed() -> None:
    """SCN-TRANS-005-4 (DA-002): duplicate/unrelated succeeded entries never fake completion; legacy task-id-less single stays accepted."""
    clock = FakeClockAndSleep()
    waiter = TaskWaiter(
        task_timeout=30.0,
        initial_delay=1.0,
        max_delay=4.0,
        backoff_factor=2.0,
        monotonic_fn=clock.monotonic,
        sleep_fn=clock.sleep,
    )

    def _succeeded(task_id: str) -> dict[str, Any]:
        return {"task-id": task_id, "status": "succeeded", "progress-percentage": 100}

    async def duplicate_id_poll(_payload: dict[str, Any]) -> ApiCallResult:
        # Both entries succeeded but `t-b` was never covered: keep polling, fail closed on timeout.
        return ApiCallResult(success=True, data={"tasks": [_succeeded("t-a"), _succeeded("t-a")]})

    with pytest.raises(TaskTimeoutError):
        await waiter.wait_for_tasks(["t-a", "t-b"], duplicate_id_poll)

    async def unrelated_id_poll(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"tasks": [_succeeded("other")]})

    with pytest.raises(TaskTimeoutError):
        await waiter.wait_for_tasks(["t-1"], unrelated_id_poll)

    async def legacy_task_id_less_poll(_payload: dict[str, Any]) -> ApiCallResult:
        return ApiCallResult(success=True, data={"tasks": [{"status": "succeeded", "progress-percentage": 100}]})

    final = await waiter.wait_for_tasks(["t-1"], legacy_task_id_less_poll)
    assert final.success is True
