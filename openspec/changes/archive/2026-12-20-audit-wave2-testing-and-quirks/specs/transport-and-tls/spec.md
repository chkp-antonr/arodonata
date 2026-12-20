# Spec Delta: Audit Wave 2 – TaskWaiter Permanent-Not-Found Condition Wording Precision

## MODIFIED Requirements

### Requirement: TaskWaiter Fast-Fail Not-Found, Partial Multi-Task Failure, Redaction, and Class Contracts

**ID**: REQ-TRANS-019\
**Intent**: Stop wasting poll budgets on permanent 404 errors or stalled partial multi-task failures, prevent SID leaks in task summaries, and lock down transport/task contracts with Hypothesis tests.\
**Non-goals**: Changing Check Point `show-task` backoff parameters (`REQ-TRANS-005`).

`TaskWaiter` SHALL fail fast with `TaskPollError` on the first permanent not-found `show-task` response (HTTP `404`, or `4xx` with error code `generic_err_object_not_found`), return failure immediately on partial multi-task failure when peer tasks are absent while waiting on in-progress peers, redact known SIDs in task error summaries, and satisfy formal `ApiTransport` and `TaskWaiter` class contracts verified by Hypothesis property suites.

#### Scenario: SCN-TRANS-019-1 — TaskWaiter raises TaskPollError on first 404 or object-not-found poll without retrying

- **GIVEN** `TaskWaiter.wait_for_tasks()` polling `show-task` for one or more task IDs
- **WHEN** `show-task` returns HTTP `404`, or a `4xx` response whose error code is `generic_err_object_not_found` (permanent not-found, `is_not_found_error` true)
- **THEN** `TaskWaiter` SHALL raise `TaskPollError` immediately on the first poll attempt without consuming `max_consecutive_errors` retries

#### Scenario: SCN-TRANS-019-2 — Multi-task polling returns failure immediately when a task fails and peers are absent, while waiting on in-progress peers

- **GIVEN** `TaskWaiter.wait_for_tasks(["t-1", "t-2"], ...)` polling multiple task IDs
- **WHEN** `show-task` returns `t-1` with `failed` and `t-2` is absent from `tasks`, OR `t-1` is `failed` while `t-2` is still `in progress`
- **THEN** missing-peer partial failure SHALL return `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` immediately with `data["pending_task_ids"]` listing absent/incomplete IDs so callers do not resend mutations, without waiting until `task_timeout`
- **AND** when `t-2` is present and `in progress`, `TaskWaiter` SHALL continue polling until `t-2` completes before returning the combined failure result

#### Scenario: SCN-TRANS-019-3 — TaskWaiter redacts known SIDs, handles stall overshoot and malformed payloads, and transport/task contracts hold under property fuzzing

- **GIVEN** `TaskWaiter` receiving `known_sids`, `asyncio.CancelledError`, `stall_overshoot`, or malformed `tasks` payloads, AND `ApiTransport` / `TaskWaiter` / `persist_sid_cache` parity property suites
- **WHEN** fault-injection sequences run under Hypothesis
- **THEN** `TaskWaiter` error summaries and `TaskPollError` messages SHALL redact all `known_sids`, propagate `CancelledError`, enforce `stall_overshoot` / malformed-payload limits, and satisfy `ApiTransport.yaml` (`INV-TRANS-001..004`) and `TaskWaiter.yaml` (`INV-TASK-001..002`)
- **AND** `test_persist_sid_cache_parity.py` SHALL execute deterministically across arbitrary seeds via `logout_all(include_cached_readonly=True)` with startup cleanup race avoided
