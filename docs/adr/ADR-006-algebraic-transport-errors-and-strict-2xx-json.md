# ADR-006: Algebraic Transport Errors, Strict 2xx JSON Parsing, and Fast-Fail Task Polling

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-TRANS-017, REQ-TRANS-018, REQ-TRANS-019, EA-002, EA-T2, EA-T3, ADR-001, ADR-005

## Context

`TransportError` previously accepted orthogonal `phase`, `request_sent`, and `retryable_readonly_read` arguments without enforcing consistency, allowing impossible error states (`phase="connect", request_sent=True`). Separately, non-empty non-JSON HTTP `2xx` responses (such as proxy or firewall HTML pages) returned `ApiCallResult(success=True, data={"raw_text": ...})`, and `TaskWaiter` retried `404` / `generic_err_object_not_found` polls five times or waited until `task_timeout` on partial multi-task failures when a sibling task ID was omitted.

## Decision

Enforce fail-closed public contracts across transport errors, `2xx` response parsing, and `TaskWaiter`:

- **Algebraic `TransportFailure` and strict constructor validation**: `TransportError.__init__`, `ApiTimeoutError.__init__`, and `RateLimitTimeoutError.__init__` accept `failure: TransportFailure | None = None` alongside legacy `phase`, `request_sent`, and `retryable_readonly_read` defaulted to a private `_UNSET` sentinel, deriving flags via exhaustive `match` + `assert_never` and raising `ValueError` on contradictory flags or `failure`/legacy mismatches.
- **Fail-closed `2xx` non-JSON parsing**: Non-empty non-JSON HTTP `2xx` bodies return `ApiCallResult(success=False, status_code=status_code, data={"raw_text": redacted_text}, error_code="invalid_json_response", error_message=...)` with `known_sids` redacted, while empty/whitespace `2xx` bodies keep `ApiCallResult(success=True, data={})`.
- **Fast-fail `TaskWaiter` `404` and partial multi-task metadata**: `TaskWaiter` raises `TaskPollError` on the first `404` / `is_not_found_error` response, and returns `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` with `data["pending_task_ids"]` when a task fails while sibling task IDs are absent.

## Rejected Alternatives

- **Permissive legacy `TransportError.__init__`**: Checking invariants only when `failure=` is supplied would leave legacy constructor callers able to emit contradictory `request_sent`/`phase` metadata that misleads `ADR-001` retry gates.
- **Raising `TransportError` on non-JSON `2xx` responses**: Losing `status_code` and redacted `raw_text` diagnostics inside `ApiCallResult` would break parity with `4xx`/`5xx` HTML handling (`tests/integration/lab_ready.py`) and mask proxy diagnostics.
- **Returning `success=False` without `pending_task_ids` on partial multi-task failure**: Hides absent sibling tasks that may still be executing server-side mutations, risking unsafe caller retries.

## Consequences

- Downstream consumers and test doubles constructing `TransportError` / `ApiTimeoutError` with contradictory flags fail fast with `ValueError` instead of silently violating `ADR-001`.
- Enforced by `openspec/contracts/ApiTransport.yaml`, `openspec/contracts/TaskWaiter.yaml`, and Hypothesis fault-injection suites, with `EA-T2` and `EA-T3` tracked in `openspec/external-assumptions.yaml`.
