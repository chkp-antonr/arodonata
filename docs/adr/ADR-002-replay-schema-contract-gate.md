# ADR-002: FileReplayApiMock Schema Contract Gate and ApiPort Double Ratchet

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-ITEST-036, REQ-ITEST-037, EA-A1, EA-A3

## Context

Escaped defects (`d0c7d18`, `b1e2819`) occurred when SDK code sent request fields that the Check Point Management API rejects (such as `from`/`to` on `show-sessions`), while unit tests passed because hand-written `api_call` doubles and `FileReplayApiMock` silently accepted any dictionary payload. At the same time, over 100 legacy test files contain hand-written `ApiPort` doubles that cannot all be rewritten in one change.

## Decision

Introduce a single memoized `ApiContractChecker` backed by the bundled `ApiReferenceEngine` schema (`v1.9`–`v2.2`), enforced in two modes:

1. **In `FileReplayApiMock`**: enabled by default; violations return a failed `ApiCallResult` (HTTP 400) before dispatch, matching live server behavior so negative-path tests stay realistic.
2. **In `ContractCheckingApiPort`**: wraps hand-written `ApiPort` doubles, raises `ApiContractViolationError`, and fails test teardown if any violation was recorded.
3. **Double ratchet (`scripts/check_api_contract_doubles.py`)**: fails CI if any new test module defines `api_call` without importing the wrapper, while locking existing unwrapped modules in `scripts/api_contract_baseline.json` so the baseline can only shrink.

Deviations from the bundled schema must be listed with written justification in `MOCK_EXTENSION_COMMANDS` or `CONTRACT_WAIVERS`.

## Rejected Alternatives

- **Raise exceptions directly inside `FileReplayApiMock`**: breaks negative-path SDK tests and changes control flow that a real Check Point server never produces.
- **Validate at `AMgmtClient` in production**: test doubles bypass `AMgmtClient`, and running schema validation on the production hot path adds latency and risk of blocking valid live calls on schema-index drift.
- **Rewrite all 116 hand-written doubles in one PR**: high churn and merge-conflict risk; the baseline ratchet stops new drift immediately while letting teams migrate incrementally.

## Consequences

- Every new replay or double-based test automatically validates request commands and fields against the bundled Check Point schema.
- Downstream callers upgrading to strict mock validation have a one-release `enforce_api_contract=False` escape hatch emitting `DeprecationWarning`.
