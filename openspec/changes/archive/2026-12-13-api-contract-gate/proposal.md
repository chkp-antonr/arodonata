# Proposal

## Why

`FileReplayApiMock` accepts request payloads that a real Check Point Management API server rejects, so contract drift is found on live labs instead of in the unit gate (`d0c7d18`: `RangeScope` sent `from`/`to` to `show-sessions`). The bundled versioned schema (`ApiReferenceEngine.validate_payload()`) already knows the answer but is not consulted by any test double; the mock instead hand-codes two isolated checks (`_SHOW_SESSIONS_ALLOWED_PARAMS`, the `show-global-domain` selector). A read-only probe over `tests/unit` + `tests/spec` (959 tests, 1756 mock calls, 121 commands) showed schema validation costs about `0.1s` in total and that 50 tests currently send schema-invalid requests the mock tolerates.

## What Changes

- Validate every request reaching `FileReplayApiMock` against the versioned Check Point API schema before dispatch, and answer violations with a Check Point-style error instead of silently serving them.
- Add a reusable contract-checking wrapper in `arodonata.testing` that applies the same validation to any hand-written `ApiPort` test double and fails the owning test on a violation, even when the SDK swallows the error.
- Declare mock-only commands (`assign-global-policy`, `delete-unused-objects`) and schema waivers in one explicit, justified registry instead of implicit leniency.
- Replace the hand-coded `show-sessions` parameter allowlist and `show-global-domain` selector check with the schema gate.
- Make the mock's `show-api-versions` answer consistent with the API version it validates against (today it reports `1.9.1` while the schema default is `v2.2`).
- Fix the 50 tests that send schema-invalid requests (44 of them are `login` calls without credentials), and remove mock-only request fields that do not exist in the schema (`dependent-domain`, `global-domain`, `new-position`, `type` on `show-unused-objects`).
- Add a ratchet gate: hand-written `ApiPort` doubles under `tests/` that bypass the wrapper are listed in a shrink-only baseline; new unwrapped doubles fail CI. Migrate the doubles in the session, domain-discovery, pager, and change-report tests in this change.
- **BREAKING** (test harness only): downstream tests that drive `FileReplayApiMock` with schema-invalid payloads start receiving errors. An opt-out constructor flag keeps the old lenient behavior for one minor release.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-036` (schema-gated replay mock requests, explicit mock-extension registry, version-consistent `show-api-versions`) and `REQ-ITEST-037` (contract-checking wrapper for custom `ApiPort` doubles plus the shrink-only bypass baseline).

## Impact

- **Code**: `src/arodonata/testing/` (new contract module, `replay_mock.py`, `_replay_dispatch.py`, `__init__.py` exports); no change to `src/arodonata/api_reference/` behavior.
- **Tests**: about 50 existing tests in `tests/unit` and `tests/spec` adjusted; new `tests/conftest.py` fixture; new gate tests.
- **Tooling/CI**: new `scripts/check_api_contract_doubles.py` with `scripts/api_contract_baseline.json`, wired into `.github/workflows/specs.yml`.
- **Docs**: `docs/development/testing.md`, `docs/troubleshooting/checkpoint-api-quirks.md` (reference to the gate), `CHANGELOG.md`.
- **Dependencies**: none added.
- **Out of scope**: server-mode behavior (standalone SMS, R80/R82 quirks) and response-shape validation, both owned by `external-assumptions-and-server-profiles`.
