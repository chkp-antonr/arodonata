# Spec Delta

## ADDED Requirements

### Requirement: Schema-Gated Replay Mock Requests

**ID**: REQ-ITEST-036\
**Intent**: Make `FileReplayApiMock` reject the same malformed requests a real Check Point Management API server rejects, so request-contract drift fails in the zero-network unit gate.\
**Non-goals**: Validating response shapes or server-mode behavior such as standalone SMS (owned by the separate server-profiles change).

`FileReplayApiMock` SHALL validate every request against the bundled versioned Check Point API schema for its configured API version before dispatch and SHALL return a failed `ApiCallResult` without mutating state when the request is schema-invalid. Commands outside the schema SHALL be served only when listed in the published mock-extension registry. `show-api-versions` SHALL report the configured API version.

#### Scenario: SCN-ITEST-036-1 — Unknown request parameter is rejected like a live server

- **GIVEN** a `FileReplayApiMock` with default settings and an authenticated session
- **WHEN** `show-sessions` is called with a `from` parameter
- **THEN** the result SHALL have `success=False`, HTTP status `400`, and a message containing `Unrecognized parameter [from]`
- **AND** the mock's session and domain state SHALL be unchanged

#### Scenario: SCN-ITEST-036-2 — Missing required selector or credential is rejected

- **GIVEN** a `FileReplayApiMock` with default settings
- **WHEN** `login` is called without `password` or `api-key`, or `show-global-domain` is called without `uid` or `name`
- **THEN** each call SHALL return `success=False` with HTTP status `400`
- **AND** no session identifier SHALL be issued for the rejected `login`

#### Scenario: SCN-ITEST-036-3 — Commands outside the schema require a registry entry

- **GIVEN** a command name that is absent from the Check Point API schema
- **WHEN** it is sent to `FileReplayApiMock`
- **THEN** it SHALL be served only if the mock-extension registry lists it with a justification
- **AND** an unlisted command SHALL return `generic_err_command_not_recognized`

#### Scenario: SCN-ITEST-036-4 — Reported API version matches the validated version

- **GIVEN** a `FileReplayApiMock` constructed with `api_version="v1.9"`
- **WHEN** `show-api-versions` is called and a `v2.2`-only field is sent on a later request
- **THEN** `current-version` SHALL be `1.9`
- **AND** the later request SHALL be rejected as unsupported in that version

#### Scenario: SCN-ITEST-036-5 — Lenient mode preserves legacy behavior for one release

- **GIVEN** a `FileReplayApiMock` constructed with `enforce_api_contract=False`
- **WHEN** a schema-invalid request is sent
- **THEN** the mock SHALL dispatch it as before this change
- **AND** construction SHALL emit a `DeprecationWarning` naming the removal release

### Requirement: Contract-Checking Wrapper for Custom ApiPort Test Doubles

**ID**: REQ-ITEST-037\
**Intent**: Extend request-contract validation to hand-written `ApiPort` doubles, which carry most SDK-to-API traffic in the unit suite, and stop new unchecked doubles from appearing.\
**Non-goals**: Rewriting every existing double in one change; grandfathered doubles are tracked by the baseline.

`arodonata.testing` SHALL provide a wrapper that validates every `api_call` and `api_query` request passed to any wrapped `ApiPort` against the versioned schema, records each violation, and fails the owning test at teardown when violations exist. A repository gate SHALL fail when a test module defines an unwrapped `ApiPort` double that is not in the shrink-only baseline, or when the baseline lists a module that no longer needs it.

#### Scenario: SCN-ITEST-037-1 — Violation fails the test even when the SDK swallows the error

- **GIVEN** a hand-written `ApiPort` double wrapped by the contract-checking wrapper
- **WHEN** SDK code under test sends a schema-invalid request and catches the resulting error
- **THEN** the violation SHALL be recorded with command, field, issue code, and API version
- **AND** the test SHALL fail at teardown listing every recorded violation

#### Scenario: SCN-ITEST-037-2 — Valid traffic passes through unchanged

- **GIVEN** a wrapped `ApiPort` double returning canned results
- **WHEN** the SDK sends only schema-valid requests
- **THEN** each call SHALL reach the double with identical arguments and return its result unchanged
- **AND** no violation SHALL be recorded

#### Scenario: SCN-ITEST-037-3 — New unwrapped double fails the repository gate

- **GIVEN** a new test module defining a class with an `api_call` coroutine that is not wrapped and not in the baseline
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero naming the module

#### Scenario: SCN-ITEST-037-4 — Baseline can only shrink

- **GIVEN** a baseline entry for a module whose doubles are now wrapped or removed
- **WHEN** the contract-double gate runs
- **THEN** it SHALL exit non-zero until the stale entry is deleted from the baseline
