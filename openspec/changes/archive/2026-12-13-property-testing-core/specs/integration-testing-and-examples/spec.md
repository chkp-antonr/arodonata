# Spec Delta

## ADDED Requirements

### Requirement: Session-Identifier Leak Guard for the Unit Suite

**ID**: REQ-ITEST-038\
**Intent**: Turn the rule that session identifiers never appear in logs, errors, or reports into a check applied to every unit test instead of to selected call sites.\
**Non-goals**: Scanning live integration runs, whose identifiers are not known in advance.

The unit test gate SHALL fail any test during which a session identifier issued by `FileReplayApiMock` appears in captured log output. A test SHALL be exempt only through an explicit marker carrying a reason. `redact_sid()` SHALL remove every supplied known identifier from arbitrary text, and SDK results and errors produced under `persist_sid_cache=True` and `False` SHALL be equally free of identifiers.

#### Scenario: SCN-ITEST-038-1 — Logged mock session identifier fails the test

- **GIVEN** a unit test that causes SDK code to log a session identifier issued by `FileReplayApiMock`
- **WHEN** the test finishes
- **THEN** the test SHALL be reported as failed with the offending log record identified

#### Scenario: SCN-ITEST-038-2 — Exemption requires an explicit reason

- **GIVEN** a test that must handle raw identifiers and carries the exemption marker
- **WHEN** the marker has no reason text
- **THEN** test collection SHALL fail

#### Scenario: SCN-ITEST-038-3 — Redaction removes every known identifier from arbitrary text

- **GIVEN** arbitrary text with any number of known session identifiers embedded at arbitrary positions
- **WHEN** `redact_sid(text, known_sids)` is applied
- **THEN** no known identifier SHALL remain as a substring of the result

#### Scenario: SCN-ITEST-038-4 — Persisted and in-memory SID modes behave identically

- **GIVEN** the same sequence of read, failed-credential, and cleanup operations run with `persist_sid_cache=True` and with `persist_sid_cache=False`
- **WHEN** results, raised error types, and rendered error messages are compared
- **THEN** they SHALL be equal between the two modes
- **AND** neither mode SHALL expose a session identifier

### Requirement: Deterministic and Reproducible Property-Based Tests

**ID**: REQ-ITEST-039\
**Intent**: Keep generated-input tests compatible with a mandatory zero-network gate that must not flake.\
**Non-goals**: Long randomized soak runs, which stay opt-in.

Property-based tests SHALL run as part of the default unit gate with a fixed derivation of inputs in CI, SHALL require no network, and SHALL print on failure the minimal failing input together with a way to replay it. A separate opt-in profile SHALL run a larger number of randomized inputs.

#### Scenario: SCN-ITEST-039-1 — CI runs are deterministic

- **GIVEN** the unit gate running in CI on an unchanged commit
- **WHEN** it is executed twice
- **THEN** the property-based tests SHALL generate the same inputs and produce the same outcome

#### Scenario: SCN-ITEST-039-2 — Failure output is replayable

- **GIVEN** a property-based test that fails
- **WHEN** the failure is reported
- **THEN** the report SHALL contain the minimal failing input and a replay instruction

#### Scenario: SCN-ITEST-039-3 — Thorough profile is opt-in

- **GIVEN** the documented thorough profile selected through its environment variable
- **WHEN** the property-based tests run
- **THEN** they SHALL execute at least ten times the default number of inputs per property
