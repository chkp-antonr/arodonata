# Spec Delta

## ADDED Requirements

### Requirement: Closed CPCRUD Algebraic Enums and Domain-Target Classification

**ID**: REQ-CPCRUD-033\
**Intent**: Enforce closed algebraic enums and `ADR-003` domain classification while preserving `Literal` aliases.\
**Non-goals**: Changing `ConflictPolicy` defaults or breaking `typing.get_args()`.

`arodonata.cpcrud.models` SHALL define closed `StrEnum` types `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` while keeping flat `Literal` aliases `NameConflictPolicy` and `IpConflictPolicy`. CPCRUD SHALL classify domains via `classify_domain_key()` and normalize staged `dom_label` and `head_check` domain keys.

#### Scenario: SCN-CPCRUD-033-1 — Closed StrEnums preserve Literal aliases and typing.get_args

- **GIVEN** callers importing `NameConflictPolicy`, `IpConflictPolicy`, `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` from `arodonata.cpcrud.models`
- **WHEN** `typing.get_args(NameConflictPolicy)` and `typing.get_args(IpConflictPolicy)` are inspected or `ConflictPolicy` accepts enum values
- **THEN** `typing.get_args()` SHALL return `("update", "reuse", "error")` and `("reuse", "create_new", "error")`
- **AND** `StrEnum` members SHALL serialize and compare equal to their canonical lowercase strings

#### Scenario: SCN-CPCRUD-033-2 — Domain classification and staged head checks use normalized domain keys

- **GIVEN** an MDSM domain target, an inherited `Global` entity, or a staged publish targeting `domain=None` (`System Data`) or a named domain
- **WHEN** CPCRUD classifies local vs. `Global` scope or invokes `check_domain_head` during staged publishing
- **THEN** scope checks SHALL delegate to `classify_domain_key()` (`ADR-003`) instead of raw `"Global"` or `SYSTEM_DOMAIN_KEY` comparisons
- **AND** `head_check` SHALL receive normalized `(mgmt_name, dom_key)` and emit `f"{mgmt_name}:{dom_key}"` labels while matching legacy `domain_name=""` entries in `Plan.domain_stamps`

### Requirement: Strict Fail-Closed CPCRUD Input, Position, Schema, and Diff Validation

**ID**: REQ-CPCRUD-034\
**Intent**: Reject `bool`-as-`int`, non-`bool` flags, invalid rule positions, invalid `Executor` args, blank `members`, and `{add, remove}` conflicts.\
**Non-goals**: Altering valid schema-conforming CPCRUD templates or disjoint incremental deltas.

CPCRUD SHALL fail closed with `ValidationError` or `DiffSafetyError` before executing API mutations on invalid integers (`bool`, out-of-range `icmp-type`/`icmp-code`/`session-timeout`/`retry_remaining`), non-finite/non-positive `timeout`, blank/NUL `mgmt_name`/`session_uid`, non-`bool` flags, invalid `resolve_rule_position()` inputs, blank `members`, or `{add, remove}` intersections.

#### Scenario: SCN-CPCRUD-034-1 — Bool-as-int, numeric bounds, non-bool flags, and position validation fail closed

- **GIVEN** a CPCRUD spec, inverse template, or rule position supplying `True`/`False` for integer fields, out-of-range `icmp-type`/`icmp-code` (`0..255`) or `session-timeout` (`< 0`), non-`bool` values such as `"false"` for boolean flags (`enabled`, `*_negate`, `is-sub-domain`, `urls-defined-as-regular-expression`, `ignore-warnings`, `set-if-exists`, `match-for-any`), or invalid positions (`0`, `-1`, `"²"`, `"custom-anchor"`, `["unexpected"]`, unknown dict keys, empty anchors)
- **WHEN** `resolve_rule_position()`, `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `compute_rule_diff()`, `Planner.decide()`, or `build_inverse_template()` runs
- **THEN** the engine SHALL raise `ValidationError` before issuing any API mutation
- **AND** valid `"top"`, `"bottom"`, ASCII positive ints/strings (`>= 1`), and single-key `{top|bottom|above|below: non-blank str}` anchors SHALL succeed

#### Scenario: SCN-CPCRUD-034-2 — Executor rejects invalid retry_remaining, timeout, mgmt_name, and session_uid

- **GIVEN** calls to `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, or `discard_staged_session()` with `retry_remaining=True`/`-1`/`1.5`, `timeout=True`/`0`/`-5`/`nan`/`inf`, or blank/NUL `mgmt_name` or `session_uid`
- **WHEN** `CPCRUDService` or `Executor` validates arguments
- **THEN** it SHALL raise `ValidationError` immediately without opening a session or calling `ApiPort`

#### Scenario: SCN-CPCRUD-034-3 — Blank members and contradictory add/remove deltas fail closed

- **GIVEN** a template or diff containing `members` with empty/whitespace-only items (including `add`/`remove`) or an incremental `{add: [X], remove: [X]}` overlap on `members` or a rule list cell
- **WHEN** `validate_template()`, `compute_object_diff()`, or `compute_rule_diff()` evaluates the input
- **THEN** `checkpoint_ops_schema.json` (`minLength: 1`, `pattern: "\\S"`) and `validate_template()` SHALL reject blank/whitespace `members`
- **AND** diff computation SHALL raise `DiffSafetyError` when `{add, remove}` items overlap on the same normalized target

### Requirement: Executor Staged Concurrency, ADR-001 Indeterminate Publish Safety, and Close Lifecycle

**ID**: REQ-CPCRUD-035\
**Intent**: Prevent double discard/logout, concurrent staged races, dead-SID retention, `ADR-001` publish-indeterminacy bugs, and missing `close()` cleanup.\
**Non-goals**: Discarding remote `keep_session=True` staged sessions during local `CPCRUDService.close()`.

`Executor` SHALL clean up failed staged registrations once, serialize staged publish/discard/eviction, notify SID logout on adopted cleanup, obey `ADR-001` on indeterminate `publish` (no discard race, invalidate cache, exclude whole domain from `retry_remaining`), avoid `assert self._last_*`, log redacted errors without suppressing `ServerIdentityError`, and provide idempotent `CPCRUDService.close()`.

#### Scenario: SCN-CPCRUD-035-1 — Failed staged registration cleans up once and concurrent staged finalization serializes

- **GIVEN** staged registration failure (missing `session_uid` or full registry) or concurrent `publish_staged_session()` / `discard_staged_session()` calls targeting the same `(mgmt_name, domain_key, session_uid)`
- **WHEN** `apply(no_publish=True, keep_session=True)` or concurrent staged calls execute
- **THEN** failed registration SHALL perform at most one `discard` and one `logout_sid` call, and capacity eviction SHALL skip `in_flight` keys while discarding/logging out evicted entries
- **AND** concurrent finalization for the same staged key SHALL fail closed without double-publishing or corrupting `_staged_sessions`, while failed adopted calls SHALL clear dead SIDs via `notify_sid_logged_out()`

#### Scenario: SCN-CPCRUD-035-2 — Indeterminate publish obeys ADR-001 and invalidates domain cache

- **GIVEN** a `publish` call failing with `CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, or HTTP `502`/`503`/`504`
- **WHEN** `Executor` finalizes the domain batch (with or without `retry_remaining > 0`) via the shared `classify_publish_outcome()` helper
- **THEN** `Executor` SHALL NOT invoke `_shielded_discard`, SHALL call `invalidate_domain()` for the affected domain, and SHALL exclude the entire indeterminate `(mgmt_name, dom_key)` from subsequent `retry_remaining` passes
- **AND** `apply()` and `publish_staged_session()` SHALL return the per-call result without relying on `assert self._last_*`

#### Scenario: SCN-CPCRUD-035-3 — CPCRUDService.close() is idempotent and preserves remote staged sessions

- **GIVEN** an `ArodonataClient` or `CPCRUDService` holding local `_staged_sessions` entries created with `keep_session=True`
- **WHEN** `await client.close()` or `await client.cpcrud.close()` executes under the staged registry lock
- **THEN** `CPCRUDService.close()` SHALL set `_closed = True` under lock before `_api.close()`, clear local SID tracking without issuing `discard` against intentionally kept remote staged sessions, prevent in-flight re-insertion, and be idempotent
- **AND** subsequent `plan()`, `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, and `discard_staged_session()` calls on the closed service SHALL fail closed

### Requirement: Complete CPCRUD SID Redaction and Secret Canary Verification

**ID**: REQ-CPCRUD-036\
**Intent**: Prevent raw SIDs from leaking via `ApplyReport`, `PlannedAction`, executor errors, or secret-carrier models.\
**Non-goals**: Altering non-secret diagnostic structure or changing `REDACTED_PLACEHOLDER`.

`ApplyReport` and `PlannedAction` SHALL scrub SIDs in `warnings`, `message`, and `error`, and executor failures SHALL pass `known_sids` to `redact_sid()`. `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession` SHALL pass Secret Canary checks (`INV-CPCRUD-005`).

#### Scenario: SCN-CPCRUD-036-1 — Model post-init and executor errors scrub SIDs across known_sids

- **GIVEN** an active or newly allocated SID embedded in `ApplyReport.warnings`, `PlannedAction.message`/`error`, or domain-head/session-open failure text
- **WHEN** models are constructed or executor batch execution records the failure
- **THEN** the resulting strings SHALL replace every SID with `REDACTED_PLACEHOLDER` and SHALL NOT contain the raw SID

#### Scenario: SCN-CPCRUD-036-2 — Secret Canary verifies CPCRUD models and WriteSession

- **GIVEN** canary secrets injected into `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession`
- **WHEN** `tests/property/test_secret_canary.py` inspects `repr()`, `str()`, logs, and tracebacks
- **THEN** no canary string SHALL appear in any output and `(CPCRUDCompletedEvent, "report")` SHALL carry an accurate exemption rationale

### Requirement: CPCRUDService v2 Contract, Wave-5 Module Bounds, and Property Invariants

**ID**: REQ-CPCRUD-037\
**Intent**: Upgrade `CPCRUDService` to contract schema v2, keep Wave-5 modules `<= 700` LOC, and enforce invariants via Hypothesis.\
**Non-goals**: Breaking any `MMP_v2`, `FPCR_v2`, or `MMP` public signature or legacy `CPCRUDService` constructor attribute.

`openspec/contracts/CPCRUDService.yaml` SHALL conform to schema v2 (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`). Wave-5 `cpcrud` modules SHALL stay `<= 700` LOC with unchanged `@traced` identities and re-exports, backed by Hypothesis property suites.

#### Scenario: SCN-CPCRUD-037-1 — Contract v2, Wave-5 LOC, @traced, and downstream seams pass

- **GIVEN** the updated `CPCRUDService.yaml` v2 contract and refactored `cpcrud` private helper modules (`_validation.py`, `_executor_lifecycle.py`)
- **WHEN** `scripts/check_contracts.py`, `test_wave5_domain_engines.py`, and `test_architecture_boundaries.py` run
- **THEN** every `cpcrud` Wave-5 module SHALL be `<= 700` LOC, all `@traced` qualnames/modules and public re-exports SHALL match identically, and all v2 contract invariants SHALL be covered by matching tests

#### Scenario: SCN-CPCRUD-037-2 — Hypothesis suites verify CPCRUD state machine and fail-closed validation

- **GIVEN** randomized staged-session sequences, publish/discard races, indeterminate publish faults, and invalid validation inputs
- **WHEN** `tests/property/test_cpcrud_state_machine.py` and `tests/property/test_cpcrud_validation_invariants.py` execute
- **THEN** `INV-CPCRUD-001` through `INV-CPCRUD-004` SHALL hold across all generated sequences with zero leaked locks, zero `ADR-001` retries, and zero API mutations on invalid inputs
