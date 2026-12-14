# Design

## Context

See `proposal.md` for motivation and scope. Structurally, `src/arodonata/cpcrud/` sits near the Wave-5 `<= 700 LOC` ceiling across eight modules (`_state_reader_common.py` at 700, `_planner_helpers.py` at 695, `_executor_pass.py` and `_planner_diff.py` at 691, `executor.py` at 688, `_planner_rule_steps.py` at 682, `planner.py` at 680, `_planner_entity_steps.py` at 676), while `WriteSession` (`src/arodonata/core/context.py`) must preserve `.published`/`.discarded` mutable bool properties and synchronous `ArodonataClient.write_session(...)` context-manager semantics for `MMP_v2`, `FPCR_v2`, and `MMP`.

## Goals / Non-Goals

**Goals:**

- Enforce closed algebraic state machines (`WriteSessionState`, `PublishOutcomeKind`, `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`) and `classify_domain_key` (`ADR-003`) without breaking `typing.get_args()` or downstream callers.
- Centralize strict fail-closed validation in `src/arodonata/cpcrud/_validation.py` (`<= 700 LOC`) covering `bool`-as-`int`, numeric bounds, boolean flags, `position_helper`, `Executor` arguments, blank/whitespace `members` (`"pattern": "\\S"`), and contradictory `{add, remove}` deltas.
- Fix `WriteSession`, `SessionOverlay`, `AMgmtClient`, `ClientInventoryMixin`, `Executor`, and `CPCRUDService` concurrency, `ADR-001` publish indeterminacy (shared `classify_publish_outcome()` including `CancelledError`), `EA-003` lock-leak (`discard_on_exit: bool = True`), cancel-safe cleanup (`cpcrud/_executor_lifecycle.py`), `close()`, SID redaction, and Secret Canary gaps.
- Upgrade `openspec/contracts/CPCRUDService.yaml` to schema v2, add `openspec/contracts/WriteSession.yaml` v2, create `ADR-011`, and back invariants `INV-CPCRUD-001..005` and `INV-WS-001..003` with Hypothesis property and stateful tests.

**Non-Goals:**

- Replacing flat `Literal` aliases (`NameConflictPolicy`, `IpConflictPolicy`) with unions that break `typing.get_args()`.
- Discarding intentionally preserved remote `keep_session=True` staged sessions when `CPCRUDService.close()` or `ArodonataClient.close()` executes.
- Rewriting `differ.py` (`1,170 LOC`, outside the Wave-5 refactored list) beyond targeted validation/diff fixes.

## Decisions

### 1. Algebraic Types, Domain Classification, and `WriteSession` State Machine (`Block A`)

- **Closed `StrEnum`s (`ADR-008` pattern):**
  - `src/arodonata/core/context.py`: Define `WriteSessionState(StrEnum)` (`active`, `published`, `discarded`, `publish_indeterminate`, `closed`) and `PublishOutcomeKind(StrEnum)` (`published`, `discarded`, `failed`, `indeterminate`, `partial_failure`) plus shared `classify_publish_outcome(exc_or_result) -> PublishOutcomeKind` (placed in `core` so both `core/context.py` and `cpcrud/_executor_pass.py` share one implementation without violating AST layer boundaries).
  - `src/arodonata/cpcrud/models.py`: Define `NameConflictPolicyKind(StrEnum)` (`update`, `reuse`, `error`), `IpConflictPolicyKind(StrEnum)` (`reuse`, `create_new`, `error`), and `OperationVerb(StrEnum)` (`present`, `absent`, `add`, `set`, `delete`), and re-export `PublishOutcomeKind`. Keep `NameConflictPolicy = Literal["update", "reuse", "error"]` and `IpConflictPolicy = Literal["reuse", "create_new", "error"]` as flat `Literal` aliases so `typing.get_args()` stays unchanged.
- **`WriteSession` State & Checkpoint Transition Table:**
  - `WriteSession` stores `_state: WriteSessionState = ACTIVE`, `_is_closed: bool = False`, `_has_uncommitted_writes: bool = False`, `_last_checkpoint: Literal["published", "discarded"] | None = None`.
  - **In-block checkpoints vs. terminal exit:** Manual `api_call("publish")` or self-`discard` inside an active `with` block calls `record_checkpoint_publish()` / `record_checkpoint_discard()`, keeping `_state == ACTIVE` (so subsequent operations in the same block remain bound to `ws`), setting `_last_checkpoint`, clearing `ws.overlay`, and resetting `_has_uncommitted_writes = False`. Calling `mark_dirty()` sets `_has_uncommitted_writes = True` and clears `_last_checkpoint = None`. On clean exit with zero new dirty writes after a checkpoint, `run_write_session_lifecycle` transitions `ACTIVE -> PUBLISHED` or `ACTIVE -> DISCARDED` without re-issuing `publish`/`discard`.
  - **Transition table:**
    - `mark_dirty()`: allowed in `ACTIVE` (sets `has_uncommitted_writes=True`, clears `last_checkpoint`); raises `SessionStateError` in `PUBLISHED | DISCARDED | PUBLISH_INDETERMINATE | CLOSED`.
    - `mark_published()`: `ACTIVE -> PUBLISHED` (idempotent in `PUBLISHED`; clears `has_uncommitted_writes`, `last_checkpoint`, `overlay`); raises `SessionStateError` in `DISCARDED | PUBLISH_INDETERMINATE | CLOSED`.
    - `mark_discarded()`: `ACTIVE -> DISCARDED` (idempotent in `DISCARDED`; clears `has_uncommitted_writes`, `last_checkpoint`, `overlay`); raises `SessionStateError` in `PUBLISHED | PUBLISH_INDETERMINATE | CLOSED`.
    - `mark_publish_indeterminate()`: `ACTIVE -> PUBLISH_INDETERMINATE` (idempotent in `PUBLISH_INDETERMINATE`; clears `overlay`); raises `SessionStateError` in `PUBLISHED | DISCARDED | CLOSED`.
    - `clear_sid()`: clears `_sid = ""`, sets `_is_closed = True`, transitions `ACTIVE -> CLOSED` (preserves `PUBLISHED | DISCARDED | PUBLISH_INDETERMINATE` transactional outcomes while marking `is_closed = True`; idempotent in `CLOSED`).
    - `.published` / `.discarded` setters: setting `True` delegates to `mark_published()` / `mark_discarded()`; setting `False` is a no-op when already `False` (`ACTIVE`, `CLOSED`, `PUBLISH_INDETERMINATE`, or the opposite flag) and raises `SessionStateError` if attempting to clear an already committed `PUBLISHED` / `DISCARDED` state.
    - `get_write_session()`: returns `None` whenever `ws.state != WriteSessionState.ACTIVE or ws.is_closed`.
- **Domain Classification (`ADR-003`):**
  - Replace raw `"Global"` / `SYSTEM_DOMAIN_KEY` comparisons in `cpcrud/_state_reader_constants.py` and `cpcrud/_planner_diff.py` with `classify_domain_key(domain_name, None)`.
  - In `cpcrud/executor.py`, unify `dom_key = normalize_domain_key(domain)`, `dom_label = f"{mgmt_name}:{dom_key}"`, and `await head_check(mgmt_name, dom_key)` while keeping `_execute_domain_batch` stamp lookup compatible with both `f"{mgmt_name}:{dom_name}"` and `f"{mgmt_name}:{dom_key}"`.

### 2. Dedicated Fail-Closed Validation Module (`cpcrud/_validation.py`)

Create `src/arodonata/cpcrud/_validation.py` (`<= 700 LOC`) so all Wave-5 `cpcrud` modules stay `<= 700 LOC`:

- **Strict integer & bounds helpers:** `require_strict_int(value, *, field_name, min_value=None, max_value=None)` rejects `bool` and non-`int` with `ValidationError`. Applied to `position` (`>= 1`), `inverse.py` rule position (rejecting `bool`), `icmp-type` / `icmp-code` (`0..255`), `session-timeout` (`>= 0`), and `retry_remaining` (`>= 0`, no silent `int(float)` truncation or `max(0, ...)`).
- **Strict boolean helper:** `require_strict_bool(value, *, field_name)` raises `ValidationError` on any `value is not None and not isinstance(value, bool)` across `enabled`, `source_negate`, `destination_negate`, `service_negate`, `is_sub_domain`, `urls_defined_as_regular_expression`, `ignore-warnings`, `set-if-exists`, and `match-for-any` in `_planner_helpers.py`, `differ.py`, `_planner_rule_steps.py`, and `_planner_object_matching.py`.
- **Strict `resolve_rule_position`:** Reject `bool`, `int <= 0`, non-ASCII digits (`"²"` via `isascii() and isdigit()`), `"custom-anchor"`, `["unexpected"]`, multi-key/empty dicts, unknown dict keys outside `{"top", "bottom", "above", "below"}`, or blank/non-str anchor values with `ValidationError`. Update `tests/unit/test_cpcrud_position_and_service.py:94-95`.
- **Executor parameter validation:** Enforce finite `timeout > 0` (rejecting `bool`) and non-empty, non-whitespace, NUL-free `mgmt_name` / `session_uid` on `Executor` / `CPCRUDService` entrypoints.
- **Blank/whitespace `members` & contradictory `{add, remove}` deltas:** Add `"minLength": 1, "pattern": "\\S"` to all 3 `members` definitions (`array`, `add`, `remove`) in `checkpoint_ops_schema.json`; enforce non-blank `members` and reject `{add: [X], remove: [X]}` intersections in `differ.py` (groups + rule list cells) and `_planner_helpers.py` with `DiffSafetyError`.

### 3. `WriteSession` & `SessionOverlay` Hardening (`core/context.py`, `adapters/checkpoint/client.py`, `client/`)

- **Overlay fidelity (`update_overlay_from_command`):** Merge partial `set-*` updates onto existing overlay entries (`existing.raw_data` -> `clean_req` -> `clean_resp`), preserving previously known fields (`ipv4_address`, `port`, etc.). When `new-name` renames an entry, delete any stale `overlay:<type>:<old_name>` (and prior matching `(type, old_name)` entry) so zero synthetic duplicates survive.
- **Pre-dispatch dirty tracking & self-`discard` check:**
  - Call `mark_dirty()` **before** dispatching any session-mutating command (excluding `is_readonly_command(cmd)`, `verify-policy`, `install-policy`, `run-script`, `revert-to-revision`, `take-over-session`, `publish`, `discard`, `logout`, `login`, `keepalive`), restoring prior `_has_uncommitted_writes` only on confirmed pre-send `TransportError(request_sent=False)`.
  - Self-`discard` (`is_self_discard_payload(ws, payload)`): returns `True` when `uid` is omitted/empty, or when `ws.session_uid` is known and matches `payload["uid"]` case-insensitively (`strip().lower()`); if `ws.session_uid is None` and `payload` supplies a `uid`, log a warning and treat it conservatively as foreign (`False`).
- **Auto-discard (`EA-003` + `discard_on_exit` opt-out) & shared `classify_publish_outcome` (`ADR-001`):**
  - Add keyword-only `discard_on_exit: bool = True` to `ArodonataClient.write_session`, `AMgmtClient.write_session`, `open_api_write_session`, and `run_write_session_lifecycle`. Dirty `publish_on_exit=False` exits auto-discard by default when `discard_on_exit=True`; zero-write blocks and `discard_on_exit=False` exits skip `discard`.
  - `classify_publish_outcome(exc_or_result)` classifies:
    - `PUBLISHED`: `isinstance(res, ApiCallResult) and res.success`
    - `PARTIAL_FAILURE`: `error_code in ("task_partially_succeeded", "task_partial_failure_indeterminate")`
    - `INDETERMINATE`: `asyncio.CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `error_code in ("task_unknown", "invalid_json_response")`, or `status_code in (502, 503, 504)`
    - `FAILED`: `TransportError(request_sent=False)` or definite pre-commit rejections (4xx, explicit `task_failed`, unit-test `status_code=500, error_code="err_pub"`).
  - On `INDETERMINATE | PARTIAL_FAILURE` during `publish`: call `ws.mark_publish_indeterminate()`, skip `discard`, clear `ws.overlay`, call `on_domain_invalidated()`, and re-raise (or raise `SessionError`).
- **Failover scoping, `_mutate_object`, and cancel-safe cleanup:**
  - In `AMgmtClient.api_call`, gate read-failover on `ctx.active_ws is None and ctx.using_cached_sid` (`L710-717` and `L753-759`).
  - In `ClientInventoryMixin._mutate_object`, shield the error-path `discard` and call `ws.mark_discarded()` only when `discard_res is not None and discard_res.success`.
  - Replace sequential `shielded_best_effort` cleanup in `core/context.py` and `cpcrud/_executor_lifecycle.py` with a cancel-resilient runner that executes `logout_sid` under shield even if `CancelledError` strikes `discard`, clears SIDs, and re-raises the first `ServerIdentityError` or `CancelledError`.

### 4. `Executor` Concurrency, `ADR-001` Compliance, and `CPCRUDService.close()`

- **Double-cleanup fix:** Replace `cleaned_up_ref.append(True)` with `cleaned_up_ref[0] = True` in `_executor_staged.py:540-541,570-571`.
- **Staged registry serialization, eviction, and `close()` (`cpcrud/_executor_lifecycle.py`):**
  - Guard `_staged_sessions` with a loop-scoped `asyncio.Lock` and `in_flight_keys: set[tuple[str, str, str]]` across `publish_staged_session`, `discard_staged_session`, `_register_staged_session`, capacity eviction (`> 256`), and `close()`.
  - Concurrent finalize on an `in_flight` key fails closed (`409 staged_session_in_flight` / `SessionStateError`).
  - Capacity eviction skips `in_flight_keys` and calls `_discard_and_logout_staged_info` on the evicted entry.
  - `Executor.close()` acquires the registry lock, sets `_closed = True`, clears local `_staged_sessions` SIDs (`clear_sid()` + clear dict) without issuing `discard` against remote `keep_session=True` sessions; any concurrent in-flight finalizer checks `_closed` under lock before touching `_staged_sessions` and never re-inserts after close.
- **Dead SID cleanup & no silent `except Exception: pass`:** Call `notify_sid_logged_out(mgmt_name, ...)` for `active_sid` and `sid` in `_run_on_adopted_staged_session` `finally:`; log redacted warnings in `_executor_staged.py:106,339` and propagate `ServerIdentityError` in `planner.py:101-118`.
- **Indeterminate `publish` & domain-level `retry_remaining` exclusion (`ADR-001`):**
  - `_finalize_domain_session` uses shared `classify_publish_outcome()`. On `INDETERMINATE | PARTIAL_FAILURE`: call `ws.mark_publish_indeterminate()`, skip `_shielded_discard`, call `invalidate_domain()`, record `(mgmt_name, dom_key)` in `indeterminate_domains`, and exclude the **entire** `(mgmt_name, dom_key)` from subsequent `retry_remaining` passes in `Executor.stream_apply`.
- **Per-call containers & `CPCRUDService.close()`:** Remove `assert self._last_*` (`executor.py:290,576`) via local containers; add idempotent `CPCRUDService.close()` rejecting post-close calls with `RuntimeError` and wired into `ArodonataClient.close()` before `self._api.close()`.

### 5. Secret Canary, SID Redaction, and Contracts v2

- Scrub `ApplyReport.warnings`, `PlannedAction.message`/`error`, `_executor_pass.py:428-431` (`head_err`), and `_executor_pass.py:457` (`known_sids`).
- Register `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession` in `tests/property/test_secret_canary.py` (`INV-CPCRUD-005`) and fix `(CPCRUDCompletedEvent, "report")` exemption rationale.
- Upgrade `openspec/contracts/CPCRUDService.yaml` to v2 (`INV-CPCRUD-001..005`) and add `openspec/contracts/WriteSession.yaml` v2 (`INV-WS-001..003`) with full transition table and concurrency contracts.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-002 | Non-login `/web_api/<command>` calls never auto-resend after socket write; `LoginCoordinator` retains bounded retry. | policy | `ADR-001`, `REQ-TRANS-007` |
| EA-003 | Calling `logout` on a session with uncommitted changes preserves object locks in disconnected state rather than discarding work. | unverified | Observed Check Point semantics; live labs avoid dangling locks |
| EA-004 | `take-over-session` accepts optional `disconnect-active-session`; `show-session` may report empty `application`. | unverified | Schema confirms optional flag; empty `application` observed at runtime |
| EA-005 | `show-session`, `take-over-session`, and `discard` accept `uid` to target a single session. | schema-verified | `take-over-session` schema v1.9..v2.2 |
| EA-006 | `verify-policy` and `install-policy` require a write session with zero uncommitted changes and return `task-id`. | unverified | Schema confirms async params; `changes == 0` observed at runtime |
| EA-015 | `show-object` resolves `Any` (`97aeb369-...`) and `Original` (`85c0f50f-...`) sentinel UUIDs. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_015_sentinel_any_and_original_uuids` |
| EA-018 | `dns-domain` object names require a leading dot (e.g. `.example.com`) on creation and lookup. | unverified | Leading-dot creation/reuse passes in B2 live test |
| EA-019 | `show-nat-rulebase` and `add-nat-rule` require `package` and omit `layer`. | schema-verified | `add-nat-rule` schema v1.9..v2.2 |
| EA-021 | Local CMA rulebases reference Global entities read-only; CMA writes to Global fail with `generic_err_object_read_only`. | unverified | Observed live on MDSM; negative write not run on shared lab |
| EA-032 | Indeterminate `publish` (`request_sent=True`, timeouts, `task_unknown`, `invalid_json_response`, partial failures, `502..504`) prohibits discard races and mutation replay while requiring cache invalidation. | policy | `ADR-001`, `ADR-011` |
| EA-033 | Write-session SIDs are pinned to the login server IP; cross-MDS failover IP-hopping invalidates session state. | unverified | Offline C8 failover guard (`ctx.active_ws is None and ctx.using_cached_sid`); live multi-MDS active write-session failover probe deferred |

## Red-Zone Threat Model

- **Assets:** Check Point read/write session identifiers (`sid`, `session_uid`), `AuthContext` credentials, domain cache freshness integrity, and uncommitted policy lock ownership on MDSM/SMS.
- **Trust Boundaries:** Caller template / `WriteSession` input -> CPCRUD validation & `Planner` -> `Executor` / `AMgmtClient` / `ApiPort` transport -> Check Point Web API server & local SQL cache.
- **Top 2 Abuse Cases:**
  1. *Indeterminate Commit Race & Replay:* `CancelledError`, `ApiTimeoutError`, `TaskTimeoutError`, `502..504`, or `TransportError(request_sent=True)` during `publish` leaves remote commit state uncertain; running `_shielded_discard` or `retry_remaining` risks corrupting or duplicating policy changes, while skipping `invalidate_domain()` serves stale cache state. Mitigation: shared `classify_publish_outcome()`, forbid discard, exclude whole indeterminate `(mgmt_name, dom_key)` from `retry_remaining` (`ADR-001`), and always call `invalidate_domain()`.
  2. *Cross-Caller Staged Takeover / Foreign Discard & SID Leakage:* Concurrent staged `publish`/`discard` or foreign/unknown-UID `discard {"uid": ...}` inside an active `WriteSession`, or unredacted `warnings`/`PlannedAction`/`head_err` could corrupt ownership or leak raw SIDs. Mitigation: registry lock + `in_flight` serialization (also in `close()` and eviction), case-insensitive/known-UID self-`discard` check, `notify_sid_logged_out` in `finally:`, complete `redact_sid(..., known_sids=...)` scrubbing, and Secret Canary tests.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Reject `bool`-as-`int`, non-`bool` flags, invalid `position`, invalid `Executor` args, blank/whitespace `members` (`"pattern": "\\S"`), `{add, remove}` intersections, concurrent `in_flight` staged finalize, closed `CPCRUDService`, and cancel-resilient cleanup re-raising `CancelledError`. |
| Trust / Secret / Auth Boundary | Scrub `ApplyReport.warnings`, `PlannedAction`, `head_err`, and `known_sids`; verify `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession` in Secret Canary; reject foreign/unknown-UID `discard` sync and gate failover on `ctx.active_ws is None and ctx.using_cached_sid`. |
| Concurrency / Cleanup / Idempotency | Fix `cleaned_up_ref[0] = True`; loop-scoped lock + `in_flight` across `_staged_sessions`, eviction, and `close()`; `notify_sid_logged_out` on adopted cleanup; cancel-safe discard+logout runner; idempotent `CPCRUDService.close()` preserving remote `keep_session=True` sessions. |
| Real Seam Verification | Verify against `FileReplayApiMock` (`ApiContractChecker`), `AMgmtClient` transport/task stubs, `checkpoint_ops_schema.json` Draft7Validator, `scripts/check_contracts.py`, and Hypothesis stateful/property oracles without mocking core CPCRUD internals. |
| ADR Trigger | `ADR-011` (`docs/adr/ADR-011-cpcrud-write-session-hardening-and-contracts.md`) recorded as `Proposed` now and promoted to `Accepted` on completion/archive. |

## Risks / Trade-offs

- **Dirty `publish_on_exit=False` auto-discard default (`EA-003`):** Prevents dangling object locks by default while providing `discard_on_exit=False` for callers that explicitly want a disconnected uncommitted session.
- **Tight `resolve_rule_position` and boolean validation:** Invalid positions (`"custom-anchor"`, `["unexpected"]`) and non-`bool` flags now raise `ValidationError` (`test_cpcrud_position_and_service.py:94-95` updated).
