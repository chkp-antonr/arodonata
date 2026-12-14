# Spec Delta

## ADDED Requirements

### Requirement: WriteSession Algebraic Lifecycle, Dirty Lock-Leak Guard, Failover Pinning, and Cancel-Safe Cleanup

**ID**: REQ-SESS-028\
**Intent**: Prevent object lock leaks (`EA-003`), stale cache reads after indeterminate publish, IP-hopping, and dropped logouts.\
**Non-goals**: Changing synchronous `ArodonataClient.write_session(...)` return type or discarding zero-write `publish_on_exit=False` blocks.

`WriteSession` SHALL enforce `WriteSessionState(StrEnum)`, `is_closed`, `has_uncommitted_writes`, and idempotent `.published`/`.discarded` properties. Active `WriteSession` SHALL block non-cached failover IP-hopping, sync in-block `publish`/self-`discard` checkpoints, auto-discard dirty `publish_on_exit=False` exits unless `discard_on_exit=False`, invalidate cache without discard on indeterminate `publish`, run cancel-safe cleanup, and meet `WriteSession.yaml` v2.

#### Scenario: SCN-SESS-028-1 — WriteSessionState transitions, idempotent flags, and in-block manual publish/self-discard checkpoints

- **GIVEN** an active `WriteSession` whose caller runs `api_call("publish")`, self-`discard` (`uid` absent or matching `ws.session_uid` case-insensitively), or foreign/unknown-UID `discard {"uid": ...}`, or assigns `.published` / `.discarded` directly
- **WHEN** the command completes or the block exits
- **THEN** in-block manual `publish` and self-`discard` SHALL record a checkpoint keeping `ws.state == ACTIVE` (so subsequent calls in the same block remain bound to `ws`) while clearing `ws.overlay` and `has_uncommitted_writes`, and foreign/unknown-UID `discard` SHALL leave `ws` unchanged
- **AND** clean exit without further writes SHALL finalize `PUBLISHED`/`DISCARDED` without duplicate API calls, `clear_sid()` SHALL transition `active -> closed` and set `is_closed = True`, `get_write_session()` SHALL return `None` when `state != ACTIVE` or `is_closed`, and forbidden transitions (`published <-> discarded`, `publish_indeterminate -> discarded`, `closed -> published|discarded`) SHALL raise `SessionStateError`

#### Scenario: SCN-SESS-028-2 — Dirty publish_on_exit=False auto-discards by default and indeterminate publish invalidates cache

- **GIVEN** a `write_session(..., publish_on_exit=False)` block with `discard_on_exit=True` vs. `discard_on_exit=False` that dispatches mutating writes vs. non-mutating commands (`show-*`, `verify-policy`, `install-policy`, `run-script`, `revert-to-revision`, `take-over-session`), or a `publish` failing with `CancelledError` / `TransportError(request_sent=True)` / `ApiTimeoutError` / `TaskTimeoutError` / `TaskPollError` / `task_partially_succeeded` / `task_partial_failure_indeterminate` / `task_unknown` / `invalid_json_response` / `502..504`
- **WHEN** the `write_session()` block exits
- **THEN** dirty `publish_on_exit=False` exits with `discard_on_exit=True` SHALL run shielded `discard` before `logout` (`EA-003`) while zero-write or `discard_on_exit=False` blocks SHALL exit without `discard`
- **AND** indeterminate `publish` (via shared `classify_publish_outcome()`) SHALL transition `ws` to `publish_indeterminate`, skip `discard`, and invoke `on_domain_invalidated()`

#### Scenario: SCN-SESS-028-3 — Non-cached sessions disable failover IP-hopping, _mutate_object gates discard, and nested cancellation completes logout

- **GIVEN** an active `WriteSession` or explicit dedicated `sid` (`not ctx.using_cached_sid`) hitting a read-only connect/failover condition inside `AMgmtClient.api_call()`, a failing `ClientInventoryMixin._mutate_object()` discard, or a second `asyncio.CancelledError` arriving during `discard`
- **WHEN** `api_call()`, `_mutate_object()`, or `run_write_session_lifecycle()` executes cleanup
- **THEN** `AMgmtClient.api_call()` SHALL trigger failover only when `ctx.active_ws is None and ctx.using_cached_sid`, `_mutate_object()` SHALL set `ws.discarded = True` only on confirmed `discard_res.success`, and `logout_sid` SHALL still run deterministically before re-raising `CancelledError`

### Requirement: SessionOverlay Partial-Update Merge and Synthetic Rename Fidelity

**ID**: REQ-SESS-029\
**Intent**: Ensure `SessionOverlay` preserves previously known object/service fields across partial `set-*` responses and eliminates duplicate synthetic `overlay:<type>:<old_name>` entries on rename.\
**Non-goals**: Modeling server-side validation rules inside `SessionOverlay` or persisting overlay entries across `publish` / `discard`.

`SessionOverlay` updates via `update_overlay_from_command()` SHALL merge partial `set-*` payloads/responses onto any existing overlay entry without erasing previously recorded attributes (such as `ipv4_address`) and SHALL remove stale synthetic `overlay:<type>:<old_name>` entries on rename (`new-name`) without leaving duplicates.

#### Scenario: SCN-SESS-029-1 — Partial set-* preserves prior fields and rename removes stale synthetic key

- **GIVEN** a `SessionOverlay` containing a newly added or updated object/service with `ipv4_address` (under a real or synthetic `overlay:<type>:<old_name>` UID)
- **WHEN** a partial `set-*` updates only `comments` or renames the entity via `new-name` with a minimal API response
- **THEN** the merged overlay entry SHALL retain `ipv4_address` alongside the updated fields
- **AND** renaming SHALL delete the stale `overlay:<type>:<old_name>` entry so no duplicate entity appears in `apply_to_objects()` / `apply_to_services()`

#### Scenario: SCN-SESS-029-2 — Stateful property oracle verifies SessionOverlay against reference model

- **GIVEN** arbitrary sequences of `add`, partial `set`, `rename`, `delete`, and `clear` operations generated by a Hypothesis `RuleBasedStateMachine`
- **WHEN** `tests/property/test_write_session_invariants.py` (`INV-WS-001..003`) runs against `SessionOverlay` and `WriteSession`
- **THEN** `SessionOverlay` lookup and merge views SHALL match the reference model on every step with zero stale synthetic duplicates
