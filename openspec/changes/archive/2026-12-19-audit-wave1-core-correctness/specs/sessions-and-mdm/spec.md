# Spec Delta: Audit Wave 1 – WriteSession Integrity (Indeterminate Dirty Flag, Drain-Window Cancellation, Pre-Send Rollback Unification, Checkpoint Restoration, and open_api_write_session UID Resolution)

## MODIFIED Requirements

### Requirement: WriteSession Algebraic Lifecycle, Dirty Lock-Leak Guard, Failover Pinning, and Cancel-Safe Cleanup

**ID**: REQ-SESS-028\
**Intent**: Prevent object lock leaks (`EA-003`), stale cache reads after indeterminate publish, IP-hopping, and dropped logouts.\
**Non-goals**: Changing synchronous `ArodonataClient.write_session(...)` return type or discarding zero-write `publish_on_exit=False` blocks.
`WriteSession` SHALL enforce `WriteSessionState(StrEnum)`, auto-discard dirty `publish_on_exit=False` exits unless opted out, meeting `WriteSession.yaml` v2. Pre-send failures SHALL roll back dirty tracking and restore the `begin_mutation()` checkpoint through one `TransportError(request_sent=False)` predicate. Drain-window cancellations SHALL be captured and re-raised. `open_api_write_session()` SHALL accept `session_uid` (no-`uid` `show-session` resolution, fail-safe `None`).

#### Scenario: SCN-SESS-028-1 — WriteSessionState transitions, idempotent flags, and in-block manual publish/self-discard checkpoints

- **GIVEN** an active `WriteSession` whose caller runs `api_call("publish")`, self-`discard` (`uid` absent or matching `ws.session_uid` case-insensitively), or foreign/unknown-UID `discard {"uid": ...}`, or assigns `.published` / `.discarded` directly – including sessions opened via `open_api_write_session()` whose `session_uid` was supplied explicitly or resolved via `show-session`
- **WHEN** the command completes or the block exits
- **THEN** in-block manual `publish` and self-`discard` SHALL record a checkpoint keeping `ws.state == ACTIVE` (so subsequent calls in the same block remain bound to `ws`) while clearing `ws.overlay` and `has_uncommitted_writes`, and foreign/unknown-UID `discard` SHALL leave `ws` unchanged
- **AND** when `open_api_write_session()` cannot resolve the dedicated session `uid` (unsupported `show-session`), it SHALL fail safe with `session_uid=None` (preserving foreign-discard treatment) instead of raising
- **AND** clean exit without further writes SHALL finalize `PUBLISHED`/`DISCARDED` without duplicate API calls, `clear_sid()` SHALL transition `active -> closed` and set `is_closed = True`, `get_write_session()` SHALL return `None` when `state != ACTIVE` or `is_closed`, and forbidden transitions (`published <-> discarded`, `publish_indeterminate -> discarded`, `closed -> published|discarded`) SHALL raise `SessionStateError`

#### Scenario: SCN-SESS-028-2 — Dirty publish_on_exit=False auto-discards by default and indeterminate publish invalidates cache

- **GIVEN** a `write_session(..., publish_on_exit=False)` block with `discard_on_exit=True` vs. `discard_on_exit=False` that dispatches mutating writes vs. non-mutating commands (`show-*`, `verify-policy`, `install-policy`, `run-script`, `revert-to-revision`, `take-over-session`), or a `publish` failing with `CancelledError` / `TransportError(request_sent=True)` / `ApiTimeoutError` / `TaskTimeoutError` / `TaskPollError` / `task_partially_succeeded` / `task_partial_failure_indeterminate` / `task_unknown` / `invalid_json_response` / `502..504`
- **WHEN** the `write_session()` block exits
- **THEN** dirty `publish_on_exit=False` exits with `discard_on_exit=True` SHALL run shielded `discard` before `logout` (`EA-003`) while zero-write or `discard_on_exit=False` blocks SHALL exit without `discard`
- **AND** indeterminate `publish` (via shared `classify_publish_outcome()`) SHALL transition `ws` to `publish_indeterminate`, clear `has_uncommitted_writes` per `WriteSession.yaml`, skip `discard`, and invoke `on_domain_invalidated()`

#### Scenario: SCN-SESS-028-3 — Non-cached sessions disable failover IP-hopping, _mutate_object gates discard, and nested cancellation completes logout

- **GIVEN** an active `WriteSession` or explicit dedicated `sid` (`not ctx.using_cached_sid`) hitting a read-only connect/failover condition inside `AMgmtClient.api_call()`, a failing `ClientInventoryMixin._mutate_object()` discard, or a second `asyncio.CancelledError` arriving during `discard`
- **WHEN** `api_call()`, `_mutate_object()`, or `run_write_session_lifecycle()` executes cleanup
- **THEN** `AMgmtClient.api_call()` SHALL trigger failover only when `ctx.active_ws is None and ctx.using_cached_sid`, `_mutate_object()` SHALL set `ws.discarded = True` only on confirmed `discard_res.success`, and `logout_sid` SHALL still run deterministically before re-raising `CancelledError`
- **AND** an outer `CancelledError` arriving while `_await_shielded_step()` drains a cancelled cleanup task within its 50 ms window SHALL be captured into the pending cancellation and re-raised by `shielded_best_effort()` / `run_write_session_lifecycle()`, never silently suppressed

#### Scenario: SCN-SESS-028-4 — Unified pre-send rollback predicate and in-block checkpoint restoration

- **GIVEN** an active `WriteSession` with a recorded in-block checkpoint (or a pre-existing `last_checkpoint`) that dispatches a mutating command failing before the request leaves the client – `TransportError(request_sent=False)`, `RateLimitTimeoutError`, or a connect-phase `ApiTimeoutError` – versus a post-send failure or `ServerIdentityError`
- **WHEN** `AMgmtClient.api_call()` or `ClientLifecycleMixin.api_call()` finishes the tracked mutation with `finish_mutation(presend_failed=...)`
- **THEN** both call paths SHALL apply the identical pre-send predicate (`isinstance(exc, TransportError) and not exc.request_sent`), rolling back `has_uncommitted_writes` only when no mutation is pending and none was confirmed dirty
- **AND** a rolled-back pre-send failure SHALL restore the `_last_checkpoint` value snapshotted by `begin_mutation()` so a valid in-block checkpoint is not erased, while `ServerIdentityError` and post-send failures SHALL keep the session confirmed-dirty
