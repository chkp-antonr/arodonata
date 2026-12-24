# Delta Specification: sessions-and-mdm

## MODIFIED Requirements

### Requirement: In-Memory SID Parity under persist_sid_cache=False, Two-Phase SessionCleaner Pagination, and Complete Cleanup SID Redaction

**ID**: REQ-SESS-024\
**Intent**: Ensure `persist_sid_cache=False` preserves eviction, trusted-host resolution, and SID redaction; prevent `SessionCleaner` from skipping or erroneously discarding stale sessions across page boundaries or ceilings; prune per-SID session metadata on eviction/rotation/logout; and guarantee `known_sids` scrubbing and discard-failure reporting across all cleanup paths.\
**Non-goals**: Writing rows to `arodonata_sid_cache` when `persist_sid_cache=False` (`REQ-CONFIG-014`).

When `persist_sid_cache=False`, eviction, MDS topology SID lookup, trusted-host checks, and `collect_known_sids()` SHALL include in-memory read-only SIDs; `SessionCleaner` SHALL complete pagination before issuing live `discard` calls and execute zero discards on failure or page-ceiling exhaustion; `LoginCoordinator` SHALL prune per-SID metadata on eviction/rotation/logout; and cleanup paths SHALL pass `known_sids` and inspect `discard` results.

#### Scenario: SCN-SESS-024-1 — persist_sid_cache=False supports eviction, trusted-host checks, and known_sids redaction via in-memory SIDs

- **GIVEN** a client configured with `persist_sid_cache=False` holding an active in-memory read-only SID
- **WHEN** invalid credentials trigger eviction, `collect_trusted_hosts()` checks trusted session IPs, or `collect_known_sids()` gathers SIDs for MCP/CPCRUD/sync error redaction (including `verify_session_clean()` and `collect_discovery_failures()`)
- **THEN** zero rows SHALL be written to `arodonata_sid_cache` while eviction, trusted-host resolution, and `known_sids` redaction SHALL observe and scrub the in-memory SID
- **AND** evicting, rotating/replacing, or logging out a SID SHALL remove its raw-SID entries from in-memory pinned-target, read-only TLS-identity, and prevalidated-target caches

#### Scenario: SCN-SESS-024-2 — SessionCleaner collects all discardable UIDs across pages before mutating live sessions

- **GIVEN** an MDS/SmartCenter with stale sessions spanning multiple `show-sessions` pages (`limit < total`)
- **WHEN** `SessionCleaner.cleanup_server_sessions()` runs
- **THEN** it SHALL paginate through all `show-sessions` pages with UID deduplication first, then run `_discard_and_evict()` over the collected targets so live discards cannot shift page offsets and skip stale sessions

#### Scenario: SCN-SESS-024-3 — Write-session lifecycle and shielded cleanup callers inspect discard success and pass known_sids

- **GIVEN** a write session failing `discard` during `run_write_session_lifecycle()` cleanup or any `shielded_best_effort()` `logout_sid`/`discard` path encountering an error containing the session ID
- **WHEN** cleanup executes and logs failures
- **THEN** `run_write_session_lifecycle()` SHALL set `ws.discarded = True` only when `discard` returns `success=True` and log a SID-redacted `WARNING` on failure
- **AND** every `shielded_best_effort()` `logout_sid` / `discard` caller SHALL pass `known_sids` and a descriptive `label` so bare SIDs are scrubbed before logging

#### Scenario: SCN-SESS-024-4 — Incomplete or duplicate-inflated show-sessions pagination suppresses all discard execution

- **GIVEN** a `show-sessions` pagination run that terminates on an empty page, on `offset >= total` while the count of unique session UIDs seen stays below the advertised `total` (duplicate-heavy pages), on a fetch failure, or by exhausting the 200-page ceiling without completing
- **WHEN** `SessionCleaner.cleanup_server_sessions()` reaches its termination decision
- **THEN** it SHALL treat the run as truncated before checking whether to discard: log a redacted warning, skip executing any collected `discard_targets` against live sessions (zero live `discard` calls), and return `False`
- **AND** pagination completes (`completed_pages=True` with discards executed) only when unique UID coverage is consistent with the advertised `total` or no `total` was reported and the final page was short

### Requirement: WriteSession Algebraic Lifecycle, Dirty Lock-Leak Guard, Failover Pinning, and Cancel-Safe Cleanup

**ID**: REQ-SESS-028\
**Intent**: Prevent object lock leaks (`EA-003`), stale cache reads or forbidden discards/duplicate publishes after indeterminate publish, IP-hopping, and dropped logouts.\
**Non-goals**: Changing synchronous `ArodonataClient.write_session(...)` return type or discarding zero-write `publish_on_exit=False` blocks.

`WriteSession` SHALL enforce `WriteSessionState(StrEnum)`, auto-discard dirty `publish_on_exit=False` exits unless opted out, and transition active sessions to `publish_indeterminate` on exit-time or in-block manual indeterminate/partial `publish` (`AMgmtClient` and custom `ApiPort`), meeting `WriteSession.yaml` v2. Pre-send failures SHALL roll back dirty tracking via one `TransportError(request_sent=False)` predicate, and drain-window cancellations SHALL be re-raised.

#### Scenario: SCN-SESS-028-1 — WriteSessionState transitions, idempotent flags, and in-block manual publish/self-discard checkpoints

- **GIVEN** an active `WriteSession` whose caller runs `api_call("publish")`, self-`discard` (`uid` absent or matching `ws.session_uid` case-insensitively), or foreign/unknown-UID `discard {"uid": ...}`, or assigns `.published` / `.discarded` directly – including sessions opened via `open_api_write_session()` whose `session_uid` was supplied explicitly or resolved via `show-session`
- **WHEN** the command completes or the block exits
- **THEN** in-block manual `publish` and self-`discard` SHALL record a checkpoint keeping `ws.state == ACTIVE` (so subsequent calls in the same block remain bound to `ws`) while clearing `ws.overlay` and `has_uncommitted_writes`, and foreign/unknown-UID `discard` SHALL leave `ws` unchanged
- **AND** when `open_api_write_session()` cannot resolve the dedicated session `uid` (unsupported `show-session`), it SHALL fail safe with `session_uid=None` (preserving foreign-discard treatment) instead of raising
- **AND** clean exit without further writes SHALL finalize `PUBLISHED`/`DISCARDED` without duplicate API calls, `clear_sid()` SHALL transition `active -> closed` and set `is_closed = True`, `get_write_session()` SHALL return `None` when `state != ACTIVE` or `is_closed`, and forbidden transitions (`published <-> discarded`, `publish_indeterminate -> discarded`, `closed -> published|discarded`) SHALL raise `SessionStateError`

#### Scenario: SCN-SESS-028-2 — Dirty publish_on_exit=False auto-discards by default and indeterminate publish invalidates cache

- **GIVEN** a `write_session(..., publish_on_exit=False)` or `write_session(..., publish_on_exit=True)` block with `discard_on_exit=True` vs. `discard_on_exit=False` that dispatches mutating writes vs. non-mutating commands (`show-*`, `verify-policy`, `install-policy`, `run-script`, `revert-to-revision`, `take-over-session`), or a `publish` (either on exit or via in-block manual `api_call(..., "publish", ...)` on `AMgmtClient` or custom `ApiPort`) failing with `CancelledError` / `TransportError(request_sent=True)` / `ApiTimeoutError` / `TaskTimeoutError` / `TaskPollError` / `task_partially_succeeded` / `task_partial_failure_indeterminate` / `task_unknown` / `invalid_json_response` / `502..504`
- **WHEN** the in-block `publish` completes or raises and the `write_session()` block exits
- **THEN** dirty `publish_on_exit=False` exits with `discard_on_exit=True` SHALL run shielded `discard` before `logout` (`EA-003`) while zero-write or `discard_on_exit=False` blocks SHALL exit without `discard`
- **AND** indeterminate or partial `publish` (via shared `classify_publish_outcome()`) SHALL immediately transition an active `ws` to `publish_indeterminate`, clear `has_uncommitted_writes` per `WriteSession.yaml`, skip both exit `discard` and duplicate exit `publish`, and invoke `on_domain_invalidated()`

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
