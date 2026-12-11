# Spec Delta

## ADDED Requirements

### Requirement: In-Memory SID Parity under persist_sid_cache=False, Two-Phase SessionCleaner Pagination, and Complete Cleanup SID Redaction

**ID**: REQ-SESS-024\
**Intent**: Ensure `persist_sid_cache=False` preserves eviction, trusted-host resolution, and SID redaction; prevent `SessionCleaner` from skipping stale sessions across page boundaries; and guarantee `known_sids` scrubbing and discard-failure reporting across all cleanup paths.\
**Non-goals**: Writing rows to `arodonata_sid_cache` when `persist_sid_cache=False` (`REQ-CONFIG-014`).

When `persist_sid_cache=False`, invalid-credential eviction, MDS topology SID lookup, trusted-host collection, and `collect_known_sids()` SHALL include active in-memory read-only SIDs; `SessionCleaner.cleanup_server_sessions()` SHALL finish `show-sessions` pagination before issuing live `discard` calls; and `run_write_session_lifecycle()` plus all `shielded_best_effort()` cleanup sites SHALL pass `known_sids` and inspect `discard` results.

#### Scenario: SCN-SESS-024-1 — persist_sid_cache=False supports eviction, trusted-host checks, and known_sids redaction via in-memory SIDs

- **GIVEN** a client configured with `persist_sid_cache=False` holding an active in-memory read-only SID
- **WHEN** invalid credentials trigger eviction, `collect_trusted_hosts()` checks trusted session IPs, or `collect_known_sids()` gathers SIDs for MCP/CPCRUD/sync error redaction
- **THEN** zero rows SHALL be written to `arodonata_sid_cache` while eviction, trusted-host resolution, and `known_sids` redaction SHALL observe and scrub the in-memory SID

#### Scenario: SCN-SESS-024-2 — SessionCleaner collects all discardable UIDs across pages before mutating live sessions

- **GIVEN** an MDS/SmartCenter with stale sessions spanning multiple `show-sessions` pages (`limit < total`)
- **WHEN** `SessionCleaner.cleanup_server_sessions()` runs
- **THEN** it SHALL paginate through all `show-sessions` pages with UID deduplication first, then run `_discard_and_evict()` over the collected targets so live discards cannot shift page offsets and skip stale sessions

#### Scenario: SCN-SESS-024-3 — Write-session lifecycle and shielded cleanup callers inspect discard success and pass known_sids

- **GIVEN** a write session failing `discard` during `run_write_session_lifecycle()` cleanup or any `shielded_best_effort()` `logout_sid`/`discard` path encountering an error containing the session ID
- **WHEN** cleanup executes and logs failures
- **THEN** `run_write_session_lifecycle()` SHALL set `ws.discarded = True` only when `discard` returns `success=True` and log a SID-redacted `WARNING` on failure
- **AND** every `shielded_best_effort()` `logout_sid` / `discard` caller SHALL pass `known_sids` and a descriptive `label` so bare SIDs are scrubbed before logging
