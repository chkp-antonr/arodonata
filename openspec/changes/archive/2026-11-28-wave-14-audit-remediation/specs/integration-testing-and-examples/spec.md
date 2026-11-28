# Spec Delta

## ADDED Requirements

### Requirement: Fork-Baseline Staged Change Diffing Under Concurrent Publishes

**ID**: REQ-ITEST-024\
**Intent**: Ensure the stateful replay emulator's `show-changes` delta for uncommitted staged sessions reflects only that session's own mutations relative to its fork baseline rather than concurrent published changes.\
**Non-goals**: Altering `handle_publish` rebase semantics (`REQ-ITEST-010`).

When computing `show-changes(to-session=<uid>)` for an uncommitted staged write session in `FileReplayApiMock`, the emulator MUST diff the session's overlay against its captured fork `base_snapshot` (when present) rather than live published `_domain_data`.

#### Scenario: SCN-ITEST-024-1 — Concurrent publish does not fabricate bogus deletions in another staged session's show-changes

- **GIVEN** Session A stages a new host in domain `"Branch"` (capturing `base_snapshot`) and Session B concurrently adds and publishes a different host in `"Branch"`
- **WHEN** `show-changes(to-session=<session_a_uid>)` is invoked against `FileReplayApiMock`
- **THEN** the returned delta SHALL report only Session A's added host and SHALL NOT report Session B's concurrently published host as deleted
