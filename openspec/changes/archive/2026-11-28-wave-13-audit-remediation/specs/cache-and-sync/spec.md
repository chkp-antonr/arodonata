# Spec Delta

## ADDED Requirements

### Requirement: External SQLite URI Hardening, Complete Incremental Sync, and Failure Cooldown Tracking

**ID**: REQ-CACHE-022\
**Intent**: Close world-readable SQLite cache leaks, silent >10-session smart-fast sync truncation, and bypassed discovery-failure cooldowns.\
**Non-goals**: Changing SQL table schemas (`REQ-CACHE-001`) or cache TTL configuration (`REQ-CACHE-004`).

SQLite cache initialization MUST resolve `file:` URI paths, reject symlinks, and enforce `0o700`/`0o600` permissions even for externally injected `AsyncEngine` files created on first connect. `smart-fast` incremental sync MUST paginate `show-changes` or fall back to full reload whenever Check Point truncates sessions (`to < total`). Domain discovery MUST track failure timestamps independently of `synced_at` for the 5-second cooldown.

#### Scenario: SCN-CACHE-022-1 — External SQLite AsyncEngine and file: URI paths enforce 0o600 and symlink safety

- **GIVEN** an externally constructed file-backed SQLite `AsyncEngine` targeting a non-existent path or a `sqlite+aiosqlite:///file:/path/cache.db?uri=true` URL
- **WHEN** `ArodonataClient` initializes storage
- **THEN** the database directory SHALL be hardened to `0o700`, symlink targets SHALL be rejected, and the newly created SQLite file SHALL be `0o600` (never `0o644`)

#### Scenario: SCN-CACHE-022-2 — smart-fast sync handles >10 published sessions and honors discovery failure cooldown

- **GIVEN** more than 10 sessions were published since the cached head, or `show-domains` fails after TTL expiry
- **WHEN** `refresh_objects`/`refresh_services(mode="smart-fast")` or `resolve_target_domains()` runs
- **THEN** `smart-fast` sync SHALL paginate `show-changes` (or fall back to atomic full reload when `to < total`) so no sessions are dropped before stamping the new head
- **AND** subsequent `resolve_target_domains()` calls within 5 seconds of the failure SHALL honor the cooldown without issuing an immediate redundant `mode="force"` retry
