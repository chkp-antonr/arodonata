# Spec Delta: Audit Wave 1 – Fail-Closed Domain Discovery Totals and Session Cleanup Coverage

## MODIFIED Requirements

### Requirement: Post-Send Login Fail-Closed Behavior, Partial Discovery Safety, and Paginated Session Cleanup

**ID**: REQ-SESS-021\
**Intent**: Eliminate post-send credential re-transmission, silent multi-page domain truncation, keepalive misrouting, and 100-session cleanup truncation.\
**Non-goals**: Changing pre-send connect-phase login failover or adding new Check Point API login parameters.

Post-send login failures SHALL fail closed without CMA failover or credential re-transmission, incomplete multi-page `show-domains` discovery SHALL record a failed discovery state without suppressing smart retries, explicit customer-domain `keepalive` calls SHALL route via cached domain active IPs, and automated session cleanup SHALL paginate beyond 100 sessions and skip live discards when pagination coverage is incomplete.

#### Scenario: SCN-SESS-021-1 — Post-send login transport errors and read timeouts fail closed without failover or credential re-transmission

- **GIVEN** a `login` request that has already transmitted credentials (`request_sent=True` or read-phase timeout)
- **WHEN** the server responds with an oversized body, redirect, connection reset, or read timeout
- **THEN** login SHALL fail closed immediately with the transport or timeout error without CMA failover or credential retry

#### Scenario: SCN-SESS-021-2 — Mid-pagination show-domains failure marks discovery failed without suppressing smart retries

- **GIVEN** an MDS server whose `show-domains` response spans multiple pages and page 2 or later fails or stalls
- **WHEN** `get_domains()` completes domain discovery for that server
- **THEN** discovery SHALL record a `failed` sync state without marking the server refreshed, preserving subsequent `cache_mode="smart"` retry eligibility

#### Scenario: SCN-SESS-021-3 — Explicit customer-domain keepalive routes via cached domain active IP and SessionCleaner paginates beyond 100 sessions

- **GIVEN** a cached customer domain with `active_ip` when an external SID absent from the SID cache runs `keepalive`, or a server with more than 100 visible sessions during session cleanup
- **WHEN** `keepalive` executes or automated session cleanup runs
- **THEN** `keepalive` SHALL resolve the domain's cached active IP rather than the MDS system IP
- **AND** session cleanup SHALL paginate `show-sessions` beyond 100 entries and log a warning and return `False` if bounded pagination truncates

#### Scenario: SCN-SESS-021-4 — Malformed or contradictory first-page show-domains total marks discovery partial and preserves cached domains

- **GIVEN** a successful first `show-domains` page whose `total` is non-integer, `bool`, negative, `total > 0` with an empty `objects` list, `total == 0` with a non-empty `objects` list, or absent while `from`/`to` pagination markers are present or the page is full (`len(objects) == limit`)
- **WHEN** `discover_mds_domains()` evaluates the first page
- **THEN** discovery SHALL be marked `is_partial=True` with a descriptive `partial_error`
- **AND** `DomainService._discover_server_domains()` SHALL persist discovered rows upsert-only, record a `failed` sync state, and never invoke `replace_domains` pruning so cached domains absent from the incomplete listing survive

#### Scenario: SCN-SESS-021-5 — Duplicate-heavy show-domains pages reconcile unique coverage against the advertised total

- **GIVEN** an MDS server whose remaining `show-domains` pages mix new and duplicate entries so the raw page offset reaches the advertised `total` while unique `(uid, name)` coverage stays below it
- **WHEN** `_paginate_remaining_domains()` terminates
- **THEN** it SHALL return `is_partial=True` with a coverage-shortfall error whenever the count of unique discovered domains is below the advertised `total`
- **AND** `DomainService` SHALL keep existing cached domain rows (upsert-only) instead of pruning against the incomplete set

### Requirement: Hardened Auth Identity Derivation, Domain Pruning, and Safe Keepalive and Cleanup Handling

**ID**: REQ-SESS-022\
**Intent**: Prevent offline password guessing from cached `auth_identity` keys, prune deleted MDS domains on complete discovery, preserve healthy SIDs during local congestion, and surface cleanup failures.\
**Non-goals**: Optional SID column encryption (`REQ-CONFIG-014`).

`AuthContext.identity_key` SHALL derive username/password keys via a slow KDF (`pbkdf2_hmac`) without exposing `identity_key` in `InvalidCredentialsError` messages, complete domain discovery SHALL atomically prune deleted domains, `keepalive_sid()` SHALL preserve cached SIDs on local congestion errors, and cleanup failures SHALL log redacted warnings.

#### Scenario: SCN-SESS-022-1 — AuthContext.identity_key uses slow KDF for passwords and stays omitted from InvalidCredentialsError

- **GIVEN** username/password `AuthContext` credentials resolved during authentication or evicted after rejection
- **WHEN** `identity_key` is computed and `InvalidCredentialsError` is raised for evicted credentials
- **THEN** `identity_key` SHALL derive via memoized `pbkdf2_hmac` (distinct per password and user, without relying on fast unsalted SHA-256)
- **AND** `InvalidCredentialsError` messages SHALL identify the management server and non-secret username/principal without interpolating raw `identity_key` digests

#### Scenario: SCN-SESS-022-2 — Complete domain discovery atomically prunes deleted domains while partial discovery stays upsert-only

- **GIVEN** `arodonata_domains` containing cached domain `DeletedDom` alongside active domains for `"mds1"`
- **WHEN** complete (`is_partial=False`) domain discovery returns only active domains, vs partial (`is_partial=True`) discovery failing mid-pagination
- **THEN** complete discovery SHALL atomically delete `DeletedDom` for `"mds1"` and upsert discovered rows in one transaction
- **AND** partial discovery SHALL remain upsert-only and keep existing domain rows intact

#### Scenario: SCN-SESS-022-3 — Local congestion does not evict keepalive SIDs and cleanup logs failures with safe field coercion

- **GIVEN** `keepalive_sid()` encountering `RateLimitTimeoutError` or `TransportError(request_sent=False)`, or `SessionCleaner` / `WriteSession` encountering failed `discard`/`logout` or non-numeric `changes`/`locks`
- **WHEN** keepalive or cleanup executes
- **THEN** `keepalive_sid()` SHALL return `False` without evicting the cached SID row on local slot timeout or unsent transport errors
- **AND** failed `shielded_best_effort`, `logout_sid`, or `SessionCleaner` `discard` calls SHALL log SID-redacted `WARNING` messages (skipping cleaner eviction on failed discard), while non-numeric `changes`/`locks` rows SHALL be treated safely as non-discardable rather than aborting cleanup

#### Scenario: SCN-SESS-022-4 — Blank, omitted, bool, or malformed session counters are non-discardable and never coerced to zero

- **GIVEN** an Arodonata-owned `show-sessions` row with `changes=""` or a whitespace-only counter, an omitted `changes` or `locks` key, or a `bool` counter value
- **WHEN** `SessionCleaner._is_discardable()` evaluates the row
- **THEN** `_safe_int()` SHALL return `None` for blank or whitespace-only strings (never `0`)
- **AND** the row SHALL be classified non-discardable (`(False, None)`) without issuing `discard`, while explicit valid numeric `0` counters on both fields remain discardable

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

#### Scenario: SCN-SESS-024-4 — Incomplete or duplicate-inflated show-sessions pagination suppresses all discard execution

- **GIVEN** a `show-sessions` pagination run that terminates on an empty page or on `offset >= total` while the count of unique session UIDs seen stays below the advertised `total` (duplicate-heavy pages), or that truncates on a fetch failure or page ceiling
- **WHEN** `SessionCleaner.cleanup_server_sessions()` reaches its termination decision
- **THEN** it SHALL treat the run as truncated: log a redacted warning, skip executing any collected `discard_targets` against live sessions, and return `False`
- **AND** pagination completes (`completed_pages=True` with discards executed) only when unique UID coverage is consistent with the advertised `total` or no `total` was reported and the final page was short
