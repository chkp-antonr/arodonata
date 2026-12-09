# Spec Delta

## MODIFIED Requirements

### Requirement: Login Throttle Cooldown and Fast Credential Rejection

**ID**: REQ-SESS-006\
**Intent**: Coordinate login throttle cooldowns across queued callers while failing fast on wrong credentials, locked accounts, or post-send read timeouts.\
**Non-goals**: Per-MDS login lock release during CMA failover (`REQ-SESS-005`).

The client SHALL enforce a shared per-MDS throttle cooldown inside the login gate with a `WARNING` log on login throttling or read-phase timeout, retry HTTP 429 throttling within `login_max_wait`, fail closed without re-transmitting credentials on post-send read-phase timeouts, and raise `InvalidCredentialsError` immediately without retrying when credentials are rejected or an administrator account is locked.

#### Scenario: SCN-SESS-006-1 — Throttled login waits out Check Point throttle window

- **WHEN** a login attempt is rejected for Check Point login throttling or times out during the read phase
- **THEN** the per-MDS login gate SHALL record the cooldown (`login_throttle_window`, default `70s`, or `2.0s` read-timeout backoff) and log a `WARNING` with server IP, non-secret administrator principal (resolved from credentials or Check Point login response `'user-name'`, falling back to `'api_key'`), and cooldown duration
- **AND** HTTP 429 throttled callers SHALL release the gate before sleeping and retrying within `login_max_wait` (default `900s`), whereas read-phase login timeouts SHALL fail closed with `AuthenticationError` without automatic credential re-transmission while queued or subsequent callers wait out the recorded cooldown

#### Scenario: SCN-SESS-006-2 — Credential rejection or locked account fails fast with InvalidCredentialsError

- **WHEN** Check Point rejects login (`Authentication to server failed` or `Administrator account is locked`) rather than reporting a transient lock (`Database revision is in progress`)
- **THEN** login SHALL raise `InvalidCredentialsError` (subclass of `AuthenticationError`) immediately without exhausting transient retry loops

## ADDED Requirements

### Requirement: Post-Send Login Fail-Closed Behavior, Partial Discovery Safety, and Paginated Session Cleanup

**ID**: REQ-SESS-021\
**Intent**: Eliminate post-send credential re-transmission, silent multi-page domain truncation, keepalive misrouting, and 100-session cleanup truncation.\
**Non-goals**: Changing pre-send connect-phase login failover or adding new Check Point API login parameters.

Post-send login failures SHALL fail closed without CMA failover or credential re-transmission, incomplete multi-page `show-domains` discovery SHALL record a failed discovery state without suppressing smart retries, explicit customer-domain `keepalive` calls SHALL route via cached domain active IPs, and automated session cleanup SHALL paginate beyond 100 sessions.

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
