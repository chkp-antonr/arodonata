# Spec Delta

## MODIFIED Requirements

### Requirement: Login Throttle Cooldown and Fast Credential Rejection

**ID**: REQ-SESS-006\
**Intent**: Coordinate login throttle cooldowns across in-process queued callers while failing fast on wrong credentials, locked accounts, or post-send read timeouts.\
**Non-goals**: Per-MDS login lock release during CMA failover (`REQ-SESS-005`).

The client SHALL enforce a process-local per-MDS throttle cooldown inside the login gate with a `WARNING` log on login throttling or read-phase timeout, retry HTTP 429 throttling within `login_max_wait`, fail closed without re-transmitting credentials on post-send read-phase timeouts, and raise `InvalidCredentialsError` immediately without retrying when credentials are rejected or an administrator account is locked.

#### Scenario: SCN-SESS-006-1 — Throttled login waits out Check Point throttle window

- **WHEN** a login attempt is rejected for Check Point login throttling or times out during the read phase
- **THEN** the per-MDS login gate SHALL record the cooldown (`login_throttle_window`, default `70s`, or `2.0s` read-timeout backoff) and log a `WARNING` with server IP, non-secret administrator principal (resolved from credentials or Check Point login response `'user-name'`, falling back to `'api_key'`), and cooldown duration
- **AND** HTTP 429 throttled callers SHALL release the gate before sleeping and retrying within `login_max_wait` (default `900s`), whereas read-phase login timeouts SHALL fail closed with `AuthenticationError` without automatic credential re-transmission while queued or subsequent in-process callers wait out the recorded cooldown

#### Scenario: SCN-SESS-006-2 — Credential rejection or locked account fails fast with InvalidCredentialsError

- **WHEN** Check Point rejects login (`Authentication to server failed` or `Administrator account is locked`) rather than reporting a transient lock (`Database revision is in progress`)
- **THEN** login SHALL raise `InvalidCredentialsError` (subclass of `AuthenticationError`) immediately without exhausting transient retry loops

### Requirement: LoginGate Cooldown-Aware Lock TTL and Row-Scoped SID Eviction

**ID**: REQ-SESS-019\
**Intent**: Prevent distributed `LoginGate` locks from expiring mid-throttle cooldown and prevent legacy NULL-identity cache rows from wildcard-wiping other administrators' shared read-only SIDs.\
**Non-goals**: Login throttle backoff semantics (`REQ-SESS-006`) or concurrency slot FIFO queues (`REQ-SESS-007`).

`LoginGate` distributed lock TTL SHALL cover `login_throttle_window` alongside connection and login timeouts, releasing the distributed lock during post-acquire process-local cooldown sleeps while serializing logins across workers. `evict_sid()` SHALL NEVER wildcard-delete across identities when `auth_identity=None` (deleting only `auth_identity IS NULL` rows), and session cleanup paths SHALL evict matched rows by primary key.

#### Scenario: SCN-SESS-019-1 — LoginGate lock TTL covers login_throttle_window and avoids expiring mid-cooldown

- **GIVEN** a client configured with an elevated `login_throttle_window` (e.g., `180s`) and a distributed `LockPort`
- **WHEN** `LoginGate` is constructed and a queued login encounters a post-acquire process-local throttle cooldown
- **THEN** the `LoginGate` distributed lock TTL SHALL include `login_throttle_window` (distinct from request slot locks)
- **AND** any post-acquire cooldown wait SHALL release the distributed lock before sleeping and re-acquire within the remaining wait budget so concurrent workers cannot reclaim an expired gate lock mid-login

#### Scenario: SCN-SESS-019-2 — Evicting with auth_identity=None or a legacy NULL-identity row preserves sibling principals' cached SIDs

- **GIVEN** a domain's `sid_cache` containing both a legacy `auth_identity=None` row and identity-scoped rows for administrators `alice` and `bob`
- **WHEN** `evict_sid(mgmt_name, domain_name, auth_identity=None)` is called directly OR logout, keepalive failure, or cleanup failure evicts the legacy row's SID
- **THEN** eviction SHALL delete only the legacy `auth_identity IS NULL` / matched primary-key row rather than executing a domain-wide cross-identity wildcard delete
- **AND** `alice` and `bob`'s identity-scoped cached SIDs for the same domain SHALL remain intact

## ADDED Requirements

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
