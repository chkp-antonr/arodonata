# Sessions, Multi-Domain Resolution, and Concurrency Specification

## Purpose

Defines the lifecycle of Check Point API sessions (`AMgmtClient`, `SIDCacheEntry`, `arodonata_sid_cache`), hybrid and dynamic authentication with `contextvars`-bound `WriteSession` overlays (`SessionOverlay`, `AuthContext`, `AuthProvider`), per-MDS-member login serialization and request concurrency limiting, and Multi-Domain Security Management (MDSM) domain/server discovery (`DomainService`).

## Requirements

### Requirement: Multi-Domain Discovery, Failover IP Resolution, and Global Domain Visibility

**ID**: REQ-SESS-001\
**Intent**: Discover and cache MDS domains reliably with RBAC fallback, failover server tracking, and opt-in `Global` visibility.\
**Non-goals**: Validating explicit caller-supplied IP addresses (`REQ-SESS-008`) or read-only SID caching (`REQ-SESS-003`).

`DomainService` and `AMgmtClient` SHALL discover and cache MDS domains (`show-domains`, `show-mdss`, `show-global-domain`), track each domain's `active_ip`, `active_mds_ip`, `standby_ips`, and `servers`, support opt-in `include_global`, periodically refresh cached domains when their 1-hour TTL expires, and log `DEBUG` discovery and `WARNING` failure messages.

#### Scenario: SCN-SESS-001-1 — Opt-in Global domain visibility

- **WHEN** `get_domains(include_global=False)` (default) vs `get_domains(include_global=True)` is called
- **THEN** the `Global` domain row SHALL be excluded when `include_global=False` and included when `include_global=True`

#### Scenario: SCN-SESS-001-2 — Periodic TTL-based domain list refresh

- **WHEN** `get_domains` or smart cache refresh runs while `arodonata_domains` is empty, the 1-hour domain-list TTL expired, or `mode="force"` is set
- **THEN** `show-domains` SHALL refresh domains, retrying with `details-level="standard"` if `details-level="full"` is denied by RBAC while preserving cached `active_ip`, `active_mds_ip`, `standby_ips`, and `servers`
- **AND** discovery start and completion SHALL log `DEBUG` messages, and discovery failure SHALL log `WARNING` with the server error code and message

#### Scenario: SCN-SESS-001-3 — Cold-cache CMA IP resolution and active domain server failover re-resolution

- **WHEN** a customer or `Global` domain login runs before `arodonata_domains` is cached or when a domain's cached `active_ip` fails with a failover/unreachable error code
- **THEN** the client SHALL query the MDS system domain (`show-domains`, `show-mdss`, `show-global-domain`), cache `active_ip` and `active_mds_ip` in `arodonata_domains`, and log a `DEBUG` message before authenticating

### Requirement: Hybrid and Dynamic Authentication with Context-Bound WriteSession Overlay

**ID**: REQ-SESS-002\
**Intent**: Support per-request dynamic credentials and isolated `contextvars` write overlays without exposing secrets or dirtying shared caches.\
**Non-goals**: Shared read-only SID caching (`REQ-SESS-003`).

The system SHALL support hybrid authentication (shared read-only credentials with per-admin write credentials) and dynamic authentication via `contextvars` (`AuthContext` / `AuthProvider`), and SHALL bind isolated `WriteSession` instances in `contextvars` with an in-memory `SessionOverlay` so read operations within that session reflect uncommitted creations, updates, and deletions.

#### Scenario: SCN-SESS-002-1 — WriteSession opens under administrator credentials and isolates uncommitted state

- **WHEN** `async with client.write_session(mgmt_name, domain, auth=admin_creds):` executes `add_host`, `set_host`, or `delete_host` followed by `get_hosts()`
- **THEN** the session SHALL authenticate under `admin_creds` and record mutations in `SessionOverlay` via `contextvars`
- **AND** `get_hosts()` SHALL return created/updated hosts and exclude deleted hosts without mutating shared database cache rows until `publish`

#### Scenario: SCN-SESS-002-2 — Dynamic authentication resolves credentials from AuthContext and evicts stale admin password

- **GIVEN** `"dynamic"` mode without static startup credentials where credentials come from `client.auth_context(...)` or `AuthProvider`
- **WHEN** a subsequent login using those credentials fails with `InvalidCredentialsError` (e.g., after a password change)
- **THEN** the client SHALL immediately evict those credentials and notify `AuthProvider` without retrying

### Requirement: Identity-Scoped Read-Only SID Caching and Dedicated Write Sessions

**ID**: REQ-SESS-003\
**Intent**: Prevent cross-principal SID reuse and ensure mutating commands never execute on shared read-only sessions.\
**Non-goals**: Startup cleanup of abandoned Arodonata sessions (`REQ-SESS-004`).

The system SHALL authenticate shared `arodonata_sid_cache` sessions with `"read-only": true`, key rows by `f"{mgmt_name}:{domain_key}:{auth_identity}"` (excluding `SIDCacheEntry.sid` from model dumps and defaulting `SIDCacheEntry.id` to include `auth_identity`), evict only the affected `auth_identity` row on expiry, failover, keepalive failure, or logout failure, and refuse mutating commands on `arodonata_sid_cache`.

#### Scenario: SCN-SESS-003-1 — Reuse of unexpired cached session scoped by authentication identity

- **WHEN** a read-only API call targets `(mgmt_name, domain)` under resolved credentials (`auth_identity`)
- **THEN** new `arodonata_sid_cache` sessions SHALL authenticate with `"read-only": true` and reuse only an unexpired row matching exact `f"{mgmt_name}:{domain_key}:{auth_identity}"`
- **AND** `SIDCacheEntry.model_dump()` / `model_dump_json()` SHALL omit raw `sid`, and another principal's cached SID SHALL NEVER be matched or overwritten

#### Scenario: SCN-SESS-003-2 — Transparent re-login on session expiration error

- **WHEN** a read-only call using a cached SID hits session expiration/CMA failover, a keepalive returns `success=False`, or `logout_all` fails to log out a cached SID
- **THEN** only that specific `(mgmt_name, domain_key, auth_identity)` row SHALL be evicted from `arodonata_sid_cache` (preserving other principals' SIDs)
- **AND** active read-only API calls SHALL acquire a fresh session and retry once

#### Scenario: SCN-SESS-003-3 — Dedicated write sessions bypass global SID cache

- **WHEN** `create_dedicated_session` or `write_session` is called
- **THEN** `AMgmtClient` SHALL authenticate a fresh read-write session (`"read-only"` omitted/`False`) with retry/backoff resilience and return `(sid, server_ip)` without storing it in `arodonata_sid_cache`
- **AND** the session SHALL remain tracked for cleanup until `logout_sid()` succeeds, shielding `discard` and `logout_sid()` against any `BaseException` (including `asyncio.CancelledError`)

#### Scenario: SCN-SESS-003-4 — Mutating commands refused on shared cached SID path

- **WHEN** `AMgmtClient.api_call` receives a mutating command (`add-*`, `set-*`, `delete-*`, `publish`, `discard`, `install-policy`, `run-script`, etc.) without an explicit `sid` or active `WriteSession` in `contextvars`
- **THEN** `AMgmtClient` SHALL refuse to run it on the shared `arodonata_sid_cache` session by raising `SessionStateError`

### Requirement: Stale Session Cleanup Without Read-Write Cache Seeding

**ID**: REQ-SESS-004\
**Intent**: Reclaim abandoned Arodonata API sessions fail-closed without ever touching human/dirty sessions or placing read-write SIDs into shared read-only caches.\
**Non-goals**: Read-only SID cache scoping (`REQ-SESS-003`).

The session manager SHALL clean up stale or abandoned Arodonata-owned sessions on startup (when static credentials exist) and on max-sessions refusal, restricting `discard` to Arodonata sessions (`application == "arodonata"` or `arodonata` prefix) with `changes == 0` and `locks == 0`, and SHALL log out its read-write cleanup session without seeding `arodonata_sid_cache`.

#### Scenario: SCN-SESS-004-1 — Startup cleanup logs out read-write probe session without seeding shared read-only SID cache

- **GIVEN** static credentials on client entry
- **WHEN** startup session cleanup runs `show-sessions` and discards stale Arodonata sessions using its temporary read-write cleanup session
- **THEN** `SessionCleaner` SHALL close that temporary read-write session via `logout_sid` on completion or error
- **AND** it SHALL NEVER insert a read-write SID into `arodonata_sid_cache` (so subsequent read-only calls acquire fresh `"read-only": true` sessions under `REQ-SESS-003`)

#### Scenario: SCN-SESS-004-2 — Foreign administrator sessions and sessions with unpublished changes are never discarded

- **WHEN** stale-session cleanup inspects `show-sessions` and sees sessions belonging to human administrators, other tools, or sessions with non-zero `changes` or `locks`
- **THEN** cleanup SHALL skip those sessions and NEVER issue `discard` or `take-over-session` against them

#### Scenario: SCN-SESS-004-3 — Cold startup in dynamic auth mode skips network cleanup

- **WHEN** `ArodonataClient` enters its context manager in `"dynamic"` auth mode before any administrator credentials are supplied
- **THEN** startup session cleanup SHALL be skipped without raising an authentication error

### Requirement: Per-MDS-Member Login Serialization and Deadlock-Free Failover

**ID**: REQ-SESS-005\
**Intent**: Serialize login bursts per MDS member to respect Check Point login pacing while avoiding self-deadlock on nested CMA failover lookups.\
**Non-goals**: Login throttle cooldown windows and fast credential rejection (`REQ-SESS-006`).

The client SHALL serialize logins per hosting MDS member (`active_mds_ip`, falling back to configured server IP) with minimum inter-login spacing and `wait_timeout`-bounded `asyncio.Lock` acquisition, while executing CMA failover IP refreshes and retry sleeps outside the gate so nested system-domain logins never deadlock.

#### Scenario: SCN-SESS-005-1 — Cold-cache CMA failover during login does not deadlock login serialization

- **GIVEN** a customer-domain login on `mds_ip` encountering a transport/failover error while the system-domain SID is not yet cached
- **WHEN** failover recovery triggers a nested system-domain login to refresh the domain's active IP on `mds_ip`
- **THEN** `AMgmtClient` SHALL release the per-`mds_ip` login serialization lock before refreshing the domain IP so the nested system-domain login completes without self-deadlock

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

### Requirement: Per-MDS-Member Concurrency Semaphore

**ID**: REQ-SESS-007\
**Intent**: Bound concurrent API requests per MDS safely using FIFO fairness, shielded cleanup, and coalesced keepalive sweeps.\
**Non-goals**: Login serialization and throttle windows (`REQ-SESS-005`, `REQ-SESS-006`).

The client SHALL cap in-flight API requests per MDS member to `concurrent_limit` (default 4, max 20) using database-backed slot locks (with TTL `>= max(api_timeout, login_timeout) + 60s`) and FIFO in-process waiter queues, suppressing database `Exception` errors during shielded DB lock release while always releasing the local FIFO slot and propagating `asyncio.CancelledError`.

#### Scenario: SCN-SESS-007-1 — Fair waiter wakeup on slot release

- **GIVEN** all `concurrent_limit` slots for an MDS member are occupied and multiple coroutines are queued in arrival order
- **WHEN** an active slot holder exits (including when DB lock release raises an `Exception` or `asyncio.CancelledError` occurs)
- **THEN** DB lock cleanup SHALL be shielded (`suppress(Exception)`), the local FIFO slot SHALL ALWAYS release in `finally` to wake the longest-waiting coroutine, and `asyncio.CancelledError` SHALL propagate

#### Scenario: SCN-SESS-007-2 — Coalesced background keepalive sweeps

- **WHEN** background session keepalive sweeps are triggered during API activity (including if an awaiting caller is cancelled)
- **THEN** overlapping keepalive sweeps SHALL coalesce under `asyncio.shield` so at most one sweep runs at a time without starving active caller slots or aborting sibling waiters

### Requirement: Untrusted Explicit Server IP Rejection

**ID**: REQ-SESS-008\
**Intent**: Prevent SSRF or credential/SID exfiltration to arbitrary IP addresses passed via `explicit_server_ip`.\
**Non-goals**: Pre-request TLS certificate fingerprint verification (`REQ-TRANS-002`).

`AMgmtClient` (across `api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, and `logout_sid`) SHALL validate any caller-supplied `explicit_server_ip` against `mgmt_name`'s configured endpoint hosts and cached/discovered MDS and domain server addresses, rejecting untrusted IPs with `ValidationError` before connecting.

#### Scenario: SCN-SESS-008-1 — Untrusted explicit_server_ip rejected before connection or SID transmission

- **WHEN** `api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, or `logout_sid` receives an `explicit_server_ip` absent from `mgmt_name`'s configured endpoints and cached/discovered MDS or domain server IPs
- **THEN** the client SHALL raise `ValidationError` before opening a TLS connection, learning a TOFU certificate, or transmitting `X-chkp-sid`

### Requirement: Contextual User Attribution Propagation

**ID**: REQ-SESS-009\
**Intent**: Attribute dedicated Web API work sessions to downstream application users and metadata via `contextvars` without mixing identity across concurrent tasks.\
**Non-goals**: Authentication credentials passed via `AuthContext` (`REQ-CONFIG-003`).

`arodonata.core.context` (`UserContext`) and `ArodonataClient.user_context()` SHALL bind caller attribution metadata (`session_name`, `session_description`, `user_id`, `username`) to `contextvars`, applying `session_name` and `session_description` automatically to dedicated write sessions while preserving clean outer context on exit.

#### Scenario: SCN-SESS-009-1 — UserContext attributes dedicated sessions safely via contextvars

- **WHEN** `create_dedicated_session` or `write_session` runs inside `async with` / `with client.user_context(session_name="change-42", session_description="ticket", username="alice"):` without explicit session metadata overrides
- **THEN** the opened session SHALL receive `session_name` and `session_description` from the active `UserContext` (`login` / `set-session`)
- **AND** exiting the `user_context` block SHALL restore the previous `UserContext` without mutating concurrent tasks

### Requirement: Fail-Closed DNS Pinning for Unresolvable Explicit Hostnames

**ID**: REQ-SESS-010\
**Intent**: Prevent unpinned hostname forwarding to transport when DNS resolution returns no answers during explicit server validation.\
**Non-goals**: Subset validation when DNS resolves or explicit IP literals (`REQ-SESS-008`).

When `AMgmtClient` validates an explicit non-IP hostname `server_ip` whose DNS lookup yields zero A/AAAA answers, validation SHALL fail closed with `ValidationError` before any connection attempt rather than forwarding an unresolved hostname to transport.

#### Scenario: SCN-SESS-010-1 — Unresolvable explicit hostname raises ValidationError before transport connect

- **GIVEN** a management endpoint configured with a hostname (`mgmt.example.com`) whose DNS resolution returns zero A/AAAA records during validation
- **WHEN** `AMgmtClient` (`api_call`, `get_readonly_session`, `create_dedicated_session`, `keepalive_sid`, or `logout_sid`) receives `explicit_server_ip="mgmt.example.com"`
- **THEN** validation SHALL raise `ValidationError` before opening a TLS connection or transmitting `X-chkp-sid`
- **AND** callers SHALL never receive an unpinned raw hostname for transport connect-time re-resolution

### Requirement: Unconditional Startup Stale-Session Inspection

**ID**: REQ-SESS-011\
**Intent**: Guarantee startup stale-session cleanup always inspects and discards abandoned Arodonata sessions even when a previous run left an unexpired read-only System Data SID in cache.\
**Non-goals**: Read-only SID cache reuse (`REQ-SESS-003`) or RW cleanup logout/filtering rules (`REQ-SESS-004`).

On startup cleanup when static credentials exist, `AMgmtClient` and `SessionCleaner` SHALL open a temporary read-write session, inspect `show-sessions`, discard eligible abandoned Arodonata-owned sessions, and log out via `logout_sid` without short-circuiting on cached read-only System Data SIDs.

#### Scenario: SCN-SESS-011-1 — Startup cleanup inspects and discards abandoned sessions despite cached read-only System Data SID

- **GIVEN** static credentials and an unexpired read-only System Data `SIDCacheEntry` persisted in `arodonata_sid_cache` alongside an abandoned Arodonata-owned session (`changes == 0`, `locks == 0`) on the server
- **WHEN** startup session cleanup runs (`run_startup_cleanup()` or `schedule_startup_cleanup()`)
- **THEN** cleanup SHALL NOT return early on the cached read-only SID and SHALL query `show-sessions`, discard eligible abandoned sessions, and close its temporary read-write session via `logout_sid`
- **AND** the pre-existing fresh cached read-only System Data SID SHALL remain preserved in `arodonata_sid_cache`

### Requirement: Hostname-Bound TLS Fingerprint Enforcement Across Canonical IP Pinning

**ID**: REQ-SESS-012\
**Intent**: Prevent TOFU first-contact bypass or cross-host pin substitution when an explicit hostname is resolved and connected via its pinned canonical IP literal.\
**Non-goals**: Unresolvable hostname rejection (`REQ-SESS-010`) or DNS-rebinding subset validation (`REQ-SESS-008`).

When an explicit `server_ip` hostname is resolved and pinned to a canonical trusted IP literal before connecting, TLS certificate fingerprint verification (`TrustPolicy` in `"pinned"`, `"tofu"`, and `"lab-memory"` modes) SHALL also enforce any certificate fingerprint pinned or previously persisted under that hostname (`<hostname>:<port>`), rejecting mismatched peer certificates with `CertificateMismatchError` before transmitting any HTTP request or `X-chkp-sid`.

#### Scenario: SCN-SESS-012-1 — Hostname-pinned and TOFU-learned TLS fingerprints remain enforced when connecting to a resolved canonical IP

- **GIVEN** a management endpoint with a certificate fingerprint pinned in `ARODONATA_TLS_FINGERPRINTS` or previously persisted in `tls_known_hosts.json` under `mgmt.example.com:443` while `mgmt.example.com` resolves to trusted IP `10.0.0.50`
- **WHEN** `AMgmtClient` executes an API call, read-only login, keepalive, or logout with `server_ip="mgmt.example.com"` and `10.0.0.50:443` presents either the expected fingerprint or a different certificate (including another server's pinned fingerprint or an unknown MITM certificate in `"tofu"` mode)
- **THEN** the connection SHALL dial `10.0.0.50:443` directly without connect-time DNS re-resolution and succeed when `10.0.0.50:443` presents `mgmt.example.com:443`'s fingerprint
- **AND** any certificate mismatch against `mgmt.example.com:443`'s pinned or TOFU-stored fingerprint SHALL raise `CertificateMismatchError` before sending HTTP headers or `X-chkp-sid`

### Requirement: Canonical Domain Discovery, Shared WriteSession Lifecycle, and Decomposed Session Execution

**ID**: REQ-SESS-013\
**Intent**: Eliminate diverged domain parsers, missing RBAC fallback in MDS discovery, duplicated `WriteSession` teardown logic, and monolithic session/route execution paths.\
**Non-goals**: Login throttle backoff semantics (`REQ-SESS-006`) or base VSX repository bundle parsing (`REQ-TOPO-008`).

`arodonata` SHALL use one canonical domain parser for `parse_domain_entry` and `parse_domain_dict`, support `details-level="standard"` RBAC fallback in `fetch_domain_topology_from_mds`, share a `WriteSession` teardown helper, and decompose `run_repository_script` and `_collect_gateway_routes_impl` into focused helpers.

#### Scenario: SCN-SESS-013-1 — Canonical domain parser identity, MDS standard RBAC fallback, and shared WriteSession lifecycle

- **GIVEN** raw MDS domain payloads parsed via `parse_domain_entry` or `parse_domain_dict`, an MDS returning permission denial on `details-level="full"`, or `WriteSession` exits (clean vs exception) across `open_api_write_session` and `AMgmtClient.write_session`
- **WHEN** domains are discovered or write sessions are opened and closed
- **THEN** `sessions.parse_domain_entry` and `response_classifiers.parse_domain_entry` SHALL preserve object identity and parse identically to `parse_domain_dict`
- **AND** `fetch_domain_topology_from_mds` SHALL fall back to `details-level="standard"` preserving cached CMA IPs, and both `WriteSession` entrypoints SHALL enforce identical publish/discard/logout semantics

#### Scenario: SCN-SESS-013-2 — Decomposed run_repository_script and route collection preserve SID redaction and coalescing

- **GIVEN** `ScriptRepositoryService.run_repository_script()` across session modes or `collect_gateway_routes()` across VSX coalesced nodes
- **WHEN** repository scripts run (with normal completion, validation failure, or session errors) or multi-gateway route collection executes
- **THEN** every session exception branch and task output SHALL scrub SIDs uniformly and close dedicated sessions cleanly
- **AND** coalescing execution, per-gateway persistence, and post-TaskGroup domain sync-state finalization SHALL run via isolated composable helpers

### Requirement: Lifecycle TLS Identity Binding, Discovery Retry Integrity, and Session Secret Hardening

**ID**: REQ-SESS-014\
**Intent**: Preserve hostname-bound TLS pins across the full session lifecycle, prevent failed domain discovery from suppressing retries, enforce target-MDS throttling and typed lock-timeout errors, and mask secrets on model serialization.\
**Non-goals**: Base rate-limit sizing (`REQ-SESS-007`) or initial TOFU enrollment policy (`REQ-TRANS-002`).

`ArodonataClient` SHALL preserve hostname TLS pin binding across cached/dedicated sessions and expired-SID retries, gate `domain_list_ttl` on `status == "ok"`, translate distributed login-gate lock timeouts to `AuthenticationError`, throttle stale-session cleanup on the target MDS member, and mask secrets in `AuthContext` and `ServerEndpointConfig` `model_dump()` outputs.

#### Scenario: SCN-SESS-014-1 — Hostname-bound TLS pinning persists across first-contact TOFU, keepalive/logout sweeps, and expired-SID retries

- **GIVEN** a hostname endpoint (`mgmt.example.com`) verified via `TrustPolicy` in `tofu` or `pinned` mode
- **WHEN** first-contact TOFU records fingerprints, cached or dedicated sessions run `keepalive` / `logout` / non-system `api_call()`, or an expired read-only SID retries
- **THEN** `TrustPolicy` SHALL bind both `(resolved_ip, port)` and `(hostname, port)`, and session operations SHALL preserve `tls_identity_host` and target IP pinning end-to-end

#### Scenario: SCN-SESS-014-2 — Failed domain discovery does not suppress subsequent smart refreshes for domain_list_ttl

- **GIVEN** a management server whose cached domain list exceeded `domain_list_ttl` and whose `show-domains` call fails transiently (`status="failed"`)
- **WHEN** a caller (including a restarted process or sibling worker) invokes `get_domains(cache_mode="smart")` shortly thereafter
- **THEN** `DomainService` SHALL treat `status != "ok"` sync state as stale and re-attempt live domain discovery instead of suppressing retries for `domain_list_ttl`

#### Scenario: SCN-SESS-014-3 — Distributed LoginGate timeout raises AuthenticationError and SessionCleaner throttles target MDS member

- **GIVEN** a contended distributed `login_gate:<mds_ip>` lock or a multi-MDS domain hosted on a secondary MDS member
- **WHEN** `LoginGate.acquire()` times out on `LockPort` or `SessionCleaner` runs `show-sessions` / `discard` for that domain
- **THEN** `LoginGate.acquire()` SHALL raise `AuthenticationError` rather than `LockAcquisitionError`
- **AND** `SessionCleaner` SHALL acquire `RateLimiter` slots against the target domain's resolved `mds_ip` (while expired-SID retries in `api_call` also refresh `mds_ip`)

#### Scenario: SCN-SESS-014-4 — AuthContext and ServerEndpointConfig mask password and api_key on model_dump and clean obsolete login residue

- **GIVEN** `AuthContext` or `ServerEndpointConfig` instances populated with `password` or `api_key`
- **WHEN** `.model_dump()` or `.model_dump_json()` is called directly or through an enclosing Pydantic model
- **THEN** `password` and `api_key` SHALL be emitted as `REDACTED_PLACEHOLDER` (never plaintext), while `LoginCoordinator` omits dead startup-seeding methods and racy `_inflight_logins` state

### Requirement: SessionCleaner Identity Fail-Fast, Keepalive Isolation, and Single-Resolution Read-Only Target Lookup

**ID**: REQ-SESS-015\
**Intent**: Prevent silent swallowing of TLS identity errors in background session cleanup, isolate dedicated SIDs from `auth_identity=None` keepalive sweeps, and eliminate redundant DNS resolution.\
**Non-goals**: Base rate-limiting rules (`REQ-SESS-007`) or startup cleanup SID exclusion (`REQ-SESS-004`).

`SessionCleaner` SHALL propagate `ServerIdentityError` immediately, `LoginCoordinator.keepalive_sid()` SHALL avoid `auth_identity=None` fallbacks and route dedicated SIDs safely, `target_resolver` SHALL guard `evict_sid` when `expired_identity is None`, and `get_readonly_session()` SHALL pass prevalidated host targets without repeating DNS resolution.

#### Scenario: SCN-SESS-015-1 — SessionCleaner identity propagation, dedicated keepalive isolation, and single-DNS read-only login

- **GIVEN** a TLS `ServerIdentityError` inside `SessionCleaner`, a `keepalive_sid()` sweep across explicit dedicated SIDs or credential errors, or an explicit hostname target in `get_readonly_session()`
- **WHEN** cleanup, keepalive maintenance, or read-only session acquisition runs
- **THEN** `SessionCleaner` SHALL re-raise `ServerIdentityError`, `keepalive_sid()` SHALL return `False` on credential failure without evicting unrelated `auth_identity=None` caches, and `get_readonly_session()` SHALL resolve explicit hostnames once per call

### Requirement: Pinned Session Cleanup, Recursive Overlay Redaction, and Accurate Script Stage Attribution

**ID**: REQ-SESS-016\
**Intent**: Close DNS-rebinding windows in startup/recovery session cleanup, strip nested secrets from session overlays, and report accurate operation names on script errors.\
**Non-goals**: Changing Check Point session expiry thresholds or RBAC permissions.

`SessionCleaner` MUST preserve DNS-pinned IP and `tls_identity_host` when calling `show-sessions` and `discard`. Session overlay tracking MUST recursively strip sensitive keys at every nesting depth, and `ScriptRepositoryService` MUST attribute `RepositoryScriptPermissionError.operation` to the exact failing stage.

#### Scenario: SCN-SESS-016-1 — Pinned SessionCleaner TLS calls, recursive overlay stripping, and stage-accurate script errors

- **GIVEN** a DNS hostname management server during `SessionCleaner` cleanup, a `WriteSession` command containing nested sensitive keys, or a `ScriptRepositoryService` login/mutation/publish permission failure
- **WHEN** cleanup RPCs execute, overlay command history updates, or script repository methods raise `RepositoryScriptPermissionError`
- **THEN** `SessionCleaner` SHALL pass the DNS-pinned IP and `tls_identity_host` to `show-sessions` and `discard`
- **AND** `SessionOverlay` SHALL strip sensitive keys recursively and `ScriptRepositoryService` SHALL report the true failing phase in `operation`

### Requirement: DNS-Pinned Login/Logout/Failover Paths and Resilient Session Cleanup

**ID**: REQ-SESS-017\
**Intent**: Prevent hostname-configured management servers from bypassing IP-bound TLS pins and prevent transient cleanup errors from aborting recovery.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID caching rules (`REQ-SESS-001`).

All login, logout, domain failover, and stale-session cleanup requests for hostname-configured management servers MUST resolve and dial a canonical pinned IP with `tls_identity_host` preserved, failing closed when DNS resolution fails. During stale-session cleanup, transient `show-sessions` or per-session `discard` transport/timeout errors MUST log warnings without aborting remaining sessions or sibling servers.

#### Scenario: SCN-SESS-017-1 — Hostname login, logout, cleanup, and failover preserve pinned IP and tls_identity_host

- **GIVEN** a management server configured by DNS hostname `"mgmt.example.com"` resolving to `"10.0.0.50"` and pinned at `"10.0.0.50:443"`
- **WHEN** `api_call()`, `logout_sid()`, `SessionCleaner` cleanup, or domain failover executes with `server_ip=None`
- **THEN** transport requests SHALL connect to pinned `"10.0.0.50"` with `tls_identity_host="mgmt.example.com"` (never unpinned `"mgmt.example.com"` with `tls_identity_host=None`)
- **AND** first-contact TOFU SHALL record both `"10.0.0.50:443"` and `"mgmt.example.com:443"`, and unresolvable hostnames SHALL fail closed with `ValidationError`

#### Scenario: SCN-SESS-017-2 — Transient show-sessions or discard errors do not abort multi-server session cleanup

- **GIVEN** `SessionCleaner` runs startup cleanup across two servers (`"mds1"`, `"mds2"`) or max-sessions recovery
- **WHEN** `"mds1"` encounters `TransportError` or `ApiTimeoutError` on `show-sessions` or one stale `discard` call
- **THEN** `SessionCleaner` SHALL log a scrubbed warning, continue discarding remaining stale sessions on `"mds1"` if `show-sessions` succeeded, and proceed to clean `"mds2"`
- **AND** `ServerIdentityError` SHALL still propagate immediately without suppression

### Requirement: Pinned HTTP Failover, Explicit-SID Identity Preservation, and Fail-Visible Session Cleanup

**ID**: REQ-SESS-018\
**Intent**: Close remaining hostname TLS identity bypasses during HTTP-response login failover and explicit-SID API calls, and surface unsuccessful cleanup responses accurately.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID pool capacities (`REQ-SESS-001`).

HTTP-response domain failover during login MUST resolve switched targets through pinned IP resolution with `tls_identity_host` preserved, and cold-cache hostname detection MUST compare canonicalized hosts. Explicit-SID `api_call(..., server_ip=None)` MUST preserve `tls_identity_host` from the configured or cached target host. `SessionCleaner` MUST log a scrubbed warning and return `False` when `show-sessions` returns `success=False`.

#### Scenario: SCN-SESS-018-1 — HTTP login failover and explicit-SID api_call preserve pinned IP and tls_identity_host

- **GIVEN** a hostname-configured MDS `"mgmt.example.com"` with a hostname-bound TLS pin and an external or failover session SID
- **WHEN** domain login encounters HTTP `err_domain_not_active` failover to a hostname or `api_call(..., sid=external_sid, server_ip=None)` executes
- **THEN** the client SHALL resolve and connect to the pinned IP with `tls_identity_host` preserved for TLS verification
- **AND** cold-cache non-failover login rejections on hostname/IPv6 servers SHALL trigger CMA IP discovery properly

#### Scenario: SCN-SESS-018-2 — Failed show-sessions response returns False with scrubbed warning during cleanup

- **GIVEN** `SessionCleaner.cleanup_server_sessions()` runs against a server returning `ApiCallResult(success=False)` for `show-sessions`
- **WHEN** startup cleanup or max-sessions recovery evaluates the result
- **THEN** `cleanup_server_sessions()` SHALL log a SID-scrubbed warning and return `False` instead of silently returning `True`
- **AND** `LoginCoordinator` max-sessions recovery SHALL NOT issue a futile retry login based on a false `True` cleanup result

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

### Requirement: Hardened Active MDS IP Resolution and Concurrency Grouping Fallback

**ID**: REQ-SESS-020\
**Intent**: Prevent missing or non-standard `show-domains` `multi-domain-server` fields from falling back to per-CMA `active_ip` and collapsing per-MDS concurrency protection across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`.\
**Non-goals**: Changing per-MDS `concurrent_limit` or `domain_sync_concurrency` defaults (`REQ-SESS-007`, `REQ-CONFIG-001`) or single-domain SmartCenter synthesis (`REQ-SESS-001`).

`DomainService` and `AMgmtClient` SHALL resolve `active_mds_ip` across Check Point R80.40–R82 `show-domains` and `show-mdss` response shapes (dict with or without IP, string name/UID/IP literal, `ip-address`, `multi-domain-server-ip`, and `show-mdss` `domains` mappings with RBAC `standard` fallback), and SHALL group per-MDS sync semaphores, `RateLimiter`, and `LoginGate` by `active_mds_ip` falling back to configured `endpoint.host` rather than per-CMA `active_ip`.

#### Scenario: SCN-SESS-020-1 — show-domains and show-mdss resolve active_mds_ip across R80.40–R82 payload shapes

- **GIVEN** Check Point `show-domains` responses where `servers[]` carries `multi-domain-server` as a dict with `ipv4-address`/`ip-address`, a dict with only `name` or `uid`, a string MDS name or UID, a string IP literal, a `multi-domain-server-ip` field, dict-shaped `servers`, log-server alongside management-server entries, or omitted `multi-domain-server` paired with `show-mdss` (`full` or RBAC-fallback `standard`)
- **WHEN** `DomainService` or `AMgmtClient` discovers and parses MDS domains
- **THEN** discovery SHALL invoke `show-mdss` whenever a multi-domain response or a server declaring `multi-domain-server` lacks an inline MDS IP (skipping unnecessary `show-mdss` calls for single-object responses without `multi-domain-server`, and falling back to `details_level="standard"` if `full` is RBAC-rejected), match by name (exact/case-insensitive), UID, or `show-mdss` `domains` membership, and prefer management servers over log servers
- **AND** each `DomainInfo.active_mds_ip` SHALL resolve to the hosting MDS member IP rather than the domain's per-CMA `active_ip`

#### Scenario: SCN-SESS-020-2 — Unresolved MDS IP falls back to configured endpoint host and preserves per-MDS concurrency cap

- **GIVEN** multiple customer domains on the same `mgmt_name` (`endpoint.host="10.198.33.10"`) with distinct per-CMA `active_ip` values (`10.198.33.141`, `.142`, ..., `.149`) where `show-domains` lacks MDS IP metadata and `show-mdss` fails or returns empty, OR pre-existing cached rows where `active_mds_ip == active_ip` contradicts `servers`
- **WHEN** `DomainSyncCoordinator.ensure()` synchronizes domains and `AMgmtClient` acquires `RateLimiter` and `LoginGate` slots
- **THEN** `DomainInfo.active_mds_ip` and the concurrency grouping keys for `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate` SHALL fall back to canonical `endpoint.host` (`"10.198.33.10"`) rather than per-CMA `active_ip`
- **AND** concurrent domain syncs on that MDS SHALL remain strictly bounded by `settings.domain_sync_concurrency` (default `2`) instead of spawning separate per-CMA buckets

#### Scenario: SCN-SESS-020-3 — Distinct resolved MDS member IPs retain parallel per-MDS-member concurrency

- **GIVEN** an MDS cluster with two distinct MDS members (`10.10.0.1` and `10.10.0.2`) resolved from `show-domains` or `show-mdss` hosting customer domains across both members
- **WHEN** `DomainSyncCoordinator.ensure()` and `AMgmtClient` synchronize domains across the cluster
- **THEN** domains hosted on `10.10.0.1` and `10.10.0.2` SHALL remain partitioned into distinct per-MDS-member groups with independent `domain_sync_concurrency`, `RateLimiter`, and `LoginGate` buckets

#### Scenario: SCN-SESS-020-4 — extract_mds_cluster_ips resolves every R80.40–R82 server MDS IP variant for HA cluster grouping

- **GIVEN** cached `DomainInfo.servers` entries where `multi-domain-server` is a dict with `ip-address` or `ipv6-address`, a dict carrying only `name` or `uid` resolvable through the `show-mdss` name map (case-insensitive), a plain string MDS name, or a flat `multi-domain-server-ip` field
- **WHEN** `extract_mds_cluster_ips()` builds the HA cluster member IP set used for per-MDS concurrency grouping and session cleanup targeting
- **THEN** every server entry SHALL resolve its hosting MDS IP through the same `_extract_server_mds_ip()` precedence used by domain parsing (nested IP keys, then name/UID lookups against `mds_ip_by_name`, then flat MDS IP keys) instead of only `multi-domain-server.ipv4-address`
- **AND** all collected IPs (including `mds_ip_by_name` values) SHALL be canonicalized before being returned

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
- **AND** the partial branch SHALL short-circuit BEFORE any standalone `SMC User` or fallback `Global` synthesis, so a contradictory empty first page never persists synthetic `smc:`/`global:` rows and never issues `show-global-domain`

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

### Requirement: HA Multi-MDS Peer Deduplication and Explicit `show-global-domain` Payload Contract

**ID**: REQ-SESS-023\
**Intent**: Prevent duplicate cached domain trees and 70-second Check Point login rate-limit bursts when both HA MDS peers are configured, while upholding the R82.20 `show-global-domain` parameter requirement.\
**Non-goals**: Disabling explicit single-server queries (`mgmt_name=<peer>`) or modifying failover peer probing (`REQ-SESS-001`).

When multiple configured management servers belong to the same MDS HA cluster (sharing `show-mdss` member IPs or identical domain UIDs and `active_ip`), unscoped multi-server operations (`mgmt_name=None`) SHALL deduplicate active domain ownership to each domain's active MDS owner when `ArodonataSettings.deduplicate_ha_mds_domains=True`, log a `WARNING`, and every `show-global-domain` request SHALL include an explicit `name` or `uid` selector rather than `{}`.

#### Scenario: SCN-SESS-023-1 — HA MDS Peer Domain Deduplication Under Unscoped Multi-Server Sync

- **GIVEN** two configured management servers (`mds6a`, `mds6b`) forming one MDS HA cluster whose domains share identical domain UIDs and `active_ip` values
- **WHEN** domain discovery or unscoped multi-server sync (`mgmt_name=None`) runs with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be assigned once to the server matching its `active_mds_ip` (or deterministic primary fallback) without triggering redundant peer logins for the same domain
- **AND** a `WARNING` message SHALL inform the operator about the deduplicated HA MDS configuration

#### Scenario: SCN-SESS-023-2 — Independent MDS Isolation and Explicit `mgmt_name` Preservation

- **GIVEN** two independent non-HA MDS servers OR an explicit call specifying `mgmt_name="mds6b"`
- **WHEN** discovery or domain-scoped operations execute
- **THEN** independent MDS servers SHALL remain isolated and explicit `mgmt_name` calls SHALL query the requested server directly

#### Scenario: SCN-SESS-023-3 — Non-Empty Selector on `show-global-domain`

- **GIVEN** global domain discovery executing against an MDS or R82.20 server that rejects empty `{}` `show-global-domain` payloads
- **WHEN** `show-global-domain` is dispatched
- **THEN** the payload SHALL always contain an explicit `name` or `uid` selector (such as `{"name": "Global", "details-level": "full"}`)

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

### Requirement: Standalone SmartCenter (SMS) Domain Synthesis and Domainless Login

**ID**: REQ-SESS-025\
**Intent**: Ensure standalone Check Point Security Management Servers (SMS) synthesize the canonical `"SMC User"` domain without invoking MDS-only `show-global-domain` and authenticate without sending an unsupported `"domain"` payload field.\
**Non-goals**: Altering multi-domain MDS `"domain"` login routing (`REQ-SESS-001`) or MDS `Global` domain synthesis (`REQ-SESS-023`).

When `show-domains` returns an empty object list or an unsupported-command error on a standalone SmartCenter (SMS), `DomainService` SHALL synthesize a single `DomainInfo` row named `SMC_USER_DOMAIN` (`"SMC User"`) with `uid=f"smc:{mgmt_name}"` and skip `show-global-domain`; `login` payloads SHALL omit `"domain"` for `SYSTEM_DOMAIN_KEY`, for that synthesized domain (including legacy cached `uid` `"smc:"` rows), and for `SMC_USER_DOMAIN` when the server has no cached domains.

#### Scenario: SCN-SESS-025-1 — Standalone SMS synthesizes SMC User domain and skips show-global-domain

- **GIVEN** a standalone SmartCenter server whose `show-domains` returns an empty `objects` list or `generic_err_command_not_found`
- **WHEN** `DomainService.get_domains(mgmt_name, include_global=True)` discovers domains
- **THEN** discovery SHALL synthesize one `DomainInfo` row with `name="SMC User"`, `id=f"{mgmt_name}:SMC User"`, `uid=f"smc:{mgmt_name}"`, and `is_global=False`
- **AND** `show-global-domain` SHALL NOT be called

#### Scenario: SCN-SESS-025-2 — Standalone SMS login omits domain for SMC User and legacy smc: cached rows

- **GIVEN** a standalone SmartCenter login targeting `SMC_USER_DOMAIN` (`"SMC User"`) or a legacy cached `DomainInfo` with `uid="smc:<mgmt>"`, compared against a regular MDS customer domain (e.g., `"Corp"`)
- **WHEN** `build_login_payload()` and `LoginCoordinator` execute Web API `login`
- **THEN** the `login` payload SHALL omit `"domain"` for `"SMC User"` and legacy `smc:` rows while preserving `"domain": "Corp"` for regular MDS domains

### Requirement: Domain-Target Classification by Server Kind

**ID**: REQ-SESS-026\
**Intent**: Make routing decisions depend on what a domain is on the server it belongs to, not on its name alone, so a customer domain whose name equals a reserved label is still handled as a customer domain.\
**Non-goals**: Changing public `domain` parameters, `DomainInfo` fields, cache keys, or Global-domain routing (`REQ-SESS-001`, `REQ-SESS-023`).

Every session and routing decision SHALL treat a domain as exactly one of: system context, Global domain, customer domain, or standalone local database. A domain SHALL be the standalone local database only when the server's cached domains contain the synthesized standalone row, or when no domains are cached and the name is `SMC_USER_DOMAIN`. On a server with discovered customer domains, a domain named `SMC User` SHALL be a customer domain.

#### Scenario: SCN-SESS-026-1 — Customer domain named SMC User on an MDS logs in with its domain

- **GIVEN** a multi-domain server whose discovered domains include a customer domain named `SMC User` with a server-issued `uid`
- **WHEN** a session is opened for that domain
- **THEN** the `login` payload SHALL contain `"domain": "SMC User"`

#### Scenario: SCN-SESS-026-2 — Cold cache keeps the standalone default for SMC User

- **GIVEN** a server with no cached domains
- **WHEN** a session is opened for `SMC_USER_DOMAIN`
- **THEN** the `login` payload SHALL omit `"domain"`

#### Scenario: SCN-SESS-026-3 — Discovery and login agree on server kind

- **GIVEN** a server whose discovery synthesized the standalone domain
- **WHEN** domains are listed and sessions are opened for `None`, `"System Data"`, and `"SMC User"`
- **THEN** no `login` SHALL carry `"domain"`
- **AND** no `show-global-domain` call SHALL be made

#### Scenario: SCN-SESS-026-4 — Global and system targets are unchanged on an MDS

- **GIVEN** a multi-domain server with a discovered Global domain
- **WHEN** sessions are opened for `"Global"`, `"System Data"`, and a regular customer domain
- **THEN** `login` SHALL carry `"domain": "Global"` routed to the server reported by `show-global-domain`, no `domain` for the system context, and the customer domain name respectively

### Requirement: Defensive Explicit Server IP and Normalized IP-Literal Checks in Target Resolution

**ID**: REQ-SESS-027\
**Intent**: Ensure empty explicit server overrides fail immediately with `ValidationError` before inventory refreshes and normalized IPv4/IPv6 endpoint literals never trigger unnecessary DNS lookups.\
**Non-goals**: Redesigning `target_resolver.py` architecture or altering `PinnedTarget` fields (`REQ-SESS-024`, `REQ-TRANS-016`).

`validate_explicit_server_ip()` in `arodonata.adapters.checkpoint.target_resolver` SHALL reject blank or whitespace-only `explicit_server_ip` with `ValidationError` before invoking `collect_hosts_fn` or `refresh_domain_fn`, and SHALL recognize `endpoint.host` as an IP literal using `_is_ip_literal(endpoint.host) or is_normalized_ip_literal(endpoint.host)` so bracketed, scoped, or IPv4-mapped IP literals bypass DNS resolution.

#### Scenario: SCN-SESS-027-1 — Blank explicit_server_ip fails fast and normalized IP literals skip DNS resolution

- **GIVEN** a call to `validate_explicit_server_ip()` with `explicit_server_ip="   "` or with `endpoint.host` formatted as a normalized IPv6/IPv4-mapped literal (such as `"[::ffff:10.0.0.1]"` or `"fe80::1%eth0"`)
- **WHEN** `validate_explicit_server_ip()` validates inputs and resolves endpoint addresses
- **THEN** blank `explicit_server_ip` SHALL raise `ValidationError` before `collect_hosts_fn` or `refresh_domain_fn` is called
- **AND** normalized IP literals on `endpoint.host` SHALL be treated as IP literals without invoking `_resolve_hostname_ips()`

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

### Requirement: LoginGate Cooldown Sleep Outside Local and Distributed Locks

**ID**: REQ-SESS-030\
**Intent**: Align LoginGate.acquire() strictly with ADR-001 and INV-LOGIN-001 so neither local_lock nor the distributed lock is held during cooldown sleeps, preventing starvation and enabling fast-fail timeouts and cancellation-safe lock release.\
**Non-goals**: Changing LoginGate constructor parameters, record_cooldown() signatures, or LoginCoordinator retry budgets.

`LoginGate.acquire()` SHALL separate `_cooldown_until` from slot reservation `_next_slot_at` under `local_lock`, compute `slot = max(now, _cooldown_until, _next_slot_at)`, update `_next_slot_at` only when `slot <= deadline`, and release `local_lock` (tracked by `local_held` set inside `asyncio.timeout`) plus `asyncio.shield`-released distributed lock before sleeping. On wakeup, it SHALL re-sleep only if `_cooldown_until > now`.

#### Scenario: SCN-SESS-030-1 — Concurrent caller fails fast during active cooldown and reserved sleepers avoid livelock starvation

- **GIVEN** a first caller in `LoginGate.acquire()` waiting on an active `70s` cooldown or reserved `min_login_interval` slot
- **WHEN** a second caller invokes `LoginGate.acquire()` with `wait_timeout=1.0`, or repeated arrivals advance `_next_slot_at`
- **THEN** the short-timeout caller SHALL fail fast with `AuthenticationError` without mutating `_next_slot_at` or blocking on `local_lock`, and the reserved waiter SHALL proceed without livelock starvation

#### Scenario: SCN-SESS-030-2 — Cancelling a caller during cooldown sleep or distributed lock exit releases locks cleanly

- **GIVEN** a caller in `LoginGate.acquire()` awaiting `self._sleep(...)` (`local_held=False`) or exiting `lock_cm.__aexit__` in the distributed cooldown branch
- **WHEN** the task is cancelled with `asyncio.CancelledError` or `asyncio.timeout` expires immediately after `local_lock.acquire()`
- **THEN** `CancelledError` SHALL propagate without `RuntimeError` double-release, `asyncio.shield` SHALL complete distributed release, and subsequent callers SHALL acquire `local_lock` without deadlock
