# Transport, TLS Identity Verification, and Task Polling Specification

## Purpose

Defines the native `asyncio` Check Point Management API HTTPS transport (`AMgmtClient`), pre-request SHA-256 certificate fingerprint identity verification and TOFU persistence, verified keep-alive connection pooling, socket-level connect and read timeout handling without unsafe retries, asynchronous `show-task` polling, and continuity-verified pagination (`api_query`).

## Requirements

### Requirement: Strict Web API Command Name Validation

**ID**: REQ-TRANS-001\
**Intent**: Block path traversal, query injection, and malformed API commands on the client before opening connections, logging in, or touching pools.\
**Non-goals**: Payload schema validation against Check Point API reference (`REQ-APIREF-004`).

`AMgmtClient` transport and `api_call` execution SHALL strip at most one leading `/web_api/` or `web_api/` prefix and validate the resulting Check Point Web API command string against `^[a-z0-9]+(-[a-z0-9]+)*$` before `is_readonly_command()` classification, login, or request URL construction, rejecting whitespace, remaining slashes, traversal, percent-encoding, and uppercase characters.

#### Scenario: SCN-TRANS-001-1 — Path traversal or malformed command rejected before network I/O

- **WHEN** `AMgmtClient.api_call` or transport execution receives a command violating `^[a-z0-9]+(-[a-z0-9]+)*$` after single leading `/web_api/` or `web_api/` normalization (such as `"show-hosts/../publish"`, `"show-x/%2e%2e/publish"`, `"../../gaia_api/v1.7/run-script"`, `"show-hosts?x=1"`, `" show-hosts "`, or `"SHOW-HOSTS"`)
- **THEN** the client SHALL raise `ValidationError` immediately before `is_readonly_command()` classification, session login, connection acquisition, or sending any network bytes
- **AND** a single leading `"/web_api/publish"` or `"web_api/show-hosts"` prefix SHALL normalize cleanly to `"publish"` or `"show-hosts"` before classification

### Requirement: Pre-Request TLS Certificate Fingerprint Verification

**ID**: REQ-TRANS-002\
**Intent**: Pin and verify management server TLS identities after handshake and prior to sending any secrets, headers, or payloads.\
**Non-goals**: TOFU known-hosts file locking and IPv6 key syntax (`REQ-TRANS-003`).

The transport SHALL verify the server certificate SHA-256 fingerprint at `host:port` immediately after the TLS handshake and BEFORE sending HTTP headers, credentials, API keys, or payloads across `"pinned"`, `"tofu"`, and `ARODONATA_LAB`-gated `"lab-memory"` modes, bind `SSLContext` creation to `TrustPolicy`, log TOFU first-contact warnings and `arodonata.tls_decision` spans, forbid proxies (`trust_env=False`), and never retry `ServerIdentityError`.

#### Scenario: SCN-TRANS-002-1 — Untrusted certificate refused in pinned mode

- **GIVEN** `tls_trust="pinned"` where the server at `host:port` presents a certificate whose SHA-256 fingerprint is absent from both the trust store and `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** a connection is established
- **THEN** the connection SHALL close before any request bytes are sent
- **AND** `UnknownServerCertificateError` (or `CertificateMismatchError` if another fingerprint was pinned) SHALL be raised with `"No request was sent."` in the message

#### Scenario: SCN-TRANS-002-2 — Known MDS member fingerprint accepted on a new domain IP

- **GIVEN** a domain server IP presenting a certificate whose SHA-256 fingerprint is already trusted for another address in the trust store or `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** the transport connects to that domain IP
- **THEN** the certificate SHALL be accepted (and recorded as `known-identity` in `"tofu"` mode)

#### Scenario: SCN-TRANS-002-3 — Lab-memory mode restricted to lab environment

- **WHEN** `tls_trust="lab-memory"` is configured without `ARODONATA_LAB` set in the environment
- **THEN** trust configuration initialization SHALL raise `ConfigurationError`

#### Scenario: SCN-TRANS-002-4 — Proxy connections and unverified sender seams rejected

- **WHEN** proxy environment variables (`HTTPS_PROXY`, `ALL_PROXY`) are present, a proxy connection is attempted, or a custom sender seam lacks peer certificate verification outside explicit unit test fixtures
- **THEN** the transport SHALL ignore ambient proxy variables (`trust_env=False`), refuse proxy connections before sending request bytes, and never bypass pre-request certificate verification

#### Scenario: SCN-TRANS-002-5 — Identity errors are never retried

- **WHEN** a connection raises `ServerIdentityError` (`CertificateMismatchError`, `UnknownServerCertificateError`, or `TrustStoreError`)
- **THEN** login, keepalive, and task-wait loops SHALL propagate the error immediately without retrying

#### Scenario: SCN-TRANS-002-6 — First-contact TOFU and lab-memory trust emit audit warning, record tls_decision span attribute, and bind SSLContext to TrustPolicy

- **WHEN** `TrustPolicy.verify_der()` / `verify_fingerprint()` trusts a server on first contact (`"tofu"` or `"lab-memory"`), matches a stored or pinned certificate, or rejects an untrusted/mismatched/missing certificate, OR when `TrustPolicy.create_ssl_context()` / `create_verified_ssl_context()` creates a client `SSLContext`
- **THEN** first-contact `"tofu"` and `"lab-memory"` acceptance SHALL emit a structured `WARNING` audit log (`event="tls_tofu_first_contact"`, `host`, `port`, `fingerprint`, `mode`) without secrets or SIDs
- **AND** OpenTelemetry spans SHALL record `arodonata.tls_decision` (`"pinned_match"`, `"tofu_match"`, `"stored_match"`, `"tofu_first_contact"`, `"lab_memory_first_contact"`, `"known_identity_match"`, `"lab_memory_match"`, `"mismatch"`, `"unpinned_rejected"`, or `"missing_cert"`)
- **AND** `TrustPolicy.create_ssl_context()` / `create_verified_ssl_context(policy)` SHALL return a `PolicyBoundSSLContext` enforcing TLS 1.2+, `OP_NO_COMPRESSION`, and HTTP/1.1 ALPN bound to the validated `TrustPolicy`, while `FingerprintTCPConnector` SHALL reject invalid `TrustPolicy` objects with `ConfigurationError`

### Requirement: Atomic Cross-Process Known-Hosts Persistence and IPv6 Key Normalization

**ID**: REQ-TRANS-003\
**Intent**: Prevent multi-worker TOFU known-hosts file corruption, enforce owner-only directory/file security, and support IPv6 literal endpoints reliably.\
**Non-goals**: TLS trust mode policy enforcement (`REQ-TRANS-002`).

TLS trust-store persistence SHALL create parent directories with `0700`, reject symlinked trust stores (`S_ISLNK`) and non-sticky group/world-writable parent directories before network I/O, write `tls_known_hosts.json` (`0600`) under cross-process locking atomically, and normalize RFC-compliant IPv6 `[host]:port` keys.

#### Scenario: SCN-TRANS-003-1 — First contact learned in TOFU mode

- **GIVEN** `tls_trust="tofu"` and `host:port` absent from `tls_known_hosts.json`
- **WHEN** the first TLS handshake completes
- **THEN** the SHA-256 fingerprint SHALL be persisted atomically to `tls_known_hosts.json` (mode `0600`) under an exclusive OS lock after re-reading and merging on-disk entries
- **AND** a subsequent connection to `host:port` presenting a different fingerprint SHALL raise `CertificateMismatchError`

#### Scenario: SCN-TRANS-003-2 — IPv6 host and port keys parsed without ambiguity

- **WHEN** a management server or domain endpoint uses an IPv6 literal (`[2001:db8::1]:443` or `2001:db8::1`)
- **THEN** both `tls_known_hosts.json` and `ARODONATA_TLS_FINGERPRINTS` SHALL normalize and match `[ipv6]:port` without splitting on internal colons

#### Scenario: SCN-TRANS-003-3 — Symlinked trust store or unsafe parent directory permissions rejected before network I/O

- **WHEN** `tls_known_hosts.json` or its lock target is a symlink, its parent directory has unsafe group/world write bits without a sticky bit, OR an owner-managed `euid` store in `"tofu"` mode has group/world read bits (`S_IRGRP | S_IROTH`) vs a `uid=0` read-only mounted `ConfigMap` (`0444`/`0644`)
- **THEN** `TrustStore` SHALL raise `TrustStoreError` for symlinks and unsafe writable dirs before API requests, create new parent dirs with mode `0700`, emit a `WARNING` for over-readable `euid` `tofu` stores, and preserve compatibility with `uid=0` read-only mounts

### Requirement: Verified Connection Pooling for Read-Only and Session-Scoped Commands

**ID**: REQ-TRANS-004\
**Intent**: Reduce TLS handshake overhead across sequential read-only and dedicated-session commands without leaking SIDs or missing host-key eviction.\
**Non-goals**: Socket timeout classification (`REQ-TRANS-007`) or task polling (`REQ-TRANS-005`).

The HTTPS transport SHALL pool fingerprint-verified keep-alive connections keyed by canonicalized `(host, port)` (lowercase DNS, uncompressed-agnostic RFC-5952 IPv6) for up to 10s idle and `< 95` requests, closing matching canonical idle sockets on `close_host`/`close_scope` and non-pooled commands without exposing raw `sid`s.

#### Scenario: SCN-TRANS-004-1 — Consecutive show commands reuse verified keep-alive connection

- **WHEN** two `show-*` API calls target the same `(server_ip, port)` within 10 seconds and below 95 requests on that socket
- **THEN** the second call SHALL reuse the pooled verified connection without repeating the TCP/TLS handshake

#### Scenario: SCN-TRANS-004-2 — Mutating commands and idle connections bypass reuse

- **WHEN** a session-boundary command (`login`, `logout`, `keepalive`, `publish`, `discard`, `continue-session`, `switch-session`, `take-over-session`, `disconnect`), an un-scoped non-`show-*` command, `close_host`/`close_scope` with mixed-case hostname or equivalent IPv6 spelling (`"2001:0db8::1"` / `"[2001:db8::1]"`), or a call after `> 10s` idle runs
- **THEN** the transport SHALL canonicalize the host key, close all matching idle pooled sockets before connecting, send `Connection: close`, and open a fresh TLS-verified connection

#### Scenario: SCN-TRANS-004-3 — Sequential commands within a dedicated session reuse session-scoped keep-alive connection

- **WHEN** non-boundary commands (`show-session`, `add-*`, `set-*`, `delete-*`, `show-task`) run with a dedicated `session_scope` on the same `(server_ip, port)` within 10s and `< 95` requests
- **THEN** they SHALL reuse the pooled connection isolated to that `session_scope` without setting `Connection: close`, while keeping shared read-only calls and distinct `session_scope`s isolated

#### Scenario: SCN-TRANS-004-4 — Pooled socket rotates cleanly before server max-keepalive request limit

- **WHEN** a pooled socket reaches 95 HTTP requests or signals closure (`should_close`)
- **THEN** the transport SHALL close that socket on release instead of re-pooling it so the next request opens a fresh verified connection before the server's 100-request keep-alive limit

### Requirement: Self-Managed Asynchronous Task Polling

**ID**: REQ-TRANS-005\
**Intent**: Handle long-running Check Point async operations reliably without blocking event loops or misclassifying partial task failures as success.\
**Non-goals**: Paging over task-based query results (`REQ-TRANS-006`).

`AMgmtClient` SHALL execute Check Point Web API commands asynchronously without blocking worker threads and poll any returned `task-id` / `tasks` entries via `show-task` using exponential backoff (`2s` up to `10s`) under the separate `task_timeout` budget. Success requires exact coverage of every requested task ID.

#### Scenario: SCN-TRANS-005-1 — Successful task completion returns final show-task response

- **WHEN** an API command (`publish`, `install-policy`, `revert-to-revision`, `assign-global-assignment`, etc.) returns a task identifier
- **THEN** `AMgmtClient` SHALL poll `show-task` until all tasks reach terminal state and return `success=True` only when every task's status is in the explicit success allowlist (`succeeded`)

#### Scenario: SCN-TRANS-005-2 — Failed or partially succeeded task returns success=False without raising

- **WHEN** a polled server task finishes with `failed` or `partially succeeded`
- **THEN** `api_call` SHALL return `ApiCallResult(success=False, ...)` with the raw `show-task` payload and error message rather than raising an exception

#### Scenario: SCN-TRANS-005-3 — Tolerance of transient poll failures

- **WHEN** individual `show-task` polls fail or time out transiently fewer than 5 consecutive times within `task_timeout`
- **THEN** polling SHALL continue until completion, or raise `TaskPollError` on 5 consecutive poll failures or `TaskTimeoutError` (`TimeoutError` subclass) if `task_timeout` expires

#### Scenario: SCN-TRANS-005-4 — All-succeeded responses without exact requested task-ID coverage never return success

- **GIVEN** requested task IDs `[a, b]` and a `show-task` response whose entries all carry `status="succeeded"` but omit one requested ID (duplicate entries for one ID, or unrelated task IDs)
- **WHEN** `TaskWaiter.wait_for_tasks()` evaluates the response
- **THEN** it SHALL NOT return `success=True` while any requested ID is missing from the succeeded entries, continuing to poll and failing closed via `TaskTimeoutError` when coverage never materializes
- **AND** for a single requested ID, a returned entry carrying a `task-id` that differs from the requested ID SHALL NOT satisfy the wait, while legacy single-item responses omitting `task-id` remain accepted
- **AND** the 404 fast-fail and `task_partial_failure_indeterminate` semantics of `INV-TASK-001` remain unchanged

### Requirement: Continuity-Verified Object Listing Pagination

**ID**: REQ-TRANS-006\
**Intent**: Guarantee gap-free and duplicate-free multi-page Check Point object listings even under concurrent SmartConsole mutations.\
**Non-goals**: Rulebase section-merge pagination (`REQ-RULE-001`).

`AMgmtClient.api_query()` SHALL page object listings in chunks (default 300/max 500), taking a per-MDS slot per page, verifying `from`/`to`/`total` continuity and UID uniqueness. For task queries lacking stable `uid`/`id`, dedup identity SHALL use positional identity from each item's absolute server-side offset (`__idx_{absolute_offset+idx}`, consistent across both passes) instead of `(type, name)`, so duplicated `(type, name)` entries cannot cause false `paging_inconsistent` failures.

#### Scenario: SCN-TRANS-006-1 — Boundary swap duplicate UID recovery

- **WHEN** Check Point reorders two equal-name objects across a page boundary, producing a duplicate UID on the new page
- **THEN** `api_query` SHALL drop the duplicate and re-read a small boundary window (up to 10 objects on each side) in one request to recover the displaced object without restarting the full listing

#### Scenario: SCN-TRANS-006-2 — Total count change or continuity break triggers single restart

- **WHEN** `total` changes mid-listing, `from`/`to` continuity breaks, or the distinct UID count disagrees with `total`
- **THEN** `api_query` SHALL restart once from the initial offset, and if the second pass also fails continuity checks, return a failed `ApiQueryResult` with `code="paging_inconsistent"` instead of silent gaps or duplicates

#### Scenario: SCN-TRANS-006-3 — Task-based query commands paged through show-task polling

- **WHEN** `api_query` executes a task-based query command (one of `show-changes`, `show-gateways-and-servers-task`, `show-unused-objects`, or `where-used`)
- **THEN** each page SHALL run via `api_call` (`show-task` polling unpacking `tasks[].task-details[]`) until `to >= total`, failing the entire query if any page fails or stops advancing
- **AND** `show-logs` SHALL NOT be treated as a task query: per `EA-044`/`EA-045` it executes synchronously via `api_call()` returning a `ShowLogsReply` paginated with `new-query`/`query-id` cursors and rejects `offset`/`limit`/`details-level`

#### Scenario: SCN-TRANS-006-4 — Optional early-stop predicate halts descending pagination safely

- **WHEN** `paginate_objects(..., stop_when=...)` (or `api_query(..., stop_when=...)`) completes boundary-swap recovery on a page and `stop_when(items)` returns `True`
- **THEN** pagination SHALL stop cleanly without fetching remaining older pages and SHALL return `success=True` with the collected pages and server `total` without triggering a final-count `paging_inconsistent` error

#### Scenario: SCN-TRANS-006-5 — Task-query items without stable uid keep duplicate (type, name) entries

- **GIVEN** a task-query collection served across multiple pages where two distinct entries share the same `(type, name)` and carry no `uid` or `id`
- **WHEN** `paginate_objects()` deduplicates items across pages
- **THEN** both entries SHALL be collected under distinct positional identities derived from each item's absolute server-side offset (`__idx_{absolute_offset+idx}` at both the main pass and any boundary-window re-read) and the final distinct count SHALL match `total` without raising `paging_inconsistent`
- **AND** an overlapping boundary-window re-read SHALL reproduce the same positional identity for already-collected rows (never double-counting), and entries carrying stable `uid`/`id` SHALL keep UID-based deduplication and boundary-window recovery unchanged

#### Scenario: SCN-TRANS-006-6 — Malformed, contradictory, or missing pagination metadata fails closed

- **GIVEN** a page payload with `total`, `from`, `to`, or boundary-recovery `total` carrying non-integer, `dict`/`list`, `bool`, fractional float, or negative values, or with `total == 0` alongside a non-empty `objects` list, or with `total` absent while `from`/`to` markers are present, pagination is mid-listing, or the first page is full (`len(objects) == limit`)
- **WHEN** `paginate_objects()` inspects the page metadata
- **THEN** it SHALL treat the page as a continuity violation (restart once, then `code="paging_inconsistent"`) instead of raising uncaught `ValueError`/`TypeError` or returning `success=True` with coerced booleans, truncated floats, or an incomplete object list
- **AND** the non-paginated single-shot fast return SHALL apply only on the first page with no established expected total, no `from`/`to` markers present, and a non-full page
- **AND** a legitimate empty listing (`total == 0` with no items) SHALL still return `success=True, objects=[], total=0`, and typed full cache reloads SHALL never receive a successful incomplete set that could prune valid cache rows

### Requirement: Socket-Level Connect and Read Timeouts Without Automatic Resend

**ID**: REQ-TRANS-007\
**Intent**: Enforce unambiguous failure semantics and never double-execute non-idempotent Check Point commands after bytes leave the socket.\
**Non-goals**: Timeout budget settings resolution (`REQ-CONFIG-004`) or bounded client-layer retries for read-only `show-*` commands (`REQ-TRANS-012`).

`AMgmtClient` HTTPS transport SHALL enforce connect/read timeouts and `max_response_bytes` limits, disable redirects (`allow_redirects=False`), classify `TransportError` (`phase="connect"` / `request_sent=False` before send, including `RateLimitTimeoutError`, vs `"read"` / `"post-send"` with `request_sent=True` and `retryable_readonly_read`), and never resend at the transport layer or via CMA failover after `request_sent=True`.

#### Scenario: SCN-TRANS-007-1 — Socket connect or handshake timeout

- **WHEN** TCP connect or TLS handshake exceeds `connect_timeout`, OR local MDS concurrency slot acquisition raises `RateLimitTimeoutError` before any network I/O
- **THEN** TCP/TLS timeouts SHALL raise `ApiTimeoutError` (`TimeoutError` subclass) with `phase="connect"`, `request_sent=False`, and target `host`/`port`, and `RateLimitTimeoutError` SHALL set `request_sent=False` so callers know no bytes were transmitted

#### Scenario: SCN-TRANS-007-2 — Socket read timeout

- **WHEN** waiting for the server's HTTP response exceeds the call's read timeout
- **THEN** the transport SHALL raise `ApiTimeoutError` with `phase="read"`, `request_sent=True`, `retryable_readonly_read=False`, naming the server and command and warning that the command may still have executed

#### Scenario: SCN-TRANS-007-3 — Connection reset or broken pipe after request transmission never resends

- **WHEN** the peer resets or closes the connection (`ConnectionResetError`, `BrokenPipeError`, `ServerDisconnectedError`, or post-connect `ClientOSError`) after request bytes were written
- **THEN** the transport SHALL close pooled sockets for `(host, port)` and raise `TransportError` with `phase="post-send"` and `request_sent=True`, never resending at the transport layer
- **AND** mutating, session-lifecycle, and non-`show-*` commands, `BrokenPipeError`, and CMA failover recovery SHALL NEVER resend or switch servers after `request_sent=True`

#### Scenario: SCN-TRANS-007-4 — HTTP redirects are never followed

- **WHEN** the server responds with any `3xx` redirect status (`301`, `302`, `303`, `307`, `308`)
- **THEN** the transport SHALL NOT follow the redirect (`allow_redirects=False`), SHALL NOT transmit `X-chkp-sid` or request bodies to `Location`, and SHALL fail the call immediately with `retryable_readonly_read=False`

#### Scenario: SCN-TRANS-007-5 — Oversized HTTP response body rejected before unbounded memory buffering

- **WHEN** a server sends a response whose `Content-Length` header or streamed byte count exceeds `ArodonataSettings.max_response_bytes`
- **THEN** `ApiTransport` SHALL abort reading at `max_response_bytes + 1` bytes, close the socket without pooling, raise `TransportError` with `phase="read"`, `request_sent=True`, `retryable_readonly_read=False`, and never automatically resend the request

### Requirement: Atomic Multi-Key TOFU Binding and Cooldown-Safe Login Locking

**ID**: REQ-TRANS-008\
**Intent**: Eliminate TOFU trust-store poisoning, asymmetric hostname/IP binding gaps, premature read-SID eviction, and distributed login-lock TTL exhaustion under load.\
**Non-goals**: Replacing SHA-256 fingerprint pinning or altering Check Point server-side throttle limits.

TLS trust verification MUST bind both `(hostname, port)` and `(resolved_ip, port)` atomically before writing TOFU entries to disk. Read timeouts and non-failover connect errors MUST NOT evict healthy cached read-only SIDs, and login rate-limit cooldown waits MUST complete before acquiring the distributed login DB lock.

#### Scenario: SCN-TRANS-008-1 — Atomic multi-key TOFU persistence and symmetric hostname pin binding

- **GIVEN** a `tofu` or `lab-memory` trust store where `(resolved_ip, port)` is already pinned or two workers race on concurrent dual-key TOFU writes
- **WHEN** a hostname connection verifies a matching or conflicting certificate fingerprint
- **THEN** a matching fingerprint SHALL bind `(hostname, port)` symmetrically when `identity_host` is present and not yet recorded
- **AND** conflicting multi-key writes SHALL check all target keys atomically under the trust-store lock so a rejected certificate is never persisted

#### Scenario: SCN-TRANS-008-2 — Read-SID preservation on read timeout and pre-lock cooldown waiting

- **GIVEN** a cached read-only SID experiencing an `ApiTimeoutError` or non-failover `TransportError`, or a queued login facing an active rate-limit cooldown
- **WHEN** `api_call()` handles the read timeout/connect failure or `LoginGate` acquires a login slot
- **THEN** healthy cached read-only SIDs SHALL remain cached without premature eviction or orphaned sessions
- **AND** `LoginGate` SHALL wait out any active in-process cooldown before acquiring the distributed database lock

### Requirement: Canonical Host Keys and Cumulative Read-Phase Timeouts

**ID**: REQ-TRANS-009\
**Intent**: Eliminate mixed-case and trailing-dot FQDN TLS pin bypasses, fragmented host/IP rate-limit and pool keys, and unbounded slow-trickle response reads.\
**Non-goals**: Changing default timeout numbers (`REQ-CONFIG-004`) or TOFU/pinned trust modes (`REQ-TRANS-002`).

All TLS pin lookups, known-host persistence, SNI host resolution, connection pooling, target resolution, peer-address policy checks, and per-server rate-limiter/login-gate keying MUST canonicalize hosts uniformly (lowercase DNS hostnames with trailing FQDN dots stripped, and compressed IPv6 literals). Every HTTPS Management API call MUST also enforce a cumulative response read-phase deadline bounded by the effective `read_timeout` across headers and body streaming.

#### Scenario: SCN-TRANS-009-1 — Case-insensitive DNS hostnames and canonical IPv6 keys across TLS and rate limiting

- **GIVEN** `ARODONATA_TLS_FINGERPRINTS` pins `"mgmt.example.com:443=<LEGIT_FP>"` (in either `tofu` or `pinned` mode) or a rate-limiter/login-gate slot tracks `"2001:db8::1"`
- **WHEN** a caller connects with mixed-case `"MGMT.EXAMPLE.COM"`, a trailing-dot FQDN `"mgmt.example.com."`, or uncanonicalized `"2001:0db8::1"`
- **THEN** TLS pin lookup, TOFU trust-store persistence, SNI host resolution, and connection pooling SHALL normalize `"MGMT.EXAMPLE.COM"` and `"mgmt.example.com."` to `"mgmt.example.com"` (`"mgmt.example.com:443"`) and reject rogue or cross-host certificates with `CertificateMismatchError`
- **AND** rate-limiter slots and login cooldown gates SHALL map `"2001:0db8::1"` and `"2001:db8::1"` (and trailing-dot FQDNs) to the identical canonical key

#### Scenario: SCN-TRANS-009-2 — Slow-trickle responses fail closed at cumulative read_timeout

- **GIVEN** a Management API endpoint sends response headers or 1-byte body chunks every few seconds below idle `sock_read`
- **WHEN** cumulative response reading exceeds the effective `read_timeout` budget
- **THEN** the transport SHALL abort reading and raise `ApiTimeoutError(phase="read", request_sent=True)` without automatic resend
- **AND** the host connection pool entry SHALL be evicted so the slow-trickle stream cannot outlive distributed lock TTLs

### Requirement: Port-Aware TLS Pin Binding, Canonical Discovery Rate Limits, and Bounded Recovery Paging

**ID**: REQ-TRANS-010\
**Intent**: Ensure non-default management ports honor port-less TLS pins, discovery traffic shares canonical per-IP rate limits, and boundary recovery paging obeys configured ceilings.\
**Non-goals**: Changing explicit `host:port=fingerprint` parsing precedence (`REQ-TRANS-002`) or default pagination page sizes (`REQ-CONFIG-009`).

Port-less entries in `ARODONATA_TLS_FINGERPRINTS` MUST bind to `settings.mgmt_port` rather than hardcoded port `443`. MDS topology discovery MUST acquire rate-limiter slots on the resolved canonical server IP rather than raw hostnames. Boundary-swap duplicate recovery in `api_query()` MUST enforce `max_query_pages` and `max_query_objects` ceilings.

#### Scenario: SCN-TRANS-010-1 — Port-less TLS pin matches non-default mgmt_port and discovery uses resolved IP rate slot

- **GIVEN** a server configured with `mgmt_port=8443`, hostname `"mgmt.example.com"` resolving to `"10.0.0.50"`, and port-less pin `"10.0.0.50=<LEGIT_FP>"`
- **WHEN** the client connects to `"10.0.0.50:8443"` and executes MDS domain discovery
- **THEN** `TrustPolicy` SHALL bind the pin to `"10.0.0.50:8443"` and reject mismatched certificates instead of falling back to TOFU or cross-host pins
- **AND** MDS discovery SHALL acquire its `RateLimiter` slot under canonical `"10.0.0.50"` rather than `"mgmt.example.com"`

#### Scenario: SCN-TRANS-010-2 — Boundary-swap pagination recovery enforces max_query_pages and max_query_objects

- **GIVEN** `max_query_pages=2` and `max_query_objects=5` during `api_query()` pagination across concurrent modifications
- **WHEN** page 2 returns a boundary-swap duplicate UID and triggers a boundary recovery window request
- **THEN** `api_query()` SHALL count the recovery request against `max_query_pages` and check recovered items against `max_query_objects`
- **AND** exceeding either limit SHALL return `ApiQueryResult(success=False, code="paging_limit_exceeded")`

### Requirement: Bare TLS Fingerprint Global Anchor Semantics

**ID**: REQ-TRANS-011\
**Intent**: Document and verify the trust boundary when operators configure host-less bare SHA-256 fingerprints or keyed pins in `ARODONATA_TLS_FINGERPRINTS`.\
**Non-goals**: Direct per-host `host:port=FINGERPRINT` matching (`REQ-TRANS-002`) or known-hosts file persistence (`REQ-TRANS-003`).

Host-less (bare) SHA-256 entries configured in `ARODONATA_TLS_FINGERPRINTS` SHALL register as global `*:<idx>` trust anchors across `"tofu"`, `"pinned"`, and `"lab-memory"` modes, while keyed `host:port=FINGERPRINT` entries SHALL reject mismatches strictly on their specified `host:port` and serve as known-identity anchors (`SCN-TRANS-002-2`) for otherwise unpinned addresses.

#### Scenario: SCN-TRANS-011-1 — Bare fingerprint acts as global cluster anchor in pinned mode while keyed pin stays host-bound

- **GIVEN** `tls_trust="pinned"` with a bare SHA-256 fingerprint configured in `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** `TrustPolicy` verifies a certificate matching that bare fingerprint on any managed `host:port`
- **THEN** verification SHALL accept the certificate as a globally trusted cluster anchor without failing for missing per-host pin keys
- **AND** an unknown certificate fingerprint on that host SHALL still be rejected with `ServerIdentityError`

### Requirement: Bounded Fresh-Socket Retry for Read-Only Show Commands on Truncated Response Reads

**ID**: REQ-TRANS-012\
**Intent**: Prevent a single mid-stream HTTP payload truncation or peer disconnect during long `show-*` pagination from aborting an entire multi-thousand-object domain sync while preserving the C8 non-resend invariant for all non-read-only commands.\
**Non-goals**: Retrying mutating or session-lifecycle commands, retrying socket read timeouts (`REQ-TRANS-007`), or changing keep-alive pool limits (`REQ-TRANS-004`).

`AMgmtClient` SHALL allow bounded same-target fresh-socket retries (`settings.readonly_transport_retries`, default `2`, `0` disables) exclusively for strictly idempotent read-only `show-*` commands on `TransportError(retryable_readonly_read=True)` (`ClientPayloadError`/`TransferEncodingError`, `ServerDisconnectedError`, or `ConnectionResetError`), evicting pooled sockets, sending `Connection: close`, backing off outside `RateLimiter` slots, and preserving cached SIDs.

#### Scenario: SCN-TRANS-012-1 — Truncated show-hosts page recovers transparently on a fresh non-pooled socket without restarting pagination

- **GIVEN** `AMgmtClient.api_query("mds1", "show-hosts", ...)` paginating across multiple pages with `readonly_transport_retries=2`
- **WHEN** a mid-listing page fails with `aiohttp.ClientPayloadError` (`TransferEncodingError`), `aiohttp.ServerDisconnectedError`, or `ConnectionResetError` during response read
- **THEN** `ApiTransport` SHALL evict pooled sockets for `(host, port)` and raise `TransportError(request_sent=True, retryable_readonly_read=True)`
- **AND** `AMgmtClient` SHALL release its `RateLimiter` slot, sleep a short jittered backoff, retry that exact page against the same target with a fresh non-pooled connection (`Connection: close`, never re-pooled) while preserving the cached read-only SID, and complete pagination without restarting from offset `0`

#### Scenario: SCN-TRANS-012-2 — Mutating, session-lifecycle, and non-retryable commands never retry after request_sent=True

- **GIVEN** `AMgmtClient.api_call()` with `readonly_transport_retries=2`
- **WHEN** any mutating or non-`show-*` command (`add-host`, `set-host`, `delete-host`, `publish`, `discard`, `run-script`, `login`, `logout`, `keepalive`, `where-used`) encounters `ClientPayloadError`, `ServerDisconnectedError`, or `ConnectionResetError`, OR any `show-*` command encounters `ApiTimeoutError(phase="read")`, `BrokenPipeError`, `3xx` redirect, `max_response_bytes`, or `ServerIdentityError`
- **THEN** `AMgmtClient` SHALL execute at most 1 attempt and propagate the error immediately without retrying or triggering CMA failover

#### Scenario: SCN-TRANS-012-3 — Retry ceiling and disable switch bound show-* recovery attempts deterministically

- **GIVEN** a `show-hosts` endpoint that fails persistently with `ClientPayloadError` (`TransferEncodingError`)
- **WHEN** `AMgmtClient.api_call()` executes with `readonly_transport_retries=2` vs `readonly_transport_retries=0`
- **THEN** `readonly_transport_retries=2` SHALL execute 3 total attempts (1 initial plus 2 fresh-socket retries) and raise `TransportError` with SIDs redacted in any retry warning logs
- **AND** `readonly_transport_retries=0` SHALL execute exactly 1 attempt without retrying

### Requirement: Symmetric TLS Pin Dual-Key Binding, Ancestor Validation, and Read-Only Failover Retries

**ID**: REQ-TRANS-013\
**Intent**: Prevent TOFU dual-key MITM gaps, unsafe parent directory creation, and lost read-only retry protection on failover.\
**Non-goals**: Modifying pinned-mode read-only constraints or allowing retries on mutating commands.

Explicit `ARODONATA_TLS_FINGERPRINTS` pins SHALL check unpinned counterpart keys for conflicts and symmetrically bind them in `tofu` or `lab-memory` mode, storage directory creation SHALL validate the nearest existing ancestor before creating missing parents, and read-only retry protection SHALL remain active across domain failover and expired-SID retries without unbounded fallback reads.

#### Scenario: SCN-TRANS-013-1 — Explicit TLS pin validates and symmetrically binds unpinned counterpart in TOFU and lab-memory modes

- **GIVEN** default `tofu` (or `lab-memory`) trust mode with an explicit pin for either the hostname or resolved IP
- **WHEN** an initial TLS handshake succeeds against that explicit pin
- **THEN** any conflicting entry for the unpinned counterpart SHALL raise `ServerIdentityError`
- **AND** the unpinned counterpart key SHALL be bound symmetrically (persisted in `tofu` mode, in-memory in `lab-memory` mode, and skipped in `pinned` mode)

#### Scenario: SCN-TRANS-013-2 — Nearest existing ancestor directory is validated before TrustStore or SQLite directory creation

- **GIVEN** a `tls_known_hosts.json` or SQLite cache path whose immediate parent directories do not yet exist
- **WHEN** Arodonata prepares to create the missing parent directory hierarchy
- **THEN** Arodonata SHALL walk missing parents without following symlinks and validate security of the nearest existing ancestor before calling directory creation

#### Scenario: SCN-TRANS-013-3 — Read-only retry protection is preserved across domain failover and expired-SID retries without unbounded fallback reads

- **GIVEN** an idempotent `show-*` command experiencing domain failover or an expired read-only SID
- **WHEN** the command is retried on the replacement session or target
- **THEN** bounded fresh-socket retry protection SHALL apply identically to the initial call while mutating commands remain single-attempt
- **AND** transport response reading SHALL enforce streaming byte caps with no unbounded buffered fallback path

### Requirement: Separate Task Polling Budget, Ordered DNS Selection, and Non-Blocking Trust Store I/O

**ID**: REQ-TRANS-014\
**Intent**: Prevent HTTP per-call timeouts from truncating long-running `show-task` waits, avoid arbitrary IPv6 string bias on dual-stack hosts, and prevent synchronous trust-store disk locks from stalling the asyncio event loop.\
**Non-goals**: Changing `task_timeout` default (`900s`) or relaxing pre-request TLS fingerprint checks (`REQ-TRANS-002`).

`AMgmtClient.api_call()` SHALL poll asynchronous tasks under `settings.task_timeout` (or an explicit `task_timeout` override) rather than the HTTP `timeout` budget, DNS pinning SHALL preserve `getaddrinfo()` candidate order instead of lexicographical string sorting, and TLS verification SHALL offload trust-store file I/O off the event loop with bounded non-blocking locking and unified transport error mapping.

#### Scenario: SCN-TRANS-014-1 — Per-call HTTP timeout does not truncate show-task polling under task_timeout

- **GIVEN** `AMgmtClient` configured with `task_timeout=60.0` and a command returning a `task-id`
- **WHEN** `api_call(..., timeout=1.0, wait_for_task=True)` executes and `show-task` finishes after `3s`
- **THEN** HTTP request execution SHALL enforce the `1.0s` `timeout` while `show-task` polling SHALL continue under the separate `task_timeout` budget (`60.0s`) until completion
- **AND** explicit `task_timeout` overrides (when supplied) SHALL govern polling independently of HTTP `timeout`

#### Scenario: SCN-TRANS-014-2 — Dual-stack DNS pinning preserves resolution candidate order over lexicographical IPv6 bias

- **GIVEN** a management hostname whose `getaddrinfo()` resolution returns IPv4 `203.0.113.5` before IPv6 `2001:db8::5`
- **WHEN** target resolution selects the pinned IP literal for connection
- **THEN** candidate selection SHALL preserve resolution order and select `203.0.113.5` rather than choosing `"2001:db8::5"` by string sort order

#### Scenario: SCN-TRANS-014-3 — Trust-store disk I/O runs off the event loop with bounded lock retries and unified transport error mapping

- **GIVEN** a TLS handshake or pooled connection check interacting with `TrustStore` on disk alongside custom/aiohttp transport error mapping
- **WHEN** `TrustStore` acquires its file lock, checks mtime/size on cache misses, or persists TOFU entries
- **THEN** blocking file I/O SHALL run outside the asyncio event loop via `asyncio.to_thread` using bounded non-blocking `LOCK_NB` retries (raising `TrustStoreError` on lock timeout) and mtime/size-gated miss checks
- **AND** `ApiTransport` custom-sender and `aiohttp` paths SHALL share one transport exception mapper so `ECONNRESET` and 3xx classifications match

### Requirement: Thread-Safe TrustStore Concurrency, Show-Tasks Bypass, Short-Timeout Polling, Pre-Body 3xx Rejection, and Fast-Path Internal Targets

**ID**: REQ-TRANS-015\
**Intent**: Prevent concurrent `TrustStore` data races and `ConfigurationError` leaks, stop treating `show-tasks` as an async task handle, guarantee a poll for short positive `task_timeout` values, reject HTTP redirects before reading response bodies, and avoid redundant per-call DB/DNS validation on internal session targets.\
**Non-goals**: Bypassing `REQ-SESS-008` validation for caller-supplied `explicit_server_ip` values or changing default `task_timeout` (`900s`).

`TrustStore` SHALL serialize operations with `RLock` and wrap malformed keys into `TrustStoreError`; `show-tasks` SHALL skip task polling and detail unpacking; `TaskWaiter` SHALL poll at least once when `task_timeout > 0`; `ApiTransport` SHALL reject `3xx` before reading bodies; and internal sessions (`server_ip=None`) SHALL reuse `PinnedTarget` without per-call DB/DNS checks.

#### Scenario: SCN-TRANS-015-1 — Concurrent TrustStore worker threads serialize safely and wrap malformed keys as TrustStoreError

- **GIVEN** multiple `asyncio.to_thread` TLS verification tasks reading, reloading, and persisting entries on the same `TrustStore`, or a malformed host-port key in the trust store file
- **WHEN** `TrustStore.get()`, `has_fingerprint_anywhere()`, `record_many()`, or `_read_entries_from_disk()` execute
- **THEN** all `TrustStore` map mutations, iterations, and stat-gated reloads SHALL be serialized by `TrustStore`'s `RLock` without `RuntimeError` or lost updates
- **AND** malformed keys SHALL raise `TrustStoreError` (never raw `ConfigurationError`) preserving `"No request was sent."`

#### Scenario: SCN-TRANS-015-2 — show-tasks skips TaskWaiter/unpacking and positive short task_timeout executes at least one poll

- **GIVEN** an `api_call(..., "show-tasks")` or `api_query(..., "show-tasks")` invocation returning historical `tasks`, or `TaskWaiter.wait_for_tasks()` called with `0 < task_timeout <= 2.0`
- **WHEN** `AMgmtClient` processes `show-tasks` or `TaskWaiter` waits on an active `task-id`
- **THEN** `show-tasks` SHALL skip `_poll_task_if_needed()` and `_unpack_task_details_page()` and return its paginated `'tasks'` collection cleanly
- **AND** `TaskWaiter.wait_for_tasks()` SHALL execute at least one `show-task` poll before raising `TaskTimeoutError` whenever `task_timeout > 0`

#### Scenario: SCN-TRANS-015-3 — 3xx redirects fail before reading body bytes and internal session calls avoid redundant DB/DNS work

- **GIVEN** an HTTPS endpoint responding with HTTP `302` and a multi-megabyte or truncated body, or a 500-page `api_query()` running over an already-pinned internal session (`server_ip=None`)
- **WHEN** `ApiTransport._execute_with_aiohttp()` receives the `3xx` headers or `AMgmtClient.api_call()` resolves the internal session target
- **THEN** `ApiTransport` SHALL close the response/socket and raise `TransportError(phase="post-send", retryable_readonly_read=False)` immediately before reading any body bytes
- **AND** internal session calls (`server_ip=None`) SHALL reuse retained `PinnedTarget` / single-domain lookup metadata without calling `list_sids()` decryption or `getaddrinfo()` per page

### Requirement: Public Peer-Address SSRF Policy, IP Pinning, and Hostname SNI Preservation

**ID**: REQ-TRANS-016\
**Intent**: Provide a supported, fail-closed peer-IP validation and hostname-to-IP pinning seam directly inside `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` so downstream consumers never wrap private transport internals or bypass TLS pinning, `3xx` rejection, keep-alive pooling, or `ADR-001` no-resend invariants.\
**Non-goals**: Replacing SHA-256 certificate fingerprint verification (`REQ-TRANS-002`) or permitting HTTP proxy connections (`REQ-TRANS-009`).

`arodonata` SHALL expose frozen `PeerAddressPolicy` and `PeerAddressBlockedError(ServerIdentityError)` accepted by `TrustPolicy`, `ApiTransport`, `AMgmtClient`, and `ArodonataClient`. When configured, the policy SHALL validate `pinned_ips` at construction, resolve pinned hostnames without DNS, preserve hostname SNI (`server_hostname`), enforce `peer_ip_validator` pre-connect, on pooled reuse, and post-connect (`peername`), and fail closed with `PeerAddressBlockedError` without retry or failover.

#### Scenario: SCN-TRANS-016-1 — PeerAddressPolicy validates pinned_ips at construction and enforces fail-closed pre-connect peer validation

- **GIVEN** a `PeerAddressPolicy` configured with `pinned_ips` and/or `peer_ip_validator`
- **WHEN** `PeerAddressPolicy` is constructed with malformed IP literals, string values instead of sequences, empty IP lists, or blank host keys, OR when `ApiTransport` / `FingerprintTCPConnector` resolves a host to a disallowed IP (including IPv4-mapped IPv6 `::ffff:127.0.0.1` or scoped IPv6 `fe80::1%eth0`)
- **THEN** invalid `pinned_ips` inputs SHALL raise `ConfigurationError` at construction time and valid policies SHALL normalize IPv4-mapped IPv6 / `%scope` forms and remain deeply immutable and hashable
- **AND** any disallowed peer IP (whether `peer_ip_validator` returns `False` or raises an `Exception`) SHALL raise `PeerAddressBlockedError` (a `ServerIdentityError` subclass) before any TCP socket is opened or any HTTP bytes are transmitted, while `asyncio.CancelledError` SHALL propagate unmodified

#### Scenario: SCN-TRANS-016-2 — Pinned hostnames connect to pinned IPs without DNS lookup while preserving hostname SNI and TrustPolicy verification

- **GIVEN** a `PeerAddressPolicy(pinned_ips={"mds.corp.local": ["10.20.30.40"]}, require_pinned_hostnames=True)` wired into `ArodonataClient`, `AMgmtClient`, or `ApiTransport`
- **WHEN** a request targets `"mds.corp.local"` (with or without system DNS availability), or two distinct pinned hostnames share the same IP
- **THEN** target resolution and `FingerprintTCPConnector` SHALL connect strictly to `"10.20.30.40"` without calling system DNS (`getaddrinfo`), pass `server_hostname="mds.corp.local"` for TLS SNI, isolate `VerifiedConnectionPool` reuse per SNI hostname, verify the peer certificate against `TrustPolicy` with `identity_host="mds.corp.local"`, and preserve `3xx` redirect rejection
- **AND** targeting an unpinned non-IP hostname while `require_pinned_hostnames=True` (or any unpinned IP literal while `require_pinned_ips=True`) SHALL raise `PeerAddressBlockedError` before any DNS lookup or socket connection

#### Scenario: SCN-TRANS-016-3 — Dynamic CMA or failover IP returned by show-domains is blocked fail-closed with zero retries

- **GIVEN** an `AMgmtClient` configured with a `PeerAddressPolicy` whose `peer_ip_validator` rejects loopback and link-local metadata ranges (`127.0.0.1`, `169.254.169.254`)
- **WHEN** MDS `show-domains` discovery or domain failover returns a CMA `active_ip` of `169.254.169.254` or `127.0.0.1`
- **THEN** `LoginCoordinator` and `ApiTransport` SHALL reject the target with `PeerAddressBlockedError` before opening a TCP socket and SHALL NOT retry or trigger failover recovery

#### Scenario: SCN-TRANS-016-4 — Post-connect peername check and pooled-socket reuse check enforce defense-in-depth

- **GIVEN** an `ApiTransport` / `FingerprintTCPConnector` with an active `PeerAddressPolicy`
- **WHEN** a newly established transport reports a `peername` rejected by `peer_ip_validator` (or missing `peername`), OR a previously pooled socket in `VerifiedConnectionPool` is subsequently rejected by a dynamic `peer_ip_validator`
- **THEN** the connector SHALL close the transport or pooled socket immediately before sending any HTTP request bytes and raise `PeerAddressBlockedError`

#### Scenario: SCN-TRANS-016-5 — Conflicting peer_address_policy configuration fails closed with ConfigurationError

- **GIVEN** a `TrustPolicy` constructed with one `PeerAddressPolicy` instance
- **WHEN** a caller constructs `ApiTransport`, `AMgmtClient`, or `ArodonataClient` with a different `peer_address_policy` instance (or passes both `transport` and a differing `peer_address_policy`)
- **THEN** construction SHALL raise `ConfigurationError` fail-closed rather than silently discarding either security policy

### Requirement: Algebraic Transport Failure, Task Status, Pool Key, and TLS Decision Types

**ID**: REQ-TRANS-017\
**Intent**: Eliminate unrepresentable state combinations across transport errors, task status polling, connection pool keying, and TLS trust decisions while keeping public attribute compatibility.\
**Non-goals**: Changing Check Point retry rules (`REQ-TRANS-007`, `REQ-TRANS-012`) or trust-store file locking (`REQ-TRANS-003`).

Transport errors, task polling classifications, connection pool keys, and TLS trust-store decisions SHALL be governed by closed algebraic types and strict enums rather than unconstrained boolean flags or raw strings, rejecting contradictory transport error flags at construction while preserving existing public attributes and legacy trust-store compatibility.

#### Scenario: SCN-TRANS-017-1 — Algebraic transport failure variants derive phase and retry flags and reject contradictory flags

- **GIVEN** a `TransportError` or `ApiTimeoutError` constructed from a closed `TransportFailure` variant or legacy `phase` / `request_sent` / `retryable_readonly_read` arguments
- **WHEN** the variant is mapped or contradictory legacy flags (such as `phase="connect"` with `request_sent=True`, `phase="read"` with `request_sent=False`, or `retryable_readonly_read=True` with `request_sent=False`) are passed
- **THEN** valid variants SHALL deterministically populate `phase`, `request_sent`, and `retryable_readonly_read` alongside `failure` across `TransportError`, `ApiTimeoutError`, and `RateLimitTimeoutError` even when no legacy keyword arguments are passed
- **AND** contradictory flag combinations (or mismatched `failure` and explicit legacy keyword arguments) SHALL raise `ValueError` immediately at construction

#### Scenario: SCN-TRANS-017-2 — Task status classifier handles known states, non-bool progress fallback, and fail-closed unknown terminal states

- **GIVEN** a `show-task` entry carrying `status` and optional `progress-percentage`
- **WHEN** `TaskWaiter` classifies the entry via `TaskStatusKind`
- **THEN** known status strings SHALL map deterministically to `SUCCEEDED`, `FAILED`, or `IN_PROGRESS`, and an unknown or blank status with a non-boolean numeric `0 <= progress-percentage < 100` SHALL classify as `IN_PROGRESS`
- **AND** unknown or blank statuses with missing, boolean, negative, or `>= 100` progress SHALL classify as `UNKNOWN` and fail closed as `ApiCallResult(success=False)`

#### Scenario: SCN-TRANS-017-3 — Typed pool keys isolate connections by SNI and TLS enums normalize legacy known-host sources

- **GIVEN** `VerifiedConnectionPool` storing keep-alive connections and `TrustPolicy` / `TrustStore` recording `KnownHostEntry` (on disk or constructed in memory) and `arodonata.tls_decision` span values
- **WHEN** pooled sockets are keyed or a `KnownHostEntry` carries an unrecognized `source` value
- **THEN** pooled connections SHALL be keyed by typed `PoolKey(host, port, scope, tls_sni_host)` isolating distinct SNI hostnames and scopes
- **AND** unrecognized `source` values SHALL normalize safely to `KnownHostSource.STORED` on both disk load and in-memory construction, while TLS verification emits closed `TlsDecision` enum values and fails closed with `TrustStoreError` on any unreachable fallback

### Requirement: Fail-Closed Non-JSON 2xx Handling, Cancellation Socket Hygiene, and Custom-Sender Peer Policy

**ID**: REQ-TRANS-018\
**Intent**: Prevent silent success on proxy/firewall HTML error pages, prevent socket leaks on task cancellation, and close residual `PeerAddressPolicy` bypasses.\
**Non-goals**: Changing `4xx`/`5xx` non-JSON `raw_text` error wrapping (`REQ-TRANS-007`) or loosening `PeerIpValidator` `None`-as-allow compatibility (`REQ-TRANS-016`).

HTTPS transport SHALL fail closed on non-empty non-JSON 2xx responses without resending, close sockets and pooled entries deterministically on `asyncio.CancelledError` or server identity rejection, close unreadable response streams before raising configuration errors, and enforce `PeerAddressPolicy` fail-closed across missing pooled peernames and unpinned custom-sender hostnames.

#### Scenario: SCN-TRANS-018-1 — Non-empty non-JSON 2xx body returns redacted failure without resend while empty 2xx succeeds

- **GIVEN** a Check Point Management API endpoint returning HTTP `200` with a non-empty HTML or malformed JSON body containing a known SID, or an empty/whitespace body
- **WHEN** `ApiTransport.execute()` parses the response
- **THEN** a non-empty non-JSON `2xx` body SHALL return `ApiCallResult(success=False, error_code="invalid_json_response")` with `known_sids` redacted in both `error_message` and `data["raw_text"]` without automatic resend
- **AND** an empty or whitespace-only `2xx` body SHALL continue returning `ApiCallResult(success=True, data={})`

#### Scenario: SCN-TRANS-018-2 — Cancellation during TLS verification or request send closes sockets with zero leaks and closes broken streams

- **GIVEN** an active TLS handshake verification, pooled fingerprint check, or custom-sender execution interrupted by `asyncio.CancelledError` or `ServerIdentityError`, OR a response lacking a streaming content reader
- **WHEN** cancellation propagates or `ServerIdentityError` / `ConfigurationError` is raised
- **THEN** the transport and connector SHALL close the underlying socket or pooled entry in `except BaseException:` handlers, evict host pool entries on `ServerIdentityError`, close the response stream before raising `ConfigurationError`, and propagate `CancelledError` unmodified

#### Scenario: SCN-TRANS-018-3 — Missing pooled peername and unpinned custom-sender hostnames fail closed under PeerAddressPolicy

- **GIVEN** an active `PeerAddressPolicy` (with `peer_ip_validator` or `require_pinned_ips=True`) alongside a pooled socket missing `peername`, a duck-typed `TrustPolicy` without `peer_address_policy`, or a custom sender targeting an unpinned non-IP hostname
- **WHEN** `ApiTransport` or `FingerprintTCPConnector` prepares the connection or reuses the pooled socket
- **THEN** a pooled socket missing `peername` and an unpinned custom-sender hostname under `peer_ip_validator` or `require_pinned_ips=True` SHALL fail closed with `PeerAddressBlockedError` and close the pooled socket
- **AND** a duck-typed `TrustPolicy` lacking `peer_address_policy` SHALL fall back cleanly without `AttributeError`

### Requirement: TaskWaiter Fast-Fail Not-Found, Partial Multi-Task Failure, Redaction, and Class Contracts

**ID**: REQ-TRANS-019\
**Intent**: Stop wasting poll budgets on permanent 404 errors or stalled partial multi-task failures, prevent SID leaks in task summaries, and lock down transport/task contracts with Hypothesis tests.\
**Non-goals**: Changing Check Point `show-task` backoff parameters (`REQ-TRANS-005`).

`TaskWaiter` SHALL fail fast with `TaskPollError` on the first permanent not-found `show-task` response (HTTP `404`, or `4xx` with error code `generic_err_object_not_found`), return failure immediately on partial multi-task failure when peer tasks are absent while waiting on in-progress peers, redact known SIDs in task error summaries, and satisfy formal `ApiTransport` and `TaskWaiter` class contracts verified by Hypothesis property suites.

#### Scenario: SCN-TRANS-019-1 — TaskWaiter raises TaskPollError on first 404 or object-not-found poll without retrying

- **GIVEN** `TaskWaiter.wait_for_tasks()` polling `show-task` for one or more task IDs
- **WHEN** `show-task` returns HTTP `404`, or a `4xx` response whose error code is `generic_err_object_not_found` (permanent not-found, `is_not_found_error` true)
- **THEN** `TaskWaiter` SHALL raise `TaskPollError` immediately on the first poll attempt without consuming `max_consecutive_errors` retries

#### Scenario: SCN-TRANS-019-2 — Multi-task polling returns failure immediately when a task fails and peers are absent, while waiting on in-progress peers

- **GIVEN** `TaskWaiter.wait_for_tasks(["t-1", "t-2"], ...)` polling multiple task IDs
- **WHEN** `show-task` returns `t-1` with `failed` and `t-2` is absent from `tasks`, OR `t-1` is `failed` while `t-2` is still `in progress`
- **THEN** missing-peer partial failure SHALL return `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` immediately with `data["pending_task_ids"]` listing absent/incomplete IDs so callers do not resend mutations, without waiting until `task_timeout`
- **AND** when `t-2` is present and `in progress`, `TaskWaiter` SHALL continue polling until `t-2` completes before returning the combined failure result

#### Scenario: SCN-TRANS-019-3 — TaskWaiter redacts known SIDs, handles stall overshoot and malformed payloads, and transport/task contracts hold under property fuzzing

- **GIVEN** `TaskWaiter` receiving `known_sids`, `asyncio.CancelledError`, `stall_overshoot`, or malformed `tasks` payloads, AND `ApiTransport` / `TaskWaiter` / `persist_sid_cache` parity property suites
- **WHEN** fault-injection sequences run under Hypothesis
- **THEN** `TaskWaiter` error summaries and `TaskPollError` messages SHALL redact all `known_sids`, propagate `CancelledError`, enforce `stall_overshoot` / malformed-payload limits, and satisfy `ApiTransport.yaml` (`INV-TRANS-001..004`) and `TaskWaiter.yaml` (`INV-TASK-001..002`)
- **AND** `test_persist_sid_cache_parity.py` SHALL execute deterministically across arbitrary seeds via `logout_all(include_cached_readonly=True)` with startup cleanup race avoided
