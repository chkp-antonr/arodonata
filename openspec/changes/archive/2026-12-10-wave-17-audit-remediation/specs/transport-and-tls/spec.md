# Spec Delta

## MODIFIED Requirements

### Requirement: Strict Web API Command Name Validation

**ID**: REQ-TRANS-001\
**Intent**: Block path traversal, query injection, and malformed API commands on the client before opening connections, logging in, or touching pools.\
**Non-goals**: Payload schema validation against Check Point API reference (`REQ-APIREF-004`).

`AMgmtClient` transport and `api_call` execution SHALL strip at most one leading `/web_api/` or `web_api/` prefix and validate the resulting Check Point Web API command string against `^[a-z0-9]+(-[a-z0-9]+)*$` before `is_readonly_command()` classification, login, or request URL construction, rejecting whitespace, remaining slashes, traversal, percent-encoding, and uppercase characters.

#### Scenario: SCN-TRANS-001-1 — Path traversal or malformed command rejected before network I/O

- **WHEN** `AMgmtClient.api_call` or transport execution receives a command violating `^[a-z0-9]+(-[a-z0-9]+)*$` after single leading `/web_api/` or `web_api/` normalization (such as `"show-hosts/../publish"`, `"show-x/%2e%2e/publish"`, `"../../gaia_api/v1.7/run-script"`, `"show-hosts?x=1"`, `" show-hosts "`, or `"SHOW-HOSTS"`)
- **THEN** the client SHALL raise `ValidationError` immediately before `is_readonly_command()` classification, session login, connection acquisition, or sending any network bytes
- **AND** a single leading `"/web_api/publish"` or `"web_api/show-hosts"` prefix SHALL normalize cleanly to `"publish"` or `"show-hosts"` before classification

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

## ADDED Requirements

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
