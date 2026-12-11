# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
