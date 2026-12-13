# Spec Delta

## ADDED Requirements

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

`TaskWaiter` SHALL fail fast with `TaskPollError` on the first `404` or object-not-found `show-task` response, return failure immediately on partial multi-task failure when peer tasks are absent while waiting on in-progress peers, redact known SIDs in task error summaries, and satisfy formal `ApiTransport` and `TaskWaiter` class contracts verified by Hypothesis property suites.

#### Scenario: SCN-TRANS-019-1 — TaskWaiter raises TaskPollError on first 404 or object-not-found poll without retrying

- **GIVEN** `TaskWaiter.wait_for_tasks()` polling `show-task` for one or more task IDs
- **WHEN** `show-task` returns HTTP `404` or `generic_err_object_not_found` (`is_not_found_error` true)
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
