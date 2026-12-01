# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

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
