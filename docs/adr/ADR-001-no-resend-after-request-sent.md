# ADR-001: No Resend After request_sent=True and the LoginCoordinator Exception

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** EA-002, REQ-TRANS-007, REQ-SESS-006

## Context

Check Point Management API commands (`add-*`, `set-*`, `delete-*`, `publish`, `install-policy`) are non-idempotent mutations with server-side session locks. When an HTTP connection drops or times out *after* request bytes have left the client socket, the server may already be executing or committing the mutation. Conversely, `login` calls hit per-source throttling (~60s+ window) and transient failover during MDS member switches, where callers expect automatic recovery rather than immediate failure.

## Decision

`ApiTransport` tracks whether request bytes were written (`request_sent: bool`) on every transport/timeout exception and **never** auto-resends any non-login `/web_api/<command>` call once `request_sent=True`. Retrying is permitted strictly before socket send (`request_sent=False`). The sole exception is `login` inside `LoginCoordinator`, which allows bounded retries paired with `LoginGate` serialization and cooldown backoff outside the gate lock.

## Rejected Alternatives

- **Retry all transient/timeout errors uniformly in `ApiTransport`**: simpler and familiar from generic HTTP clients, but risks duplicate object creation, partial policy mutations, or lock contention on ambiguous post-send failures.
- **Retry "read-only" `show-*` commands automatically after `request_sent=True`**: fragile allow-list maintenance and still unsafe if a proxy or server stalls while holding session concurrency slots; keeping the transport rule binary (`request_sent=False` only) eliminates classification bugs.
- **Forbid retries on `login` too**: pushes MDS throttling and failover handling onto every downstream script, causing thundering-herd lockouts against Management servers.

## Consequences

- Transport code stays simple and fail-closed for all Management API mutations.
- `LoginCoordinator` owns the single bounded-retry and cooldown exception, guarded by `openspec/contracts/LoginCoordinator.yaml` (`INV-LOGIN-001`, `INV-LOGIN-003`).
- Callers that want application-level retry on read-only queries must opt in explicitly above the transport layer.
