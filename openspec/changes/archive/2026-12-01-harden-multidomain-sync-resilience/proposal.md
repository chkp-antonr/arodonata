# Proposal

## Why

Production multi-domain MDS object syncs (21 domains, 30k–42k hosts per domain) fail and overload management servers due to three compounding defects: (1) a single truncated chunked HTTP response (`aiohttp.ClientPayloadError` / `TransferEncodingError` / `ServerDisconnectedError`) mid-pagination aborts an entire 40k-object domain sync because strictly idempotent `show-*` reads have no bounded fresh-socket retry; (2) unresolved `active_mds_ip` silently falls back to per-CMA `active_ip`, shattering per-MDS concurrency caps (`domain_sync_concurrency`, `RateLimiter`, and `LoginGate`) into per-CMA buckets and letting 9+ domains hammer `httpd2`/`cpm` simultaneously; and (3) cross-worker distributed lock contention logs the *failed requester* as `owner` instead of the actual lock holder and skips stale/empty domains immediately with no configurable deadlock-free wait/coalesce option.

## What Changes

- **Bounded fresh-socket retry for strictly idempotent read-only `show-*` commands**:
  - Classify truncated/incomplete response reads (`aiohttp.ClientPayloadError` / `TransferEncodingError`, `aiohttp.ServerDisconnectedError`, and `ConnectionResetError` during response read) on `TransportError` via `retryable_readonly_read: bool = False`, evicting pooled keep-alive sockets for `(host, port)` before raising.
  - Strictly preserve the C8 non-resend safety invariant: `ApiTransport` never resends on its own; mutating, session-lifecycle (`login`, `logout`, `keepalive`, `publish`, `discard`, `run-script`, etc.), and non-`show-*` commands never retry after `request_sent=True`; CMA failover never triggers on `request_sent=True`; read timeouts (`ApiTimeoutError`), `BrokenPipeError`, `3xx` redirects, and `max_response_bytes` errors never retry.
  - Add bounded same-target fresh-socket retry (`readonly_transport_retries`, default `2`, `0` disables) at `AMgmtClient.api_call` (automatically protecting every page and boundary recovery window in `api_query` / `paginate_objects`) with short jittered backoff executed outside `RateLimiter` slots, `force_fresh_connection=True` (`Connection: close` bypassing keep-alive reuse and never re-pooling), and cached read-only SID preservation.
- **Hardened `active_mds_ip` resolution & per-MDS concurrency gating**:
  - Harden `parse_domain_entry` and `discover_mds_domains` / `fetch_mds_ip_map` across Check Point R80.40/R81.x/R82 `show-domains` and `show-mdss` shapes (dict with or without inline IP, string name/UID/IP literal, `ip-address`/`ipv4-address`/`ipv6-address`, `multi-domain-server-ip`, dict-shaped `servers`, management-server vs log-server preference, `show-mdss` invocation whenever MDS IPs are unresolved with `details-level="standard"` RBAC fallback and `domains` back-mapping).
  - Eliminate silent fallback from `active_mds_ip` to per-CMA `active_ip` across `parse_domain_entry`, `DomainSyncCoordinator.stream_ensure`, `LoginCoordinator.resolve_target_ips` / `resolve_pinned_target`, and `target_resolver`: group by `active_mds_ip -> endpoint.host` (never per-CMA `active_ip`), detect legacy poisoned cached rows where `active_mds_ip == active_ip` contradicts `servers`, and preserve true per-MDS-member parallelism when distinct MDS member IPs are resolved.
- **Accurate distributed lock diagnostics & deadlock-free cross-worker sync contention handling**:
  - Extend `LockAcquisitionError` with structured `lock_key`, `requester_owner_id`, `holder_owner_id`, and `holder_expires_at` attributes and update `SqlLockAdapter.lock()` to report the actual active lock holder and expiration from `arodonata_distributed_locks` alongside the requester.
  - Defer `DomainSyncStartedEvent` in `DomainSyncCoordinator` until after distributed lock acquisition so contended domains emit only `DomainSyncSkippedEvent`.
  - Add optional bounded cross-worker wait/coalesce via `ArodonataSettings.sync_lock_wait_timeout` (default `0.0` preserving immediate non-blocking skip) that always releases the per-MDS semaphore permit before sleeping/polling, never holds a distributed lock while waiting for an MDS permit, never blocks re-entrant coordinator calls, coalesces cross-worker when the holder finishes fresh slices within the window, and cleanly skips with holder diagnostics on timeout without marking `status="failed"`.
- **New configuration knobs**:
  - `ArodonataSettings.readonly_transport_retries` (`int`, default `2`, `0..5`, env `ARODONATA_READONLY_TRANSPORT_RETRIES`).
  - `ArodonataSettings.sync_lock_wait_timeout` (`float`, default `0.0`, `0.0..600.0`, env `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`).

## Capabilities

### New Capabilities

<!-- None: all changes extend or refine existing capabilities. -->

### Modified Capabilities

- `transport-and-tls`: Refine `REQ-TRANS-007` and add `REQ-TRANS-012` for `retryable_readonly_read` classification, `force_fresh_connection` keep-alive bypass, and bounded fresh-socket retry on strictly read-only `show-*` commands.
- `sessions-and-mdm`: Add `REQ-SESS-020` for hardened `show-domains`/`show-mdss` `active_mds_ip` parsing across R80.40–R82 shapes and non-CMA-fallback per-MDS grouping across `DomainSyncCoordinator`, `RateLimiter`, and `LoginGate`.
- `cache-and-sync`: Add `REQ-CACHE-025` for accurate `LockAcquisitionError` holder diagnostics (`holder_owner_id`, `holder_expires_at`, `requester_owner_id`), post-lock `DomainSyncStartedEvent` ordering, and deadlock-free optional `sync_lock_wait_timeout` cross-worker wait/coalescing.
- `configuration`: Add `REQ-CONFIG-012` for `readonly_transport_retries` (`ARODONATA_READONLY_TRANSPORT_RETRIES`) and `sync_lock_wait_timeout` (`ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`).

## Impact

- **Core models, errors, config, primitives**: `src/arodonata/core/errors.py`, `src/arodonata/core/config.py`, `src/arodonata/core/primitives.py`, `src/arodonata/core/models/domains.py`.
- **Checkpoint transport & session adapters**: `src/arodonata/adapters/checkpoint/transport.py`, `src/arodonata/adapters/checkpoint/connection_pool.py`, `src/arodonata/adapters/checkpoint/connector.py`, `src/arodonata/adapters/checkpoint/client.py`, `src/arodonata/adapters/checkpoint/sessions.py`, `src/arodonata/adapters/checkpoint/target_resolver.py`.
- **Domain discovery, sync coordinator & storage lock adapter**: `src/arodonata/core/services/_domain_discovery.py`, `src/arodonata/core/services/domain_service.py`, `src/arodonata/core/services/sync/coordinator.py`, `src/arodonata/adapters/storage/lock_adapter.py`.
- **Tests & Docs**: Unit and `@pytest.mark.spec("SCN-...")` tests in `tests/unit/` and `tests/spec/`, plus configuration/troubleshooting documentation and rebuilt NotebookLM/plugin reference bundles (`docs/scripts/build_notebooklm_docs.py`).
- **Backward compatibility**: Non-breaking. Default `sync_lock_wait_timeout=0.0` preserves existing non-blocking skip behavior; default `readonly_transport_retries=2` only activates on truncated/disconnected reads of strictly read-only `show-*` commands and can be disabled with `0`; `LockAcquisitionError` constructor stays backward-compatible.
