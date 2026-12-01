# Design

## Context

See `proposal.md` for production failure motivation and the four delta specs under `specs/` for normative requirements. Current architecture constraints that shape this design:

- **Transport & C8 safety boundary**: `ApiTransport` (`src/arodonata/adapters/checkpoint/transport.py`) enforces pre-request TLS fingerprint verification via `FingerprintTCPConnector` and `VerifiedConnectionPool` (`KEEPALIVE_IDLE_LIMIT_SECONDS = 10.0`, `MAX_KEEPALIVE_REQUESTS_PER_SOCKET = 95`), wrapping all post-write HTTP/TCP errors into `TransportError(request_sent=True)` with zero resend. `AMgmtClient.api_call` (`src/arodonata/adapters/checkpoint/client.py`) wraps `ApiTransport.execute` under `RateLimiter.slot(ctx.mds_ip)` and delegates pagination in `api_query` to `paginate_objects` (`src/arodonata/adapters/checkpoint/pager.py`).
- **MDSM topology & grouping**: `parse_domain_entry` (`src/arodonata/core/models/domains.py`), `discover_mds_domains` / `fetch_mds_ip_map` (`src/arodonata/core/services/_domain_discovery.py`), `DomainSyncCoordinator.stream_ensure` (`src/arodonata/core/services/sync/coordinator.py`), `LoginCoordinator` (`src/arodonata/adapters/checkpoint/sessions.py`), and `target_resolver.py` all derive or consume `DomainInfo.active_mds_ip` for per-MDS semaphores, `RateLimiter`, and `LoginGate`.
- **Distributed locking & hexagonal ports**: `DomainSyncCoordinator` depends only on the pure `LockPort` protocol (`acquire`, `renew`, `release`, `lock`) in `src/arodonata/core/ports/__init__.py` and `SyncStatePort`; `SqlLockAdapter` (`src/arodonata/adapters/storage/lock_adapter.py`) persists lock rows in `arodonata_distributed_locks` with DB-UTC `expires_at`.
- **No schema DDL change**: All improvements operate without altering `arodonata_*` table schemas or `arodonata_schema_version`.

## Goals / Non-Goals

**Goals:**

- Recover transparently from single-page mid-stream HTTP payload truncation or peer disconnect on strictly read-only `show-*` commands without relaxing C8 safety for mutating, session-lifecycle, or timeout failures.
- Ensure `active_mds_ip` resolves accurately across Check Point R80.40–R82 `show-domains`/`show-mdss` response shapes and never collapses per-MDS concurrency into per-CMA buckets (including for pre-existing cached rows).
- Surface true lock-holder diagnostics (`holder_owner_id`, `holder_expires_at`, `requester_owner_id`) on `LockAcquisitionError` and support deadlock-free optional cross-worker sync lock waiting/coalescing without modifying `LockPort`'s 4-method protocol.

**Non-Goals:**

- Automatic retries inside `ApiTransport` itself, retries on `ApiTimeoutError(phase="read")` or `BrokenPipeError`, or CMA failover on `request_sent=True`.
- Altering `KEEPALIVE_IDLE_LIMIT_SECONDS` (`10.0s`) or `MAX_KEEPALIVE_REQUESTS_PER_SOCKET` (`95`) pool constants.
- Adding new SQL tables/columns or changing `LockPort` method signatures.

## Decisions

### Decision 1: Classify `retryable_readonly_read` on `TransportError` and retry exclusively at `AMgmtClient.api_call` with `force_fresh_connection=True`

- **Approach**:
  1. Add `retryable_readonly_read: bool = False` (default `False`, fail-closed) to `TransportError.__init__` in `src/arodonata/core/errors.py`.
  2. In `ApiTransport._execute_with_aiohttp` and `_execute_with_custom_sender` (`transport.py`):
     - Catch `aiohttp.ClientPayloadError` explicitly before generic `aiohttp.ClientError`, evict pooled sockets (`self._pool.close_host(host, port)`), and raise `TransportError(..., phase="read", request_sent=True, retryable_readonly_read=True)`.
     - Catch `(ConnectionResetError, aiohttp.ServerDisconnectedError)`, evict pooled sockets, and raise `TransportError(..., phase="post-send", request_sent=True, retryable_readonly_read=True)`.
     - For `aiohttp.ClientOSError`, set `retryable_readonly_read=True` only when `exc.errno == errno.ECONNRESET` (or `isinstance(exc.__cause__, ConnectionResetError)`); keep `BrokenPipeError`, `ApiTimeoutError`, `3xx` redirects, and `max_response_bytes` strictly `retryable_readonly_read=False`.
     - `ApiTransport` itself remains strictly single-attempt (never retries).
  3. Add `is_retryable_readonly_command(command: str) -> bool` in `src/arodonata/core/primitives.py` (enforcing `validate_command_name` + `clean.startswith("show-")` + `is_readonly_command(clean)` + not in `NON_POOLABLE_SESSION_COMMANDS` / side-effecting endpoints). Explicitly excludes `keepalive`, `where-used`, `login`, `logout`, `publish`, `discard`, `run-script`, and all `add-*`/`set-*`/`delete-*`/`install-*` commands.
  4. Add keyword-only `force_fresh_connection: bool = False` to `ApiTransport.execute`, propagated via `_TransportPoolContext.force_fresh` into `FingerprintTCPConnector.connect` / `_release` and `VerifiedConnectionPool.acquire_for_command`: when `True`, evict idle sockets for `(host, port, session_scope)`, bypass both `VerifiedConnectionPool` and `aiohttp`'s `_conns`, send `Connection: close`, and close (never re-pool) the socket on release.
  5. In `AMgmtClient.api_call`, wrap `_execute_transport_call` in a bounded retry loop (`max_retries = self._settings.readonly_transport_retries`, default `2`, `0` disables):
     - Only retry when `is_retryable_readonly_command(clean_cmd) and isinstance(exc, TransportError) and exc.retryable_readonly_read and attempt < max_retries`.
     - Because `async with self._rate_limiter.slot(ctx.mds_ip):` wraps each single transport attempt inside `_execute_transport_call`, the `RateLimiter` slot is guaranteed to be released before sleeping.
     - Sleep short jittered backoff (`base = 0.25 * (2 ** attempt)`, jitter `random.uniform(0.0, 0.25)` via injectable `sleep_fn` and optional jitter function for deterministic unit tests), log a SID-redacted `WARNING`, keep the cached read-only SID intact (`REQ-TRANS-008`), and re-invoke `_execute_transport_call(..., force_fresh_connection=True)` against the **same** target IP (never triggering `_retry_domain_failover`).
     - Pass `force_fresh_connection=True` in `exec_kwargs` only on retry attempts so existing custom test transport doubles keep full signature compatibility on attempt 0.
- **Why at `AMgmtClient.api_call` rather than `paginate_objects` or `ApiTransport`**:
  - Putting retry in `ApiTransport` would violate transport-layer single-attempt invariants and require `ApiTransport` to know about `RateLimiter` slots and client settings.
  - Putting retry only in `paginate_objects` would miss single-call `show-*` commands (`show-domains`, `show-mdss`, `show-last-published-session`, `show-session`, `show-generic-objects`, rulebase fetches) while `api_query` already routes every page and every boundary-recovery window through `api_call`.
- **Keep-alive pool verification**:
  - Retain `KEEPALIVE_IDLE_LIMIT_SECONDS = 10.0` and `MAX_KEEPALIVE_REQUESTS_PER_SOCKET = 95` (`REQ-TRANS-004`). Ensure `_execute_with_custom_sender` also calls `self._pool.close_host(host, port)` on transport errors to match `_execute_with_aiohttp`, and ensure `force_fresh_connection=True` prevents a retry from picking up a newly-returned socket from a sibling task during backoff sleep.

### Decision 2: Complete R80.40–R82 `show-domains`/`show-mdss` parsing and non-CMA-fallback MDS grouping

- **Approach**:
  1. Extract clean pure helpers in `src/arodonata/core/models/domains.py`:
     - `_normalize_servers_list(raw_servers)`: supports standard `list[dict]` as well as dict-shaped `{"domain-management-server": [...]}` / `{"management-server": [...]}` payloads.
     - `_is_log_only_server(srv)`: identifies log-only entries (`type` in `{"log server", "multi-domain-log-server", "domain-log-server"}`) so management server entries take priority when choosing `active_ip` / `active_mds_ip`.
     - `_extract_server_ip(srv)`: checks `ipv4-address`, `ip-address`, `ipv6-address`, `ip`.
     - `_extract_server_mds_ip(srv, mds_lookup)`: resolves `multi-domain-server` dict (`ipv4-address`, `ip-address`, `ipv6-address`, `ip`, then `name` exact/lowercased and `uid` via `mds_lookup`), string (IP literal directly via `ipaddress.ip_address`, else exact/lowercased name or `uid` via `mds_lookup`), or flat fields (`multi-domain-server-ip`, `mds-ip`, `multi-domain-server-ipv4-address`). Apply the identical helper to both active-server and first-server fallback paths.
     - Optional `mds_ip_by_domain: dict[str, str] | None = None` fallback (keyed by domain `name`, `name.lower()`, and `uid`) populated from `show-mdss` entries' `domains` array when `show-domains` omits `multi-domain-server`.
     - **Critical fallback change**: When `active_mds_ip` is still `None` after server inspection, set `active_mds_ip = default_host` if `default_host` is provided, and otherwise leave `active_mds_ip = None` — **never** `active_ip`.
  2. In `src/arodonata/core/services/_domain_discovery.py`:
     - Extend `fetch_mds_ip_map` to retry with `details-level="standard"` if `details-level="full"` is RBAC-rejected (`is_rbac_or_details_level_rejected`), index each MDS object by `name`, `name.lower()`, and `uid`, and extract `domains` back-mappings (`mds_ip_by_domain`).
     - Trigger `show-mdss` (`needs_mdss`) when `need_mdss_for_global` is `True` OR when any server entry in `raw_objs` has a `multi-domain-server` value without an inline IP (string non-IP or dict lacking IP) OR has a server IP without any `multi-domain-server` field. Do **not** call `show-mdss` when `show-domains` fell back to `details-level="standard"` and returned domains with no `servers` (preserving existing RBAC fallback call counts).
     - Emit a structured `DEBUG` log (or `WARNING` when `show-mdss` failed with multi-domain server entries) whenever `active_mds_ip` falls back to `default_host`.
  3. Add a canonical pure helper `resolve_domain_mds_host(dom: DomainInfo, fallback_host: str) -> str` in `src/arodonata/core/models/domains.py`:
     - If `dom.active_mds_ip` is empty/None -> return `fallback_host`.
     - **Legacy poisoned-row guard**: If `dom.active_mds_ip` equals `dom.active_ip` (canonically), `not dom.is_global`, `dom.servers` is non-empty, canonical `dom.active_mds_ip != canonicalize_host(fallback_host)`, AND none of `dom.servers` actually declare an inline MDS IP matching `dom.active_mds_ip` -> treat `dom.active_mds_ip` as a legacy CMA-fallback row and return `fallback_host`.
     - Otherwise return `dom.active_mds_ip` (preserving true multi-MDS distinct member IPs and explicit `servers=[]` synthetic rows).
  4. Apply `resolve_domain_mds_host(dom, fallback_host)` uniformly in:
     - `DomainSyncCoordinator.stream_ensure` (`coordinator.py:584`) — replacing `dom.active_mds_ip or dom.active_ip or fallback_host`.
     - `LoginCoordinator.resolve_target_ips` and `resolve_pinned_target` (`sessions.py:214, 249`) — replacing `cached_dom.active_mds_ip or raw_target or endpoint.host`.
     - `target_resolver.py` (`resolve_active_mds_ip_for_target`, `fetch_domain_topology_from_mds`, `resolve_failover_domain_ip`).
- **Alternatives considered**:
  - Grouping unconditionally by `mgmt_name` was rejected because real multi-MDS clusters with 2+ MDS members legitimately benefit from independent per-MDS-member concurrency (`SCN-SESS-020-3`, `SCN-CACHE-004-1`).

### Decision 3: Structured holder diagnostics on `LockAcquisitionError` and zero-permit-held cross-worker wait/coalescing

- **Approach**:
  1. Extend `LockAcquisitionError` in `src/arodonata/core/errors.py` with optional keyword-only attributes (`lock_key: str | None = None`, `requester_owner_id: str | None = None`, `holder_owner_id: str | None = None`, `holder_expires_at: datetime | None = None`), keeping positional `message` fully backward-compatible.
  2. In `SqlLockAdapter` (`src/arodonata/adapters/storage/lock_adapter.py`):
     - Return `(acquired, holder_owner_id, holder_expires_at)` from `_try_acquire_once_detailed`: capture `existing_row.owner_id` and `_ensure_utc(existing_row.expires_at)` before rollback when active; on `IntegrityError` race, execute a best-effort PK `SELECT` after rollback to capture the winning holder.
     - Keep `acquire(...) -> bool` signature identical to `LockPort`.
     - In `lock(...)`: use `_acquire_with_holder(...)` on unpatched instances (and if `self.acquire` is overridden/monkeypatched, call `self.acquire(...)` followed by best-effort `_inspect_lock_holder(lock_key)`). Format `LockAcquisitionError` message unambiguously as:
       - `Could not acquire distributed lock '{lock_key}': held by owner='{holder}' (expires_at={iso}Z), requester='{requester}'.` when holder is observed;
       - `Could not acquire distributed lock '{lock_key}': holder unavailable (requester='{requester}').` otherwise.
  3. In `DomainSyncCoordinator` (`src/arodonata/core/services/sync/coordinator.py`):
     - Move `DomainSyncStartedEvent` emission inside `_run_locked_domain_sync` immediately *after* `self._lock_port.lock(...)` succeeds, so lock-held skips never emit a spurious `Started` event.
     - Add `sync_lock_wait_timeout: float = 0.0` to `ArodonataSettings` (`0.0..600.0`, env `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`).
     - In `_sync_single_domain`, implement the two-phase deadlock-free loop:
       - **Phase 1 (inside `async with sem:`)**: probe staleness -> if fresh, skip & return; attempt non-blocking `lock_port.lock(lock_key, ttl_seconds=lock_ttl_seconds)` -> if acquired, emit `Started`, run heartbeat + `verify_session_clean` + `handler`, emit `Completed`, return!
       - **On `LockAcquisitionError`**:
         - If `sync_lock_wait_timeout <= 0.0` or `is_reentrant` or wait budget exhausted: emit `DomainSyncSkippedEvent` with holder diagnostics in `message` and `details` (`reason="lock_held"`, `holder_owner_id`, `holder_expires_at`, `requester_owner_id`, `waited_seconds`), append to `skipped_domains`, and return.
         - Otherwise **exit `async with sem:` immediately** (releasing the per-MDS semaphore permit and resetting `_HELD_MDS_PERMITS`) and enter **Phase 2 (outside `sem`)**.
       - **Phase 2 (outside `sem`, zero MDS permits and zero distributed locks held)**:
         - Sleep bounded poll step (`0.1s` ramping to `1.0s`, clamped to remaining budget; tests can inject small `sync_lock_wait_timeout` or monkeypatch).
         - In `"smart"` / `"smart-fast"` mode, check `self._cache.get_sync_state(...)` across `type_list`: if every slice is now `status == "ok"` with `synced_at` fresh (`>= wait_started_at` or within `eff_ttl`, not invalidated since start, and matching `probe.remote_published_at`/`remote_session_uid` when known), coalesce immediately without re-acquiring `sem`, mark `my_flight` completed, append to `skipped_domains`, emit `DomainSyncSkippedEvent(..., details={"reason": "coalesced_cross_worker", ...})`, and return.
         - Otherwise probe lock availability non-blockingly via `lock_port.lock(lock_key, ttl_seconds=lock_ttl_seconds)`: if still `LockAcquisitionError`, save latest holder diagnostics and continue waiting; if acquired, **immediately release** the lock on `__aexit__` and loop back to Phase 1 (re-acquiring `sem`, re-probing staleness, and either coalescing as fresh or acquiring the lock to sync).
- **Why release-then-reenter instead of holding the distributed lock while acquiring `sem`**:
  - Holding a distributed lock while awaiting a local `asyncio.Semaphore` would risk TTL expiration (no heartbeat yet) and lock-order inversion (Phase 1 acquires `sem` -> `lock`, while waiting would acquire `lock` -> `sem`). Releasing immediately before re-entering Phase 1 preserves strict single lock-ordering (`sem` -> `lock`, never waiting on `lock` inside `sem`) — mathematically deadlock-free.

## Risks / Trade-offs

- **[Risk] Brief race window when releasing a probed lock in Phase 2 before re-entering Phase 1** → Mitigation: In the rare case a third worker acquires `lock_key` during that microsecond window, Phase 1 catches `LockAcquisitionError` and re-enters Phase 2 if wait budget remains, or skips cleanly with fresh holder diagnostics if exhausted.
- **[Risk] Slightly higher latency on `show-hosts` when a target genuinely drops every connection** → Mitigation: Default `readonly_transport_retries=2` adds at most ~1.0s total jittered backoff (~0.35s + ~0.65s) before failing, and operators can set `ARODONATA_READONLY_TRANSPORT_RETRIES=0` to disable completely.
- **[Risk] `show-mdss` extra RPC during domain discovery** → Mitigation: Triggered only once per `domain_list_ttl` (default 1 hour) and only when `show-domains` `servers[]` has unresolved MDS IPs (never on `details-level="standard"` server-less fallback), and silently degrades to `default_host` on RBAC or unsupported errors.
- **[Risk] Legacy cached rows in `arodonata_domains` with `active_mds_ip == active_ip`** → Mitigation: `resolve_domain_mds_host` detects contradictory legacy rows immediately at read time before the 1-hour `domain_list_ttl` even expires; the next domain refresh persists corrected `active_mds_ip` values.

## Migration Plan

- **Deployment**: Zero-downtime drop-in upgrade. No SQL schema migration or config file changes are required.
- **Recommended production tuning**: Multi-worker deployments wanting callers to wait briefly for an in-flight sibling worker sync instead of skipping immediately can set `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT=30` (or higher depending on domain size). Single-worker or non-blocking callers keep the `0.0` default.
- **Rollback**: Set `ARODONATA_READONLY_TRANSPORT_RETRIES=0` and `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT=0` to disable both runtime loops without code rollback, or revert the release cleanly with zero DB state incompatibility.
