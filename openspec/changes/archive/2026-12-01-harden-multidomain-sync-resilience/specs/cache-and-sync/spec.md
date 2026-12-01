# Spec Delta

## ADDED Requirements

### Requirement: Accurate Distributed Lock Holder Diagnostics and Deadlock-Free Cross-Worker Sync Contention Handling

**ID**: REQ-CACHE-025\
**Intent**: Ensure distributed lock collision logs identify the true lock holder and expiration rather than the failed requester, and enable bounded cross-worker wait/coalescing without holding MDS semaphore permits or risking deadlocks.\
**Non-goals**: Changing `arodonata_distributed_locks` DDL (`REQ-CACHE-001`), mid-flight lock renewal heartbeat semantics (`REQ-CACHE-024`), or in-process single-flight coalescing (`REQ-CACHE-020`).

`SqlLockAdapter` SHALL report the actual active lock holder (`holder_owner_id`, `holder_expires_at`) alongside `requester_owner_id` and `lock_key` on `LockAcquisitionError`. `DomainSyncCoordinator` SHALL emit `DomainSyncStartedEvent` only after acquiring the domain lock and, when `sync_lock_wait_timeout > 0`, SHALL release the per-MDS semaphore permit before waiting/polling for cross-worker completion or lock release, never holding a distributed lock while awaiting an MDS permit.

#### Scenario: SCN-CACHE-025-1 — LockAcquisitionError reports actual active holder owner_id and expires_at alongside requester

- **GIVEN** `worker-holder-A` holds an active lock on `sync:mds1:AMER-04:objects` in `arodonata_distributed_locks` with expiration `T_exp`
- **WHEN** `worker-requester-B` fails to acquire that lock via `SqlLockAdapter.lock()` (either on active-row check or concurrent insert `IntegrityError`)
- **THEN** `SqlLockAdapter` SHALL raise `LockAcquisitionError` exposing `lock_key="sync:mds1:AMER-04:objects"`, `holder_owner_id="worker-holder-A"`, `holder_expires_at=T_exp`, and `requester_owner_id="worker-requester-B"`
- **AND** the error message SHALL clearly distinguish the active holder (`held by owner='worker-holder-A'`) and its expiration timestamp from `requester='worker-requester-B'`

#### Scenario: SCN-CACHE-025-2 — Immediate skip default emits holder diagnostics without premature DomainSyncStartedEvent

- **GIVEN** `sync_lock_wait_timeout=0.0` (default) and another worker holds `sync:mds1:AMER-04:objects`
- **WHEN** `DomainSyncCoordinator.stream_ensure()` runs for `AMER-04`
- **THEN** the coordinator SHALL NOT emit `DomainSyncStartedEvent` or `DomainSyncFailedEvent`, SHALL keep `arodonata_domain_sync_state.status` unchanged, and SHALL emit `DomainSyncSkippedEvent` containing the active `holder_owner_id`, `holder_expires_at`, and `requester_owner_id` in message and `details`

#### Scenario: SCN-CACHE-025-3 — Bounded cross-worker wait releases MDS semaphore permit and coalesces on sibling worker completion

- **GIVEN** `sync_lock_wait_timeout > 0` on an MDS with `domain_sync_concurrency=1`, where `worker-A` holds the lock on `DomLocked` while `DomFree` is also queued on the same MDS
- **WHEN** `worker-B` runs `DomainSyncCoordinator.ensure()` across `["DomLocked", "DomFree"]`
- **THEN** `worker-B` SHALL immediately release the per-MDS semaphore permit upon `LockAcquisitionError` so `DomFree` synchronizes concurrently without starvation or deadlock
- **AND** if `worker-A` finishes and commits fresh `DomainSyncState` within `sync_lock_wait_timeout` in `"smart"`/`"smart-fast"` mode, `worker-B` SHALL coalesce cross-worker and emit `DomainSyncSkippedEvent` with the populated fresh cache
- **AND** if `worker-A` releases the lock without fresh state (or in `"force"` mode), `worker-B` SHALL re-acquire the MDS permit and lock to complete synchronization; if `sync_lock_wait_timeout` expires while still held, `worker-B` SHALL skip cleanly with holder diagnostics

#### Scenario: SCN-CACHE-025-4 — Re-entrant coordinator calls never wait on contended distributed locks while holding outer MDS permits

- **GIVEN** `sync_lock_wait_timeout > 0` and a re-entrant `DomainSyncCoordinator` call executing while the current task already holds an outer per-MDS permit
- **WHEN** the inner call encounters a distributed lock held by another worker
- **THEN** the coordinator SHALL skip immediately without blocking on `sync_lock_wait_timeout` while holding the outer MDS permit
