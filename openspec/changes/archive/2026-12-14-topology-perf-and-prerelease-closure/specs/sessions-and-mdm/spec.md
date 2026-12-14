# Spec Delta

## ADDED Requirements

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
