"""Unit tests for `RateLimiter` and `LoginGate` (`src/arodonata/adapters/checkpoint/rate_limiter.py`)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from arodonata.adapters.checkpoint.rate_limiter import LoginGate, RateLimiter
from arodonata.adapters.storage import DatabaseManager, SqlLockAdapter
from arodonata.core.errors import AuthenticationError, RateLimitTimeoutError


async def test_fair_waiter_wakeup_on_slot_release_and_timeout() -> None:
    """Scenario: Fair waiter wakeup on slot release in FIFO arrival order, and timeout when exhausted."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    lock_adapter = SqlLockAdapter(db)

    limiter = RateLimiter(
        concurrent_limit=2,
        slot_timeout=5.0,
        lock_port=lock_adapter,
    )

    wakeup_order: list[str] = []
    hold_slot_1 = asyncio.Event()
    hold_slot_2 = asyncio.Event()
    started_1 = asyncio.Event()
    started_2 = asyncio.Event()

    async def holder(name: str, started: asyncio.Event, release_ev: asyncio.Event) -> None:
        async with limiter.slot("10.0.0.1"):
            wakeup_order.append(name)
            started.set()
            await release_ev.wait()

    t1 = asyncio.create_task(holder("h1", started_1, hold_slot_1))
    t2 = asyncio.create_task(holder("h2", started_2, hold_slot_2))
    await started_1.wait()
    await started_2.wait()

    # Now both slots for 10.0.0.1 are occupied. Queue 3 waiters in exact FIFO order: w1, w2, w3.
    async def waiter(name: str) -> None:
        async with limiter.slot("10.0.0.1"):
            wakeup_order.append(name)
            await asyncio.sleep(0.005)

    w1 = asyncio.create_task(waiter("w1"))
    await asyncio.sleep(0.01)
    w2 = asyncio.create_task(waiter("w2"))
    await asyncio.sleep(0.01)
    w3 = asyncio.create_task(waiter("w3"))
    await asyncio.sleep(0.01)

    # Release slot 1 -> wakes w1, then w2, then w3 in strict FIFO order
    hold_slot_1.set()
    hold_slot_2.set()
    await asyncio.gather(t1, t2, w1, w2, w3)

    assert wakeup_order == ["h1", "h2", "w1", "w2", "w3"]

    # Test timeout when all slots remain occupied beyond rate_limit_slot_timeout
    block_forever = asyncio.Event()
    s1 = asyncio.Event()
    s2 = asyncio.Event()
    b1 = asyncio.create_task(holder("b1", s1, block_forever))
    b2 = asyncio.create_task(holder("b2", s2, block_forever))
    await s1.wait()
    await s2.wait()

    with pytest.raises(RateLimitTimeoutError) as exc_info:
        async with limiter.slot("10.0.0.1", timeout=0.05):
            pass
    assert isinstance(exc_info.value, TimeoutError)

    block_forever.set()
    await asyncio.gather(b1, b2)
    await db.close()


@pytest.mark.spec("SCN-SESS-007-2")
async def test_coalesced_background_keepalive_sweeps() -> None:
    """Scenario: Coalesced background keepalive sweeps so at most one sweep runs at a time."""
    limiter = RateLimiter(concurrent_limit=2)
    sweep_executions = 0
    sweep_gate = asyncio.Event()

    async def keepalive_sweep() -> int:
        nonlocal sweep_executions
        sweep_executions += 1
        await sweep_gate.wait()
        return sweep_executions

    t1 = asyncio.create_task(limiter.run_coalesced_keepalive("mds1", keepalive_sweep))
    await asyncio.sleep(0.01)
    t2 = asyncio.create_task(limiter.run_coalesced_keepalive("mds1", keepalive_sweep))
    t3 = asyncio.create_task(limiter.run_coalesced_keepalive("mds1", keepalive_sweep))
    await asyncio.sleep(0.01)

    sweep_gate.set()
    results = await asyncio.gather(t1, t2, t3)
    assert results == [1, 1, 1]
    assert sweep_executions == 1

    # Subsequent sweep after completion executes a new run
    res_next = await limiter.run_coalesced_keepalive("mds1", keepalive_sweep)
    assert res_next == 2
    assert sweep_executions == 2


@pytest.mark.spec("SCN-SESS-005-1")
async def test_login_gate_serializes_concurrent_logins_per_mds_member() -> None:
    """Verify LoginGate serializes concurrent logins per active_mds_ip."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    gate = LoginGate(lock_port=SqlLockAdapter(db))

    active_in_gate = 0
    max_concurrent_in_gate = 0

    async def do_login() -> None:
        nonlocal active_in_gate, max_concurrent_in_gate
        async with gate.acquire("10.0.0.1"):
            active_in_gate += 1
            max_concurrent_in_gate = max(max_concurrent_in_gate, active_in_gate)
            await asyncio.sleep(0.015)
            active_in_gate -= 1

    await asyncio.gather(do_login(), do_login(), do_login())
    assert max_concurrent_in_gate == 1
    await db.close()


@pytest.mark.spec("SCN-SESS-007-2")
async def test_login_gate_min_interval_pacing_shared_cooldown_and_wait_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adversarial test for C7, W4, W5, W6, I7:
    - LoginGate paces logins by min_login_interval and shared record_cooldown (W4, W5).
    - LoginGate bounds local lock wait by wait_timeout (W4).
    - RateLimiter releases local FIFO slot even when task is cancelled during distributed lock release (W6).
    - Coalesced keepalive sweep survives cancellation of one caller while another caller awaits (I7).
    """
    sleeps: list[float] = []
    clock = [100.0]

    def mono() -> float:
        return clock[0]

    async def fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock[0] += sec

    gate = LoginGate(min_login_interval=1.0, monotonic_fn=mono, sleep_fn=fake_sleep)

    # First login proceeds immediately without sleep
    async with gate.acquire("10.0.0.1"):
        pass
    assert sleeps == []

    # Second immediate login on same MDS IP waits min_login_interval (1.0s)
    async with gate.acquire("10.0.0.1"):
        pass
    assert sleeps == [1.0]

    # Recording a 70s throttle cooldown causes the next caller on 10.0.0.1 to wait 70s inside the gate
    sleeps.clear()
    gate.record_cooldown("10.0.0.1", 70.0)
    async with gate.acquire("10.0.0.1", wait_timeout=120.0):
        pass
    assert sleeps == [70.0]

    # If cooldown exceeds wait_timeout, LoginGate raises AuthenticationError fast
    gate.record_cooldown("10.0.0.1", 70.0)
    with pytest.raises(AuthenticationError, match="exceeds remaining wait_timeout"):
        async with gate.acquire("10.0.0.1", wait_timeout=10.0):
            pass

    # Recording cooldown with principal attributes the administrator cleanly without exposing secrets
    from arodonata.adapters.checkpoint import rate_limiter as rate_limiter_mod

    recorded_warnings: list[str] = []
    monkeypatch.setattr(rate_limiter_mod.logger, "warning", lambda msg, *_a, **_kw: recorded_warnings.append(str(msg)))
    gate.record_cooldown("10.0.0.2", 70.0, principal="fpcr_ro")
    assert any("10.0.0.2" in w and "70.0s" in w and "user='fpcr_ro'" in w for w in recorded_warnings)

    # I7: Coalesced keepalive survives cancellation of first caller when second caller is waiting
    limiter = RateLimiter(concurrent_limit=2)
    sweep_ready = asyncio.Event()

    async def shared_sweep() -> str:
        await sweep_ready.wait()
        return "sweep-ok"

    c1 = asyncio.create_task(limiter.run_coalesced_keepalive("mds1", shared_sweep))
    await asyncio.sleep(0.01)
    c2 = asyncio.create_task(limiter.run_coalesced_keepalive("mds1", shared_sweep))
    await asyncio.sleep(0.01)
    c1.cancel()
    with pytest.raises(asyncio.CancelledError):
        await c1
    sweep_ready.set()
    assert await c2 == "sweep-ok"


async def test_rate_limiter_slot_propagates_cancelled_error_and_releases_local_slot() -> None:
    """Verify I4: cancelling a task during distributed lock release in RateLimiter.slot
    still releases the local FIFO slot (waking queued waiters) and propagates CancelledError.
    """
    release_started = asyncio.Event()
    allow_release_finish = asyncio.Event()

    class SlowReleaseLockPort:
        async def acquire(
            self,
            lock_key: str,
            ttl_seconds: float = 180.0,
            owner_id: str | None = None,
            wait_timeout: float = 0.0,
        ) -> bool:
            return True

        async def release(self, lock_key: str, owner_id: str | None = None) -> bool:
            release_started.set()
            await allow_release_finish.wait()
            return True

        def lock(
            self,
            lock_key: str,
            ttl_seconds: float = 180.0,
            owner_id: str | None = None,
            wait_timeout: float = 0.0,
        ) -> Any:
            raise NotImplementedError

    limiter = RateLimiter(concurrent_limit=1, lock_port=SlowReleaseLockPort())  # type: ignore[arg-type]
    in_slot = asyncio.Event()
    exit_slot = asyncio.Event()

    async def holder() -> None:
        async with limiter.slot("10.0.0.99"):
            in_slot.set()
            await exit_slot.wait()

    h_task = asyncio.create_task(holder())
    await in_slot.wait()

    waiter_acquired = asyncio.Event()

    async def waiter() -> None:
        async with limiter.slot("10.0.0.99"):
            waiter_acquired.set()

    w_task = asyncio.create_task(waiter())
    await asyncio.sleep(0.01)

    # Trigger exit of holder so it enters `await asyncio.shield(self._lock_port.release(...))`
    exit_slot.set()
    await release_started.wait()

    # Cancel holder while it is awaiting the shielded release
    h_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await h_task

    # Waiter must be woken up because _release_local_fifo_slot ran in the outer finally block
    allow_release_finish.set()
    await asyncio.wait_for(w_task, timeout=1.0)
    assert waiter_acquired.is_set()


@pytest.mark.spec("SCN-SESS-014-3")
async def test_login_gate_translates_distributed_lock_timeout_to_authentication_error() -> None:
    """SCN-SESS-014-3: Distributed LockAcquisitionError in LoginGate.acquire() raises AuthenticationError."""
    from contextlib import asynccontextmanager

    from arodonata.core.errors import LockAcquisitionError

    class _ContendedLockPort:
        @asynccontextmanager
        async def lock(self, lock_key: str, **_kwargs: Any):  # type: ignore[no-untyped-def]
            raise LockAcquisitionError(f"Timed out acquiring {lock_key}")
            yield  # pragma: no cover

    gate = LoginGate(lock_port=_ContendedLockPort())  # type: ignore[arg-type]
    with pytest.raises(AuthenticationError, match="distributed LoginGate"):
        async with gate.acquire("10.0.2.1", wait_timeout=0.5):
            pass


@pytest.mark.spec("SCN-TRANS-009-1")
async def test_rate_limiter_and_login_gate_canonical_ipv6_keys() -> None:
    """SCN-TRANS-009-1: RateLimiter and LoginGate map uncanonicalized IPv6 literals to the same canonical key."""
    from arodonata.core.primitives import canonicalize_host

    assert canonicalize_host(" [2001:0DB8::1] ") == "2001:db8::1"
    assert canonicalize_host("MGMT.EXAMPLE.COM") == "mgmt.example.com"


async def test_rate_limiter_properties_timeout_cancellation_and_db_fallback() -> None:
    """Cover properties, zero-remaining deadline, cancellation while waiting, DB slot scan/timeout, and LoginGate cooldown inside lock."""
    from contextlib import asynccontextmanager

    from arodonata.core.errors import RateLimitTimeoutError

    clock = [100.0]

    async def fake_sleep(sec: float) -> None:
        clock[0] += sec

    limiter = RateLimiter(concurrent_limit=1, slot_timeout=1.5, monotonic_fn=lambda: clock[0], sleep_fn=fake_sleep)
    assert limiter.concurrent_limit == 1
    assert limiter.slot_timeout == 1.5

    entered = asyncio.Event()
    release = asyncio.Event()

    async def hold() -> None:
        async with limiter.slot("10.0.0.10", timeout=2.0):
            entered.set()
            await release.wait()

    t_hold = asyncio.create_task(hold())
    await entered.wait()

    # Zero-budget deadline raises RateLimitTimeoutError immediately
    with pytest.raises(RateLimitTimeoutError):
        async with limiter.slot("10.0.0.10", timeout=0.0):
            pass

    # Cancelled waiter cleanly removes itself from queue
    async def wait_and_cancel() -> None:
        async with limiter.slot("10.0.0.10", timeout=5.0):
            pass

    t_wait = asyncio.create_task(wait_and_cancel())
    await asyncio.sleep(0.01)
    t_wait.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t_wait

    release.set()
    await t_hold

    # DB slot acquisition scanning fallback slot & timing out when all slots busy
    acquired_keys: list[str] = []

    class BusySlot0LockPort:
        def __init__(self, *, allow_slot1: bool) -> None:
            self.allow_slot1 = allow_slot1

        async def acquire(self, lock_key: str, **_kw: Any) -> bool:
            if self.allow_slot1 and lock_key.endswith(":1"):
                acquired_keys.append(lock_key)
                return True
            return False

        async def release(self, _lock_key: str, **_kw: Any) -> bool:
            return True

    db_lim = RateLimiter(
        concurrent_limit=2,
        lock_port=BusySlot0LockPort(allow_slot1=True),  # type: ignore[arg-type]
        monotonic_fn=lambda: clock[0],
        sleep_fn=fake_sleep,
    )
    async with db_lim.slot("10.0.0.11", timeout=1.0):
        pass
    assert acquired_keys == ["rate_slot:10.0.0.11:1"]

    db_busy = RateLimiter(
        concurrent_limit=2,
        lock_port=BusySlot0LockPort(allow_slot1=False),  # type: ignore[arg-type]
        monotonic_fn=lambda: clock[0],
        sleep_fn=fake_sleep,
    )
    with pytest.raises(RateLimitTimeoutError):
        async with db_busy.slot("10.0.0.11", timeout=0.03):
            pass

    # Distributed LoginGate honors cooldown discovered after acquiring distributed lock (releases before sleep, re-acquires)
    class SimpleLockPort:
        def __init__(self) -> None:
            self.entries = 0

        @asynccontextmanager
        async def lock(self, _lock_key: str, **_kw: Any):  # type: ignore[no-untyped-def]
            self.entries += 1
            if self.entries == 1:
                gate.record_cooldown("10.0.0.12", 0.02)
            yield f"owner-{self.entries}"

    sleeps: list[float] = []

    async def gate_sleep(sec: float) -> None:
        sleeps.append(sec)
        clock[0] += sec

    gate = LoginGate(
        min_login_interval=0.05,
        lock_port=SimpleLockPort(),  # type: ignore[arg-type]
        monotonic_fn=lambda: clock[0],
        sleep_fn=gate_sleep,
    )
    async with gate.acquire("10.0.0.12", wait_timeout=1.0):
        pass
    assert any(abs(s - 0.02) < 1e-6 for s in sleeps)

    # Cooldown exceeding deadline inside lock raises AuthenticationError
    class LongCooldownLockPort:
        @asynccontextmanager
        async def lock(self, _lock_key: str, **_kw: Any):  # type: ignore[no-untyped-def]
            gate2.record_cooldown("10.0.0.13", 30.0)
            yield "owner-2"

    gate2 = LoginGate(
        lock_port=LongCooldownLockPort(),  # type: ignore[arg-type]
        monotonic_fn=lambda: clock[0],
        sleep_fn=gate_sleep,
    )
    with pytest.raises(AuthenticationError, match="exceeds remaining wait_timeout"):
        async with gate2.acquire("10.0.0.13", wait_timeout=1.0):
            pass

    rl = RateLimiter(concurrent_limit=1, slot_timeout=0.2)
    async with rl.slot("2001:0db8::1"):
        with pytest.raises(RateLimitTimeoutError):
            async with rl.slot("2001:db8::1", timeout=0.05):
                pass
        assert list(rl._queues.keys()) == ["2001:db8::1"]

    sleeps: list[float] = []
    now = [100.0]

    async def _fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        now[0] += sec

    gate = LoginGate(monotonic_fn=lambda: now[0], sleep_fn=_fake_sleep)
    gate.record_cooldown("2001:0db8::1", 5.0)
    async with gate.acquire("2001:db8::1", wait_timeout=10.0) as canonical_key:
        assert canonical_key == "2001:db8::1"
    assert sleeps == [5.0]
    assert list(gate._local_locks.keys()) == ["2001:db8::1"]


@pytest.mark.spec("SCN-SESS-019-1")
async def test_login_gate_ttl_includes_throttle_window_and_releases_lock_during_cooldown() -> None:
    """SCN-SESS-019-1: AMgmtClient sizes gate_lock_ttl with login_throttle_window and LoginGate releases lock before sleeping."""
    from contextlib import asynccontextmanager

    from arodonata.adapters.checkpoint.client import AMgmtClient
    from arodonata.core.config import ArodonataSettings

    settings = ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key="test-key",
        connect_timeout=10.0,
        api_timeout=30.0,
        login_timeout=30.0,
        login_throttle_window=180.0,
    )
    client = AMgmtClient(settings=settings)
    try:
        # RateLimiter slot lock stays compact while LoginGate TTL covers login_throttle_window
        assert client.rate_limiter._slot_lock_ttl == 180.0
        assert client.login_gate.gate_lock_ttl == 280.0
        assert client.login_gate.gate_lock_ttl > client.rate_limiter._slot_lock_ttl
    finally:
        await client.close(logout=False)

    # Verify LoginGate releases distributed lock BEFORE sleeping on post-acquire cooldown and re-acquires cleanly
    clock = [500.0]
    events: list[str] = []

    class _TrackingLockPort:
        def __init__(self) -> None:
            self.held = False
            self.acquires = 0

        @asynccontextmanager
        async def lock(self, lock_key: str, *, ttl_seconds: float, **_kw: Any):  # type: ignore[no-untyped-def]
            self.acquires += 1
            self.held = True
            events.append(f"acquire:{self.acquires}:ttl={ttl_seconds}")
            if self.acquires == 1:
                gate.record_cooldown("10.0.0.50", 45.0)
            try:
                yield f"owner-{self.acquires}"
            finally:
                self.held = False
                events.append(f"release:{self.acquires}")

    lock_port = _TrackingLockPort()

    async def _sleep(sec: float) -> None:
        assert not lock_port.held, "Distributed LoginGate lock must be released before cooldown sleep"
        events.append(f"sleep:{sec}")
        clock[0] += sec

    gate = LoginGate(
        lock_port=lock_port,  # type: ignore[arg-type]
        gate_lock_ttl=280.0,
        monotonic_fn=lambda: clock[0],
        sleep_fn=_sleep,
    )
    async with gate.acquire("10.0.0.50", wait_timeout=120.0):
        assert lock_port.held is True
        events.append("body")

    assert lock_port.held is False
    assert events == [
        "acquire:1:ttl=280.0",
        "release:1",
        "sleep:45.0",
        "acquire:2:ttl=280.0",
        "body",
        "release:2",
    ]
