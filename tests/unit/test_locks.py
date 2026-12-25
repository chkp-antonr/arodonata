"""Adversarial unit tests for SqlLockAdapter (`W13`, `W16`, `I6`)."""

from __future__ import annotations

from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from arodonata.adapters.storage import DatabaseLockManager, DatabaseManager, DistributedLockRecord


@pytest.mark.spec("SCN-CACHE-003-1")
async def test_lock_expiration_uses_database_utc_clock_not_skewed_host_clock() -> None:
    """Verify `SqlLockAdapter` evaluates `expires_at` using DB UTC clock rather than skewed local host clock (`W16`)."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        simulated_db_clock = datetime(2026, 10, 25, 12, 0, 0)

        async def _fake_db_now(_session: AsyncSession) -> datetime:
            return simulated_db_clock

        lock_a = DatabaseLockManager(db, default_owner_id="worker-a", db_now_fn=_fake_db_now)
        lock_b = DatabaseLockManager(db, default_owner_id="worker-b", db_now_fn=_fake_db_now)

        # Acquire lock with worker-a for 60s according to DB clock (expires at 12:01:00)
        assert await lock_a.acquire("sync:mds1:CMA1:objects", ttl_seconds=60.0) is True

        # Even if host utc_now() is skewed +2 hours into the future, worker-b must NOT steal the lock
        # because DB clock is still 12:00:00 (< 12:01:00).
        with patch(
            "arodonata.adapters.storage.lock_adapter.utc_now",
            return_value=simulated_db_clock + timedelta(hours=2),
        ):
            assert await lock_b.acquire("sync:mds1:CMA1:objects", ttl_seconds=60.0) is False

        # Advance DB clock past 12:01:00 -> now worker-b can reclaim the expired lock
        simulated_db_clock = datetime(2026, 10, 25, 12, 1, 5)
        assert await lock_b.acquire("sync:mds1:CMA1:objects", ttl_seconds=60.0) is True
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-003-1")
async def test_lock_renew_and_owner_verified_release() -> None:
    """Verify `renew()` extends active locks only for the matching owner, and `release()` refuses wrong owners (`W13`, `I6`)."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        simulated_db_clock = datetime(2026, 10, 25, 12, 0, 0)

        async def _fake_db_now(_session: AsyncSession) -> datetime:
            return simulated_db_clock

        lock_mgr = DatabaseLockManager(db, default_owner_id="worker-a", db_now_fn=_fake_db_now)

        assert await lock_mgr.acquire("lock:key1", ttl_seconds=30.0, owner_id="worker-a") is True

        # Re-acquiring while active must return False (renewal must use renew())
        assert await lock_mgr.acquire("lock:key1", ttl_seconds=30.0, owner_id="worker-a") is False

        # Wrong owner cannot renew or release
        assert await lock_mgr.renew("lock:key1", ttl_seconds=120.0, owner_id="worker-imposter") is False
        assert await lock_mgr.release("lock:key1", owner_id="worker-imposter") is False
        assert await lock_mgr.release("lock:key1", owner_id="") is False

        # Active owner can renew
        simulated_db_clock = datetime(2026, 10, 25, 12, 0, 20)
        assert await lock_mgr.renew("lock:key1", ttl_seconds=120.0, owner_id="worker-a") is True

        async with db.session() as session:
            rec = await session.get(DistributedLockRecord, "lock:key1")
            assert rec is not None
            assert rec.expires_at == simulated_db_clock + timedelta(seconds=120.0)

        # Once expired, renew() returns False
        simulated_db_clock = datetime(2026, 10, 25, 12, 5, 0)
        assert await lock_mgr.renew("lock:key1", ttl_seconds=60.0, owner_id="worker-a") is False

        # Matching owner can release
        assert await lock_mgr.release("lock:key1", owner_id="worker-a") is True
    finally:
        await db.close()


async def test_lock_adapter_retries_transient_operational_error() -> None:
    """Verify `SqlLockAdapter` retries transient `database is locked` / deadlock errors (`I6`)."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        calls = 0

        async def _flaky_db_now(_session: AsyncSession) -> datetime:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OperationalError("SELECT", {}, Exception("database is locked"))
            return datetime(2026, 10, 25, 12, 0, 0)

        lock_mgr = DatabaseLockManager(db, default_owner_id="worker-a", db_now_fn=_flaky_db_now)
        assert await lock_mgr.acquire("lock:transient", ttl_seconds=30.0, owner_id="worker-a") is True
        assert calls == 2
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-023-1")
async def test_lock_adapter_reraises_non_transient_errors_and_preserves_body_exception() -> None:
    """SCN-CACHE-023-1: SqlLockAdapter re-raises non-transient DB errors and never masks body exceptions."""
    db = DatabaseManager(engine=None)
    await db.initialize()
    try:

        async def _fatal_db_now(_session: AsyncSession) -> datetime:
            raise OperationalError("SELECT", {}, Exception("no such table: arodonata_distributed_locks"))

        lock_mgr = DatabaseLockManager(db, default_owner_id="worker-a", db_now_fn=_fatal_db_now)
        with pytest.raises(OperationalError, match="no such table"):
            await lock_mgr.acquire("lock:fatal", ttl_seconds=30.0, owner_id="worker-a")
        with pytest.raises(OperationalError, match="no such table"):
            await lock_mgr.renew("lock:fatal", ttl_seconds=30.0, owner_id="worker-a")
        with patch.object(
            AsyncSession,
            "execute",
            side_effect=OperationalError("DELETE", {}, Exception("no such table: arodonata_distributed_locks")),
        ):
            with pytest.raises(OperationalError, match="no such table"):
                await lock_mgr.release("lock:fatal", owner_id="worker-a")

        # Body exception in `async with lock_mgr.lock(...)` must not be masked by release() failure
        ok_mgr = DatabaseLockManager(
            db,
            default_owner_id="worker-a",
            db_now_fn=lambda _s: _const_now(),
        )

        async def _const_now() -> datetime:
            return datetime(2026, 10, 25, 12, 0, 0)

        async def _boom_release(*_args: object, **_kwargs: object) -> bool:
            raise OperationalError("DELETE", {}, Exception("fatal release error"))

        with (
            patch.object(ok_mgr, "release", side_effect=_boom_release),
            pytest.raises(ValueError, match="body boom"),
        ):
            async with ok_mgr.lock("lock:body-exc", ttl_seconds=30.0):
                raise ValueError("body boom")
    finally:
        await db.close()


async def test_lock_adapter_properties_dialect_retries_and_wait_timeout() -> None:
    """Cover `default_owner_id`, `_is_transient_db_error`, dialect UTC clock, transient retry exhaustion, and `wait_timeout` contention."""
    from unittest.mock import AsyncMock, MagicMock

    from sqlalchemy.exc import IntegrityError

    from arodonata.adapters.storage.lock_adapter import _is_transient_db_error
    from arodonata.core.errors import LockAcquisitionError

    assert _is_transient_db_error(IntegrityError("INS", {}, Exception("unique"))) is False
    assert _is_transient_db_error(RuntimeError("not dbapi")) is False

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        mgr = DatabaseLockManager(db, default_owner_id="w-prop")
        assert mgr.default_owner_id == "w-prop"

        # wait_timeout contention raises LockAcquisitionError when lock stays held
        assert await mgr.acquire("lock:contend", ttl_seconds=60.0, owner_id="w1") is True
        with pytest.raises(LockAcquisitionError, match="Could not acquire"):
            async with mgr.lock("lock:contend", ttl_seconds=60.0, owner_id="w2", wait_timeout=0.03, poll_interval=0.01):
                pass
        assert await mgr.release("lock:contend", owner_id="w1") is True

        # Transient error exhaustion in acquire / renew / release returns False
        with patch.object(
            AsyncSession,
            "execute",
            side_effect=OperationalError("SQL", {}, Exception("database is locked")),
        ):
            assert await mgr.acquire("lock:exhaust", ttl_seconds=5.0, owner_id="w1") is False
            assert await mgr.renew("lock:exhaust", ttl_seconds=5.0, owner_id="w1") is False
            assert await mgr.release("lock:exhaust", owner_id="w1") is False

        # _get_db_utc_now postgresql dialect and unknown dialect fallback
        fake_session = MagicMock(spec=AsyncSession)
        fake_res = MagicMock()
        pg_dt = datetime(2026, 10, 25, 12, 30, 0)
        fake_res.scalar_one.return_value = pg_dt
        fake_session.execute = AsyncMock(return_value=fake_res)

        with patch.object(db.engine.dialect, "name", "postgresql"):
            assert await mgr._get_db_utc_now(fake_session) == pg_dt
            fake_res.scalar_one.return_value = None
            assert isinstance(await mgr._get_db_utc_now(fake_session), datetime)

        with patch.object(db.engine.dialect, "name", "mysql"):
            assert isinstance(await mgr._get_db_utc_now(fake_session), datetime)
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-025-1")
async def test_lock_acquisition_error_reports_actual_holder_and_expires_at() -> None:
    """SCN-CACHE-025-1: LockAcquisitionError reports actual holder owner_id & expires_at alongside requester."""
    from sqlalchemy.exc import IntegrityError

    from arodonata.core.errors import LockAcquisitionError

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        fixed_now = datetime(2026, 12, 1, 12, 0, 0)

        async def _fake_db_now(_session: AsyncSession) -> datetime:
            return fixed_now

        holder_mgr = DatabaseLockManager(db, default_owner_id="worker-holder-A", db_now_fn=_fake_db_now)
        req_mgr = DatabaseLockManager(db, default_owner_id="worker-requester-B", db_now_fn=_fake_db_now)

        key = "sync:mds1:AMER-04:objects"
        assert await holder_mgr.acquire(key, ttl_seconds=120.0, owner_id="worker-holder-A") is True
        expected_exp = fixed_now + timedelta(seconds=120.0)

        # 1. Active-row contention path
        with pytest.raises(LockAcquisitionError) as exc_info:
            async with req_mgr.lock(key, ttl_seconds=60.0, owner_id="worker-requester-B"):
                pass
        err = exc_info.value
        assert err.lock_key == key
        assert err.holder_owner_id == "worker-holder-A"
        assert err.holder_expires_at == expected_exp
        assert err.requester_owner_id == "worker-requester-B"
        assert "held by owner='worker-holder-A'" in str(err)
        assert "expires_at=2026-12-01T12:02:00Z" in str(err)
        assert "requester='worker-requester-B'" in str(err)

        # 2. IntegrityError insert-race path still resolves winning holder from DB
        orig_commit = AsyncSession.commit

        async def _raise_integrity(self_sess: AsyncSession) -> None:
            raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))

        with patch.object(AsyncSession, "commit", _raise_integrity):
            # Force path past existing-row check by testing IntegrityError directly on a fresh lock row inserted by holder
            # Simulate select returning None once before commit raises IntegrityError
            orig_exec = AsyncSession.execute
            calls = 0

            async def _race_exec(self_sess: AsyncSession, stmt: object, *args: object, **kwargs: object) -> object:
                nonlocal calls
                calls += 1
                res = await orig_exec(self_sess, stmt, *args, **kwargs)  # type: ignore[arg-type]
                if calls == 2:

                    class _Empty:
                        def scalar_one_or_none(self) -> None:
                            return None

                    return _Empty()
                return res

            with patch.object(AsyncSession, "execute", _race_exec):
                acquired, h_owner, h_exp = await req_mgr._try_acquire_once_detailed(
                    key, ttl_seconds=60.0, owner_id="worker-race-C"
                )
            assert acquired is False
            assert h_owner == "worker-holder-A"
            assert h_exp == expected_exp
        assert orig_commit is not None

        # 3. Monkeypatched acquire() falls back to _inspect_lock_holder()
        async def _patched_acquire(*_args: object, **_kwargs: object) -> bool:
            return False

        req_mgr.acquire = _patched_acquire  # type: ignore[method-assign]
        with pytest.raises(LockAcquisitionError) as patched_exc:
            async with req_mgr.lock(key, ttl_seconds=60.0, owner_id="worker-patched-D"):
                pass
        assert patched_exc.value.holder_owner_id == "worker-holder-A"
        assert patched_exc.value.requester_owner_id == "worker-patched-D"

        assert await holder_mgr.release(key, owner_id="worker-holder-A") is True
    finally:
        await db.close()


@pytest.mark.spec("SCN-CACHE-023-4")
async def test_sql_lock_adapter_cancel_resilient_release_completes_without_detaching() -> None:
    """SCN-CACHE-023-4 (DA-021): Cancellation during SqlLockAdapter.lock() release awaits DB delete and propagates cancel."""
    import asyncio

    db = DatabaseManager(engine=None)
    await db.initialize()
    try:
        mgr = DatabaseLockManager(db, default_owner_id="worker-cancel")
        orig_release = mgr.release
        release_started = asyncio.Event()
        release_unblock = asyncio.Event()
        release_finished = False

        async def _slow_release(lock_key: str, *, owner_id: str | None = None) -> bool:
            nonlocal release_finished
            release_started.set()
            await release_unblock.wait()
            res = await orig_release(lock_key, owner_id=owner_id)
            release_finished = True
            return res

        mgr.release = _slow_release  # type: ignore[method-assign]

        # 1. Cancel arriving during normal-exit release finishes DB delete before unwinding and propagates CancelledError
        async def _hold_and_exit() -> None:
            async with mgr.lock("cancel-key-1", ttl_seconds=60.0):
                pass

        task1 = asyncio.create_task(_hold_and_exit())
        await release_started.wait()
        task1.cancel()
        await asyncio.sleep(0.02)
        assert not task1.done()
        assert release_finished is False

        release_unblock.set()
        with pytest.raises(asyncio.CancelledError):
            await task1
        assert release_finished is True
        # Lock row is actually deleted (re-acquirable immediately by another owner)
        assert await mgr.acquire("cancel-key-1", ttl_seconds=60.0, owner_id="other-owner") is True
        assert await orig_release("cancel-key-1", owner_id="other-owner") is True

        # 2. Cancel arriving during release after non-cancel body error does not detach release or swallow CancelledError
        release_started.clear()
        release_unblock.clear()
        release_finished = False

        async def _hold_and_raise() -> None:
            async with mgr.lock("cancel-key-2", ttl_seconds=60.0):
                raise ValueError("body boom")

        task2 = asyncio.create_task(_hold_and_raise())
        await release_started.wait()
        task2.cancel()
        await asyncio.sleep(0.02)
        assert not task2.done()
        release_unblock.set()
        with pytest.raises(asyncio.CancelledError):
            await task2
        assert release_finished is True
        assert await mgr.acquire("cancel-key-2", ttl_seconds=60.0, owner_id="other-owner") is True
        assert await orig_release("cancel-key-2", owner_id="other-owner") is True
    finally:
        await db.close()
