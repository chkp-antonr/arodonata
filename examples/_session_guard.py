"""Crash-safe session baseline guard for Arodonata v2 examples.

Snapshots the target domain(s)' last-published session before running example code and reverts
back to it afterward so examples leave the lab exactly as they found it. The baseline is
persisted to ``examples/_tmp/session_guard_state.json`` so that if a run crashes before its own
revert, the *next* run recovers by restoring that same recorded baseline first rather than
snapshotting an already-drifted state.

Baseline capture and restore fail closed (REQ-ITEST-025 / SCN-ITEST-025-3): an unsuccessful
``show-last-published-session``, a non-object payload, or a missing/empty ``uid`` aborts before
any state is persisted or example code runs, and recovery state is never unlinked without a
valid baseline. A deterministically refused legacy baseline (empty ``uid`` entry) is quarantined
by renaming it aside – never deleted – so the next run captures a fresh baseline instead of
deadlocking on the corrupt record.

Library usage (scripted, e.g. ``08_cpcrud_operations.py``):
    from _session_guard import guarded_session

    async with guarded_session(client, mgmt_name, domains=["Domain4"]):
        ...  # apply templates, publish, etc.

Manual CLI usage (ad-hoc live testing):
    uv run examples/_session_guard.py [mgmt_ip] [domain ...]   # 1st call: saves baseline
    ... do manual testing ...
    uv run examples/_session_guard.py [mgmt_ip] [domain ...]   # 2nd call: reverts to baseline
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import secrets
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from arodonata import ArodonataClient, ArodonataSettings, ServerIdentityError

log = logging.getLogger(__name__)

STATE_FILE = Path(__file__).parent / "_tmp" / "session_guard_state.json"
STATE_VERSION = 1


class BaselineRestoreRefused(RuntimeError):
    """Raised when a baseline entry is deterministically unusable (e.g. empty ``uid``).

    Recovery call sites quarantine the state file aside on this refusal instead of unlinking it,
    so a corrupt legacy baseline cannot wedge every future guarded run.
    """


def _ensure_state_dir(state_file: Path) -> Path:
    """Create and tighten `state_file.parent` (`0700`) while refusing symlinks."""
    state_dir = state_file.parent
    if state_dir.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard directory: {state_dir}")
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    if state_file.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard state file: {state_file}")
    return state_dir


@contextmanager
def _acquire_guard_lock(state_file: Path) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock alongside `state_file`."""
    state_dir = _ensure_state_dir(state_file)
    lock_path = state_dir / f"{state_file.stem}.lock"
    if lock_path.is_symlink():
        raise RuntimeError(f"Refusing to use symlinked session guard lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    os.chmod(lock_path, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.lseek(fd, 0, os.SEEK_SET)
            holder = os.read(fd, 64).decode("utf-8", errors="replace").strip() or "unknown"
            raise RuntimeError(
                f"Another session guard run is already active on {state_file} (holder_pid={holder})."
            ) from exc
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        os.fsync(fd)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _write_state_file(
    mgmt_name: str,
    domains: list[str],
    baseline: dict[str, dict[str, Any]],
) -> None:
    """Persist scope-tagged baseline state atomically (`0600` temp file + `os.replace`) for crash recovery."""
    payload = {
        "version": STATE_VERSION,
        "mgmt_name": mgmt_name,
        "domains": sorted(domains),
        "pid": os.getpid(),
        "baseline": baseline,
    }
    state_dir = _ensure_state_dir(STATE_FILE)
    encoded = json.dumps(payload, indent=2).encode("utf-8")
    tmp_path = state_dir / f".{STATE_FILE.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        try:
            view = memoryview(encoded)
            written = 0
            while written < len(encoded):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, STATE_FILE)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _load_and_validate_state(
    mgmt_name: str,
    domains: list[str],
) -> dict[str, dict[str, Any]]:
    """Read and validate the persisted recovery scope before restoring, failing closed on corruption."""
    if STATE_FILE.is_symlink():
        raise RuntimeError(f"Refusing to read symlinked session guard state file: {STATE_FILE}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(STATE_FILE, flags)
    try:
        chunks: list[bytes] = []
        while chunk := os.read(fd, 65536):
            chunks.append(chunk)
        raw_text = b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)

    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Corrupt session guard state file {STATE_FILE}: {exc}. "
            "Inspect or remove the file manually before continuing."
        ) from exc
    if (
        not isinstance(raw, dict)
        or raw.get("version") != STATE_VERSION
        or not isinstance(raw.get("mgmt_name"), str)
        or not isinstance(raw.get("domains"), list)
        or not isinstance(raw.get("baseline"), dict)
    ):
        raise RuntimeError(
            f"Refusing to restore untagged or legacy session guard state file {STATE_FILE}: "
            "missing required scope metadata ('version', 'mgmt_name', 'domains', 'baseline'). "
            "Inspect or remove the file manually before continuing."
        )

    recorded_mgmt = raw["mgmt_name"]
    recorded_domains = sorted(str(d) for d in raw["domains"])
    requested_domains = sorted(domains)
    if recorded_mgmt != mgmt_name or recorded_domains != requested_domains:
        raise RuntimeError(
            f"Refusing to restore session guard state file {STATE_FILE}: "
            f"recorded scope (mgmt_name={recorded_mgmt!r}, domains={recorded_domains}) "
            f"does not match requested scope (mgmt_name={mgmt_name!r}, domains={requested_domains})."
        )
    return raw["baseline"]


def _quarantine_state_file(reason: str) -> Path:
    """Rename ``STATE_FILE`` aside (never unlink) so a refused legacy baseline cannot wedge recovery.

    The quarantined file preserves forensic content for manual inspection; the next run starts
    from a fresh fail-closed baseline capture (REQ-ITEST-025 / SCN-ITEST-025-3).
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    quarantined = STATE_FILE.with_name(f"{STATE_FILE.stem}.failed-{stamp}-{os.getpid()}{STATE_FILE.suffix}")
    STATE_FILE.replace(quarantined)
    log.error("Quarantined unusable session guard state file to %s (%s)", quarantined, reason)
    return quarantined


async def _last_published_session(client: ArodonataClient, mgmt_name: str, domain: str) -> dict[str, Any]:
    """Query ``show-last-published-session`` for ``(mgmt_name, domain)``, failing closed on unusable results.

    Raises ``RuntimeError`` when the call is unsuccessful, the payload is not a JSON object, or the
    ``uid`` is missing/empty, so guarded work never starts without a valid baseline
    (REQ-ITEST-025 / SCN-ITEST-025-3).
    """
    result = await client.api_call(mgmt_name, "show-last-published-session", {}, domain=domain)
    if not result.success:
        raise RuntimeError(
            f"show-last-published-session failed for domain {domain!r} on {mgmt_name!r}: "
            f"{result.error_message} (code={result.error_code}); "
            "refusing to run guarded work without a valid baseline."
        )
    if not isinstance(result.data, dict):
        raise RuntimeError(
            f"show-last-published-session returned a non-object payload for domain {domain!r} on "
            f"{mgmt_name!r} ({type(result.data).__name__}); refusing to run guarded work without a valid baseline."
        )
    uid = str(result.data.get("uid") or "")
    if not uid:
        raise RuntimeError(
            f"show-last-published-session for domain {domain!r} on {mgmt_name!r} lacks a non-empty uid; "
            "refusing to run guarded work without a valid baseline."
        )
    return {
        "uid": uid,
        "name": str(result.data.get("name") or ""),
        "publish_time": result.data.get("publish-time") or "",
    }


async def _discard_open_sessions(client: ArodonataClient, mgmt_name: str, domain: str) -> None:
    """Discard unpublished sessions holding changes or locks that would block ``revert-to-revision``."""
    result = await client.api_call(
        mgmt_name,
        "show-sessions",
        {"details-level": "full", "limit": 200},
        domain=domain,
    )
    if not result.success or not isinstance(result.data, dict):
        return
    objs = result.data.get("objects")
    if not isinstance(objs, list):
        return
    dirty_uids: list[str] = []
    for sess in objs:
        if not isinstance(sess, dict) or sess.get("state") == "published":
            continue
        uid = str(sess.get("uid") or "")
        changes = int(sess.get("changes") or 0)
        locks = int(sess.get("locks") or 0)
        if not uid or (changes == 0 and locks == 0):
            continue
        dirty_uids.append(uid)

    if not dirty_uids:
        return

    sid, server_ip = await client.create_dedicated_session(
        mgmt_name,
        domain,
        session_name="cp-guard-discard",
    )
    # Resolve the guard's own session uid so the sweep never discards its own session: a listed
    # `uid` can never equal the raw SID (different identifier spaces), so the former
    # `uid == sid` comparison was dead code (REQ-ITEST-027 / SCN-ITEST-027-1).
    own_uid = ""
    # The uid lookup lives inside the logout-protected try below: a cancellation (or any
    # interrupt) during `show-session` must still reach `finally: logout_sid()` so the guard
    # session never leaks open on the lab server (REQ-ITEST-027 / SCN-ITEST-027-1).
    try:
        try:
            own = await client.api_call(mgmt_name, "show-session", {}, domain=domain, sid=sid, server_ip=server_ip)
            if own.success and isinstance(own.data, dict):
                own_uid = str(own.data.get("uid") or "")
        except ServerIdentityError:
            raise
        except Exception:
            own_uid = ""
        if not own_uid:
            # Fail-safe: without a resolvable uid we rely on the zero-changes/zero-locks filter only.
            log.warning("[%s] guard session uid unresolved; relying on the changes/locks filter only", domain)
        for uid in dirty_uids:
            if own_uid and uid == own_uid:
                continue
            disc = await client.api_call(
                mgmt_name,
                "discard",
                {"uid": uid},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )
            if disc.success:
                log.info("[%s] discarded stale session uid=%.8s", domain, uid)
            else:
                log.warning("[%s] could not discard uid=%.8s: %s", domain, uid, disc.error_message)
    finally:
        await client.logout_sid(mgmt_name, sid, server_ip=server_ip)


async def _restore_to_baseline(
    client: ArodonataClient,
    mgmt_name: str,
    baseline: dict[str, dict[str, Any]],
) -> list[str]:
    """Revert every domain whose last-published revision drifted from ``baseline``.

    Raises ``BaselineRestoreRefused`` on a baseline entry without a usable ``uid`` instead of
    silently skipping it, so callers can quarantine the unusable record (REQ-ITEST-025 /
    SCN-ITEST-025-3). Transient ``_last_published_session`` capture failures propagate as plain
    ``RuntimeError`` without quarantine: recovery state is preserved and the next run retries.
    """
    reverted: list[str] = []
    for domain, rev in baseline.items():
        target_uid = str(rev.get("uid") or "")
        if not target_uid:
            raise BaselineRestoreRefused(
                f"Baseline entry for domain {domain!r} lacks a non-empty uid; "
                "refusing to restore without a valid baseline."
            )
        await _discard_open_sessions(client, mgmt_name, domain)
        current = await _last_published_session(client, mgmt_name, domain)
        if current["uid"] == target_uid:
            continue

        sid, server_ip = await client.create_dedicated_session(
            mgmt_name,
            domain,
            session_name="cp-guard-revert",
        )
        try:
            result = await client.api_call(
                mgmt_name,
                "revert-to-revision",
                {"to-session": target_uid},
                domain=domain,
                sid=sid,
                server_ip=server_ip,
                wait_for_task=True,
            )
        finally:
            await client.logout_sid(mgmt_name, sid, server_ip=server_ip)
        if not result.success:
            err_msg = (result.error_message or "").lower()
            if result.error_code == "err_validation_failed" and "current revision" in err_msg:
                continue
            raise RuntimeError(
                f"revert-to-revision failed for domain {domain!r}: {result.error_message} (code={result.error_code})"
            )
        client.invalidate_domain(mgmt_name, domain)
        log.warning("[%s] reverted to baseline %r (uid=%.8s)", domain, rev.get("name"), target_uid)
        reverted.append(domain)
    return reverted


@asynccontextmanager
async def guarded_session(
    client: ArodonataClient,
    mgmt_name: str,
    domains: list[str],
) -> AsyncIterator[dict[str, dict[str, Any]]]:
    """Snapshot ``domains`` before running work and revert back to baseline on exit."""
    with _acquire_guard_lock(STATE_FILE):
        if STATE_FILE.exists() or STATE_FILE.is_symlink():
            recovered_baseline = _load_and_validate_state(mgmt_name, domains)
            log.warning(
                "Recovered baseline from previous unclean run (%s) -- restoring before continuing.",
                STATE_FILE,
            )
            try:
                await _restore_to_baseline(client, mgmt_name, recovered_baseline)
            except BaselineRestoreRefused as exc:
                quarantined = _quarantine_state_file(str(exc))
                raise BaselineRestoreRefused(
                    f"{exc} Quarantined unusable recovery state to {quarantined}; "
                    "the next run will capture a fresh fail-closed baseline."
                ) from exc
            baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
            _write_state_file(mgmt_name, domains, baseline)
        else:
            baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
            _write_state_file(mgmt_name, domains, baseline)

        try:
            yield baseline
        finally:
            reverted = await _restore_to_baseline(client, mgmt_name, baseline)
            log.warning("Reverted domains to baseline: %s", reverted or "none (no drift)")
            STATE_FILE.unlink(missing_ok=True)


async def _main() -> None:
    from dotenv import load_dotenv

    load_dotenv(".env.test", override=True)
    load_dotenv(".env.lib", override=True)
    load_dotenv(".env.secrets", override=True)
    if os.environ.get("ARODONATA_LAB"):
        load_dotenv(f".env.lab.{os.environ['ARODONATA_LAB']}", override=True)
    logging.basicConfig(level=logging.WARNING)

    settings = ArodonataSettings()
    mgmt_name = sys.argv[1] if len(sys.argv) > 1 else settings.mgmt_names[0]
    domains = sys.argv[2:] or [os.environ.get("EXAMPLE_DOMAIN") or os.environ.get("TEST_DOMAIN_A", "Domain4")]

    with _acquire_guard_lock(STATE_FILE):
        async with ArodonataClient(settings=settings) as client:
            if STATE_FILE.exists() or STATE_FILE.is_symlink():
                baseline = _load_and_validate_state(mgmt_name, domains)
                print(f"Found saved baseline in {STATE_FILE} -- reverting {list(baseline)} to it now.")
                try:
                    reverted = await _restore_to_baseline(client, mgmt_name, baseline)
                except BaselineRestoreRefused as exc:
                    quarantined = _quarantine_state_file(str(exc))
                    raise BaselineRestoreRefused(
                        f"{exc} Quarantined unusable recovery state to {quarantined}; "
                        "the next run will capture a fresh fail-closed baseline."
                    ) from exc
                print(f"Reverted domains: {reverted or 'none (no drift)'}")
                STATE_FILE.unlink(missing_ok=True)
                print("Baseline file removed. Guard cycle complete.")
            else:
                baseline = {domain: await _last_published_session(client, mgmt_name, domain) for domain in domains}
                _write_state_file(mgmt_name, domains, baseline)
                print(f"Saved baseline for {list(baseline)} to {STATE_FILE}.")
                print("Do your manual work now, then re-run this script (same args) to revert.")


if __name__ == "__main__":
    asyncio.run(_main())
