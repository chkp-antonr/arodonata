"""Unit tests for `arodonata.core.domain_target` and Task 1.2 baseline cache/lock key parity."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from arodonata import ArodonataSettings
from arodonata.adapters.checkpoint import AMgmtClient, TaskWaiter
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.adapters.checkpoint.transport import (
    ApiTransport,
    PooledSocketEntry,
    RawHttpResponse,
    VerifiedConnectionPool,
)
from arodonata.core.context import SMC_USER_DOMAIN, SYSTEM_DOMAIN_KEY, normalize_domain_key
from arodonata.core.domain_target import (
    Cma,
    GlobalDomain,
    ServerKind,
    SmsLocal,
    SystemData,
    classify_domain_info,
    classify_domain_key,
    server_kind,
)
from arodonata.core.models.common import utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState
from arodonata.testing import FileReplayApiMock


def _make_row(
    name: str,
    *,
    uid: str,
    domain_type: str = "domain",
    is_global: bool = False,
) -> DomainInfo:
    return DomainInfo(
        id=f"mds:{name}",
        mgmt_name="mds",
        uid=uid,
        name=name,
        domain_type=domain_type,
        is_global=is_global,
    )


def test_classify_domain_info_covers_all_rules_and_legacy_rows() -> None:
    """`classify_domain_info()` handles system, Global flags/prefixes, legacy `smc:` rows, and CMAs."""
    assert classify_domain_info(_make_row(SYSTEM_DOMAIN_KEY, uid="sys")) == SystemData()
    assert classify_domain_info(_make_row("Global", uid="g-1", is_global=False)) == GlobalDomain()
    assert classify_domain_info(_make_row("CustomGlobalName", uid="g-2", is_global=True)) == GlobalDomain()
    assert classify_domain_info(_make_row("CustomGlobalType", uid="g-3", domain_type="global")) == GlobalDomain()
    assert classify_domain_info(_make_row("SynthesizedGlobal", uid="global:mds")) == GlobalDomain()

    # Current standalone row AND legacy b1e2819 row named after mgmt server both resolve to SmsLocal
    assert classify_domain_info(_make_row(SMC_USER_DOMAIN, uid="smc:sms1")) == SmsLocal()
    assert classify_domain_info(_make_row("sms1", uid="smc:sms1")) == SmsLocal()

    # MDS customer domain named "SMC User" with a server-issued UID is Cma, not SmsLocal
    assert classify_domain_info(_make_row(SMC_USER_DOMAIN, uid="uid-cma-smc")) == Cma(SMC_USER_DOMAIN)
    assert classify_domain_info(_make_row("Corp", uid="uid-cma-corp")) == Cma("Corp")


def test_classify_domain_key_and_server_kind_rules() -> None:
    """`classify_domain_key()` and `server_kind()` distinguish MDS vs SMS vs cold cache."""
    mds_cached = [
        _make_row("Branch", uid="uid-branch"),
        _make_row(SMC_USER_DOMAIN, uid="uid-real-smc-cma"),
        _make_row("Global", uid="global:mds", domain_type="global", is_global=True),
    ]
    sms_cached = [_make_row(SMC_USER_DOMAIN, uid="smc:sms1")]

    assert server_kind([]) is None
    assert server_kind(mds_cached) == ServerKind.MDS
    assert server_kind(sms_cached) == ServerKind.SMS

    # Rule 1: System key -> SystemData regardless of cache
    for cached in (None, [], mds_cached, sms_cached):
        assert classify_domain_key(SYSTEM_DOMAIN_KEY, cached) == SystemData()
        assert classify_domain_key("", cached) == SystemData()

    # Rule 2: Matching cached row determines target kind
    assert classify_domain_key("Branch", mds_cached) == Cma("Branch")
    assert classify_domain_key(SMC_USER_DOMAIN, mds_cached) == Cma(SMC_USER_DOMAIN)
    assert classify_domain_key("Global", mds_cached) == GlobalDomain()
    assert classify_domain_key(SMC_USER_DOMAIN, sms_cached) == SmsLocal()

    # Rule 3: Cold cache (None or []) keeps SmsLocal default for SMC_USER_DOMAIN
    assert classify_domain_key(SMC_USER_DOMAIN, None) == SmsLocal()
    assert classify_domain_key(SMC_USER_DOMAIN, []) == SmsLocal()

    # Cold cache with Global or regular domain
    assert classify_domain_key("Global", None) == GlobalDomain()
    assert classify_domain_key("UnseenCma", mds_cached) == Cma("UnseenCma")


async def test_baseline_cache_lock_and_sync_state_keys_identical_across_all_targets() -> None:
    """Task 1.2 baseline: SID-cache, login-lock, and sync-state keys for all 4 targets equal string keys."""
    mock = FileReplayApiMock()
    dummy_der = b"domain-target-baseline-cert"
    fp = hashlib.sha256(dummy_der).hexdigest()

    async def replay_sender(
        *,
        host: str,
        port: int,
        command: str,
        url: str,
        headers: dict[str, str],
        body: bytes,
        connect_timeout: float,
        read_timeout: float,
        reused_entry: PooledSocketEntry | None,
    ) -> tuple[RawHttpResponse, PooledSocketEntry | None]:
        _ = (url, connect_timeout, read_timeout)
        payload = json.loads(body.decode("utf-8")) if body else {}
        res = await mock.api_call("mds", command, payload, sid=headers.get("X-chkp-sid"), wait_for_task=False)
        wire: dict[str, Any] = (
            dict(res.data)
            if res.success and isinstance(res.data, Mapping)
            else {"code": res.error_code or "err", "message": res.error_message or "err"}
        )
        entry = reused_entry or PooledSocketEntry(
            host=host, port=port, fingerprint=fp, protocol=object(), last_used_at=1.0
        )
        return RawHttpResponse(status=res.status_code, body=json.dumps(wire).encode("utf-8")), entry

    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        sid_cache_encryption_key="baseline-enc-key",
        login_throttle_window=0.01,
    )
    trust_policy = TrustPolicy(mode="lab-memory", lab_env="1")
    transport = ApiTransport(
        settings=settings,
        trust_policy=trust_policy,
        connection_pool=VerifiedConnectionPool(),
        peer_cert_getter=lambda _h, _p: dummy_der,
        request_sender=replay_sender,
    )
    client = AMgmtClient(
        settings=settings,
        transport=transport,
        trust_policy=trust_policy,
        task_waiter=TaskWaiter(task_timeout=5.0, initial_delay=0.001, max_delay=0.01),
    )
    await client.initialize(run_startup_cleanup=False)
    try:
        await client.cache.upsert_domains(
            [
                _make_row("Branch", uid="uid-b"),
                _make_row("Global", uid="global:mds", domain_type="global", is_global=True),
            ]
        )
        for raw_domain in (None, "Global", "Branch", SMC_USER_DOMAIN):
            dom_key = normalize_domain_key(raw_domain)
            identity = (await client.login_coordinator.resolve_credentials("mds", raw_domain)).identity_key_for(
                client._settings.sid_cache_encryption_key
            )
            expected_sid_id = f"mds:{dom_key}:{identity}"
            if raw_domain == SMC_USER_DOMAIN:
                await client.cache.upsert_domains([_make_row(SMC_USER_DOMAIN, uid="smc:mds")])

            sid, _ = await client.login_coordinator.get_readonly_session("mds", raw_domain)
            assert sid
            cached_sid = await client.cache.get_sid("mds", dom_key, auth_identity=identity)
            assert cached_sid is not None
            assert cached_sid.id == expected_sid_id
            assert cached_sid.domain_name == dom_key
            assert expected_sid_id in client.login_coordinator._domain_login_locks

            await client.cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name="mds",
                    domain_name=dom_key,
                    scope="objects",
                    item_type="*",
                    synced_at=utc_now(),
                    status="ok",
                    object_count=1,
                )
            )
            sync_row = await client.cache.get_sync_state("mds", dom_key, "objects", "*")
            assert sync_row is not None
            assert sync_row.domain_name == dom_key
    finally:
        await client.close(logout=False)
