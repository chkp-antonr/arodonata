"""Unit tests for contextvars propagation, SessionOverlay, domain models, and ports."""

from __future__ import annotations

from typing import Any

import pytest

from arodonata.core.context import (
    AuthContext,
    WriteSession,
    auth_context,
    get_auth_context,
    get_user_context,
    get_write_session,
    user_context,
    write_session_context,
)
from arodonata.core.errors import REDACTED_PLACEHOLDER, MissingConfigurationError
from arodonata.core.models import (
    Asset,
    CPObject,
    CPService,
    DomainInfo,
    DomainSyncState,
    SIDCacheEntry,
)


def test_auth_and_user_context_propagation_and_secret_hygiene() -> None:
    """Verify AuthContext and UserContext bind to contextvars and never expose secrets in repr."""
    assert get_auth_context() is None
    assert get_user_context() is None

    with pytest.raises(MissingConfigurationError):
        AuthContext(username="admin")

    with (
        auth_context(username="admin", password="super_secret_password", user_id="u-1") as auth,
        user_context(user_id="u-1", username="admin", session_name="chg-101") as uctx,
    ):
        assert get_auth_context() == auth
        assert get_user_context() == uctx
        assert auth.identity_key.startswith("u-1:")
        assert len(auth.identity_key) == len("u-1:") + 24
        # Different password under same user_id produces a distinct HMAC identity_key (C7)
        other_auth = AuthContext(username="admin", password="wrong_password", user_id="u-1")
        assert other_auth.identity_key != auth.identity_key
        assert "super_secret_password" not in repr(auth)
        assert "super_secret_password" not in str(auth)
        assert REDACTED_PLACEHOLDER in repr(auth)

    assert get_auth_context() is None
    assert get_user_context() is None


def test_write_session_and_session_overlay_read_your_own_writes() -> None:
    """Verify WriteSession binds to contextvars and SessionOverlay merges creations/updates/deletions."""
    cached_hosts = [
        CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-h1", "name": "h-existing-1", "type": "host", "ipv4-address": "10.0.0.1"},
        ),
        CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-h2", "name": "h-existing-2", "type": "host", "ipv4-address": "10.0.0.2"},
        ),
    ]
    cached_services = [
        CPService.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-s1", "name": "tcp-8080", "type": "service-tcp", "port": "8080"},
        ),
    ]

    ws = WriteSession(
        mgmt_name="mds1",
        domain_name="CMA1",
        sid="live_write_sid_token",
        server_ip="10.0.0.10",
        session_uid="sess-uid-1",
    )
    assert "live_write_sid_token" not in repr(ws)
    assert "live_write_sid_token" not in str(ws)

    with write_session_context(ws):
        assert get_write_session("mds1", "CMA1") is ws
        assert get_write_session("mds1", "OTHER_DOMAIN") is None

        # 1. Update h-existing-1 IP
        updated_h1 = CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-h1", "name": "h-existing-1", "type": "host", "ipv4-address": "10.0.0.111"},
        )
        ws.overlay.record_object_upsert(updated_h1)

        # 2. Delete h-existing-2 by name
        ws.overlay.record_object_delete(name="h-existing-2", obj_type="host")

        # 3. Create new host h-new-3
        new_h3 = CPObject.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-h3", "name": "h-new-3", "type": "host", "ipv4-address": "10.0.0.3"},
        )
        ws.overlay.record_object_upsert(new_h3)

        # 4. Create new service and delete existing service
        ws.overlay.record_service_delete(uid="uid-s1")
        new_svc = CPService.from_cp_dict(
            "mds1",
            "CMA1",
            {"uid": "uid-s2", "name": "tcp-8443", "type": "service-tcp", "port": "8443"},
        )
        ws.overlay.record_service_upsert(new_svc)

        merged_hosts = ws.overlay.apply_to_objects(cached_hosts, types=["host"])
        assert [h.name for h in merged_hosts] == ["h-existing-1", "h-new-3"]
        assert merged_hosts[0].ipv4_address == "10.0.0.111"

        handled_h1, obj_h1 = ws.overlay.lookup_object_by_uid("uid-h1")
        assert handled_h1 is True and obj_h1 is not None and obj_h1.ipv4_address == "10.0.0.111"

        merged_services = ws.overlay.apply_to_services(cached_services, types=["service-tcp"])
        assert [s.name for s in merged_services] == ["tcp-8443"]

        handled_s1, svc_s1 = ws.overlay.lookup_service_by_uid("uid-s1")
        assert handled_s1 is True and svc_s1 is None

    assert get_write_session("mds1", "CMA1") is None


def test_domain_models_and_sid_cache_entry_hygiene() -> None:
    """Verify DomainInfo, SIDCacheEntry, DomainSyncState, CPObject, CPService, and Asset models."""
    dom = DomainInfo(mgmt_name="mds1", uid="d-1", name="CMA1", active_ip="10.0.0.11", active_mds_ip="10.0.0.1")
    assert dom.id == "mds1:CMA1"

    sid_entry = SIDCacheEntry(
        mgmt_name="mds1",
        domain_name="CMA1",
        sid="super_secret_sid_value",
        server_ip="10.0.0.11",
    )
    assert sid_entry.id == "mds1:CMA1"
    assert "super_secret_sid_value" not in repr(sid_entry)
    assert "super_secret_sid_value" not in str(sid_entry)

    sync = DomainSyncState(mgmt_name="mds1", domain_name="CMA1", scope="objects", item_type="host")
    assert sync.id == "mds1:CMA1:objects:host"

    dns_obj = CPObject.from_cp_dict(
        "mds1",
        "CMA1",
        {
            "uid": "uid-dns1",
            "name": ".example.com",
            "type": "dns-domain",
            "is-sub-domain": True,
            "domain": {"name": "Global", "uid": "g-uid"},
            "tags": [{"name": "prod"}],
        },
    )
    assert dns_obj.id == "mds1:CMA1:uid-dns1"
    assert dns_obj.object_id == "mds1:CMA1:.example.com"
    assert dns_obj.fqdn == "example.com"
    assert dns_obj.is_sub_domain is True
    assert dns_obj.original_domain == "Global"
    assert dns_obj.tags == ["prod"]

    asset = Asset.from_cp_dict(
        "mds1",
        "CMA1",
        {
            "uid": "gw-1",
            "name": "gw-cluster-1",
            "type": "CpmiGatewayCluster",
            "ipv4-address": "192.0.2.1",
            "version": "R81.20",
            "interfaces": {"objects": [{"name": "eth0", "ipv4-address": "192.0.2.1"}]},
        },
    )
    assert asset.id == "mds1:CMA1:gw-1"
    assert asset.asset_id == "mds1:CMA1:gw-cluster-1"
    assert asset.ipv4_address == "192.0.2.1"
    assert len(asset.interfaces) == 1


@pytest.mark.spec("SCN-SESS-014-4")
def test_auth_context_and_server_endpoint_config_mask_secrets_on_model_dump() -> None:
    """SCN-SESS-014-4: AuthContext and ServerEndpointConfig mask secrets in model_dump and model_dump_json."""
    from pydantic import BaseModel

    from arodonata.core.config import ServerEndpointConfig

    auth_pw = AuthContext(username="admin1", password="secret-password-123", user_id="u-1")
    auth_key = AuthContext(api_key="secret-api-key-456", user_id="u-2")
    endpoint = ServerEndpointConfig(name="mds1", host="10.0.0.1", port=443, api_key="endpoint-secret-789")

    # Python attribute access still yields raw plaintext
    assert auth_pw.password == "secret-password-123"
    assert auth_key.api_key == "secret-api-key-456"
    assert endpoint.api_key == "endpoint-secret-789"

    # Direct model_dump() and model_dump_json() mask secrets
    assert auth_pw.model_dump()["password"] == REDACTED_PLACEHOLDER
    assert "secret-password-123" not in auth_pw.model_dump_json()
    assert auth_key.model_dump()["api_key"] == REDACTED_PLACEHOLDER
    assert "secret-api-key-456" not in auth_key.model_dump_json()
    assert endpoint.model_dump()["api_key"] == REDACTED_PLACEHOLDER
    assert "endpoint-secret-789" not in endpoint.model_dump_json()

    # Nested inside enclosing Pydantic models also masks secrets
    class _Envelope(BaseModel):
        auth: AuthContext
        server: ServerEndpointConfig

    env = _Envelope(auth=auth_pw, server=endpoint)
    dumped = env.model_dump()
    assert dumped["auth"]["password"] == REDACTED_PLACEHOLDER
    assert dumped["server"]["api_key"] == REDACTED_PLACEHOLDER
    json_out = env.model_dump_json()
    assert "secret-password-123" not in json_out
    assert "endpoint-secret-789" not in json_out


@pytest.mark.spec("SCN-CLIENT-020-1")
def test_redact_sid_masks_equals_secrets_and_database_url_passwords() -> None:
    """DA-017: redact_sid() masks key=value secrets (quoted and unquoted) and scheme://user:pass@ URL passwords."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER, redact_sid

    sample = (
        "connect failed url=postgresql+asyncpg://admin:Sup3rS3cret!@db.internal:5432/arodonata "
        "password=raw-pw api-key='raw-key' sid=\"raw-sid-123456\" token=tok-999"
    )
    scrubbed = redact_sid(sample)
    for secret in ("Sup3rS3cret!", "raw-pw", "raw-key", "raw-sid-123456", "tok-999"):
        assert secret not in scrubbed
    assert REDACTED_PLACEHOLDER in scrubbed


@pytest.mark.spec("SCN-CLIENT-020-1")
async def test_write_session_lifecycle_propagates_cancellation_and_discards_on_presend_publish_error() -> None:
    """DA-018: run_write_session_lifecycle() discards uncommitted state on pre-send publish failure and never swallows CancellationError or ServerIdentityError."""
    import asyncio

    from arodonata.core.context import WriteSession, run_write_session_lifecycle
    from arodonata.core.errors import CertificateMismatchError, TransportError
    from arodonata.core.models.common import ApiCallResult

    calls: list[str] = []

    async def _api_call_presend_fail(_mgmt: str, cmd: str, _payload: dict[str, Any], **_kw: Any) -> ApiCallResult:
        calls.append(cmd)
        if cmd == "publish":
            raise TransportError("dial refused", request_sent=False)
        return ApiCallResult(success=True, data={})

    async def _logout_ok(*_a: Any, **_kw: Any) -> bool:
        calls.append("logout")
        return True

    ws1 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-ws-1", server_ip="10.0.0.1")
    with pytest.raises(TransportError):
        async with run_write_session_lifecycle(
            ws1, api_call_fn=_api_call_presend_fail, logout_fn=_logout_ok, domain="Corp"
        ):
            pass
    assert ws1.discarded is True
    assert calls == ["publish", "discard", "logout"]

    async def _logout_cert_fail(*_a: Any, **_kw: Any) -> bool:
        raise CertificateMismatchError("cert mismatch")

    ws2 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-ws-2", server_ip="10.0.0.1")
    with pytest.raises(CertificateMismatchError):
        async with run_write_session_lifecycle(
            ws2, api_call_fn=_api_call_presend_fail, logout_fn=_logout_cert_fail, domain="Corp", publish_on_exit=False
        ):
            pass

    async def _logout_cancel(*_a: Any, **_kw: Any) -> bool:
        raise asyncio.CancelledError

    ws3 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-ws-3", server_ip="10.0.0.1")
    with pytest.raises(asyncio.CancelledError):
        async with run_write_session_lifecycle(
            ws3, api_call_fn=_api_call_presend_fail, logout_fn=_logout_cancel, domain="Corp", publish_on_exit=False
        ):
            pass


@pytest.mark.spec("SCN-SESS-022-1")
async def test_auth_context_identity_key_pbkdf2_and_evicted_error_omits_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SCN-SESS-022-1: Password identity_key uses PBKDF2-HMAC-SHA256 and InvalidCredentialsError omits the digest."""
    import hashlib
    import hmac

    from arodonata.adapters.checkpoint.session_credentials import resolve_auth_credentials
    from arodonata.core.config import ArodonataSettings, ServerEndpointConfig
    from arodonata.core.context import _AUTH_IDENTITY_HMAC_KEY
    from arodonata.core.errors import InvalidCredentialsError

    monkeypatch.delenv("ARODONATA_SID_CACHE_KEY", raising=False)
    auth = AuthContext(username="alice", password="pw-alice", user_id="alice")
    legacy_msg = b"credential|alice|alice|alice:pw-alice"
    legacy_digest = hmac.new(_AUTH_IDENTITY_HMAC_KEY, legacy_msg, hashlib.sha256).hexdigest()[:24]
    assert auth.identity_key.startswith("alice:")
    assert len(auth.identity_key) == len("alice:") + 24
    assert auth.identity_key != f"alice:{legacy_digest}"
    assert auth.identity_key == AuthContext(username="alice", password="pw-alice", user_id="alice").identity_key

    monkeypatch.setenv("ARODONATA_SID_CACHE_KEY", "install-secret-1")
    peppered = auth.identity_key
    assert peppered != f"alice:{legacy_digest}"

    endpoint = ServerEndpointConfig(name="mds1", host="10.0.0.1", port=443)
    with pytest.raises(InvalidCredentialsError) as exc_info:
        await resolve_auth_credentials(
            mgmt_name="mds1",
            domain="Corp",
            settings=ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k"),
            endpoint=endpoint,
            auth_provider=None,
            evicted_identities={("mds1", peppered)},
            explicit_auth=auth,
        )
    digest_suffix = peppered.split(":", 1)[1]
    assert "alice" in str(exc_info.value)
    assert digest_suffix not in str(exc_info.value)


@pytest.mark.spec("SCN-SESS-028-4")
def test_begin_mutation_checkpoint_snapshot_rollback_restores_pre_mutation_checkpoint() -> None:
    """SCN-SESS-028-4: the single O(1) pre-mutation checkpoint snapshot is restored on pre-send rollback across nested/concurrent begins."""
    # (a) In-block manual checkpoint + pre-send failure -> checkpoint restored
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-a", server_ip="10.0.0.1")
    ws.record_checkpoint_publish()
    assert ws.last_checkpoint == "published"
    ws.begin_mutation()
    ws.finish_mutation(presend_failed=True)
    assert ws.last_checkpoint == "published"
    assert ws.has_uncommitted_writes is False
    assert ws._checkpoint_before_mutation_captured is False

    # (b) Nested begins, both pre-send: the outer captured "published" survives and restores last
    ws_b = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-b", server_ip="10.0.0.1")
    ws_b.record_checkpoint_publish()
    ws_b.begin_mutation()  # 0->1 transition captures "published"
    ws_b.begin_mutation()  # nested begin must not overwrite the captured value
    ws_b.finish_mutation(presend_failed=True)  # pending 1 -> no rollback yet
    assert ws_b.has_uncommitted_writes is True
    ws_b.finish_mutation(presend_failed=True)  # pending 0 -> restore the outer captured value
    assert ws_b.last_checkpoint == "published"
    assert ws_b.has_uncommitted_writes is False

    # (b2) Concurrent A/B begins: A's confirmed success blocks B's pre-send rollback (ADR-001)
    ws_b2 = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-b2", server_ip="10.0.0.1")
    ws_b2.record_checkpoint_discard()
    ws_b2.begin_mutation()
    ws_b2.begin_mutation()
    ws_b2.finish_mutation()  # A succeeds -> confirmed dirty
    ws_b2.finish_mutation(presend_failed=True)  # B pre-send -> rollback blocked, checkpoint not faked
    assert ws_b2.has_uncommitted_writes is True
    assert ws_b2.last_checkpoint is None

    # (c) Pre-send + pre-send: rollback fires only when the last in-flight mutation settles
    ws_c = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-c", server_ip="10.0.0.1")
    ws_c.begin_mutation()
    ws_c.begin_mutation()
    ws_c.finish_mutation(presend_failed=True)  # pending 1 -> still dirty
    assert ws_c.has_uncommitted_writes is True
    ws_c.finish_mutation(presend_failed=True)  # pending 0 -> rollback (captured snapshot was None)
    assert ws_c.has_uncommitted_writes is False
    assert ws_c.last_checkpoint is None

    # (d) A confirmed (post-send) mutation blocks rollback of a later pre-send failure
    ws_d = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-d", server_ip="10.0.0.1")
    ws_d.record_checkpoint_publish()
    ws_d.begin_mutation()
    ws_d.finish_mutation()  # confirmed dirty
    ws_d.begin_mutation()
    ws_d.finish_mutation(presend_failed=True)
    assert ws_d.has_uncommitted_writes is True
    assert ws_d.last_checkpoint is None

    # (e) O(1): repeated begins never accumulate snapshots; one restore consumes the single slot
    ws_e = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-snap-e", server_ip="10.0.0.1")
    ws_e.record_checkpoint_publish()
    for _ in range(5):
        ws_e.begin_mutation()
    for _ in range(4):
        ws_e.finish_mutation(presend_failed=True)
    assert ws_e.has_uncommitted_writes is True
    ws_e.finish_mutation(presend_failed=True)
    assert ws_e.last_checkpoint == "published"
    assert ws_e._checkpoint_before_mutation_captured is False


@pytest.mark.spec("SCN-SESS-028-2")
def test_mark_publish_indeterminate_clears_dirty_flag_and_snapshot() -> None:
    """SCN-SESS-028-2 / DA-014: mark_publish_indeterminate() clears the dirty flag per WriteSession.yaml while preserving the no-discard invariant."""
    from arodonata.core.context import WriteSessionState

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-indet", server_ip="10.0.0.1")
    ws.record_checkpoint_publish()
    ws.begin_mutation()
    assert ws.has_uncommitted_writes is True
    ws.mark_publish_indeterminate()
    assert ws.state is WriteSessionState.PUBLISH_INDETERMINATE
    assert ws.has_uncommitted_writes is False
    assert ws._checkpoint_before_mutation_captured is False
    # Idempotent re-entry keeps the guarantees
    ws.mark_publish_indeterminate()
    assert ws.has_uncommitted_writes is False


@pytest.mark.spec("SCN-SESS-028-4")
def test_is_presend_failure_predicate_classifies_errors_for_rollback() -> None:
    """SCN-SESS-028-4 / DA-022: the shared predicate treats RateLimitTimeoutError as pre-send; post-send and identity errors stay confirmed-dirty."""
    import asyncio

    from arodonata.core.context import is_presend_failure
    from arodonata.core.errors import ApiTimeoutError, RateLimitTimeoutError, ServerIdentityError, TransportError

    assert is_presend_failure(RateLimitTimeoutError("rate limited")) is True
    assert is_presend_failure(TransportError("dial refused", request_sent=False)) is True
    assert is_presend_failure(TransportError("read timed out", request_sent=True)) is False
    assert is_presend_failure(ApiTimeoutError("api timed out")) is False
    assert is_presend_failure(ServerIdentityError("sid mismatch")) is False
    assert is_presend_failure(asyncio.CancelledError()) is False


@pytest.mark.spec("SCN-SESS-028-1")
async def test_open_api_write_session_resolves_uid_via_show_session_replay() -> None:
    """SCN-SESS-028-1 / DA-009: the best-effort uid hint resolves through the FileReplayApiMock seam, enabling in-block self-discard checkpointing."""
    from arodonata.core.context import is_self_discard_payload, open_api_write_session
    from arodonata.testing import FileReplayApiMock

    mock = FileReplayApiMock()
    try:
        async with open_api_write_session(mock, "mds1", "Branch", publish_on_exit=False, discard_on_exit=False) as ws:
            assert ws.session_uid is not None
            assert ws.session_uid.strip()
            assert is_self_discard_payload(ws, {"uid": ws.session_uid}) is True
            assert is_self_discard_payload(ws, {"uid": "someone-else"}) is False
    finally:
        await mock.close()


@pytest.mark.spec("SCN-SESS-028-1")
async def test_open_api_write_session_uid_resolution_fail_safe_and_cancel_safe(contract_checked: Any) -> None:
    """SCN-SESS-028-1 / EA-050: uid resolution failure keeps None without raising; cancellation during resolution still logs out the dedicated SID."""
    import asyncio

    from arodonata.core.context import is_self_discard_payload, open_api_write_session
    from arodonata.core.models.common import ApiCallResult

    class _FailUidApi:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "sid-fail", "10.0.0.1"

        async def api_call(self, mgmt: str, cmd: str, *args: Any, **kwargs: Any) -> ApiCallResult:
            self.calls.append(cmd)
            if cmd == "show-session":
                raise RuntimeError("show-session unavailable")
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, mgmt: str, sid: str, **kwargs: Any) -> bool:
            self.calls.append(f"logout:{sid}")
            return True

    fake = _FailUidApi()
    async with open_api_write_session(contract_checked(fake), "mds1", "Corp") as ws:  # type: ignore[arg-type]
        assert ws.session_uid is None
        # Fail-safe semantics: explicit-uid discards are treated as foreign (never checkpointed),
        # payload-less discards remain self.
        assert is_self_discard_payload(ws, {"uid": "uid-42"}) is False
        assert is_self_discard_payload(ws, None) is True
    assert fake.calls == ["show-session", "publish", "logout:sid-fail"]

    # Cancellation during resolution: the lifecycle-protected region still runs shielded logout.
    class _HangingUidApi:
        def __init__(self) -> None:
            self.logout_called = False
            self.in_show_session = asyncio.Event()

        async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> tuple[str, str]:
            return "sid-hang", "10.0.0.1"

        async def api_call(self, mgmt: str, cmd: str, *args: Any, **kwargs: Any) -> ApiCallResult:
            if cmd == "show-session":
                self.in_show_session.set()
                await asyncio.Event().wait()  # hang until cancelled
            return ApiCallResult(success=True, data={})

        async def logout_sid(self, mgmt: str, sid: str, **kwargs: Any) -> bool:
            self.logout_called = True
            return True

    hang = _HangingUidApi()

    async def _run() -> None:
        async with open_api_write_session(
            contract_checked(hang),  # type: ignore[arg-type]
            "mds1",
            "Corp",
            publish_on_exit=False,
            discard_on_exit=False,
        ):
            pass  # pragma: no cover

    task = asyncio.create_task(_run())
    await asyncio.wait_for(hang.in_show_session.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert hang.logout_called is True


@pytest.mark.spec("SCN-SESS-028-2")
async def test_indeterminate_publish_invalidates_domain_skips_discard_and_dirty_exit_auto_discards() -> None:
    """SCN-SESS-028-2: indeterminate publish invalidates the domain cache and skips discard; dirty publish_on_exit=False exits auto-discard before logout."""
    from arodonata.core.context import WriteSession, WriteSessionState, run_write_session_lifecycle
    from arodonata.core.errors import SessionError
    from arodonata.core.models.common import ApiCallResult

    calls: list[str] = []
    invalidated: list[tuple[str, str]] = []

    async def _api_call_indeterminate(_mgmt: str, cmd: str, _payload: dict[str, Any], **_kw: Any) -> ApiCallResult:
        calls.append(cmd)
        if cmd == "publish":
            return ApiCallResult(success=False, status_code=503, error_message="MDS unavailable")
        return ApiCallResult(success=True, data={})

    async def _api_call_ok(_mgmt: str, cmd: str, _payload: dict[str, Any], **_kw: Any) -> ApiCallResult:
        calls.append(cmd)
        return ApiCallResult(success=True, data={})

    async def _logout_ok(*_a: Any, **_kw: Any) -> bool:
        calls.append("logout")
        return True

    def _invalidate(mgmt: str, dom: str) -> None:
        invalidated.append((mgmt, dom))

    # Indeterminate publish result -> publish_indeterminate state, dirty cleared, discard skipped, cache invalidated
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-indet-lc", server_ip="10.0.0.1")
    with pytest.raises(SessionError):
        async with run_write_session_lifecycle(
            ws,
            api_call_fn=_api_call_indeterminate,
            logout_fn=_logout_ok,
            domain="Corp",
            on_domain_invalidated=_invalidate,
        ):
            pass
    assert ws.state is WriteSessionState.PUBLISH_INDETERMINATE
    assert ws.has_uncommitted_writes is False
    assert calls == ["publish", "logout"]  # discard is skipped on indeterminate publish
    assert invalidated == [("mds1", "Corp")]

    # Dirty publish_on_exit=False exit auto-discards before logout (EA-003)
    calls.clear()
    ws_dirty = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-indet-dirty", server_ip="10.0.0.1")
    ws_dirty.begin_mutation()
    ws_dirty.finish_mutation()  # confirmed dirty
    async with run_write_session_lifecycle(
        ws_dirty,
        api_call_fn=_api_call_ok,
        logout_fn=_logout_ok,
        domain="Corp",
        publish_on_exit=False,
    ):
        pass
    assert calls == ["discard", "logout"]

    # Zero-write publish_on_exit=False exit runs no discard
    calls.clear()
    ws_clean = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-indet-clean", server_ip="10.0.0.1")
    async with run_write_session_lifecycle(
        ws_clean,
        api_call_fn=_api_call_ok,
        logout_fn=_logout_ok,
        domain="Corp",
        publish_on_exit=False,
    ):
        pass
    assert calls == ["logout"]


@pytest.mark.spec("SCN-SESS-028-3")
async def test_await_shielded_step_captures_outer_cancel_during_drain_window() -> None:
    """SCN-SESS-028-3: an outer CancelledError arriving during the shielded-cleanup drain window is captured into pending_cancel, never silently suppressed."""
    import asyncio

    from arodonata.core.context import _await_shielded_step

    started = asyncio.Event()
    cleanup_tasks: list[asyncio.Task[bool]] = []

    async def _stubborn_cleanup() -> bool:
        cleanup_tasks.append(asyncio.current_task())  # type: ignore[arg-type]
        started.set()
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            await asyncio.sleep(2.0)  # resist cancellation well past the 0.05 s drain window
        return False

    async def _run() -> tuple[bool | None, asyncio.CancelledError | None]:
        return await _await_shielded_step(_stubborn_cleanup(), timeout=0.2)

    task = asyncio.create_task(_run())
    await asyncio.wait_for(started.wait(), timeout=5)
    await asyncio.sleep(0.22)  # 0.2 s deadline fires; the drain window is open (cleanup resists)
    task.cancel()  # outer cancellation lands inside the drain window
    result, pending = await asyncio.wait_for(task, timeout=5)
    assert result is None
    assert pending is not None
    assert isinstance(pending, asyncio.CancelledError)

    for t in cleanup_tasks:
        t.cancel()
    await asyncio.gather(*cleanup_tasks, return_exceptions=True)


@pytest.mark.spec("SCN-SESS-028-3")
async def test_lifecycle_reraises_outer_cancel_during_shielded_discard_and_still_logs_out() -> None:
    """SCN-SESS-028-3: an outer cancellation during an in-flight shielded discard is re-raised only after deterministic logout completes."""
    import asyncio

    from arodonata.core.context import WriteSession, run_write_session_lifecycle
    from arodonata.core.models.common import ApiCallResult

    calls: list[str] = []
    discard_started = asyncio.Event()

    async def _api_call_slow_discard(_mgmt: str, cmd: str, _payload: dict[str, Any], **_kw: Any) -> ApiCallResult:
        calls.append(cmd)
        if cmd == "discard":
            discard_started.set()
            await asyncio.sleep(0.2)  # slow cleanup inside the shielded step
        return ApiCallResult(success=True, data={})

    async def _logout_ok(*_a: Any, **_kw: Any) -> bool:
        calls.append("logout")
        return True

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="sid-drain", server_ip="10.0.0.1")
    ws.begin_mutation()
    ws.finish_mutation()  # confirmed dirty -> discard on exit

    async def _run() -> None:
        async with run_write_session_lifecycle(
            ws,
            api_call_fn=_api_call_slow_discard,
            logout_fn=_logout_ok,
            domain="Corp",
            publish_on_exit=False,
        ):
            pass

    task = asyncio.create_task(_run())
    await asyncio.wait_for(discard_started.wait(), timeout=5)
    task.cancel()  # outer cancellation while the shielded discard is in flight
    with pytest.raises(asyncio.CancelledError):
        await task
    assert calls == ["discard", "logout"]  # logout still runs deterministically before the re-raise
    assert ws.discarded is True
