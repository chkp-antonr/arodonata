"""Targeted regression tests for Audit Remediation Wave 1 (DA-001, DA-002, DA-008, DA-017, DA-022, DA-027, DA-029, DA-032)."""

from __future__ import annotations

import ast
import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from pydantic import SecretStr

from arodonata.adapters.checkpoint.client import AMgmtClient
from arodonata.adapters.checkpoint.rate_limiter import LoginGate, RateLimiter
from arodonata.adapters.checkpoint.session_cleaner import SessionCleaner
from arodonata.adapters.checkpoint.sessions import LoginCoordinator
from arodonata.adapters.checkpoint.target_resolver import PinnedTarget
from arodonata.adapters.checkpoint.tls import TrustPolicy, TrustStore
from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.client import ArodonataClient
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import (
    AuthContext,
    UserContext,
    WriteSessionState,
)
from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ApiTimeoutError,
    CertificateMismatchError,
    DirtySessionError,
    InvalidCredentialsError,
    TransportError,
    TrustStoreError,
    ValidationError,
)
from arodonata.core.models.common import ApiCallResult, ApiQueryResult, utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.primitives import canonicalize_host
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.sync.probe import collect_discovery_failures, verify_session_clean
from arodonata.cpcrud._executor_helpers import _resolve_executor_owner_key
from arodonata.mcp.errors import ToolFailure, mcp_tool_guard
from arodonata.mcp.server import create_mcp_server
from arodonata.testing.contract import ContractCheckingApiPort
from tests.unit.test_mcp_tools import MCPFakeApi

# ---------------------------------------------------------------------------
# DA-001 + DA-029: In-block manual publish indeterminate/partial outcome
# ---------------------------------------------------------------------------


class _ManualPublishCustomApi:
    """Minimal custom ApiPort for testing ClientLifecycleMixin.api_call manual publish outcomes."""

    def __init__(self, publish_behavior: Any) -> None:
        self._publish_behavior = publish_behavior
        self.commands: list[str] = []

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
        task_timeout: float | None = None,
    ) -> ApiCallResult:
        self.commands.append(command)
        if command == "show-session":
            return ApiCallResult(success=True, status_code=200, data={"uid": "sess-uid-1"})
        if command == "publish":
            if isinstance(self._publish_behavior, BaseException):
                raise self._publish_behavior
            return self._publish_behavior
        return ApiCallResult(success=True, status_code=200, data={"uid": "obj-1", "name": "H1", "type": "host"})

    async def api_query(self, *args: Any, **kwargs: Any) -> ApiQueryResult:
        return ApiQueryResult(success=True, items=[], total=0)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        user: UserContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        return ("ded-sid-custom", "10.0.0.1")

    async def logout_sid(self, mgmt_name: str, sid: str, *, server_ip: str | None = None) -> bool:
        self.commands.append("logout")
        return True

    async def logout_all(self, *, include_cached_readonly: bool = True) -> int:
        return 0

    async def close(self, *, logout: bool = False) -> None:
        return None


@pytest.mark.spec("SCN-SESS-028-2")
@pytest.mark.asyncio
@pytest.mark.parametrize("publish_on_exit", [False, True])
@pytest.mark.parametrize(
    "publish_outcome",
    [
        ApiTimeoutError("read timed out", phase="read", request_sent=True),
        asyncio.CancelledError(),
        TransportError("connection reset", phase="read", request_sent=True),
        ApiCallResult(success=False, status_code=503, error_message="gateway timeout"),
        ApiCallResult(success=False, status_code=200, error_code="task_partially_succeeded"),
    ],
)
async def test_in_block_manual_publish_indeterminate_custom_api_port(
    publish_on_exit: bool,
    publish_outcome: Any,
) -> None:
    """DA-001/DA-029: custom ApiPort manual publish transitions WriteSession to publish_indeterminate without discard/dup publish."""
    api_raw = _ManualPublishCustomApi(publish_outcome)
    api = ContractCheckingApiPort(api_raw)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    invalidated: list[tuple[str, str | None]] = []

    async with ArodonataClient(settings, api=api) as client:
        orig_inv = client.invalidate_domain

        def _spy_inv(mgmt: str, dom: str | None = None) -> None:
            invalidated.append((mgmt, dom))
            orig_inv(mgmt, dom)

        client.invalidate_domain = _spy_inv  # type: ignore[method-assign]
        captured_ws = None
        raised: BaseException | None = None
        try:
            async with client.write_session("mds1", "Corp", publish_on_exit=publish_on_exit) as ws:
                captured_ws = ws
                await client.api_call("mds1", "add-host", {"name": "H1", "ipv4-address": "1.2.3.4"}, domain="Corp")
                await client.api_call("mds1", "publish", {}, domain="Corp")
        except BaseException as exc:
            raised = exc

        if isinstance(publish_outcome, BaseException):
            assert type(raised) is type(publish_outcome)
        else:
            assert raised is None
        assert captured_ws is not None
        assert captured_ws.state == WriteSessionState.PUBLISH_INDETERMINATE
        assert captured_ws.has_uncommitted_writes is False
        assert "discard" not in api_raw.commands
        assert api_raw.commands.count("publish") == 1
        assert ("mds1", "Corp") in invalidated


@pytest.mark.spec("SCN-SESS-028-2")
@pytest.mark.asyncio
@pytest.mark.parametrize("publish_on_exit", [False, True])
@pytest.mark.parametrize(
    "publish_outcome",
    [
        ApiTimeoutError("read timed out", phase="read", request_sent=True),
        asyncio.CancelledError(),
        TransportError("connection reset", phase="read", request_sent=True),
        ApiCallResult(success=False, status_code=503, error_message="bad gateway"),
        ApiCallResult(success=False, status_code=200, error_code="task_partially_succeeded"),
    ],
)
async def test_in_block_manual_publish_indeterminate_amgmt_client(
    publish_on_exit: bool,
    publish_outcome: Any,
) -> None:
    """DA-001/DA-029: AMgmtClient manual publish transitions WriteSession to publish_indeterminate without discard/dup publish."""
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    invalidated: list[tuple[str, str | None]] = []
    amgmt = AMgmtClient(settings, on_domain_invalidated=lambda m, d: invalidated.append((m, d)))
    await amgmt.initialize(run_startup_cleanup=False)

    executed_cmds: list[str] = []

    async def _fake_create_dedicated(*args: Any, **kwargs: Any) -> tuple[str, str, str | None]:
        return ("ded-sid-amgmt", "10.0.0.1", "sess-uid-amgmt")

    async def _fake_logout(*args: Any, **kwargs: Any) -> bool:
        executed_cmds.append("logout")
        return True

    async def _fake_exec_ro_retry(
        mgmt_name: str,
        dom_key: str,
        clean_cmd: str,
        payload: dict[str, Any] | None,
        ctx: Any,
        call_budget: float,
    ) -> ApiCallResult:
        executed_cmds.append(clean_cmd)
        if clean_cmd == "publish":
            if isinstance(publish_outcome, BaseException):
                raise publish_outcome
            return publish_outcome
        return ApiCallResult(success=True, status_code=200, data={"uid": "obj-1", "name": "H1", "type": "host"})

    amgmt._login_coordinator.create_dedicated_session = _fake_create_dedicated  # type: ignore[method-assign]
    amgmt._login_coordinator.logout_sid = _fake_logout  # type: ignore[method-assign]
    amgmt._execute_with_readonly_retry = _fake_exec_ro_retry  # type: ignore[method-assign]

    captured_ws = None
    raised: BaseException | None = None
    try:
        async with amgmt.write_session("mds1", "Corp", publish_on_exit=publish_on_exit) as ws:
            captured_ws = ws
            await amgmt.api_call("mds1", "add-host", {"name": "H1", "ipv4-address": "1.2.3.4"}, domain="Corp")
            await amgmt.api_call("mds1", "publish", {}, domain="Corp")
    except BaseException as exc:
        raised = exc
    finally:
        await amgmt.close()

    if isinstance(publish_outcome, BaseException):
        assert type(raised) is type(publish_outcome)
    else:
        assert raised is None
    assert captured_ws is not None
    assert captured_ws.state == WriteSessionState.PUBLISH_INDETERMINATE
    assert captured_ws.has_uncommitted_writes is False
    assert "discard" not in executed_cmds
    assert executed_cmds.count("publish") == 1
    assert ("mds1", "Corp") in invalidated


# ---------------------------------------------------------------------------
# DA-002: Trailing FQDN dot TLS pinning & TrustStore canonicalization
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-TRANS-009-1")
def test_canonicalize_host_and_tls_pinning_strip_trailing_fqdn_dots(tmp_path: Path) -> None:
    """DA-002: trailing-dot FQDNs match canonical pins in both tofu and pinned modes; conflicting legacy store fails closed."""
    assert canonicalize_host("mgmt.example.com.") == "mgmt.example.com"
    assert canonicalize_host("MGMT.EXAMPLE.COM...") == "mgmt.example.com"
    assert canonicalize_host("[2001:0db8::1]") == "2001:db8::1"

    legit_fp = ":".join(["AA"] * 32)
    other_fp = ":".join(["BB"] * 32)
    mitm_fp = ":".join(["CC"] * 32)

    # 1. TOFU mode with explicit pin under canonical key rejects MITM cert presented for trailing-dot FQDN
    policy_tofu = TrustPolicy(
        mode="tofu",
        pinned_fingerprints={"mgmt.example.com:443": legit_fp},
        trust_store=TrustStore(in_memory=True),
    )
    policy_tofu.verify_fingerprint("10.0.0.50", 443, legit_fp, identity_host="mgmt.example.com.")
    with pytest.raises(CertificateMismatchError):
        policy_tofu.verify_fingerprint("10.0.0.50", 443, mitm_fp, identity_host="mgmt.example.com.")

    # 2. Pinned mode rejects cross-host pinned cert when identity_host has a trailing dot
    policy_pinned = TrustPolicy(
        mode="pinned",
        pinned_fingerprints={
            "mgmt.example.com:443": legit_fp,
            "other.example.com:443": other_fp,
        },
        trust_store=TrustStore(in_memory=True),
    )
    policy_pinned.verify_fingerprint("10.0.0.50", 443, legit_fp, identity_host="mgmt.example.com.")
    with pytest.raises(CertificateMismatchError):
        policy_pinned.verify_fingerprint("10.0.0.50", 443, other_fp, identity_host="mgmt.example.com.")

    # 3. Legacy dotted TrustStore JSON normalizes on load; conflicting dotted vs canonical fingerprints fail closed
    store_path = tmp_path / "known_hosts.json"
    store_path.write_text(json.dumps({"hosts": {"mgmt.example.com.:443": legit_fp}}), encoding="utf-8")
    store_path.chmod(0o600)
    store = TrustStore(path=store_path)
    entry = store.get("mgmt.example.com", 443)
    assert entry is not None and entry.fingerprint == legit_fp

    conflict_path = tmp_path / "conflict_hosts.json"
    conflict_path.write_text(
        json.dumps({"hosts": {"mgmt.example.com.:443": legit_fp, "mgmt.example.com:443": mitm_fp}}),
        encoding="utf-8",
    )
    conflict_path.chmod(0o600)
    with pytest.raises(TrustStoreError, match="Conflicting TLS fingerprints"):
        TrustStore(path=conflict_path).load()


# ---------------------------------------------------------------------------
# DA-008: Multi-server MCP SID redaction (change_report & mcp_tool_guard)
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-MCP-010-2")
@pytest.mark.asyncio
async def test_mcp_multi_server_sid_redaction_in_change_report_and_tool_guard() -> None:
    """DA-008: bare opaque SIDs from secondary server mds2 are redacted in change_report and mcp_tool_guard."""
    mds2_sid = "mds2_opaque_bare_sid_99112233"
    fake_api = MCPFakeApi()
    settings = ArodonataSettings(
        mgmt_names=["mds1", "mds2"],
        mgmt_servers=["10.0.0.1", "10.0.0.2"],
        api_keys=["secret1", "secret2"],
    )
    async with ArodonataClient(settings, api=fake_api) as client:
        await client.cache.upsert_domains(
            [
                DomainInfo(mgmt_name="mds1", uid="d1", name="Dom1"),
                DomainInfo(mgmt_name="mds2", uid="d2", name="Dom2"),
            ]
        )
        await client.cache.upsert_sid(
            SIDCacheEntry(
                id="mds2:Dom2:static",
                mgmt_name="mds2",
                domain_name="Dom2",
                sid=mds2_sid,
                server_ip="10.0.0.2",
                created_at=utc_now(),
                last_used_at=utc_now(),
            )
        )

        # 1. mcp_tool_guard redacts mds2 bare SID across all exception handlers even when mgmt_name="mds1" or None
        @mcp_tool_guard("test_guard_tf", lambda: client)
        async def _raise_tf(mgmt_name: str | None = None) -> Any:
            raise ToolFailure(f"mds2 boom {mds2_sid}", mgmt_name="mds1")

        @mcp_tool_guard("test_guard_cred", lambda: client)
        async def _raise_cred(mgmt_name: str | None = None) -> Any:
            raise InvalidCredentialsError(f"rejected {mds2_sid}")

        @mcp_tool_guard("test_guard_val", lambda: client)
        async def _raise_val(mgmt_name: str | None = None) -> Any:
            raise ValidationError(f"bad input {mds2_sid}")

        for fn in (_raise_tf, _raise_cred, _raise_val):
            res = await fn(mgmt_name="mds1")
            assert res.is_error is True
            txt = res.content[0].text  # type: ignore[union-attr]
            assert mds2_sid not in txt
            assert REDACTED_PLACEHOLDER in txt

        # 2. Multi-server change_report redacts mds2 bare SID in rendered output & JSON report
        from arodonata.reports.models import ChangeReport, RenderedReportBundle, ReportWarning, ReportWarningCode

        report = ChangeReport(
            generated_at=utc_now(),
            title=f"Multi-MDS {mds2_sid}",
            sessions=[],
            warnings=[
                ReportWarning(
                    code=ReportWarningCode.NAMES_UNRESOLVED,
                    message=f"warn {mds2_sid}",
                    mgmt_name="mds2",
                    domain="Dom2",
                )
            ],
        )
        fake_bundle = RenderedReportBundle(
            report=report,
            markdown=f"# Report\nWarning: {mds2_sid}\n",
        )
        client.build_change_report = AsyncMock(return_value=fake_bundle)  # type: ignore[method-assign]
        srv = create_mcp_server(client, auth_mode="host")
        cr_res = await srv.call_tool(
            "change_report",
            {
                "scopes": [
                    {"mgmt_name": "mds1", "domain": "Dom1", "session_uids": ["s1"]},
                    {"mgmt_name": "mds2", "domain": "Dom2", "session_uids": ["s2"]},
                ],
                "format": "markdown",
            },
        )
        assert cr_res.is_error is False, cr_res
        raw_text = cr_res.content[0].text  # type: ignore[union-attr]
        assert mds2_sid not in raw_text
        assert REDACTED_PLACEHOLDER in raw_text


# ---------------------------------------------------------------------------
# DA-022: Partial domain discovery & persist_sid_cache=False sync probe SID redaction
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-CLIENT-025-1")
@pytest.mark.asyncio
async def test_partial_domain_discovery_refreshes_and_scrubs_post_login_bare_sid() -> None:
    """DA-022: partial show-domains failure scrubs newly issued bare SIDs before persisting last_error."""
    fresh_sid = "fresh_discovery_bare_sid_774411"
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", persist_sid_cache=False)

    class _PartialDiscoveryApi:
        def __init__(self) -> None:
            self.active_sids: list[str] = []

        async def list_known_sids(self, mgmt_name: str | None = None) -> list[str]:
            return list(self.active_sids)

        async def api_call(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            **kwargs: Any,
        ) -> ApiCallResult:
            # Simulate login issuing a fresh SID during page 0
            if not self.active_sids:
                self.active_sids.append(fresh_sid)
            offset = int((payload or {}).get("offset") or 0)
            if command == "show-domains" and offset == 0:
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={"objects": [{"uid": "d1", "name": "Dom1", "type": "domain"}], "total": 2},
                )
            if command == "show-domains" and offset > 0:
                return ApiCallResult(
                    success=False,
                    status_code=500,
                    error_code="generic_err",
                    error_message=f"page failure echoing {fresh_sid}",
                )
            return ApiCallResult(success=True, status_code=200, data={})

    try:
        api = ContractCheckingApiPort(_PartialDiscoveryApi())  # type: ignore[arg-type]
        svc = DomainService(settings=settings, api=api, cache=cache)
        await svc.get_domains(mgmt_name="mds1", cache_mode="force")
        sync_state = await cache.get_sync_state("mds1", "System Data", "domains", "*")
        assert sync_state is not None
        assert sync_state.last_error is not None
        assert fresh_sid not in sync_state.last_error
        assert REDACTED_PLACEHOLDER in sync_state.last_error
    finally:
        await db.close()


@pytest.mark.spec("SCN-SESS-024-1")
@pytest.mark.asyncio
async def test_sync_probes_forward_api_known_sids_under_persist_sid_cache_false() -> None:
    """DA-022: verify_session_clean and collect_discovery_failures scrub in-memory SIDs when persist_sid_cache=False."""
    mem_sid = "in_memory_only_bare_sid_553399"
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", persist_sid_cache=False)

    class _MemSidApi:
        async def list_known_sids(self, mgmt_name: str | None = None) -> list[str]:
            return [mem_sid]

        async def api_call(
            self, mgmt_name: str, command: str, payload: dict[str, Any] | None = None, **kwargs: Any
        ) -> ApiCallResult:
            return ApiCallResult(success=False, status_code=500, error_message=f"show-session err {mem_sid}")

    try:
        api = ContractCheckingApiPort(_MemSidApi())  # type: ignore[arg-type]
        # 1. verify_session_clean
        with pytest.raises(DirtySessionError) as exc_info:
            await verify_session_clean(api=api, cache=cache, mgmt_name="mds1", domain_name="Dom1")
        assert mem_sid not in str(exc_info.value)
        assert REDACTED_PLACEHOLDER in str(exc_info.value)

        # 2. collect_discovery_failures
        await cache.upsert_sync_state(
            DomainSyncState(
                mgmt_name="mds1",
                domain_name="System Data",
                scope="domains",
                item_type="*",
                status="failed",
                last_error=f"stored failure {mem_sid}",
            )
        )
        dom_svc = DomainService(settings=settings, api=api, cache=cache)  # type: ignore[arg-type]
        failed, events = await collect_discovery_failures(
            domain_service=dom_svc,
            cache=cache,
            scope="objects",
            mgmt_name="mds1",
            domains=None,
            target_domains=[],
            mode="smart",
        )
        assert failed
        for err_val in failed.values():
            assert mem_sid not in err_val
            assert REDACTED_PLACEHOLDER in err_val
        assert events and mem_sid not in events[0].error
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# DA-027: AuthContext.identity_key_for programmatic pepper precedence
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-CONFIG-014-2")
def test_auth_context_identity_key_for_programmatic_pepper_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    """DA-027: constructor-supplied sid_cache_encryption_key overrides unset or stale ARODONATA_SID_CACHE_KEY."""
    auth = AuthContext(api_key="my-secret-api-key", user_id="svc-1")

    monkeypatch.delenv("ARODONATA_SID_CACHE_KEY", raising=False)
    unpeppered = auth.identity_key
    assert auth.identity_key_for(None) == unpeppered
    vault_key = SecretStr("vault-key-alpha")
    peppered_vault = auth.identity_key_for(vault_key)
    assert peppered_vault != unpeppered

    # Even when os.environ holds a DIFFERENT stale key, programmatic SecretStr and explicit None take precedence
    monkeypatch.setenv("ARODONATA_SID_CACHE_KEY", "stale-env-key")
    env_keyed = auth.identity_key
    assert env_keyed != unpeppered
    assert env_keyed != peppered_vault
    assert auth.identity_key_for(vault_key) == peppered_vault
    assert auth.identity_key_for(None) == unpeppered

    # CPCRUD _resolve_executor_owner_key respects api.settings.sid_cache_encryption_key
    class _ApiWithSettings:
        def __init__(self, key: SecretStr | None) -> None:
            self.settings = ArodonataSettings(
                mgmt_name="mds1",
                mgmt_ip="10.0.0.1",
                api_key="secret",
                sid_cache_encryption_key=key,
            )

    owner_vault = _resolve_executor_owner_key(auth, None, api=_ApiWithSettings(vault_key))
    owner_none = _resolve_executor_owner_key(auth, None, api=_ApiWithSettings(None))
    assert owner_vault == peppered_vault
    assert owner_none == unpeppered


@pytest.mark.spec("SCN-CONFIG-014-2")
def test_no_bare_identity_key_attribute_in_adapters_or_cpcrud() -> None:
    """DA-027 barrier: every adapter and cpcrud module must use identity_key_for / _identity_key, never bare .identity_key."""
    repo_root = Path(__file__).resolve().parents[2]
    offenders: list[str] = []
    for rel_dir in ("src/arodonata/adapters", "src/arodonata/cpcrud"):
        for py_file in sorted((repo_root / rel_dir).rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr == "identity_key":
                    offenders.append(f"{py_file.relative_to(repo_root)}:{node.lineno}")
    assert offenders == [], f"Found bare .identity_key usages bypassing programmatic pepper: {offenders}"


# ---------------------------------------------------------------------------
# DA-017: SessionCleaner 200-page ceiling zero live discard
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-SESS-024-4")
@pytest.mark.asyncio
async def test_session_cleaner_200_page_ceiling_executes_zero_discards() -> None:
    """DA-017: hitting the 200-page show-sessions ceiling marks truncated and issues zero live discard calls."""
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")

    discard_calls: list[dict[str, Any]] = []
    page_counter = 0

    class _FakeTransport:
        def __init__(self) -> None:
            self.connection_pool = type("_Pool", (), {"close_session_scope": lambda self, s: None})()

        async def execute(self, host: str, cmd: str, payload: dict[str, Any], **kwargs: Any) -> ApiCallResult:
            nonlocal page_counter
            if cmd == "show-sessions":
                page_counter += 1
                # Return 100 unique discardable Arodonata-owned sessions per page so all 200 pages fill
                base = (page_counter - 1) * 100
                objs = [
                    {
                        "uid": f"stale-uid-{base + i}",
                        "user-name": "admin",
                        "application": "arodonata",
                        "state": "open",
                        "changes": 0,
                        "locks": 0,
                    }
                    for i in range(100)
                ]
                return ApiCallResult(
                    success=True,
                    status_code=200,
                    data={"objects": objs, "total": 25000},
                )
            if cmd == "discard":
                discard_calls.append(dict(payload))
                return ApiCallResult(success=True, status_code=200, data={})
            return ApiCallResult(success=True, status_code=200, data={})

    try:
        transport = _FakeTransport()
        rate_limiter = RateLimiter()
        login_gate = LoginGate()
        coord = LoginCoordinator(
            settings=settings,
            transport=transport,  # type: ignore[arg-type]
            cache=cache,
            rate_limiter=rate_limiter,
            login_gate=login_gate,
        )

        async def _fake_create_dedicated(*args: Any, **kwargs: Any) -> tuple[str, str, str | None]:
            return ("cleaner-sid", "10.0.0.1", "cleaner-uid")

        async def _fake_logout(*args: Any, **kwargs: Any) -> bool:
            return True

        coord.create_dedicated_session = _fake_create_dedicated  # type: ignore[method-assign]
        coord.logout_sid = _fake_logout  # type: ignore[method-assign]

        cleaner = SessionCleaner(
            settings=settings,
            transport=transport,  # type: ignore[arg-type]
            cache=cache,
            rate_limiter=rate_limiter,
            login_coordinator=coord,
        )
        ok = await cleaner.cleanup_server_sessions("mds1", domain=None)
        assert ok is False
        assert page_counter == 200
        assert discard_calls == [], f"Expected zero live discards at 200-page ceiling, got {len(discard_calls)}"
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# DA-032: LoginCoordinator per-SID metadata pruning & concurrent logout safety
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-SESS-024-1")
@pytest.mark.asyncio
async def test_login_coordinator_prunes_sid_metadata_and_protects_inflight_logout() -> None:
    """DA-032: eviction/rotation/logout prune per-SID metadata dicts without unpinning an in-flight logout."""
    db = DatabaseManager("sqlite+aiosqlite:///:memory:")
    await db.initialize()
    cache = SqlCacheAdapter(db)
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", persist_sid_cache=False)

    logout_started = asyncio.Event()
    allow_logout_finish = asyncio.Event()
    logout_targets: list[str] = []

    class _FakeTransport:
        def __init__(self) -> None:
            self.connection_pool = type("_Pool", (), {"close_session_scope": lambda self, s: None})()

        async def execute(self, host: str, cmd: str, payload: dict[str, Any], **kwargs: Any) -> ApiCallResult:
            if cmd == "logout":
                logout_targets.append(host)
                logout_started.set()
                await allow_logout_finish.wait()
                return ApiCallResult(success=True, status_code=200, data={})
            return ApiCallResult(success=True, status_code=200, data={})

    try:
        coord = LoginCoordinator(
            settings=settings,
            transport=_FakeTransport(),  # type: ignore[arg-type]
            cache=cache,
            rate_limiter=RateLimiter(),
            login_gate=LoginGate(),
        )
        pinned_1 = PinnedTarget(target_ip="10.0.0.1", mds_ip="10.0.0.1", port=443, tls_identity_host="mds1.local")
        pinned_2 = PinnedTarget(target_ip="10.0.0.1", mds_ip="10.0.0.1", port=443, tls_identity_host="mds1.local")

        # 1. Rotation via upsert_cached_sid prunes old SID metadata
        e1 = SIDCacheEntry(
            id="mds1:Dom1:id1",
            mgmt_name="mds1",
            domain_name="Dom1",
            sid="sid-old-1",
            server_ip="10.0.0.1",
            auth_identity="id1",
            created_at=utc_now(),
            last_used_at=utc_now(),
        )
        e2 = e1.model_copy(update={"sid": "sid-new-2"})
        await coord.upsert_cached_sid(e1)
        coord._pinned_targets_by_sid[("mds1", "sid-old-1")] = pinned_1
        coord._readonly_tls_identity_hosts[("mds1", "sid-old-1")] = "mds1.local"
        coord._prevalidated_ro_targets[("mds1", "sid-old-1", "10.0.0.1")] = pinned_1

        await coord.upsert_cached_sid(e2)
        assert ("mds1", "sid-old-1") not in coord._pinned_targets_by_sid
        assert ("mds1", "sid-old-1") not in coord._readonly_tls_identity_hosts
        assert ("mds1", "sid-old-1", "10.0.0.1") not in coord._prevalidated_ro_targets

        # 2. Concurrent eviction during in-flight logout_sid defers metadata pruning until logout finishes
        coord._pinned_targets_by_sid[("mds1", "sid-new-2")] = pinned_2
        coord._readonly_tls_identity_hosts[("mds1", "sid-new-2")] = "mds1.local"
        coord._prevalidated_ro_targets[("mds1", "sid-new-2", "10.0.0.1")] = pinned_2

        logout_task = asyncio.create_task(coord.logout_sid("mds1", "sid-new-2", server_ip="10.0.0.1"))
        await logout_started.wait()
        # While logout_sid is in flight, metadata must still be retained
        assert ("mds1", "sid-new-2") in coord._pinned_targets_by_sid
        allow_logout_finish.set()
        assert await logout_task is True

        # Once logout_sid completes, all three metadata dicts are pruned
        assert ("mds1", "sid-new-2") not in coord._pinned_targets_by_sid
        assert ("mds1", "sid-new-2") not in coord._readonly_tls_identity_hosts
        assert ("mds1", "sid-new-2", "10.0.0.1") not in coord._prevalidated_ro_targets
        assert logout_targets == ["10.0.0.1"]

        # 3. DB-mode upsert_cached_sid and evict_cached_sid remain resilient when pre-read decrypt raises CacheError
        from arodonata.core.errors import CacheError

        settings_db = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret", persist_sid_cache=True)
        coord_db = LoginCoordinator(
            settings=settings_db,
            transport=_FakeTransport(),  # type: ignore[arg-type]
            cache=cache,
            rate_limiter=RateLimiter(),
            login_gate=LoginGate(),
        )
        orig_get_sid = cache.get_sid
        orig_list_sids = cache.list_sids
        cache.get_sid = AsyncMock(side_effect=CacheError("corrupt ciphertext"))  # type: ignore[method-assign]
        cache.list_sids = AsyncMock(side_effect=CacheError("corrupt ciphertext"))  # type: ignore[method-assign]
        try:
            await coord_db.upsert_cached_sid(e2)
            removed = await coord_db.evict_cached_sid("mds1", "Dom1", auth_identity="id1")
            assert removed is True
        finally:
            cache.get_sid = orig_get_sid  # type: ignore[method-assign]
            cache.list_sids = orig_list_sids  # type: ignore[method-assign]
    finally:
        await db.close()
