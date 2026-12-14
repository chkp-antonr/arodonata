"""Targeted unit tests for Wave 2E CPCRUD hardening, algebraic enums, close(), and SID redaction."""

from __future__ import annotations

import logging
from typing import Any, get_args

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.adapters.checkpoint.tls import TrustPolicy
from arodonata.core.context import SYSTEM_DOMAIN_KEY, WriteSession, WriteSessionState, normalize_domain_key
from arodonata.core.domain_target import Cma, GlobalDomain, SystemData, classify_domain_key
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.common import ApiCallResult, utc_now
from arodonata.core.models.objects import CPObject
from arodonata.cpcrud._planner_diff import _is_inherited_global_entity
from arodonata.cpcrud._state_reader_constants import _is_global_domain_name, _is_local_mdsm_domain
from arodonata.cpcrud.executor import Executor
from arodonata.cpcrud.expressions import parse_object_expression
from arodonata.cpcrud.models import (
    ApplyReport,
    ConflictPolicy,
    DomainStamp,
    IpConflictPolicy,
    IpConflictPolicyKind,
    NameConflictPolicy,
    NameConflictPolicyKind,
    OperationVerb,
    Outcome,
    Plan,
    PlannedAction,
    PublishOutcomeKind,
    StagedSessionInfo,
)
from arodonata.cpcrud.planner import Planner
from arodonata.cpcrud.service import CPCRUDService
from arodonata.testing import ContractCheckingApiPort, FileReplayApiMock


@pytest.mark.spec("SCN-CPCRUD-033-1")
def test_closed_strenums_preserve_literal_aliases_and_json_equality() -> None:
    """SCN-CPCRUD-033-1: StrEnums match canonical strings and Literal typing.get_args() stays flat."""
    assert get_args(NameConflictPolicy) == ("update", "reuse", "error")
    assert get_args(IpConflictPolicy) == ("reuse", "create_new", "error")

    assert list(NameConflictPolicyKind) == ["update", "reuse", "error"]
    assert list(IpConflictPolicyKind) == ["reuse", "create_new", "error"]
    assert list(OperationVerb) == ["present", "absent", "add", "set", "delete"]
    assert list(PublishOutcomeKind) == ["published", "discarded", "failed", "indeterminate", "partial_failure"]
    assert list(WriteSessionState) == ["active", "published", "discarded", "publish_indeterminate", "closed"]

    policy = ConflictPolicy(
        on_name_conflict=NameConflictPolicyKind.REUSE,
        on_ip_conflict=IpConflictPolicyKind.CREATE_NEW,
    )
    assert policy.on_name_conflict == "reuse"
    assert policy.on_ip_conflict == "create_new"
    assert policy.model_dump() == {"on_name_conflict": "reuse", "on_ip_conflict": "create_new"}


@pytest.mark.spec("SCN-CPCRUD-033-2")
@pytest.mark.asyncio
async def test_classify_domain_key_and_normalized_staged_head_check() -> None:
    """SCN-CPCRUD-033-2 / EA-021: classify_domain_key handles Global/System and head_check normalizes keys."""
    assert isinstance(classify_domain_key("Global", None), GlobalDomain)
    assert isinstance(classify_domain_key(normalize_domain_key(None), None), SystemData)
    assert isinstance(classify_domain_key("", None), SystemData)
    assert isinstance(classify_domain_key("Branch", None), Cma)
    assert _is_global_domain_name("Global")
    assert not _is_global_domain_name("Branch")
    assert _is_local_mdsm_domain("Branch")
    assert not _is_local_mdsm_domain("Global")
    assert not _is_local_mdsm_domain("System Data")

    g_host = CPObject(
        mgmt_name="mds", domain_name="Global", original_domain="Global", uid="ug1", name="h_global", type="host"
    )
    assert _is_inherited_global_entity("Branch", g_host) is True
    assert _is_inherited_global_entity("Global", g_host) is False

    # Executor staged publish normalizes head_check(mgmt_name, dom_key) across None / "" -> System Data
    seen_heads: list[tuple[str, str]] = []
    mock = FileReplayApiMock()
    now = utc_now()

    async def _custom_head(mgmt_name: str, domain_name: str) -> tuple[bool, str | None, Any, str | None]:
        seen_heads.append((mgmt_name, domain_name))
        return True, "head-1", now, None

    executor = Executor(api=mock, check_domain_head=_custom_head)  # type: ignore[arg-type]
    sid, sip = await mock.create_dedicated_session("mds", None, session_name="sys-staged")
    show_res = await mock.api_call("mds", "show-session", {}, sid=sid, server_ip=sip)
    suid = str((show_res.data or {}).get("uid"))
    dom_key = normalize_domain_key(None)
    executor._staged_sessions[("mds", dom_key, suid)] = StagedSessionInfo(
        mgmt_name="mds",
        domain_name=dom_key,
        session_uid=suid,
        sid=sid,
        server_ip=sip,
        session_name="sys-staged",
        baseline_readable=True,
        baseline_session_uid="head-1",
        baseline_published_at=now,
    )
    pub_res = await executor.publish_staged_session(
        "mds",
        None,
        session_uid=suid,
        allow_foreign=True,
    )
    assert pub_res.success is True
    assert seen_heads == [("mds", "System Data")]


@pytest.mark.spec("SCN-CPCRUD-035-3")
@pytest.mark.asyncio
async def test_cpcrud_and_client_close_preserve_remote_staged_sessions() -> None:
    """SCN-CPCRUD-035-3: close() is idempotent, rejects subsequent calls, and never discards keep_session=True."""
    mock = FileReplayApiMock()
    settings = ArodonataSettings(
        mgmt_name="mds",
        mgmt_ip="127.0.0.1",
        api_key="test-key",
        tls_trust="lab-memory",
        database_url="sqlite+aiosqlite:///:memory:",
        login_throttle_window=0.01,
    )
    client = ArodonataClient(
        settings=settings,
        api=mock,  # type: ignore[arg-type]
        trust_policy=TrustPolicy(mode="lab-memory", lab_env="1"),
    )
    await client.__aenter__()
    plan = Plan(
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="mds",
                domain_name="Branch",
                operation="present",
                object_type="host",
                name="keep_h1",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "keep_h1", "ipv4-address": "10.222.1.1"},
                desired_spec={"type": "host", "name": "keep_h1", "ipv4-address": "10.222.1.1"},
            )
        ]
    )
    rep = await client.cpcrud.apply(plan, force=True, no_publish=True, keep_session=True)
    assert len(rep.staged_sessions) == 1
    suid = rep.staged_sessions[0].session_uid
    assert suid is not None

    discards_before = sum(1 for c in mock.call_log if c.get("command") == "discard")
    await client.cpcrud.close()
    await client.cpcrud.close()  # idempotent
    await client.close()
    discards_after = sum(1 for c in mock.call_log if c.get("command") == "discard")
    assert discards_after == discards_before

    # Remote staged session on mock stays uncommitted (not discarded)
    assert mock._work_sessions[suid].state != "discarded"

    # Closed CPCRUDService rejects operations fail-closed
    with pytest.raises(RuntimeError, match="closed"):
        await client.cpcrud.plan({"targets": [{"mgmt_name": "mds", "operations": []}]})
    with pytest.raises(RuntimeError, match="closed"):
        await client.cpcrud.apply(Plan())
    with pytest.raises(RuntimeError, match="closed"):
        async for _ in client.cpcrud.stream_apply(Plan()):
            pass
    with pytest.raises(RuntimeError, match="closed"):
        await client.cpcrud.publish_staged_session("mds", "Branch", session_uid=suid)
    with pytest.raises(RuntimeError, match="closed"):
        await client.cpcrud.discard_staged_session("mds", "Branch", session_uid=suid)


@pytest.mark.spec("SCN-CPCRUD-036-1")
@pytest.mark.asyncio
async def test_sid_redaction_in_models_executor_and_planner_identity_error(caplog: pytest.LogCaptureFixture) -> None:
    """SCN-CPCRUD-036-1: models scrub SIDs and Planner._collect_known_sids logs warnings while propagating ServerIdentityError."""
    raw_sid = "secret-sid-036-abc"
    rep = ApplyReport(warnings=[f"failed using sid={raw_sid}"])
    act = PlannedAction(
        action_id="a-err",
        mgmt_name="mds",
        domain_name="Branch",
        operation="present",
        object_type="host",
        name="h1",
        outcome=Outcome.ERROR,
        message=f"msg sid={raw_sid}",
        error=f"err sid={raw_sid}",
    )
    stamp = DomainStamp(mgmt_name="mds", domain_name="Branch", readable=False, error=f"sid={raw_sid}")
    assert raw_sid not in rep.warnings[0]
    assert raw_sid not in (act.message or "")
    assert raw_sid not in (act.error or "")
    assert raw_sid not in (stamp.error or "")

    # Executor session-open failure redacts known_sids returned by list_known_sids()
    class _OpenFailApi:
        def list_known_sids(self, mgmt_name: str) -> list[str]:
            return [raw_sid]

        async def create_dedicated_session(self, *a: Any, **kw: Any) -> tuple[str, str]:
            raise RuntimeError(f"cannot login with active token {raw_sid}")

    ex = Executor(api=_OpenFailApi())  # type: ignore[arg-type]
    open_plan = Plan(
        actions=[
            PlannedAction(
                action_id="a-open",
                mgmt_name="mds",
                domain_name="Branch",
                operation="present",
                object_type="host",
                name="h_open",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "h_open", "ipv4-address": "10.0.0.1"},
            )
        ]
    )
    open_rep = await ex.apply(open_plan, force=True)
    assert open_rep.has_failures is True
    assert raw_sid not in (open_rep.results[0].error or "")

    # Planner._collect_known_sids logs redacted warning on RuntimeError and re-raises ServerIdentityError
    class _CacheWarn:
        async def list_sids(self, mgmt_name: str) -> list[str]:
            raise RuntimeError(f"cache down with sid={raw_sid}")

    class _IdFailApi:
        async def list_known_sids(self, mgmt_name: str) -> list[str]:
            raise ServerIdentityError("server mismatch")

    planner = Planner(api=_IdFailApi(), cache=_CacheWarn())  # type: ignore[arg-type]
    with caplog.at_level(logging.WARNING):
        with pytest.raises(ServerIdentityError):
            await planner._collect_known_sids("mds")
    assert raw_sid not in caplog.text

    # EA-018: leading-dot dns-domain parsing & CPObject derivation
    parsed_dns = parse_object_expression(".example.com")
    assert parsed_dns == {"type": "dns-domain", "name": ".example.com", "is_sub_domain": True}
    cp_dns = CPObject.from_cp_dict("mds", "Branch", {"type": "dns-domain", "name": ".example.com"})
    assert cp_dns.fqdn == "example.com"
    with pytest.raises(ValidationError):
        parse_object_expression("..invalid")

    # Suppress unused import lint if CPCRUDService type checked
    assert CPCRUDService is not None


@pytest.mark.spec("SCN-CPCRUD-035-2")
@pytest.mark.asyncio
async def test_keyboard_interrupt_publish_and_smc_retry_stamp_advance() -> None:
    """PR-gate regressions: KeyboardInterrupt never triggers discard and SMC retry advances DomainStamp key."""
    from arodonata.cpcrud._executor_lifecycle import execute_and_classify_publish

    inv_calls: list[tuple[str, str | None]] = []
    api_calls: list[str] = []

    class _InterruptPublishApi:
        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            api_calls.append(command)
            raise KeyboardInterrupt("sigint during publish")

    ws = WriteSession(mgmt_name="smc1", domain_name="", sid="sid-kbi", server_ip="10.0.0.1")
    with pytest.raises(KeyboardInterrupt):
        await execute_and_classify_publish(
            api=ContractCheckingApiPort(_InterruptPublishApi()),  # type: ignore[arg-type]
            check_domain_head=lambda m, d: None,  # type: ignore[arg-type]
            invalidate_domain=lambda m, d: inv_calls.append((m, d)),
            shielded_discard_fn=lambda *a, **kw: pytest.fail("must not discard on KeyboardInterrupt"),  # type: ignore[arg-type]
            mgmt_name="smc1",
            dom_name="",
            dom_label=f"smc1:{SYSTEM_DOMAIN_KEY}",
            ws=ws,
            dom_actions=[],
            session_uid=None,
            results_by_id={},
            events=[],
            published_domains=[],
            published_sessions={},
            warnings=[],
            discard_attempted_ref=[False],
            indeterminate_domains=set(),
        )
    assert ws.state == WriteSessionState.PUBLISH_INDETERMINATE
    assert inv_calls == [("smc1", None)]
    assert api_calls == ["publish"]

    # SMC retry_remaining=1 with DomainStamp(domain_name="") must advance stamp key 'smc1:' after own publish
    now = utc_now()

    class _SmcRetryApi:
        def __init__(self) -> None:
            self.host_calls = 0
            self.head_uid = "pub-0"

        async def create_dedicated_session(
            self, mgmt_name: str, domain: str | None = None, **kw: Any
        ) -> tuple[str, str]:
            return "sid-smc", "10.0.0.1"

        async def logout_sid(self, mgmt_name: str, sid: str, server_ip: str | None = None) -> bool:
            return True

        async def api_call(self, mgmt_name: str, command: str, payload: Any = None, **kw: Any) -> ApiCallResult:
            if command == "add-host":
                self.host_calls += 1
                if self.host_calls == 2:
                    return ApiCallResult(
                        success=False, status_code=400, error_code="err_retry", error_message="retry once"
                    )
                return ApiCallResult(success=True, status_code=200, data={"uid": f"u-{self.host_calls}"})
            if command == "publish":
                self.head_uid = f"pub-{self.host_calls}"
                return ApiCallResult(success=True, status_code=200, data={"uid": self.head_uid})
            return ApiCallResult(success=True, status_code=200, data={})

    smc_api = _SmcRetryApi()

    async def _smc_head(mgmt_name: str, domain_name: str) -> tuple[bool, str | None, Any, str | None]:
        return True, smc_api.head_uid, now, None

    ex_smc = Executor(api=ContractCheckingApiPort(smc_api), check_domain_head=_smc_head)  # type: ignore[arg-type]
    smc_plan = Plan(
        domain_stamps={
            "smc1:": DomainStamp(
                mgmt_name="smc1", domain_name="", readable=True, last_session_uid="pub-0", last_published_at=now
            )
        },
        actions=[
            PlannedAction(
                action_id="a1",
                mgmt_name="smc1",
                domain_name="",
                operation="present",
                object_type="host",
                name="smc_h1",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "smc_h1", "ipv4-address": "10.1.0.1"},
            ),
            PlannedAction(
                action_id="a2",
                mgmt_name="smc1",
                domain_name="",
                operation="present",
                object_type="host",
                name="smc_h2",
                outcome=Outcome.CREATE,
                command="add-host",
                payload={"name": "smc_h2", "ipv4-address": "10.1.0.2"},
            ),
        ],
    )
    smc_rep = await ex_smc.apply(smc_plan, retry_remaining=1)
    assert smc_rep.stale_domains == []
    assert smc_rep.retry_passes == 1
    assert smc_rep.success is True

    # collect_planner_known_sids awaits async active_sids(mgmt_name) cleanly
    from arodonata.cpcrud._planner_object_matching import collect_planner_known_sids

    class _EmptyCache:
        async def list_sids(self, mgmt_name: str) -> list[Any]:
            return []

    class _AsyncActiveApi:
        async def active_sids(self, mgmt_name: str) -> list[str]:
            return ["async-active-sid-1"]

    class _DummyLogger:
        def warning(self, *args: Any, **kwargs: Any) -> None:
            raise AssertionError(f"Unexpected warning: {args} {kwargs}")

    awaited_sids = await collect_planner_known_sids(_AsyncActiveApi(), _EmptyCache(), "mds", _DummyLogger())
    assert awaited_sids == ["async-active-sid-1"]
