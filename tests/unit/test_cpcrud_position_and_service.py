"""Unit tests for CPCRUD `position_helper` and `CPCRUDService` edge branches."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ConfigurationError, ValidationError
from arodonata.core.events import CPCRUDEvent
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.rulebase import (
    AccessRuleEntry,
    NatRuleEntry,
    RulebaseSectionEntry,
)
from arodonata.cpcrud.differ import DiffSafetyError
from arodonata.cpcrud.models import ApplyReport, Plan
from arodonata.cpcrud.position_helper import infer_rule_section_metadata, is_cleanup_rule, resolve_rule_position
from arodonata.cpcrud.service import CPCRUDService


def test_position_helper_cleanup_anchors_and_section_inference() -> None:
    """Exercise all branches of `is_cleanup_rule`, `resolve_rule_position`, and `infer_rule_section_metadata`."""
    nat_cleanup = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        uid="nat-c1",
        name="Default NAT Cleanup",
        original_source="Any",
        original_destination="Any",
        original_service="Any",
    )
    nat_specific = NatRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Standard",
        uid="nat-s1",
        name="Cleanup Specific",
        original_source="10.0.0.1",
        original_destination="Any",
        original_service="Any",
    )
    trailing_any_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="acc-any",
        name="Catch All Drop",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )
    specific_acc_rule = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="acc-1",
        name="Allow Web",
        source=["10.0.0.10"],
        destination=["Any"],
        service=["http"],
        section_uid="sec-1",
        section_name="DMZ",
    )
    unnamed_virtual_cleanup = AccessRuleEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        uid="planned:access-rule:DMZ:1",
        name="",
        source=["Any"],
        destination=["Any"],
        service=["Any"],
    )

    assert is_cleanup_rule(nat_cleanup) is True
    assert is_cleanup_rule(nat_specific) is False
    assert is_cleanup_rule(trailing_any_rule) is True
    assert is_cleanup_rule(specific_acc_rule) is False

    # resolve_rule_position int, digit string, fail-closed invalid str / unsupported type, section via sec.rule_uids
    assert resolve_rule_position(3, [specific_acc_rule]) == 3
    assert resolve_rule_position("7", [specific_acc_rule]) == 7
    with pytest.raises(ValidationError, match="Unsupported rule position"):
        resolve_rule_position("custom-anchor", [specific_acc_rule])
    with pytest.raises(ValidationError, match="Invalid rule position type"):
        resolve_rule_position(["unexpected"], [specific_acc_rule])

    sec = RulebaseSectionEntry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="lyr-1",
        layer_name="Network",
        rulebase_type="access",
        uid="sec-2",
        name="Edge",
        rule_uids=["acc-any"],
    )
    assert resolve_rule_position({"bottom": "Edge"}, [trailing_any_rule], sections=[sec]) == {"above": "acc-any"}
    assert resolve_rule_position({"bottom": "MissingSec"}, [specific_acc_rule], sections=[sec]) == {
        "bottom": "MissingSec"
    }

    with pytest.raises(DiffSafetyError, match="unnamed virtual cleanup rule"):
        resolve_rule_position("bottom", [unnamed_virtual_cleanup])

    # infer_rule_section_metadata: non-mapping, matched section, unknown section, anchor lookup, miss
    assert infer_rule_section_metadata("bottom", [sec], [specific_acc_rule]) == (None, None)
    assert infer_rule_section_metadata({"top": "Edge"}, [sec], []) == ("sec-2", "Edge")
    assert infer_rule_section_metadata({"bottom": "UnknownSec"}, [sec], []) == (None, "UnknownSec")
    assert infer_rule_section_metadata({"above": "Allow Web"}, [sec], [specific_acc_rule]) == ("sec-1", "DMZ")
    assert infer_rule_section_metadata({"below": "nonexistent"}, [sec], [specific_acc_rule]) == (None, None)


@pytest.mark.invariant("INV-CPCRUD-003")
@pytest.mark.asyncio
async def test_cpcrud_service_lifecycle_and_staged_wrappers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover properties, sync/async `ensure_initialized`, schema bypass, staged wrappers, and SID logout."""
    sync_calls = 0

    def _sync_init() -> None:
        nonlocal sync_calls
        sync_calls += 1

    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="secret")
    service = CPCRUDService(
        settings=settings,
        api=MagicMock(),
        cache=MagicMock(),
        ensure_initialized=_sync_init,
    )

    assert service.planner is not None
    assert service.executor is not None
    assert service.last_report is None

    with pytest.raises(ConfigurationError, match="Invalid CPCRUD template"):
        await service.plan("{invalid json")

    with pytest.raises(ValidationError, match="schema validation"):
        await service.plan({"unknown_top_key": True})

    fake_plan = Plan(mgmt_name="mds1", domain_name="Corp")
    service._planner.decide = AsyncMock(return_value=fake_plan)  # type: ignore[method-assign]
    plan = await service.plan({"domain": "Corp"}, validate_schema=False)
    assert plan is fake_plan
    assert sync_calls == 1

    async def _async_init() -> None:
        nonlocal sync_calls
        sync_calls += 10

    service._ensure_initialized = _async_init

    fake_report = ApplyReport(plan_id="p-1", mgmt_name="mds1", domain_name="Corp")
    service._executor.apply = AsyncMock(return_value=fake_report)  # type: ignore[method-assign]
    assert await service.apply(fake_plan) is fake_report
    assert sync_calls == 11

    event = CPCRUDEvent(scope="cpcrud", phase="action_completed", mgmt_name="mds1", domain_name="Corp", action_id="a1")

    async def _fake_stream_apply(*_a: Any, **_kw: Any) -> AsyncIterator[CPCRUDEvent]:
        yield event

    service._executor.stream_apply = _fake_stream_apply  # type: ignore[method-assign]
    streamed = [ev async for ev in service.stream_apply(fake_plan)]
    assert streamed == [event]
    assert sync_calls == 21

    api_res = ApiCallResult(success=True, status_code=200, data={"ok": True})
    service._executor.publish_staged_session = AsyncMock(return_value=api_res)  # type: ignore[method-assign]
    assert await service.publish_staged_session("mds1", "Corp", session_uid="su-1") is api_res

    async def _fake_stream_pub(*_a: Any, **_kw: Any) -> AsyncIterator[CPCRUDEvent]:
        yield event

    service._executor.stream_publish_staged_session = _fake_stream_pub  # type: ignore[method-assign]
    pub_events = [ev async for ev in service.stream_publish_staged_session("mds1", "Corp", session_uid="su-1")]
    assert pub_events == [event]

    service._executor.discard_staged_session = AsyncMock(return_value=api_res)  # type: ignore[method-assign]
    assert await service.discard_staged_session("mds1", "Corp", session_uid="su-1") is api_res

    notify_mock = MagicMock()
    monkeypatch.setattr(service._executor, "notify_sid_logged_out", notify_mock)
    service.notify_sid_logged_out("mds1", "sid-1")
    notify_mock.assert_called_once_with("mds1", "sid-1")
