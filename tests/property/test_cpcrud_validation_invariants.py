"""Property-based fail-closed validation invariants for CPCRUD (`INV-CPCRUD-004`)."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.rulebase import AccessRuleEntry
from arodonata.core.models.services import CPService
from arodonata.cpcrud.differ import DiffSafetyError, compute_object_diff, compute_rule_diff, compute_service_diff
from arodonata.cpcrud.executor import Executor
from arodonata.cpcrud.inverse import build_inverse_template
from arodonata.cpcrud.models import Outcome, Plan, PlannedAction
from arodonata.cpcrud.position_helper import resolve_rule_position
from arodonata.cpcrud.validator import validate_template
from arodonata.testing import ContractCheckingApiPort
from tests.property.strategies import run_async_isolated


class _ForbiddenApiPort:
    """ApiPort sentinel that fails the test immediately if validation lets any remote call slip through."""

    async def api_call(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover
        raise AssertionError("ApiPort.api_call must not execute when validation fails closed")

    async def create_dedicated_session(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover
        raise AssertionError("ApiPort.create_dedicated_session must not execute when validation fails closed")

    async def logout_sid(self, *args: Any, **kwargs: Any) -> Any:  # pragma: no cover
        raise AssertionError("ApiPort.logout_sid must not execute when validation fails closed")


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-1")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    bad_pos=st.one_of(
        st.booleans(),
        st.integers(max_value=0),
        st.sampled_from(["²", "١", "٠", "³", "custom-anchor", "", "   ", ["unexpected"], {"unexpected": "x"}]),
        st.sampled_from([{"above": "a", "below": "b"}, {"above": ""}, {"below": "  "}, {"top": ""}, {}]),
    )
)
def test_position_validation_rejects_invalid_inputs_property(bad_pos: Any) -> None:
    """INV-CPCRUD-004: invalid rule positions (bool, <=0, non-ASCII digits, unknown strings/dicts) fail closed."""
    with pytest.raises(ValidationError):
        resolve_rule_position(bad_pos, rules=())


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-1")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    valid_pos=st.one_of(
        st.none(),
        st.sampled_from(["top", "bottom", {"above": "r1"}, {"below": "r2"}, {"top": "sec1"}, {"bottom": "sec2"}]),
        st.integers(min_value=1, max_value=5000),
        st.integers(min_value=1, max_value=5000).map(str),
    )
)
def test_position_validation_accepts_valid_inputs_property(valid_pos: Any) -> None:
    """Valid rule positions normalize cleanly without raising ValidationError."""
    resolved = resolve_rule_position(valid_pos, rules=())
    assert resolved == "bottom" or isinstance(resolved, (int, str, dict))


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-1")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    bad_icmp=st.one_of(st.booleans(), st.integers(max_value=-1), st.integers(min_value=256)),
    field_name=st.sampled_from(["icmp-type", "icmp-code"]),
)
def test_icmp_range_and_bool_as_int_fail_closed_property(bad_icmp: Any, field_name: str) -> None:
    """INV-CPCRUD-004: icmp-type and icmp-code reject bools and out-of-range values (<0 or >255)."""
    svc = CPService(mgmt_name="mds", domain_name="Corp", uid="u1", name="icmp_1", type="service-icmp")
    with pytest.raises(ValidationError):
        compute_service_diff({field_name: bad_icmp}, svc)


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-1")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(bad_timeout=st.one_of(st.booleans(), st.integers(max_value=-1)))
def test_session_timeout_rejects_bool_and_negative_property(bad_timeout: Any) -> None:
    """INV-CPCRUD-004: session-timeout rejects bools and negative integers."""
    svc = CPService(mgmt_name="mds", domain_name="Corp", uid="u2", name="tcp_80", type="service-tcp", port="80")
    with pytest.raises(ValidationError):
        compute_service_diff({"session-timeout": bad_timeout}, svc)


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-1")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    bad_bool=st.one_of(
        st.sampled_from(["false", "true", "0", "1", "yes", "no", "", 1, 0, ["true"], {"x": True}]),
        st.text(min_size=1, max_size=8),
    ),
    flag_kind=st.sampled_from(
        [
            "is-sub-domain",
            "urls-defined-as-regular-expression",
            "enabled",
            "source-negate",
            "destination-negate",
            "service-negate",
        ]
    ),
)
def test_non_bool_policy_and_object_flags_fail_closed_property(bad_bool: Any, flag_kind: str) -> None:
    """INV-CPCRUD-004: object and rule boolean flags strictly reject non-bool values such as 'false'."""
    if flag_kind == "is-sub-domain":
        obj = CPObject(mgmt_name="mds", domain_name="Corp", uid="u3", name="example.com", type="dns-domain")
        with pytest.raises(ValidationError):
            compute_object_diff({flag_kind: bad_bool}, obj)
    elif flag_kind == "urls-defined-as-regular-expression":
        obj = CPObject(mgmt_name="mds", domain_name="Corp", uid="u4", name="app1", type="application-site")
        with pytest.raises(ValidationError):
            compute_object_diff({flag_kind: bad_bool, "url-list": ["https://example.com"]}, obj)
    else:
        rule = AccessRuleEntry(
            mgmt_name="mds",
            domain_name="Corp",
            layer_uid="lay-1",
            layer_name="Network",
            uid="r1",
            name="Rule 1",
            rule_number="1",
            enabled=True,
            source=["Any"],
            destination=["Any"],
            service=["Any"],
            action="Accept",
        )
        with pytest.raises(ValidationError):
            compute_rule_diff({flag_kind: bad_bool}, rule, rulebase_type="access")


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-3", "SCN-CPCRUD-037-2")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    blank_member=st.sampled_from(["", " ", "   ", "\t", "\n", " \t\n "]),
    shared_item=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=10),
)
def test_blank_members_and_contradictory_deltas_fail_closed_property(blank_member: str, shared_item: str) -> None:
    """INV-CPCRUD-004: JSON Schema + diff reject blank/whitespace members and {add, remove} overlaps."""
    tpl = {
        "targets": [
            {
                "mgmt_name": "mds",
                "operations": [
                    {"operation": "present", "type": "group", "name": "grp1", "members": [blank_member]},
                ],
            }
        ]
    }
    errors = validate_template(tpl)
    assert errors

    grp = CPObject(mgmt_name="mds", domain_name="Corp", uid="g1", name="grp1", type="group", members=["existing_h"])
    with pytest.raises(DiffSafetyError):
        compute_object_diff({"members": {"add": [shared_item], "remove": [f" {shared_item} "]}}, grp)

    rule = AccessRuleEntry(
        mgmt_name="mds",
        domain_name="Corp",
        layer_uid="lay-1",
        layer_name="Network",
        uid="r1",
        name="Rule 1",
        rule_number="1",
        source=["h1"],
        destination=["Any"],
        service=["Any"],
        action="Accept",
    )
    with pytest.raises(DiffSafetyError):
        compute_rule_diff(
            {"source": {"add": [shared_item], "remove": [shared_item]}},
            rule,
            rulebase_type="access",
        )


@pytest.mark.property
@pytest.mark.spec("SCN-CPCRUD-034-2", "SCN-CPCRUD-037-2")
@pytest.mark.invariant("INV-CPCRUD-004")
@given(
    bad_retry=st.sampled_from([True, False, -1, -10, 1.5, "1", "false"]),
    bad_timeout=st.sampled_from([True, False, 0, 0.0, -2.5, float("nan"), float("inf"), float("-inf"), "10"]),
    bad_ident=st.sampled_from(["", "   ", "\t\n", "bad\x00ident"]),
    bad_inv_pos=st.booleans(),
)
def test_executor_and_inverse_inputs_fail_closed_before_api_calls_property(
    bad_retry: Any,
    bad_timeout: Any,
    bad_ident: str,
    bad_inv_pos: bool,
) -> None:
    """INV-CPCRUD-004: Executor args and inverse bool position fail with ValidationError and 0 API calls."""

    async def _run() -> None:
        executor = Executor(api=ContractCheckingApiPort(_ForbiddenApiPort()))  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            await executor.apply(Plan(), retry_remaining=bad_retry)
        with pytest.raises(ValidationError):
            await executor.publish_staged_session("mds", "Corp", session_uid="uid-1", timeout=bad_timeout)
        with pytest.raises(ValidationError):
            await executor.publish_staged_session(bad_ident, "Corp", session_uid="uid-1")
        with pytest.raises(ValidationError):
            await executor.discard_staged_session("mds", "Corp", session_uid=bad_ident)

    run_async_isolated(_run)

    plan = Plan(
        actions=[
            PlannedAction(
                action_id="act-del",
                mgmt_name="mds",
                domain_name="Corp",
                operation="absent",
                object_type="access-rule",
                name="Rule 1",
                layer="Network",
                outcome=Outcome.DELETE,
                prior_state={"name": "Rule 1", "position": bad_inv_pos},
            )
        ]
    )
    with pytest.raises(ValidationError):
        build_inverse_template(plan)
