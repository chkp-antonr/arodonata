"""Hypothesis oracle and collector invariants for range pagination, bounds, and parsing (`INV-REP-002`, `INV-REP-003`)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arodonata.core.models.common import ApiQueryResult, parse_cp_publish_timestamp
from arodonata.reports import (
    RangeScope,
    ReportWarning,
    ReportWarningCode,
    collect_change_report,
)
from arodonata.reports._collector_diffs import _rulebase_type_from_obj_type
from arodonata.reports._collector_range import (
    _build_range_stop_predicate,
    _filter_range_sessions,
    _parse_bool_flag,
    _parse_nonneg_int,
)
from arodonata.testing.contract import ApiContractChecker, ContractCheckingApiPort
from tests.property.strategies import run_async_isolated

_BASE_TS = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
_API_CONTRACT_CHECKER = ApiContractChecker()


def _fmt_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_session_item(uid: str, ts_val: Any) -> dict[str, Any]:
    item: dict[str, Any] = {"uid": uid, "name": f"Sess_{uid}"}
    if ts_val is not None:
        item["publish-time"] = ts_val
    return item


def _paginate_with_stop_when(
    pages: list[list[dict[str, Any]]],
    stop_when: Any,
) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for page in pages:
        collected.extend(page)
        if stop_when is not None and stop_when(page):
            break
    return collected


@pytest.mark.property
@pytest.mark.spec("SCN-REPORT-017-2")
@pytest.mark.invariant("INV-REP-002")
@settings(max_examples=60, deadline=None)
@given(
    offsets_minutes=st.lists(
        st.integers(min_value=0, max_value=300),
        min_size=1,
        max_size=24,
    ),
    missing_mask=st.lists(st.booleans(), min_size=24, max_size=24),
    page_size=st.integers(min_value=1, max_value=6),
    from_offset=st.integers(min_value=10, max_value=240),
    to_delta=st.one_of(st.none(), st.integers(min_value=0, max_value=120)),
)
def test_range_early_stop_matches_full_scan_oracle_under_ea_025(
    offsets_minutes: list[int],
    missing_mask: list[bool],
    page_size: int,
    from_offset: int,
    to_delta: int | None,
) -> None:
    """INV-REP-002 / EA-025: under cross-page descending order (with ties/missing), early-stop == full-scan oracle."""
    sorted_offsets = sorted(offsets_minutes, reverse=True)
    all_sessions: list[dict[str, Any]] = []
    for idx, off_min in enumerate(sorted_offsets):
        ts_val = None if missing_mask[idx] else _fmt_iso(_BASE_TS + timedelta(minutes=off_min))
        all_sessions.append(_make_session_item(f"s-{idx:03d}", ts_val))

    pages = [all_sessions[i : i + page_size] for i in range(0, len(all_sessions), page_size)]
    from_dt = _BASE_TS + timedelta(minutes=from_offset)
    to_dt = from_dt + timedelta(minutes=to_delta) if to_delta is not None else None
    scope = RangeScope(mgmt_name="mds1", domain="Corp", from_date=from_dt, to_date=to_dt)

    stop_when = _build_range_stop_predicate(scope)
    partial_raw = _paginate_with_stop_when(pages, stop_when)

    full_warnings: list[ReportWarning] = []
    partial_warnings: list[ReportWarning] = []
    oracle_matched = _filter_range_sessions(all_sessions, scope, warnings=full_warnings)
    early_matched = _filter_range_sessions(partial_raw, scope, warnings=partial_warnings)

    assert [s["uid"] for s in early_matched] == [s["uid"] for s in oracle_matched]
    assert full_warnings == partial_warnings == []


@pytest.mark.property
@pytest.mark.spec("SCN-REPORT-017-2")
@pytest.mark.invariant("INV-REP-002")
@settings(max_examples=40, deadline=None)
@given(
    older_min=st.integers(min_value=0, max_value=30),
    spike_min=st.integers(min_value=40, max_value=120),
    tail_min=st.integers(min_value=0, max_value=30),
)
def test_non_monotone_jitter_equal_and_missing_pages_never_stop_early(
    older_min: int,
    spike_min: int,
    tail_min: int,
) -> None:
    """INV-REP-002: non-monotone `[T_mid, T_spike, T_old]`, equal-timestamp, and single-item pages continue full scan."""
    from_dt = _BASE_TS + timedelta(minutes=60)
    scope = RangeScope(mgmt_name="mds1", domain="Corp", from_date=from_dt)
    stop_when = _build_range_stop_predicate(scope)
    assert stop_when is not None

    # Non-monotone page: first item (older_min) < middle item (spike_min) > last item (tail_min < cutoff)
    non_monotone_page = [
        _make_session_item("p1-a", _fmt_iso(_BASE_TS + timedelta(minutes=older_min))),
        _make_session_item("p1-spike", _fmt_iso(_BASE_TS + timedelta(minutes=spike_min))),
        _make_session_item("p1-tail", _fmt_iso(_BASE_TS + timedelta(minutes=tail_min))),
    ]
    assert stop_when(non_monotone_page) is False

    # Equal timestamps below cutoff must not stop early
    equal_page = [
        _make_session_item("eq-1", _fmt_iso(_BASE_TS + timedelta(minutes=older_min))),
        _make_session_item("eq-2", _fmt_iso(_BASE_TS + timedelta(minutes=older_min))),
    ]
    assert stop_when(equal_page) is False

    # Single-timestamp page (second item missing timestamp) must not stop early
    single_ts_page = [
        _make_session_item("st-1", _fmt_iso(_BASE_TS + timedelta(minutes=older_min))),
        _make_session_item("st-2", None),
    ]
    assert stop_when(single_ts_page) is False


@pytest.mark.property
@pytest.mark.spec("SCN-REPORT-017-2")
@pytest.mark.invariant("INV-REP-002")
@settings(max_examples=30, deadline=None)
@given(
    newer_offset=st.integers(min_value=60, max_value=180),
    older_offset=st.integers(min_value=0, max_value=59),
)
def test_inverted_session_range_bounds_emit_explicit_warning_property(
    newer_offset: int,
    older_offset: int,
) -> None:
    """INV-REP-002: inverted from_session > to_session bounds fail closed with range_bounds_inverted warning."""
    sessions = [
        _make_session_item("s-new", _fmt_iso(_BASE_TS + timedelta(minutes=newer_offset))),
        _make_session_item("s-mid", _fmt_iso(_BASE_TS + timedelta(minutes=(newer_offset + older_offset) // 2))),
        _make_session_item("s-old", _fmt_iso(_BASE_TS + timedelta(minutes=older_offset))),
    ]
    scope = RangeScope(mgmt_name="mds1", domain="Corp", from_session="s-new", to_session="s-old")

    async def _run() -> None:
        class _RangeApi:
            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=sessions, total=len(sessions))

            async def api_call(self, *_a: Any, **_kw: Any) -> Any:
                raise AssertionError("No per-session api_call expected when bounds are inverted")

        class _NullCache:
            async def get_object_by_uid(self, *_a: Any, **_kw: Any) -> None:
                return None

            async def get_service_by_uid(self, *_a: Any, **_kw: Any) -> None:
                return None

            async def get_domain_rulebase(self, *_a: Any, **_kw: Any) -> Any:
                raise AssertionError("No rulebase read expected")

            async def get_sync_state(self, *_a: Any, **_kw: Any) -> None:
                return None

        api = ContractCheckingApiPort(_RangeApi(), checker=_API_CONTRACT_CHECKER)
        rep = await collect_change_report(api, _NullCache(), [scope])  # type: ignore[arg-type]
        assert rep.sessions == []
        assert any(w.code == ReportWarningCode.RANGE_BOUNDS_INVERTED for w in rep.warnings)

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.spec("SCN-REPORT-017-2")
@pytest.mark.invariant("INV-REP-003")
@given(
    access_word=st.sampled_from(
        ("destination", "alternative", "coordinator", "nativity", "access-rule", "host", "network", "signature")
    ),
    nat_word=st.sampled_from(("nat", "nat-rule", "nat_rule", "nat-policy", "NAT-Exception")),
    falsy_val=st.sampled_from((False, "false", "FALSE", "0", "no", "off", "disabled", "")),
    truthy_val=st.sampled_from((True, "true", "TRUE", "1", "yes", "on", "enabled")),
    bad_int=st.sampled_from((True, False, None, "", "not-a-number", -3, 1.5)),
)
def test_rulebase_type_tokens_and_safe_primitive_parsers_property(
    access_word: str,
    nat_word: str,
    falsy_val: Any,
    truthy_val: Any,
    bad_int: Any,
) -> None:
    """INV-REP-003 / EA-010: token rulebase classification avoids substring false positives and parsers never crash."""
    assert _rulebase_type_from_obj_type(access_word) == "access"
    assert _rulebase_type_from_obj_type(nat_word) == "nat"
    assert _rulebase_type_from_obj_type("https-rule") == "https"
    assert _rulebase_type_from_obj_type("threat-rule") == "threat"

    assert _parse_bool_flag(falsy_val, default=True) is False
    assert _parse_bool_flag(truthy_val, default=False) is True
    assert _parse_nonneg_int(bad_int, default=7) == 7
    assert _parse_nonneg_int("42", default=0) == 42
    assert parse_cp_publish_timestamp(_fmt_iso(_BASE_TS)) is not None
