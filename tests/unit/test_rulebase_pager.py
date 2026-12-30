"""Unit tests for `arodonata.rulebase.pager` (`fetch_paged_rulebase`)."""

from __future__ import annotations

from collections.abc import Awaitable
from typing import Any

import pytest

from arodonata.core.context import AuthContext
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.rulebase.pager import fetch_paged_rulebase


class PagerFakeApi:
    """In-memory `ApiPort` double simulating multi-page `show-*-rulebase` responses."""

    def __init__(self, pages_by_offset: dict[int, dict[str, Any]]) -> None:
        self.pages_by_offset = pages_by_offset
        self.calls: list[tuple[str, dict[str, Any]]] = []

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
    ) -> ApiCallResult:
        req = dict(payload or {})
        self.calls.append((command, req))
        offset = int(req.get("offset") or 0)
        page_data = self.pages_by_offset.get(offset, {"rulebase": [], "total": 0})
        return ApiCallResult(success=True, data=page_data)

    async def api_query(
        self,
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        payload: dict[str, Any] | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        limit: int = 300,
    ) -> ApiQueryResult:
        return ApiQueryResult(success=True, objects=[], total=0)

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        return "sid", "10.0.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        async def _done() -> bool:
            return True

        return _done()

    async def close(self, *, logout: bool | None = None) -> None:
        return None


@pytest.mark.spec("SCN-RULE-001-3")
@pytest.mark.asyncio
async def test_rulebase_pager_merges_split_sections_and_recovers_empty_trailing_sections() -> None:
    """When Check Point repeats a `rulebase-section` header across two pages, `fetch_paged_rulebase` merges it into one section and preserves empty trailing sections."""
    pages = {
        0: {
            "uid": "layer-net-1",
            "name": "Network",
            "from": 1,
            "to": 2,
            "total": 3,
            "objects-dictionary": [
                {"uid": "obj-h1", "name": "web-srv-01", "type": "host"},
                {"uid": "obj-net1", "name": "internal-net", "type": "network"},
                {"uid": "svc-https", "name": "https", "type": "service-tcp"},
                {"uid": "act-accept", "name": "Accept", "type": "RulebaseAction"},
            ],
            "rulebase": [
                {
                    "uid": "sec-dmz",
                    "name": "DMZ Traffic",
                    "type": "access-section",
                    "from": 1,
                    "to": 2,
                    "rulebase": [
                        {
                            "uid": "r-1",
                            "name": "Allow Web",
                            "type": "access-rule",
                            "rule-number": 1,
                            "enabled": True,
                            "source": ["obj-net1"],
                            "destination": ["obj-h1"],
                            "service": ["svc-https"],
                            "action": "act-accept",
                        },
                        {
                            "uid": "r-2",
                            "name": "Allow Admin",
                            "type": "access-rule",
                            "rule-number": 2,
                            "enabled": True,
                            "source": ["obj-net1"],
                            "destination": ["obj-h1"],
                            "service": ["svc-https"],
                            "action": "act-accept",
                        },
                    ],
                }
            ],
        },
        2: {
            "uid": "layer-net-1",
            "name": "Network",
            "from": 3,
            "to": 3,
            "total": 3,
            "objects-dictionary": [
                {"uid": "act-drop", "name": "Drop", "type": "RulebaseAction"},
            ],
            "rulebase": [
                {
                    # Repeated section header on page 2!
                    "uid": "sec-dmz",
                    "name": "DMZ Traffic",
                    "type": "access-section",
                    "from": 3,
                    "to": 3,
                    "rulebase": [
                        {
                            "uid": "r-3",
                            "name": "Cleanup DMZ",
                            "type": "access-rule",
                            "rule-number": 3,
                            "enabled": False,
                            "action": "act-drop",
                        }
                    ],
                },
                {
                    # Empty trailing section!
                    "uid": "sec-empty-tail",
                    "name": "Future Rules",
                    "type": "access-section",
                    "rulebase": [],
                },
            ],
        },
    }

    api = PagerFakeApi(pages)
    res = await fetch_paged_rulebase(
        api,
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-net-1",
        limit=2,
    )

    assert len(api.calls) == 2
    assert api.calls[0][1]["limit"] == 2
    assert api.calls[0][1]["offset"] == 0
    assert api.calls[1][1]["offset"] == 2

    # Split section was merged into a single section entry containing all 3 rules in order
    assert len(res.sections) == 2
    dmz_sec = res.sections[0]
    assert dmz_sec.uid == "sec-dmz"
    assert dmz_sec.name == "DMZ Traffic"
    assert dmz_sec.rule_uids == ["r-1", "r-2", "r-3"]
    assert dmz_sec.from_rule == 1
    assert dmz_sec.to_rule == 3

    # Empty trailing section recovered
    empty_sec = res.sections[1]
    assert empty_sec.uid == "sec-empty-tail"
    assert empty_sec.name == "Future Rules"
    assert empty_sec.rule_uids == []
    assert empty_sec.from_rule is None
    assert empty_sec.to_rule is None

    # All 3 rules parsed in order with objects-dictionary references resolved
    assert [r.uid for r in res.access_rules] == ["r-1", "r-2", "r-3"]
    assert res.access_rules[0].source == ["internal-net"]
    assert res.access_rules[0].destination == ["web-srv-01"]
    assert res.access_rules[0].service == ["https"]
    assert res.access_rules[0].action == "Accept"
    assert res.access_rules[2].action == "Drop"
    assert res.access_rules[2].enabled is False


@pytest.mark.spec("SCN-RULE-001-3")
@pytest.mark.asyncio
async def test_rulebase_pager_trailing_probe_recovers_empty_section_after_exact_page_boundary() -> None:
    """When `total` rules equals `limit` (e.g. 2 rules with `limit=2`), the pager performs a trailing probe and recovers an empty section at `offset=2`."""
    pages = {
        0: {
            "uid": "layer-1",
            "name": "Layer 1",
            "from": 1,
            "to": 2,
            "total": 2,
            "rulebase": [
                {
                    "uid": "sec-1",
                    "name": "Main Section",
                    "type": "access-section",
                    "from": 1,
                    "to": 2,
                    "rulebase": [
                        {"uid": "r1", "name": "Rule 1", "type": "access-rule"},
                        {"uid": "r2", "name": "Rule 2", "type": "access-rule"},
                    ],
                }
            ],
        },
        2: {
            "uid": "layer-1",
            "name": "Layer 1",
            "from": 0,
            "to": 0,
            "total": 2,
            "rulebase": [
                {
                    "uid": "sec-2-empty",
                    "name": "Empty Trailing Section",
                    "type": "access-section",
                    "rulebase": [],
                }
            ],
        },
    }

    api = PagerFakeApi(pages)
    res = await fetch_paged_rulebase(
        api,
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-1",
        limit=2,
    )
    assert [s.uid for s in res.sections] == ["sec-1", "sec-2-empty"]
    assert res.sections[1].rule_uids == []
    assert [r.uid for r in res.access_rules] == ["r1", "r2"]


@pytest.mark.spec("SCN-RULE-007-1")
@pytest.mark.asyncio
async def test_pager_zero_rule_advancing_page_and_truncated_total_error() -> None:
    """SCN-RULE-007-1: Zero-rule advancing pages continue paging; truncated < total_reported raises RuntimeError."""
    advancing_pages = {
        0: {
            "uid": "layer-1",
            "name": "Network",
            "from": 1,
            "to": 1,
            "total": 2,
            "rulebase": [{"uid": "sec-empty", "name": "Empty", "type": "access-section", "rulebase": []}],
        },
        1: {
            "uid": "layer-1",
            "name": "Network",
            "from": 2,
            "to": 2,
            "total": 2,
            "rulebase": [
                {"uid": "r1", "name": "R1", "type": "access-rule", "rule-number": 1},
                {"uid": "r2", "name": "R2", "type": "access-rule", "rule-number": 2},
            ],
        },
    }
    res = await fetch_paged_rulebase(
        PagerFakeApi(advancing_pages),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-1",
        limit=1,
    )
    assert [r.uid for r in res.access_rules] == ["r1", "r2"]

    # Truncated upstream returning fewer rules than total_reported raises RuntimeError
    truncated_pages = {
        0: {
            "uid": "layer-1",
            "name": "Network",
            "from": 1,
            "to": 1,
            "total": 5,
            "rulebase": [{"uid": "r1", "name": "R1", "type": "access-rule", "rule-number": 1}],
        },
        1: {
            "uid": "layer-1",
            "name": "Network",
            "from": 1,
            "to": 1,
            "total": 5,
            "rulebase": [],
        },
    }
    with pytest.raises(RuntimeError, match="Incomplete rulebase pagination"):
        await fetch_paged_rulebase(
            PagerFakeApi(truncated_pages),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="layer-1",
            limit=1,
        )


@pytest.mark.spec("SCN-RULE-009-1")
@pytest.mark.asyncio
async def test_pager_bounds_duplicate_pages_empty_page_cap_and_total_drift() -> None:
    """SCN-RULE-009-1 (DA-029): Reject duplicate offset-ignoring pages, empty-page loops, and `total` drift."""
    # 1. Repeated duplicate rules with omitted total fail instead of looping forever
    dup_pages = {
        0: {
            "uid": "layer-1",
            "name": "Network",
            "rulebase": [{"uid": "r1", "name": "R1", "type": "access-rule", "rule-number": 1}],
        },
        1: {
            "uid": "layer-1",
            "name": "Network",
            "rulebase": [{"uid": "r1", "name": "R1", "type": "access-rule", "rule-number": 1}],
        },
    }
    with pytest.raises(RuntimeError, match="Duplicate/stalled rulebase page"):
        await fetch_paged_rulebase(
            PagerFakeApi(dup_pages),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="layer-1",
            limit=1,
        )

    # 2. Extreme total with consecutive empty advancing pages stalls out safely
    empty_loop_pages = {
        i: {"uid": "layer-1", "name": "Network", "from": i, "to": i + 1, "total": 10_000_000, "rulebase": []}
        for i in range(10)
    }
    with pytest.raises(RuntimeError, match="stalled after"):
        await fetch_paged_rulebase(
            PagerFakeApi(empty_loop_pages),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="layer-1",
            limit=1,
        )

    # 3. Persistent mid-fetch data['total'] drift fails rather than silently truncating
    drift_pages = {
        0: {
            "uid": "layer-1",
            "name": "Network",
            "from": 1,
            "to": 1,
            "total": 2,
            "rulebase": [{"uid": "r1", "name": "R1", "type": "access-rule", "rule-number": 1}],
        },
        1: {
            "uid": "layer-1",
            "name": "Network",
            "from": 2,
            "to": 2,
            "total": 4,
            "rulebase": [{"uid": "r2", "name": "R2", "type": "access-rule", "rule-number": 2}],
        },
    }
    with pytest.raises(RuntimeError, match="Total rule count changed mid-fetch"):
        await fetch_paged_rulebase(
            PagerFakeApi(drift_pages),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="layer-1",
            limit=1,
        )


@pytest.mark.spec("SCN-RULE-009-2")
@pytest.mark.asyncio
async def test_pager_unifies_synthetic_fallback_uids_across_sections_and_rulebase_types() -> None:
    """SCN-RULE-009-2 (DA-047): `sec.rule_uids` and `rule_pos_by_uid` match parsed synthetic rule UIDs."""
    for rb_type, scope_key, expected_prefix in (
        ("access", "layer-acc", "rule:layer-acc:"),
        ("https", "layer-https", "https-rule:layer-https:"),
        ("threat", "layer-tp", "threat-rule:layer-tp:"),
        ("nat", "pkg-nat", "nat-rule:pkg-nat:"),
    ):
        pages = {
            0: {
                "uid": scope_key,
                "name": "ScopeName",
                "from": 1,
                "to": 2,
                "total": 2,
                "rulebase": [
                    {
                        "uid": "sec-mix",
                        "name": "Mixed Section",
                        "type": f"{rb_type}-section",
                        "rulebase": [
                            {"uid": f"{rb_type}-real-1", "name": "Real", "type": f"{rb_type}-rule", "rule-number": 1},
                            {"name": "NoUid", "type": f"{rb_type}-rule", "rule-number": 2},
                        ],
                    }
                ],
            }
        }
        res = await fetch_paged_rulebase(
            PagerFakeApi(pages),
            "mds1",
            "Corp",
            rulebase_type=rb_type,  # type: ignore[arg-type]
            layer_uid=scope_key,
            package_uid=scope_key if rb_type == "nat" else None,
            limit=10,
        )
        rules_list = getattr(res, f"{rb_type}_rules")
        assert res.sections[0].rule_uids == [r.uid for r in rules_list]
        assert res.sections[0].rule_uids[1] == f"{expected_prefix}2"
        assert res.sections[0].from_rule == 1
        assert res.sections[0].to_rule == 2


@pytest.mark.spec("SCN-RULE-011-2")
@pytest.mark.asyncio
async def test_pager_traced_on_fetch_and_filter_delegates_object_ipv4_bounds() -> None:
    """SCN-RULE-011-2: @traced wraps async fetch_paged_rulebase (not payload builder); IP filter uses object_ipv4_bounds."""
    from arodonata.core.models.objects import CPObject
    from arodonata.rulebase.filter import _object_matches_ip_or_subnet
    from arodonata.rulebase.pager import _build_rulebase_page_payload

    assert hasattr(fetch_paged_rulebase, "__wrapped__")
    assert not hasattr(_build_rulebase_page_payload, "__wrapped__")

    res = await fetch_paged_rulebase(
        PagerFakeApi(
            {
                0: {
                    "uid": "layer-t",
                    "name": "TracedLayer",
                    "from": 1,
                    "to": 1,
                    "total": 1,
                    "rulebase": [{"uid": "r-1", "name": "R1", "type": "access-rule", "rule-number": 1}],
                }
            }
        ),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-t",
        limit=10,
    )
    assert len(res.access_rules) == 1

    # Dotted subnet-mask support comes from object_ipv4_bounds()
    dotted_mask_net = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "net-dotted",
            "name": "NetDotted",
            "type": "network",
            "subnet4": "10.77.0.0",
            "subnet-mask": "255.255.255.0",
        },
    )
    rng_obj = CPObject.from_cp_dict(
        "mds1",
        "Corp",
        {
            "uid": "rng-1",
            "name": "Range1",
            "type": "address-range",
            "ipv4-address-first": "10.77.1.10",
            "ipv4-address-last": "10.77.1.20",
        },
    )
    assert _object_matches_ip_or_subnet(dotted_mask_net, "10.77.0.42") is True
    assert _object_matches_ip_or_subnet(dotted_mask_net, "10.77.0.0/25") is True
    assert _object_matches_ip_or_subnet(rng_obj, "10.77.1.15") is True
    assert _object_matches_ip_or_subnet(rng_obj, "10.77.1.25") is False


@pytest.mark.spec("SCN-RULE-013-2")
@pytest.mark.asyncio
async def test_totalless_paging_advances_across_zero_rule_pages_and_caps_empty_loops() -> None:
    """SCN-RULE-013-2: Total-less zero-rule advancing pages advance to `to` and still cap at MAX_CONSECUTIVE_EMPTY_RULE_PAGES."""
    # 1. Zero-rule advancing page (section-only, total omitted) followed by populated rules
    advancing_pages = {
        0: {
            "uid": "layer-empty-lead",
            "name": "LeadSec",
            "from": 1,
            "to": 5,
            "rulebase": [{"uid": "sec-1", "name": "Empty Lead Section", "type": "access-section", "rulebase": []}],
        },
        5: {
            "uid": "layer-empty-lead",
            "name": "LeadSec",
            "from": 6,
            "to": 7,
            "rulebase": [
                {"uid": "r-after-1", "name": "After1", "type": "access-rule", "rule-number": 1},
                {"uid": "r-after-2", "name": "After2", "type": "access-rule", "rule-number": 2},
            ],
        },
    }
    res = await fetch_paged_rulebase(
        PagerFakeApi(advancing_pages),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-empty-lead",
        limit=50,
    )
    assert [r.uid for r in res.access_rules] == ["r-after-1", "r-after-2"]

    # 2. Endless total-less empty advancing pages terminate cleanly at MAX_CONSECUTIVE_EMPTY_RULE_PAGES
    empty_pages = {
        i * 10: {"uid": "layer-empty", "name": "Empty", "from": i * 10 + 1, "to": (i + 1) * 10, "rulebase": []}
        for i in range(10)
    }
    api_empty = PagerFakeApi(empty_pages)
    res_empty = await fetch_paged_rulebase(
        api_empty,
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="layer-empty",
        limit=50,
    )
    from arodonata.rulebase.pager import MAX_CONSECUTIVE_EMPTY_RULE_PAGES

    assert res_empty.access_rules == []
    assert len(api_empty.calls) == MAX_CONSECUTIVE_EMPTY_RULE_PAGES


@pytest.mark.spec("SCN-RULE-015-2")
@pytest.mark.asyncio
async def test_rulebase_pager_runtime_errors_scrub_explicit_and_pattern_sids() -> None:
    """SCN-RULE-015-2: RuntimeError paths in fetch_paged_rulebase and list_collection_with_fallback scrub SIDs."""
    from arodonata.core.errors import REDACTED_PLACEHOLDER
    from arodonata.rulebase.pager import list_collection_with_fallback

    class _LeakApi:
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
        ) -> ApiCallResult:
            return ApiCallResult(
                success=False,
                error_code="generic_err",
                error_message=f"error referencing {sid}",
            )

        async def api_query(
            self,
            mgmt_name: str,
            command: str,
            payload: dict[str, Any] | None = None,
            *,
            domain: str | None = None,
            details_level: str = "standard",
            limit: int = 100,
            max_objects: int | None = None,
            max_pages: int | None = None,
            sid: str | None = None,
            server_ip: str | None = None,
            wait_for_task: bool = True,
            timeout: float | None = None,
            object_filter: str | None = None,
        ) -> ApiQueryResult:
            return ApiQueryResult(
                success=False,
                code="paging_inconsistent",
                error_message=f"inconsistent query for {sid}",
            )

    with pytest.raises(RuntimeError) as exc_rb:
        await fetch_paged_rulebase(
            _LeakApi(),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="l-1",
            sid="bare_pager_sid_777",
        )
    assert "bare_pager_sid_777" not in str(exc_rb.value)
    assert REDACTED_PLACEHOLDER in str(exc_rb.value)

    with pytest.raises(RuntimeError) as exc_list:
        await list_collection_with_fallback(
            _LeakApi(),
            "mds1",
            "Corp",
            "show-nat-packages",
            sid="bare_list_sid_888",
        )
    assert "bare_list_sid_888" not in str(exc_list.value)
    assert REDACTED_PLACEHOLDER in str(exc_list.value)


@pytest.mark.spec("SCN-RULE-016-1")
@pytest.mark.asyncio
async def test_list_collection_never_falls_back_to_unpaginated_api_call() -> None:
    """SCN-RULE-016-1: list_collection_with_fallback raises instead of issuing unpaginated api_call fallback."""
    from arodonata.core.models.common import ApiCallResult, ApiQueryResult
    from arodonata.rulebase.pager import list_collection_with_fallback

    class _NoFallbackApi:
        def __init__(self) -> None:
            self.api_calls: list[str] = []

        async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
            return ApiQueryResult(
                success=False,
                code="generic_err_command_not_found",
                error_message="Unknown command",
            )

        async def api_call(self, _m: str, cmd: str, *_a: Any, **_kw: Any) -> ApiCallResult:
            self.api_calls.append(cmd)
            return ApiCallResult(success=True, data={"packages": [{"uid": "p1"}]})

    api = _NoFallbackApi()
    with pytest.raises(RuntimeError, match="Unknown command"):
        await list_collection_with_fallback(
            api,  # type: ignore[arg-type]
            "mds1",
            "Corp",
            "show-packages",
        )
    assert api.api_calls == []


@pytest.mark.spec("SCN-RULE-019-1")
@pytest.mark.asyncio
async def test_pager_hardening_bool_non_dict_trailing_empty_split_and_obj_dict_merge() -> None:
    """SCN-RULE-019-1: Reject bool limit and non-dict 2xx; keep empty trailing section at total=0; stitch split sections safely; merge obj dict."""
    from arodonata.core.errors import ValidationError

    # 1. Bool limit fails closed with ValidationError
    with pytest.raises(ValidationError, match="not bool"):
        await fetch_paged_rulebase(
            PagerFakeApi({}),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="l-1",
            limit=True,  # type: ignore[arg-type]
        )

    # 2. Non-dict 2xx payload (None or list) fails closed with SID-redacted RuntimeError
    for bad_data in (None, ["unexpected", "sid-secret-123"]):

        class _NonDictApi(PagerFakeApi):
            def __init__(self, val: Any) -> None:
                super().__init__({})
                self._val = val

            async def api_call(self, *args: Any, **kwargs: Any) -> ApiCallResult:
                return ApiCallResult.model_construct(success=True, data=self._val)

        with pytest.raises(RuntimeError, match="Invalid non-dict") as exc_info:
            await fetch_paged_rulebase(
                _NonDictApi(bad_data),
                "mds1",
                "Corp",
                rulebase_type="access",
                layer_uid="l-1",
                sid="sid-secret-123",
            )
        assert "sid-secret-123" not in str(exc_info.value)

    # 3. Trailing probe at offset == total with empty sections + total: 0 preserves headers without false drift
    trailing_zero_pages = {
        0: {
            "uid": "l-1",
            "name": "Net",
            "from": 1,
            "to": 2,
            "total": 2,
            "objects-dictionary": [
                {"uid": "obj-1", "name": "WebServer", "type": "host", "ipv4-address": "10.0.0.10"},
            ],
            "rulebase": [
                {
                    "uid": "sec-a",
                    "name": "Main",
                    "type": "access-section",
                    "from": 1,
                    "to": 2,
                    "rulebase": [
                        {"uid": "r1", "name": "R1", "type": "access-rule", "source": ["obj-1"]},
                        {"uid": "r2", "name": "R2", "type": "access-rule"},
                    ],
                }
            ],
        },
        2: {
            "uid": "l-1",
            "name": "Net",
            "from": True,
            "to": False,
            "total": 0,
            "objects-dictionary": [
                {"uid": "obj-1", "name": ""},  # Sparse stub must NOT overwrite WebServer!
            ],
            "rulebase": [
                {"uid": "sec-tail", "name": "EmptyTail", "type": "access-section", "rulebase": []},
            ],
        },
    }
    res_trailing = await fetch_paged_rulebase(
        PagerFakeApi(trailing_zero_pages),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="l-1",
        limit=2,
    )
    assert [s.uid for s in res_trailing.sections] == ["sec-a", "sec-tail"]
    assert res_trailing.access_rules[0].source == ["WebServer"]
    assert res_trailing.objects_dictionary["obj-1"]["ipv4-address"] == "10.0.0.10"

    # 4. Empty-section page BEFORE total_reported (offset < total) still fails closed
    premature_empty_sec = {
        0: {
            "uid": "l-1",
            "name": "Net",
            "from": 1,
            "to": 2,
            "total": 4,
            "rulebase": [
                {"uid": "r1", "name": "R1", "type": "access-rule"},
                {"uid": "r2", "name": "R2", "type": "access-rule"},
            ],
        },
        2: {
            "uid": "l-1",
            "name": "Net",
            "total": 0,
            "rulebase": [{"uid": "sec-mid", "name": "Empty", "type": "access-section", "rulebase": []}],
        },
    }
    with pytest.raises(RuntimeError, match="Total rule count changed mid-fetch"):
        await fetch_paged_rulebase(
            PagerFakeApi(premature_empty_sec),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="l-1",
            limit=2,
        )

    # 5. Cross-section duplicate rule_uid fails closed instead of attributing rule to two sections
    cross_sec_pages = {
        0: {
            "uid": "l-1",
            "name": "Net",
            "to": 1,
            "total": 2,
            "rulebase": [
                {"uid": "sec-1", "name": "S1", "type": "access-section", "rulebase": [{"uid": "r-dup", "name": "Dup"}]}
            ],
        },
        1: {
            "uid": "l-1",
            "name": "Net",
            "to": 2,
            "total": 2,
            "rulebase": [
                {"uid": "sec-2", "name": "S2", "type": "access-section", "rulebase": [{"uid": "r-dup", "name": "Dup"}]}
            ],
        },
    }
    with pytest.raises(RuntimeError, match="Cross-section duplicate rule drift") as drift_exc:
        await fetch_paged_rulebase(
            PagerFakeApi(cross_sec_pages),
            "mds1",
            "Corp",
            rulebase_type="access",
            layer_uid="l-1",
            limit=1,
            sid="sid-leak-check-999",
        )
    assert "sid-leak-check-999" not in str(drift_exc.value)

    # 6. Unnamed split sections: merge ONLY on positive split signal (unclosed span), keep distinct adjacent unnamed sections separate
    split_unnamed_pages = {
        0: {
            "uid": "l-1",
            "name": "Net",
            "to": 1,
            "total": 2,
            "rulebase": [{"type": "access-section", "from": 1, "to": 2, "rulebase": [{"uid": "r-u1", "name": "U1"}]}],
        },
        1: {
            "uid": "l-1",
            "name": "Net",
            "to": 2,
            "total": 2,
            "rulebase": [{"type": "access-section", "from": 2, "to": 2, "rulebase": [{"uid": "r-u2", "name": "U2"}]}],
        },
    }
    res_split = await fetch_paged_rulebase(
        PagerFakeApi(split_unnamed_pages),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="l-1",
        limit=1,
    )
    assert len(res_split.sections) == 1
    assert res_split.sections[0].rule_uids == ["r-u1", "r-u2"]

    distinct_unnamed_pages = {
        0: {
            "uid": "l-1",
            "name": "Net",
            "to": 1,
            "total": 2,
            "rulebase": [{"type": "access-section", "from": 1, "to": 1, "rulebase": [{"uid": "r-u1", "name": "U1"}]}],
        },
        1: {
            "uid": "l-1",
            "name": "Net",
            "to": 2,
            "total": 2,
            "rulebase": [{"type": "access-section", "from": 2, "to": 2, "rulebase": [{"uid": "r-u2", "name": "U2"}]}],
        },
    }
    res_distinct = await fetch_paged_rulebase(
        PagerFakeApi(distinct_unnamed_pages),
        "mds1",
        "Corp",
        rulebase_type="access",
        layer_uid="l-1",
        limit=1,
    )
    assert len(res_distinct.sections) == 2
    assert res_distinct.sections[0].rule_uids == ["r-u1"]
    assert res_distinct.sections[1].rule_uids == ["r-u2"]


@pytest.mark.spec("SCN-RULE-001-3")
@pytest.mark.parametrize("falsy_str", ["false", "0", "none"])
async def test_rulebase_bool_flags_parse_falsy_strings(falsy_str: str) -> None:
    """DA-034: string `"false"` / `"0"` / `"none"` parse as `False` in `pager.py` and `collector.py`."""
    from arodonata.rulebase.collector import collect_domain_rulebase_snapshot
    from arodonata.rulebase.pager import (
        parse_access_rule_entry,
        parse_https_rule_entry,
        parse_nat_rule_entry,
        parse_threat_rule_entry,
    )

    access = parse_access_rule_entry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-1",
        layer_name="Net",
        raw_rule={
            "uid": "r-a1",
            "name": "A1",
            "enabled": falsy_str,
            "source-negate": falsy_str,
            "destination-negate": falsy_str,
            "service-negate": falsy_str,
        },
        position=1,
    )
    assert access.enabled is False
    assert access.source_negate is False
    assert access.destination_negate is False
    assert access.service_negate is False

    nat = parse_nat_rule_entry(
        mgmt_name="mds1",
        domain_name="Corp",
        package_uid="pkg-1",
        package_name="Pkg1",
        raw_rule={"uid": "r-n1", "name": "N1", "enabled": falsy_str, "auto-generated": falsy_str},
        position=1,
    )
    assert nat.enabled is False
    assert nat.auto_generated is False

    https = parse_https_rule_entry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-1",
        layer_name="Net",
        raw_rule={"uid": "r-h1", "name": "H1", "enabled": falsy_str},
        position=1,
    )
    assert https.enabled is False

    threat = parse_threat_rule_entry(
        mgmt_name="mds1",
        domain_name="Corp",
        layer_uid="l-1",
        layer_name="Net",
        raw_rule={"uid": "r-t1", "name": "T1", "enabled": falsy_str},
        position=1,
    )
    assert threat.enabled is False

    api = PagerFakeApi(
        {
            0: {
                "uid": "l-1",
                "name": "Net",
                "shared": falsy_str,
                "to": 0,
                "total": 0,
                "rulebase": [],
                "objects-dictionary": [],
            }
        }
    )

    async def _show_packages_query(*args: Any, **kwargs: Any) -> ApiQueryResult:
        cmd = args[1] if len(args) > 1 else kwargs.get("command")
        if cmd == "show-packages":
            return ApiQueryResult(
                success=True,
                total=1,
                objects=[
                    {
                        "uid": "pkg-1",
                        "name": "Pkg1",
                        "access-layers": [{"uid": "l-1", "name": "Net", "shared": falsy_str}],
                    }
                ],
            )
        return ApiQueryResult(success=True, total=0, objects=[])

    api.api_query = _show_packages_query  # type: ignore[method-assign]
    snap = await collect_domain_rulebase_snapshot(api, "mds1", "Corp")
    assert len(snap.layers) == 1
    assert snap.layers[0].shared is False
