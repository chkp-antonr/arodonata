"""Hypothesis property oracle and fail-closed invariant suite for rulebase paging and refresh (`INV-RREF-001..003`)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter, SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ValidationError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.models.rulebase import AccessRuleEntry, DomainRulebaseSnapshot, RulebaseType
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
from arodonata.rulebase.pager import fetch_paged_rulebase
from arodonata.rulebase.refresh import RulebaseRefreshService
from arodonata.testing.contract import ContractCheckingApiPort
from tests.property.strategies import run_async_isolated


@dataclass(frozen=True)
class _GenSection:
    uid: str | None
    name: str
    rule_uids: tuple[str, ...]
    placeholder_idx: int | None


@st.composite
def _section_trees(draw: st.DrawFn) -> list[_GenSection]:
    n_sections = draw(st.integers(min_value=1, max_value=5))
    sections: list[_GenSection] = []
    rule_seq = 1
    for s_idx in range(n_sections):
        has_uid = draw(st.booleans())
        uid = f"sec-{s_idx + 1}" if has_uid else None
        # Allow empty sections at leading, middle, and trailing positions (0..5 rules)
        n_rules = draw(st.integers(min_value=0, max_value=5))
        name = f"Section {s_idx + 1}" if (uid is not None or n_rules > 0) else ""
        if uid is None and draw(st.booleans()):
            # Keep distinct adjacent unnamed sections testable
            name = ""
        rule_uids: list[str] = []
        for _ in range(n_rules):
            rule_uids.append(f"rule-{rule_seq}")
            rule_seq += 1
        ph_idx: int | None = None
        if n_rules > 0 and draw(st.booleans()):
            ph_idx = draw(st.integers(min_value=0, max_value=n_rules - 1))
        sections.append(
            _GenSection(
                uid=uid,
                name=name,
                rule_uids=tuple(rule_uids),
                placeholder_idx=ph_idx,
            )
        )
    return sections


def _build_flat_rule_dicts(
    sections: list[_GenSection],
    *,
    rulebase_type: RulebaseType,
) -> tuple[list[tuple[_GenSection, list[dict[str, Any]]]], dict[str, dict[str, Any]]]:
    """Construct unpaginated rule dicts and a rich objects-dictionary keyed by object UID."""
    rich_objects: dict[str, dict[str, Any]] = {}
    section_entries: list[tuple[_GenSection, list[dict[str, Any]]]] = []
    r_type_map = {
        "access": "access-rule",
        "https": "https-rule",
        "threat": "threat-rule",
    }
    raw_type = r_type_map[rulebase_type]
    pos = 0
    for sec in sections:
        sec_rules: list[dict[str, Any]] = []
        for idx_in_sec, r_uid in enumerate(sec.rule_uids):
            pos += 1
            src_uid = f"obj-{pos}-s"
            dst_uid = f"obj-{pos}-d"
            rich_objects[src_uid] = {
                "uid": src_uid,
                "name": f"Net_{pos}",
                "type": "network",
                "subnet4": f"10.0.{pos}.0",
                "mask-length4": 24,
            }
            rich_objects[dst_uid] = {
                "uid": dst_uid,
                "name": f"Host_{pos}",
                "type": "host",
                "ipv4-address": f"192.0.2.{pos}",
            }
            if rulebase_type == "access" and sec.placeholder_idx == idx_in_sec:
                sec_rules.append(
                    {
                        "uid": r_uid,
                        "name": f"GlobalPH_{pos}",
                        "type": "place-holder",
                        "rule-number": pos,
                    }
                )
            elif rulebase_type == "access":
                sec_rules.append(
                    {
                        "uid": r_uid,
                        "name": f"Rule_{pos}",
                        "type": raw_type,
                        "rule-number": pos,
                        "enabled": True,
                        "source": [src_uid],
                        "destination": [dst_uid],
                        "service": ["Any"],
                        "action": "act-allow",
                    }
                )
            elif rulebase_type == "https":
                sec_rules.append(
                    {
                        "uid": r_uid,
                        "name": f"Https_{pos}",
                        "type": raw_type,
                        "rule-number": pos,
                        "enabled": True,
                        "source": [src_uid],
                        "destination": [dst_uid],
                        "service": ["Any"],
                        "action": "Inspect",
                    }
                )
            else:
                sec_rules.append(
                    {
                        "uid": r_uid,
                        "name": f"Threat_{pos}",
                        "type": raw_type,
                        "rule-number": pos,
                        "enabled": True,
                        "protected-scope": [src_uid],
                        "action": "Detect",
                    }
                )
        section_entries.append((sec, sec_rules))
    rich_objects["act-allow"] = {"uid": "act-allow", "name": "Accept", "type": "RulebaseAction"}
    return section_entries, rich_objects


class _TreePagedApi:
    """Fake Check Point rulebase API serving arbitrary section trees with configurable page fragments."""

    def __init__(
        self,
        section_entries: list[tuple[_GenSection, list[dict[str, Any]]]],
        rich_objects: dict[str, dict[str, Any]],
        *,
        stub_on_first_slice: bool = True,
        emit_trailing_probe: bool = True,
    ) -> None:
        self._section_entries = section_entries
        self._rich_objects = rich_objects
        self._stub_on_first_slice = stub_on_first_slice
        self._emit_trailing_probe = emit_trailing_probe

    async def api_call(self, _m: str, _cmd: str, payload: dict[str, Any] | None = None, **_kw: Any) -> ApiCallResult:
        p = payload or {}
        offset = int(p.get("offset", 0))
        limit = int(p.get("limit", 100))

        # Flatten rules with their global 1-based rule-number + owning section index
        flat: list[tuple[int, _GenSection, dict[str, Any]]] = []
        for s_idx, (sec, rules) in enumerate(self._section_entries):
            for r in rules:
                flat.append((s_idx, sec, r))

        total_rules = len(flat)
        if total_rules == 0:
            all_empty_secs: list[dict[str, Any]] = []
            for sec, _ in self._section_entries:
                sec_dict: dict[str, Any] = {
                    "type": "access-section",
                    "name": sec.name,
                    "rulebase": [],
                }
                if sec.uid is not None:
                    sec_dict["uid"] = sec.uid
                all_empty_secs.append(sec_dict)
            return ApiCallResult(
                success=True,
                data={
                    "uid": "layer-1",
                    "name": "Network",
                    "total": 0,
                    "rulebase": all_empty_secs,
                    "objects-dictionary": [],
                },
            )
        if offset >= total_rules:
            # Emulate Check Point trailing probe when trailing empty sections exist
            trailing_empties: list[dict[str, Any]] = []
            if self._emit_trailing_probe:
                # Include trailing empty sections that came after the last non-empty section
                last_non_empty = max(
                    (i for i, (_s, rs) in enumerate(self._section_entries) if rs),
                    default=-1,
                )
                for s_idx in range(last_non_empty + 1, len(self._section_entries)):
                    sec, _ = self._section_entries[s_idx]
                    sec_dict: dict[str, Any] = {
                        "type": "access-section",
                        "name": sec.name,
                        "rulebase": [],
                    }
                    if sec.uid is not None:
                        sec_dict["uid"] = sec.uid
                    trailing_empties.append(sec_dict)
            return ApiCallResult(
                success=True,
                data={
                    "uid": "layer-1",
                    "name": "Network",
                    "total": 0 if trailing_empties else total_rules,
                    "rulebase": trailing_empties,
                    "objects-dictionary": [],
                },
            )

        slice_items = flat[offset : offset + limit]
        page_from = offset + 1
        page_to = offset + len(slice_items)

        # Build Check Point nested section containers for this page slice
        slice_by_s_idx: dict[int, list[dict[str, Any]]] = {}
        for s_idx, _sec, r in slice_items:
            slice_by_s_idx.setdefault(s_idx, []).append(r)

        first_s_idx = min(slice_by_s_idx)
        last_s_idx = max(slice_by_s_idx)

        start_sec = 0 if offset == 0 else min(first_s_idx, flat[offset - 1][0] + 1)
        end_sec = (
            len(self._section_entries) - 1
            if (page_to == total_rules and (len(slice_items) < limit or not self._emit_trailing_probe))
            else last_s_idx
        )

        rb_blocks: list[dict[str, Any]] = []
        used_uids: set[str] = {"act-allow"}
        for s_idx in range(start_sec, end_sec + 1):
            sec, sec_all_rules = self._section_entries[s_idx]
            sec_slice = slice_by_s_idx.get(s_idx, [])
            if not sec_slice and sec_all_rules:
                # Non-empty section belonging purely to another page
                continue
            block: dict[str, Any] = {
                "type": "access-section",
                "name": sec.name,
                "rulebase": sec_slice,
            }
            if sec.uid is not None:
                block["uid"] = sec.uid
            if sec_slice:
                first_num = int(sec_slice[0]["rule-number"])
                last_num = int(sec_slice[-1]["rule-number"])
                all_first = int(sec_all_rules[0]["rule-number"])
                all_last = int(sec_all_rules[-1]["rule-number"])
                # Emit Check Point section span (from..to) when an unnamed section spans across pages
                if sec.uid is None and (first_num > all_first or last_num < all_last):
                    block["from"] = all_first
                    block["to"] = all_last
            for r in sec_slice:
                for key in ("source", "destination", "protected-scope"):
                    for u in r.get(key, []):
                        used_uids.add(u)
            rb_blocks.append(block)

        obj_dict_list: list[dict[str, Any]] = []
        for u in sorted(used_uids):
            rich = self._rich_objects.get(u)
            if rich is None:
                continue
            if self._stub_on_first_slice and offset == 0 and limit < total_rules:
                obj_dict_list.append({"uid": u, "name": ""})
            else:
                obj_dict_list.append(dict(rich))
        # On final page (or offset > 0), also supply full objects-dictionary for all previously seen stubs
        if page_to >= total_rules:
            for u, rich in sorted(self._rich_objects.items()):
                if u not in used_uids:
                    obj_dict_list.append(dict(rich))

        return ApiCallResult(
            success=True,
            data={
                "uid": "layer-1",
                "name": "Network",
                "from": page_from,
                "to": page_to,
                "total": total_rules,
                "rulebase": rb_blocks,
                "objects-dictionary": obj_dict_list,
            },
        )


@pytest.mark.property
@pytest.mark.invariant("INV-RREF-001")
@pytest.mark.spec("SCN-RULE-019-1", "SCN-RULE-020-2")
@given(
    sections=_section_trees(),
    rulebase_type=st.sampled_from(("access", "https", "threat")),
    page_size=st.one_of(st.integers(min_value=1, max_value=12), st.integers(min_value=13, max_value=100)),
    emit_trailing_probe=st.booleans(),
)
def test_pager_oracle_page_size_invariance(
    sections: list[_GenSection],
    rulebase_type: RulebaseType,
    page_size: int,
    emit_trailing_probe: bool,
) -> None:
    """INV-RREF-001: fetch_paged_rulebase matches unpaginated oracle identically across page_size values."""

    async def _run() -> None:
        sec_entries, rich_objs = _build_flat_rule_dicts(sections, rulebase_type=rulebase_type)
        oracle_api = _TreePagedApi(
            sec_entries,
            rich_objs,
            stub_on_first_slice=False,
            emit_trailing_probe=False,
        )
        paged_api = _TreePagedApi(
            sec_entries,
            rich_objs,
            stub_on_first_slice=True,
            emit_trailing_probe=emit_trailing_probe,
        )

        oracle = await fetch_paged_rulebase(
            ContractCheckingApiPort(oracle_api),
            "mds1",
            "Corp",
            rulebase_type=rulebase_type,
            layer_uid="layer-1",
            layer_name="Network",
            limit=100,
        )
        paged = await fetch_paged_rulebase(
            ContractCheckingApiPort(paged_api),
            "mds1",
            "Corp",
            rulebase_type=rulebase_type,
            layer_uid="layer-1",
            layer_name="Network",
            limit=page_size,
        )

        assert paged.total == oracle.total
        assert [(s.uid, s.name, list(s.rule_uids)) for s in paged.sections] == [
            (s.uid, s.name, list(s.rule_uids)) for s in oracle.sections
        ]
        if rulebase_type == "access":
            assert [(r.uid, r.rule_type, r.position) for r in paged.access_rules] == [
                (r.uid, r.rule_type, r.position) for r in oracle.access_rules
            ]
        elif rulebase_type == "https":
            assert [(r.uid, r.position) for r in paged.https_rules] == [(r.uid, r.position) for r in oracle.https_rules]
        else:
            assert [(r.uid, r.position) for r in paged.threat_rules] == [
                (r.uid, r.position) for r in oracle.threat_rules
            ]

        # Stub objects on page 1 must never clobber rich objects resolved across pages
        for obj_uid, rich in rich_objs.items():
            if obj_uid in paged.objects_dictionary:
                assert paged.objects_dictionary[obj_uid]["name"] == rich["name"]

    run_async_isolated(_run)


@pytest.mark.property
@pytest.mark.invariant("INV-RREF-002", "INV-RREF-003")
@pytest.mark.spec("SCN-RULE-019-1", "SCN-RULE-020-2")
@given(
    fault_kind=st.sampled_from(
        ("bool_limit", "non_dict_2xx", "duplicate_rule_uid", "incomplete_total", "dirty_session")
    ),
    dirty_changes=st.integers(min_value=1, max_value=5),
    secret_sid=st.text(
        alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
        min_size=12,
        max_size=24,
    ),
)
def test_pager_and_refresh_fail_closed_and_sid_redaction(
    fault_kind: str,
    dirty_changes: int,
    secret_sid: str,
) -> None:
    """INV-RREF-002/003: Pager & RulebaseRefreshService fail closed on malformed/dirty inputs and never leak SID."""

    async def _run() -> None:
        if fault_kind == "bool_limit":

            class _NoopApi:
                async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
                    raise AssertionError("Should reject bool limit before calling api_call")

            with pytest.raises(ValidationError):
                await fetch_paged_rulebase(
                    ContractCheckingApiPort(_NoopApi()),
                    "mds1",
                    "Corp",
                    rulebase_type="access",
                    layer_uid="l-1",
                    limit=True,
                )
            return

        if fault_kind in ("non_dict_2xx", "duplicate_rule_uid", "incomplete_total"):

            class _FaultyPagerApi:
                async def api_call(self, *_a: Any, **_kw: Any) -> ApiCallResult:
                    if fault_kind == "non_dict_2xx":
                        return ApiCallResult.model_construct(
                            success=True,
                            status_code=200,
                            data=[f"sid={secret_sid}"],  # type: ignore[arg-type]
                        )
                    if fault_kind == "duplicate_rule_uid":
                        return ApiCallResult(
                            success=True,
                            data={
                                "uid": "l-1",
                                "name": "Net",
                                "total": 2,
                                "to": 2,
                                "rulebase": [
                                    {
                                        "uid": "s1",
                                        "type": "access-section",
                                        "name": "S1",
                                        "rulebase": [{"uid": "dup-1", "type": "access-rule"}],
                                    },
                                    {
                                        "uid": "s2",
                                        "type": "access-section",
                                        "name": "S2",
                                        "rulebase": [{"uid": "dup-1", "type": "access-rule"}],
                                    },
                                ],
                            },
                        )
                    return ApiCallResult(
                        success=True,
                        data={
                            "uid": "l-1",
                            "name": "Net",
                            "total": 10,
                            "to": 1,
                            "rulebase": [{"uid": "r-1", "type": "access-rule"}],
                        },
                    )

            with pytest.raises(RuntimeError) as exc_info:
                await fetch_paged_rulebase(
                    ContractCheckingApiPort(_FaultyPagerApi()),
                    "mds1",
                    "Corp",
                    rulebase_type="access",
                    layer_uid="l-1",
                    sid=secret_sid,
                )
            assert secret_sid not in str(exc_info.value)
            return

        # dirty_session: cached rulebase must remain intact while failed_domains & last_error redact SID
        db = DatabaseManager(engine="sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        lock_port = SqlLockAdapter(db)
        settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="10.0.0.1", api_key="k")

        sentinel_snap = DomainRulebaseSnapshot(
            mgmt_name="mds1",
            domain_name="Corp",
            access_rules=[
                AccessRuleEntry(
                    mgmt_name="mds1",
                    domain_name="Corp",
                    layer_uid="l-keep",
                    layer_name="Network",
                    uid="r-keep",
                    name="KeepCached",
                    position=1,
                )
            ],
        )
        await cache.replace_domain_rulebase(
            sentinel_snap,
            sync_state=DomainSyncState(
                mgmt_name="mds1",
                domain_name="Corp",
                scope="rulebase",
                item_type="*",
                status="ok",
                last_session_uid="pub-old",
            ),
        )
        await cache.upsert_domains([DomainInfo(mgmt_name="mds1", uid="d-corp", name="Corp", active_ip="10.1.0.1")])
        await cache.upsert_sid(
            SIDCacheEntry(
                mgmt_name="mds1",
                domain_name="Corp",
                sid=secret_sid,
                server_ip="10.1.0.1",
                is_readonly=True,
            )
        )

        class _DirtySessionApi:
            async def api_call(self, _m: str, cmd: str, **_kw: Any) -> ApiCallResult:
                if cmd == "show-session":
                    return ApiCallResult(
                        success=True,
                        data={"changes": dirty_changes, "locks": 0, "sid": secret_sid},
                    )
                if cmd == "show-last-published-session":
                    return ApiCallResult(
                        success=True,
                        data={"uid": "pub-new", "publish-time": {"posix": 1700000000000}},
                    )
                return ApiCallResult(success=True, data={})

            async def api_query(self, *_a: Any, **_kw: Any) -> ApiQueryResult:
                return ApiQueryResult(success=True, objects=[], total=0)

        try:
            checked_dirty_api = ContractCheckingApiPort(_DirtySessionApi())
            ds = DomainService(settings=settings, api=checked_dirty_api, cache=cache, lock_port=lock_port)
            ds.tracker.mark_refreshed("mds1")
            coord = DomainSyncCoordinator(
                settings=settings,
                api=checked_dirty_api,
                cache=cache,
                lock_port=lock_port,
                domain_service=ds,
            )
            svc = RulebaseRefreshService(
                settings=settings,
                api=checked_dirty_api,
                cache=cache,
                coordinator=coord,
            )
            outcome = await svc.refresh_rulebases(mgmt_name="mds1", domains=["Corp"], mode="force")
            assert outcome.failed_domains
            for err_msg in outcome.failed_domains.values():
                assert secret_sid not in err_msg
            after_snap = await cache.get_domain_rulebase("mds1", "Corp")
            assert [r.uid for r in after_snap.access_rules] == ["r-keep"]
            st = await cache.get_sync_state("mds1", "Corp", "rulebase", "*")
            assert st is not None and st.status == "failed"
            assert secret_sid not in (st.last_error or "")
        finally:
            await db.close()

    run_async_isolated(_run)
