"""Hypothesis differential oracle, security fuzzing, and WriteSession overlay property tests for cache queries."""

from __future__ import annotations

import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.adapters.storage import DatabaseManager, SqlCacheAdapter
from arodonata.adapters.storage.lock_adapter import SqlLockAdapter
from arodonata.core.config import ArodonataSettings
from arodonata.core.context import WriteSession, write_session_context
from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import (
    RAW_FILTER_MAX_DEPTH,
    RAW_FILTER_MAX_PATH_LENGTH,
    RAW_FILTER_PATH_RE,
    ObjectQuery,
    RawFilter,
    ServiceQuery,
)
from arodonata.core.models.services import CPService
from arodonata.core.services.domain_service import DomainService
from arodonata.core.services.object_service import ObjectService
from arodonata.core.services.sync_coordinator import DomainSyncCoordinator
from arodonata.testing import FileReplayApiMock
from tests.property.strategies import run_async_isolated

_SHARED_MOCK = FileReplayApiMock()
_SHARED_SETTINGS = ArodonataSettings(database_url="sqlite+aiosqlite:///:memory:")

# ---------------------------------------------------------------------------
# Independent Pure-Python Reference Oracle (deliberately separate from query.py)
# ---------------------------------------------------------------------------


def _oracle_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return bool(a == b)
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return False


def _oracle_lookup(doc: Mapping[str, Any], path: str) -> tuple[bool, Any]:
    cur: Any = doc
    for seg in path.split("."):
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        else:
            return False, None
    return True, cur


def _oracle_raw_match(doc: Mapping[str, Any], rf: RawFilter) -> bool:
    found, val = _oracle_lookup(doc, rf.path)
    op = rf.op
    target = rf.value
    if op == "exists":
        present = found and val is not None
        return present if bool(target) else not present
    if op == "eq":
        if target is None:
            return (not found) or (val is None)
        return found and val is not None and _oracle_eq(val, target)
    if op == "ne":
        if target is None:
            return found and val is not None
        return found and val is not None and not _oracle_eq(val, target)
    if op == "contains":
        return found and isinstance(val, str) and (target in val)
    if op == "icontains":
        return found and isinstance(val, str) and (target.lower() in val.lower())
    if op == "in":
        return found and val is not None and any(_oracle_eq(val, c) for c in target)
    if op == "any_eq":
        return found and isinstance(val, list) and any(_oracle_eq(el, target) for el in val)
    if op == "any_contains":
        return found and isinstance(val, list) and any(isinstance(el, str) and target in el for el in val)
    if op == "any_icontains":
        low = target.lower()
        return found and isinstance(val, list) and any(isinstance(el, str) and low in el.lower() for el in val)
    raise AssertionError(f"Unexpected op: {op}")


def _oracle_name_match(name: str, pattern: str) -> bool:
    pl = pattern.lower()
    nl = name.lower()
    if "*" not in pl and "?" not in pl:
        return pl in nl
    rx = r"\A" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pl) + r"\Z"
    return re.match(rx, nl, flags=re.DOTALL) is not None


def _oracle_sort[T: (CPObject, CPService)](items: Sequence[T], order_by: Sequence[str]) -> list[T]:
    cols: list[tuple[str, bool]] = []
    seen: set[str] = set()
    for raw in order_by:
        desc = raw.startswith("-")
        col = raw[1:] if desc else raw
        if col not in seen:
            cols.append((col, desc))
            seen.add(col)
    if "uid" not in seen:
        cols.append(("uid", False))
    out = list(items)
    for col, desc in reversed(cols):
        if col == "updated_at":
            out.sort(key=lambda x: getattr(x, col) or datetime.min, reverse=desc)
        else:
            out.sort(key=lambda x: str(getattr(x, col) or ""), reverse=desc)
    return out


def _oracle_eval_objects(objects: Sequence[CPObject], q: ObjectQuery) -> list[CPObject]:
    matched: list[CPObject] = []
    for o in objects:
        if q.mgmt_name is not None and o.mgmt_name != q.mgmt_name:
            continue
        if q.domain_name is not None:
            if o.domain_name != q.domain_name:
                continue
        elif q.exclude_global and o.domain_name == "Global":
            continue
        if q.domains is not None and o.domain_name not in q.domains:
            continue
        if q.types is not None and o.type not in q.types:
            continue
        if q.names is not None:
            if q.case_insensitive:
                names_low = {n.lower() for n in q.names}
                if o.name.lower() not in names_low:
                    continue
            elif o.name not in q.names:
                continue
        if q.uids is not None:
            if q.case_insensitive:
                uids_low = {u.lower() for u in q.uids}
                if o.uid.lower() not in uids_low:
                    continue
            elif o.uid not in q.uids:
                continue
        if q.tags is not None:
            if not q.tags:
                continue
            tset = {t.lower() for t in q.tags}
            if not any(t.lower() in tset for t in o.tags):
                continue
        if q.name_pattern is not None and not (
            _oracle_name_match(o.name, q.name_pattern)
            or (
                q.match_identifiers
                and (_oracle_name_match(o.id, q.name_pattern) or _oracle_name_match(o.object_id, q.name_pattern))
            )
        ):
            continue
        if not all(_oracle_raw_match(o.raw_data, rf) for rf in q.raw_filters):
            continue
        matched.append(o)
    ordered = _oracle_sort(matched, q.order_by)
    end = (q.offset + q.limit) if q.limit is not None else None
    return ordered[q.offset : end]


def _oracle_eval_services(services: Sequence[CPService], q: ServiceQuery) -> list[CPService]:
    matched: list[CPService] = []
    for s in services:
        if q.mgmt_name is not None and s.mgmt_name != q.mgmt_name:
            continue
        if q.domain_name is not None:
            if s.domain_name != q.domain_name:
                continue
        elif q.exclude_global and s.domain_name == "Global":
            continue
        if q.domains is not None and s.domain_name not in q.domains:
            continue
        if q.types is not None and s.type not in q.types:
            continue
        if q.names is not None:
            if q.case_insensitive:
                names_low = {n.lower() for n in q.names}
                if s.name.lower() not in names_low:
                    continue
            elif s.name not in q.names:
                continue
        if q.uids is not None:
            if q.case_insensitive:
                uids_low = {u.lower() for u in q.uids}
                if s.uid.lower() not in uids_low:
                    continue
            elif s.uid not in q.uids:
                continue
        if q.port is not None and s.port != q.port:
            continue
        if q.protocol is not None and (s.protocol is None or s.protocol.lower() != q.protocol.lower()):
            continue
        if q.tags is not None:
            if not q.tags:
                continue
            tset = {t.lower() for t in q.tags}
            if not any(t.lower() in tset for t in s.tags):
                continue
        if q.name_pattern is not None and not (
            _oracle_name_match(s.name, q.name_pattern)
            or (
                q.match_identifiers
                and (_oracle_name_match(s.id, q.name_pattern) or _oracle_name_match(s.service_id, q.name_pattern))
            )
        ):
            continue
        if not all(_oracle_raw_match(s.raw_data, rf) for rf in q.raw_filters):
            continue
        matched.append(s)
    ordered = _oracle_sort(matched, q.order_by)
    end = (q.offset + q.limit) if q.limit is not None else None
    return ordered[q.offset : end]


# ---------------------------------------------------------------------------
# Hypothesis Strategies
# ---------------------------------------------------------------------------

_SCALAR_VALS = st.sampled_from([True, False, 0, 1, 2, "true", "false", "1", "Alpha", "beta_100%", "Блок", r"a\b"])
_RAW_PATHS = st.sampled_from(["flag", "count", "label", "nat-settings.auto-rule", "meta.note", "arr", "missing"])


@st.composite
def _raw_data_strategy(draw: st.DrawFn) -> dict[str, Any]:
    doc: dict[str, Any] = {}
    if draw(st.booleans()):
        doc["flag"] = draw(st.one_of(st.none(), _SCALAR_VALS))
    if draw(st.booleans()):
        doc["count"] = draw(st.one_of(st.none(), _SCALAR_VALS))
    if draw(st.booleans()):
        doc["label"] = draw(st.one_of(st.none(), _SCALAR_VALS))
    if draw(st.booleans()):
        doc["nat-settings"] = {
            "auto-rule": draw(st.one_of(st.none(), st.booleans(), st.integers(0, 1), st.just("true")))
        }
    if draw(st.booleans()):
        doc["meta"] = {"note": draw(st.one_of(st.none(), _SCALAR_VALS))}
    if draw(st.booleans()):
        doc["arr"] = draw(st.lists(_SCALAR_VALS, min_size=0, max_size=4))
    return doc


@st.composite
def _raw_filter_strategy(draw: st.DrawFn) -> RawFilter:
    path = draw(_RAW_PATHS)
    op = draw(
        st.sampled_from(
            ["eq", "ne", "contains", "icontains", "in", "exists", "any_eq", "any_contains", "any_icontains"]
        )
    )
    if op == "exists":
        return RawFilter(path=path, op="exists", value=draw(st.booleans()))
    if op in ("eq", "ne"):
        return RawFilter(path=path, op=op, value=draw(st.one_of(st.none(), _SCALAR_VALS)))
    if op in ("contains", "icontains", "any_contains", "any_icontains"):
        needle = draw(st.sampled_from(["a", "A", "100%", "_", "\\", "блок", "Блок", "tru", "Al"]))
        return RawFilter(path=path, op=op, value=needle)
    if op == "any_eq":
        return RawFilter(path=path, op="any_eq", value=draw(_SCALAR_VALS))
    return RawFilter(path=path, op="in", value=draw(st.lists(_SCALAR_VALS, min_size=0, max_size=3)))


@st.composite
def _object_oracle_case(draw: st.DrawFn) -> tuple[list[CPObject], ObjectQuery]:
    n = draw(st.integers(min_value=0, max_value=10))
    names_pool = ["web_01", "WEB_100%", "db_alpha", "Сервер_1", r"node\a", "srv[0]"]
    objs: list[CPObject] = []
    for i in range(n):
        objs.append(
            CPObject(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"prop-obj-{i}")),
                name=draw(st.sampled_from(names_pool)) + f"_{i}",
                type=draw(st.sampled_from(["host", "network", "group"])),
                mgmt_name=draw(st.sampled_from(["mds1", "mds2"])),
                domain_name=draw(st.sampled_from(["Corp", "Branch", "Global"])),
                tags=draw(
                    st.lists(st.sampled_from(["Prod", "Dev", "Web", "Core"]), min_size=0, max_size=2, unique=True)
                ),
                raw_data=draw(_raw_data_strategy()),
            )
        )

    use_domains = draw(st.booleans())
    domain_name = None if use_domains else draw(st.sampled_from([None, "Corp", "Global"]))
    domains = draw(st.sampled_from([None, [], ["Corp"], ["Corp", "Branch"]])) if use_domains else None
    q = ObjectQuery(
        mgmt_name=draw(st.sampled_from([None, "mds1"])),
        domain_name=domain_name,
        domains=domains,
        types=draw(st.sampled_from([None, [], ["host"], ["host", "network"]])),
        tags=draw(st.sampled_from([None, [], ["prod"], ["Web", "Core"]])),
        name_pattern=draw(
            st.sampled_from(
                [None, "web", "WEB_*", "100%", "сервер*", r"node\a*", "srv[0]*", "*_0", "mds1:Corp:web", "*:Corp:*"]
            )
        ),
        match_identifiers=draw(st.booleans()),
        exclude_global=draw(st.booleans()),
        raw_filters=draw(st.lists(_raw_filter_strategy(), min_size=0, max_size=2)),
        limit=draw(st.sampled_from([None, 0, 1, 3, 10])),
        offset=draw(st.integers(min_value=0, max_value=4)),
        order_by=draw(st.sampled_from([("name", "uid"), ("-name",), ("type", "-uid"), ("domain_name", "name")])),
    )
    return objs, q


@st.composite
def _service_oracle_case(draw: st.DrawFn) -> tuple[list[CPService], ServiceQuery]:
    n = draw(st.integers(min_value=0, max_value=8))
    svcs: list[CPService] = []
    for i in range(n):
        svcs.append(
            CPService(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"prop-svc-{i}")),
                name=draw(st.sampled_from(["https", "dns_53", "Сервис", "app_100%"])) + f"_{i}",
                type=draw(st.sampled_from(["service-tcp", "service-udp", "service-icmp"])),
                mgmt_name="mds1",
                domain_name=draw(st.sampled_from(["Corp", "Global"])),
                port=draw(st.sampled_from([None, "80", "443", "53"])),
                protocol=draw(st.sampled_from([None, "", "TCP", "UDP", "ICMP"])),
                tags=draw(st.lists(st.sampled_from(["Web", "Core"]), min_size=0, max_size=2, unique=True)),
                raw_data=draw(_raw_data_strategy()),
            )
        )
    q = ServiceQuery(
        mgmt_name="mds1",
        domain_name=draw(st.sampled_from([None, "Corp"])),
        types=draw(st.sampled_from([None, ["service-tcp"], ["service-tcp", "service-udp"]])),
        port=draw(st.sampled_from([None, "443", "53"])),
        protocol=draw(st.sampled_from([None, "", "tcp", "UDP"])),
        tags=draw(st.sampled_from([None, ["web"]])),
        name_pattern=draw(st.sampled_from([None, "https", "сервис*", "100%", "mds1:Corp:", "*:Corp:*"])),
        match_identifiers=draw(st.booleans()),
        exclude_global=draw(st.booleans()),
        raw_filters=draw(st.lists(_raw_filter_strategy(), min_size=0, max_size=2)),
        limit=draw(st.sampled_from([None, 0, 2, 5])),
        offset=draw(st.integers(min_value=0, max_value=3)),
        order_by=draw(st.sampled_from([("name", "uid"), ("-name",), ("type",)])),
    )
    return svcs, q


# ---------------------------------------------------------------------------
# Property Tests
# ---------------------------------------------------------------------------


@pytest.mark.spec("SCN-CACHE-033-1")
@pytest.mark.spec("SCN-CACHE-033-2")
@pytest.mark.invariant("INV-CACHE-001")
@given(case=_object_oracle_case())
def test_sqlite_object_query_matches_independent_oracle(case: tuple[list[CPObject], ObjectQuery]) -> None:
    objs, q = case
    expected = _oracle_eval_objects(objs, q)

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        try:
            if objs:
                await cache.upsert_objects(objs)
            actual = await cache.get_objects(query=q)
            assert [o.uid for o in actual] == [o.uid for o in expected]
        finally:
            await db.close()

    run_async_isolated(_run)


@pytest.mark.spec("SCN-CACHE-033-1")
@pytest.mark.invariant("INV-CACHE-001")
@given(case=_service_oracle_case())
def test_sqlite_service_query_matches_independent_oracle(case: tuple[list[CPService], ServiceQuery]) -> None:
    svcs, q = case
    expected = _oracle_eval_services(svcs, q)

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        try:
            if svcs:
                await cache.upsert_services(svcs)
            actual = await cache.get_services(query=q)
            assert [s.uid for s in actual] == [s.uid for s in expected]
        finally:
            await db.close()

    run_async_isolated(_run)


@pytest.mark.spec("SCN-CACHE-032-2")
@pytest.mark.invariant("INV-CACHE-002")
@given(
    raw_path=st.text(min_size=0, max_size=40),
    raw_val=st.text(min_size=1, max_size=40),
    op=st.sampled_from(["eq", "ne", "contains", "icontains", "any_contains", "any_icontains"]),
)
def test_raw_filter_fuzzing_path_allowlist_and_zero_sql_injection(raw_path: str, raw_val: str, op: str) -> None:
    is_valid_path = (
        bool(raw_path)
        and len(raw_path) <= RAW_FILTER_MAX_PATH_LENGTH
        and RAW_FILTER_PATH_RE.match(raw_path) is not None
        and len(raw_path.split(".")) <= RAW_FILTER_MAX_DEPTH
    )
    if not is_valid_path:
        with pytest.raises(ValidationError):
            RawFilter(path=raw_path, op=op, value=raw_val)  # type: ignore[arg-type]
        return

    rf = RawFilter(path=raw_path, op=op, value=raw_val)  # type: ignore[arg-type]
    seed_obj = CPObject(
        uid="u-fuzz-1",
        name="fuzz_host",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
        raw_data={"color": "blue", "comments": raw_val},
    )
    q = ObjectQuery(mgmt_name="mds1", domain_name="Corp", raw_filters=[rf])
    expected = _oracle_eval_objects([seed_obj], q)

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        try:
            await cache.upsert_objects([seed_obj])
            actual = await cache.get_objects(query=q)
            assert [o.uid for o in actual] == [o.uid for o in expected]
            # Verify table integrity after arbitrary text bind values.
            all_rows = await cache.get_objects(mgmt_name="mds1", domain_name="Corp")
            assert len(all_rows) == 1
        finally:
            await db.close()

    run_async_isolated(_run)


@pytest.mark.spec("SCN-CACHE-033-3")
@pytest.mark.invariant("INV-CACHE-003")
@given(
    case=_object_oracle_case(),
    del_idx=st.integers(min_value=0, max_value=9),
    add_flag=st.booleans(),
)
def test_write_session_overlay_query_parity_with_limit_offset(
    case: tuple[list[CPObject], ObjectQuery],
    del_idx: int,
    add_flag: bool,
) -> None:
    objs, q = case
    # Scope overlay to mds1:Corp
    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-prop-overlay", server_ip="127.0.0.1")
    overlay_merged: dict[str, CPObject] = {o.id: o for o in objs}

    corp_objs = [o for o in objs if o.mgmt_name == "mds1" and o.domain_name == "Corp"]
    if corp_objs:
        victim = corp_objs[del_idx % len(corp_objs)]
        ws.overlay.record_object_delete(uid=victim.uid, name=victim.name, obj_type=victim.type)
        overlay_merged.pop(victim.id, None)

    added = CPObject(
        uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, "overlay-added-obj")),
        name="aaa_overlay_web",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
        tags=["Prod"],
        raw_data={"flag": add_flag, "nat-settings": {"auto-rule": add_flag}},
    )
    ws.overlay.record_object_upsert(added)
    overlay_merged[added.id] = added

    expected = _oracle_eval_objects(list(overlay_merged.values()), q)

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        locks = SqlLockAdapter(db)
        dom_svc = DomainService(settings=_SHARED_SETTINGS, api=_SHARED_MOCK, cache=cache)
        coord = DomainSyncCoordinator(
            settings=_SHARED_SETTINGS,
            api=_SHARED_MOCK,
            cache=cache,
            lock_port=locks,
            domain_service=dom_svc,
        )
        obj_svc = ObjectService(settings=_SHARED_SETTINGS, api=_SHARED_MOCK, cache=cache, coordinator=coord)
        try:
            if objs:
                await cache.upsert_objects(objs)
            with write_session_context(ws):
                actual = await obj_svc.get_objects(query=q, cache_mode="cache")
            assert [o.uid for o in actual] == [o.uid for o in expected]
        finally:
            await db.close()

    run_async_isolated(_run)


@st.composite
def _mixed_shared_object_oracle_case(draw: st.DrawFn) -> tuple[list[CPObject], ObjectQuery]:
    """Generate mixed local + Global + Check Point Data + IPS Data datasets with shared UIDs across domains."""
    names_pool = ["web_01", "WEB_100%", "Сервер_Юникод", r"node\a", "dmz_net"]
    objs: list[CPObject] = []

    n_local = draw(st.integers(min_value=0, max_value=4))
    for i in range(n_local):
        dom = draw(st.sampled_from(["Corp", "Branch"]))
        objs.append(
            CPObject(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"mix-loc-obj-{i}")),
                name=draw(st.sampled_from(names_pool)) + f"_L{i}",
                type=draw(st.sampled_from(["host", "network", "group"])),
                mgmt_name="mds1",
                domain_name=dom,
                original_domain=dom,
                tags=draw(st.lists(st.sampled_from(["Prod", "Web", "Core"]), min_size=0, max_size=2, unique=True)),
                raw_data={
                    **draw(_raw_data_strategy()),
                    "domain": {"domain-type": "domain", "name": dom},
                },
            )
        )

    n_shared = draw(st.integers(min_value=1, max_value=5))
    for i in range(n_shared):
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"mix-shr-obj-{i}"))
        name = draw(st.sampled_from(names_pool)) + f"_S{i}"
        obj_type = draw(st.sampled_from(["host", "network", "group"]))
        kind = draw(st.sampled_from(["global domain", "data domain"]))
        if kind == "global domain":
            raw_dom = {"domain-type": "global domain", "name": "Global"}
            orig_dom = "Global"
            candidate_doms = ["Global", "Corp", "Branch"]
        else:
            data_name = draw(st.sampled_from(["Check Point Data", "IPS Data"]))
            raw_dom = {"domain-type": "data domain", "name": data_name}
            orig_dom = data_name
            candidate_doms = ["Corp", "Branch", "Global"]

        chosen_doms = draw(st.lists(st.sampled_from(candidate_doms), min_size=1, max_size=3, unique=True))
        tags = draw(st.lists(st.sampled_from(["Prod", "Web", "Core"]), min_size=0, max_size=2, unique=True))
        raw = {**draw(_raw_data_strategy()), "domain": raw_dom}

        for dom in chosen_doms:
            eff_orig = dom if (kind == "data domain" and draw(st.booleans())) else orig_dom
            objs.append(
                CPObject(
                    id=f"mds1:{dom}:{uid}",
                    object_id=f"mds1:{dom}:{name}",
                    uid=uid,
                    name=name,
                    type=obj_type,
                    mgmt_name="mds1",
                    domain_name=dom,
                    original_domain=eff_orig,
                    tags=tags,
                    raw_data=raw,
                )
            )

    use_domains = draw(st.booleans())
    domain_name = None if use_domains else draw(st.sampled_from([None, "Corp", "Branch", "Global"]))
    domains = draw(st.sampled_from([None, ["Corp"], ["Corp", "Branch"], ["Global", "Corp"]])) if use_domains else None
    use_ci = draw(st.booleans())
    names_filter = None
    if draw(st.booleans()) and objs:
        sample_name = objs[0].name
        names_filter = [
            sample_name.lower() if use_ci else sample_name,
            "сервер_юникод_s0" if use_ci else "Сервер_Юникод_S0",
        ]

    q = ObjectQuery(
        mgmt_name="mds1",
        domain_name=domain_name,
        domains=domains,
        types=draw(st.sampled_from([None, ["host"], ["host", "network"]])),
        names=names_filter,
        case_insensitive=use_ci,
        tags=draw(st.sampled_from([None, ["prod"], ["Web", "Core"]])),
        name_pattern=draw(st.sampled_from([None, "web", "WEB_*", "сервер*", "100%", r"node\a*", "*:Corp:*"])),
        match_identifiers=draw(st.booleans()),
        exclude_global=draw(st.booleans()),
        raw_filters=draw(st.lists(_raw_filter_strategy(), min_size=0, max_size=2)),
        limit=draw(st.sampled_from([None, 0, 2, 6])),
        offset=draw(st.integers(min_value=0, max_value=3)),
        order_by=draw(
            st.sampled_from(
                [
                    ("name", "domain_name", "uid"),
                    ("-name", "domain_name"),
                    ("type", "domain_name", "-uid"),
                    ("domain_name", "name"),
                ]
            )
        ),
    )
    return objs, q


@st.composite
def _mixed_shared_service_oracle_case(draw: st.DrawFn) -> tuple[list[CPService], ServiceQuery]:
    """Generate mixed local + Check Point Data + IPS Data + Global services with shared UIDs."""
    names_pool = ["https", "dns_53", "Сервис_Юни", "app_100%"]
    svcs: list[CPService] = []

    for i in range(draw(st.integers(min_value=0, max_value=3))):
        dom = draw(st.sampled_from(["Corp", "Branch"]))
        svcs.append(
            CPService(
                uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, f"mix-loc-svc-{i}")),
                name=draw(st.sampled_from(names_pool)) + f"_L{i}",
                type=draw(st.sampled_from(["service-tcp", "service-udp"])),
                mgmt_name="mds1",
                domain_name=dom,
                original_domain=dom,
                port=draw(st.sampled_from([None, "80", "443", "53"])),
                protocol=draw(st.sampled_from([None, "TCP", "UDP"])),
                tags=draw(st.lists(st.sampled_from(["Web", "Core"]), min_size=0, max_size=2, unique=True)),
                raw_data=draw(_raw_data_strategy()),
            )
        )

    for i in range(draw(st.integers(min_value=1, max_value=4))):
        uid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"mix-shr-svc-{i}"))
        name = draw(st.sampled_from(names_pool)) + f"_S{i}"
        svc_type = draw(st.sampled_from(["service-tcp", "service-group"]))
        data_dom = draw(st.sampled_from(["Check Point Data", "IPS Data", "Global"]))
        dom_type = "global domain" if data_dom == "Global" else "data domain"
        port = draw(st.sampled_from([None, "80", "443"]))
        protocol = draw(st.sampled_from([None, "TCP", "UDP"]))
        tags = draw(st.lists(st.sampled_from(["Web", "Core"]), min_size=0, max_size=2, unique=True))
        raw = {**draw(_raw_data_strategy()), "domain": {"domain-type": dom_type, "name": data_dom}}

        chosen_doms = draw(st.lists(st.sampled_from(["Global", "Corp", "Branch"]), min_size=1, max_size=3, unique=True))
        for dom in chosen_doms:
            svcs.append(
                CPService(
                    id=f"mds1:{dom}:{uid}",
                    service_id=f"mds1:{dom}:{name}",
                    uid=uid,
                    name=name,
                    type=svc_type,
                    mgmt_name="mds1",
                    domain_name=dom,
                    original_domain=data_dom,
                    port=port,
                    protocol=protocol,
                    tags=tags,
                    raw_data=raw,
                )
            )

    use_ci = draw(st.booleans())
    q = ServiceQuery(
        mgmt_name="mds1",
        domain_name=draw(st.sampled_from([None, "Corp", "Global"])),
        types=draw(st.sampled_from([None, ["service-tcp"], ["service-tcp", "service-group"]])),
        port=draw(st.sampled_from([None, "443", "80"])),
        protocol=draw(st.sampled_from([None, "tcp", "UDP"])),
        case_insensitive=use_ci,
        tags=draw(st.sampled_from([None, ["web"]])),
        name_pattern=draw(st.sampled_from([None, "https", "сервис*", "100%", "mds1:Corp:", "*:Corp:*"])),
        match_identifiers=draw(st.booleans()),
        exclude_global=draw(st.booleans()),
        raw_filters=draw(st.lists(_raw_filter_strategy(), min_size=0, max_size=2)),
        limit=draw(st.sampled_from([None, 0, 2, 5])),
        offset=draw(st.integers(min_value=0, max_value=3)),
        order_by=draw(
            st.sampled_from([("name", "domain_name", "uid"), ("-name", "domain_name"), ("type", "domain_name")])
        ),
    )
    return svcs, q


@pytest.mark.spec("SCN-CACHE-037-2")
@pytest.mark.invariant("INV-CACHE-001", "INV-CACHE-003")
@given(
    obj_case=_mixed_shared_object_oracle_case(),
    svc_case=_mixed_shared_service_oracle_case(),
    add_flag=st.booleans(),
)
def test_mixed_local_and_shared_queries_and_overlay_match_reference_oracle(
    obj_case: tuple[list[CPObject], ObjectQuery],
    svc_case: tuple[list[CPService], ServiceQuery],
    add_flag: bool,
) -> None:
    """Mixed local + Global + Check Point Data + IPS Data datasets match reference oracle across all hydrated fields."""
    objs, obj_q = obj_case
    svcs, svc_q = svc_case

    ws = WriteSession(mgmt_name="mds1", domain_name="Corp", sid="s-mix-overlay", server_ip="127.0.0.1")
    overlay_objs: dict[str, CPObject] = {o.id: o for o in objs}
    corp_objs = [o for o in objs if o.mgmt_name == "mds1" and o.domain_name == "Corp"]
    if corp_objs:
        victim = corp_objs[0]
        ws.overlay.record_object_delete(uid=victim.uid, name=victim.name, obj_type=victim.type)
        overlay_objs.pop(victim.id, None)
    added_obj = CPObject(
        uid=str(uuid.uuid5(uuid.NAMESPACE_DNS, "mix-overlay-added")),
        name="aaa_mix_overlay_host",
        type="host",
        mgmt_name="mds1",
        domain_name="Corp",
        original_domain="Global",
        tags=["Prod"],
        raw_data={"flag": add_flag, "domain": {"domain-type": "global domain", "name": "Global"}},
    )
    ws.overlay.record_object_upsert(added_obj)
    overlay_objs[added_obj.id] = added_obj

    expected_objs = _oracle_eval_objects(objs, obj_q)
    expected_overlay_objs = _oracle_eval_objects(list(overlay_objs.values()), obj_q)
    expected_svcs = _oracle_eval_services(svcs, svc_q)

    def _obj_proj(o: CPObject) -> tuple[Any, ...]:
        return (o.id, o.object_id, o.uid, o.name, o.type, o.mgmt_name, o.domain_name, o.original_domain)

    def _svc_proj(s: CPService) -> tuple[Any, ...]:
        return (s.id, s.service_id, s.uid, s.name, s.type, s.mgmt_name, s.domain_name, s.original_domain)

    async def _run() -> None:
        db = DatabaseManager("sqlite+aiosqlite:///:memory:")
        await db.initialize()
        cache = SqlCacheAdapter(db)
        locks = SqlLockAdapter(db)
        dom_svc = DomainService(settings=_SHARED_SETTINGS, api=_SHARED_MOCK, cache=cache)
        coord = DomainSyncCoordinator(
            settings=_SHARED_SETTINGS,
            api=_SHARED_MOCK,
            cache=cache,
            lock_port=locks,
            domain_service=dom_svc,
        )
        obj_svc = ObjectService(settings=_SHARED_SETTINGS, api=_SHARED_MOCK, cache=cache, coordinator=coord)
        try:
            if objs:
                await cache.upsert_objects(objs)
            if svcs:
                await cache.upsert_services(svcs)

            actual_objs = await cache.get_objects(query=obj_q)
            assert [_obj_proj(o) for o in actual_objs] == [_obj_proj(o) for o in expected_objs]

            with write_session_context(ws):
                actual_overlay_objs = await obj_svc.get_objects(query=obj_q, cache_mode="cache")
            assert [_obj_proj(o) for o in actual_overlay_objs] == [_obj_proj(o) for o in expected_overlay_objs]

            actual_svcs = await cache.get_services(query=svc_q)
            assert [_svc_proj(s) for s in actual_svcs] == [_svc_proj(s) for s in expected_svcs]
        finally:
            await db.close()

    run_async_isolated(_run)
