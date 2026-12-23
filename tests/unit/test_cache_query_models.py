"""Unit tests for typed cache query models (`RawFilter`, `ObjectQuery`, `ServiceQuery`) and evaluators."""

from __future__ import annotations

import math

import pytest

import arodonata
from arodonata import ObjectQuery, RawFilter, ServiceQuery
from arodonata.core.errors import ValidationError
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import (
    matches_name_pattern,
    matches_object_query,
    matches_raw_filter,
    matches_service_query,
    sort_entities_by_order,
)
from arodonata.core.models.services import CPService


@pytest.mark.spec("SCN-CACHE-032-1")
def test_raw_filter_and_queries_construct_cleanly_and_are_exported() -> None:
    assert arodonata.RawFilter is RawFilter
    assert arodonata.ObjectQuery is ObjectQuery
    assert arodonata.ServiceQuery is ServiceQuery

    filters = (
        RawFilter(path="ipv4-address", op="eq", value="10.0.0.1"),
        RawFilter(path="nat-settings.auto-rule", op="eq", value=True),
        RawFilter(path="comments", op="ne", value="deprecated"),
        RawFilter(path="comments", op="contains", value="prod"),
        RawFilter(path="comments", op="icontains", value="PROD"),
        RawFilter(path="color", op="in", value=["blue", "red"]),
        RawFilter(path="nat-settings.method", op="exists"),
        RawFilter(path="meta.codes", op="any_eq", value=42),
        RawFilter(path="meta.labels", op="any_contains", value="eu-"),
        RawFilter(path="meta.labels", op="any_icontains", value="EU-"),
    )
    assert filters[1].segments == ("nat-settings", "auto-rule")
    assert filters[6].value is True

    oq = ObjectQuery(
        mgmt_name="mds1",
        domains=["DomA", "DomB"],
        types=["host", "network"],
        names=["h1"],
        uids=["u1"],
        tags=["Prod"],
        name_pattern="web*",
        exclude_global=True,
        raw_filters=filters,
        limit=25,
        offset=5,
        order_by=["-name", "uid"],
    )
    assert oq.domains == ("DomA", "DomB")
    assert oq.raw_filters == filters
    assert oq.order_by == ("-name", "uid")

    sq = ServiceQuery(
        mgmt_name="mds1",
        domain_name="DomA",
        port="443",
        protocol="TCP",
        raw_filters=[{"path": "session-timeout", "op": "eq", "value": 3600}],  # type: ignore[arg-type]
    )
    assert sq.port == "443"
    assert sq.protocol == "TCP"
    assert sq.raw_filters[0].value == 3600


@pytest.mark.spec("SCN-CACHE-032-2")
@pytest.mark.parametrize(
    ("kwargs",),
    [
        ({"path": "", "op": "exists"},),
        ({"path": "a..b", "op": "exists"},),
        ({"path": ".leading", "op": "exists"},),
        ({"path": "trailing.", "op": "exists"},),
        ({"path": "$.ipv4", "op": "exists"},),
        ({"path": "items[0]", "op": "exists"},),
        ({"path": "foo bar", "op": "exists"},),
        ({"path": "foo'bar", "op": "exists"},),
        ({"path": 'foo"bar', "op": "exists"},),
        ({"path": "foo\n", "op": "exists"},),
        ({"path": "a" * 129, "op": "exists"},),
        ({"path": "a.b.c.d.e.f.g.h.i", "op": "exists"},),
        ({"path": "color", "op": "regex", "value": ".*"},),
        ({"path": "color", "op": "eq", "value": {"nested": 1}},),
        ({"path": "color", "op": "eq", "value": [1, 2]},),
        ({"path": "color", "op": "eq", "value": math.nan},),
        ({"path": "color", "op": "ne", "value": math.inf},),
        ({"path": "color", "op": "contains", "value": ""},),
        ({"path": "color", "op": "contains", "value": 123},),
        ({"path": "color", "op": "icontains", "value": ""},),
        ({"path": "color", "op": "in", "value": "blue"},),
        ({"path": "color", "op": "in", "value": [{"bad": 1}]},),
        ({"path": "color", "op": "exists", "value": "yes"},),
        ({"path": "color", "op": "any_eq", "value": None},),
        ({"path": "color", "op": "any_contains", "value": ""},),
        ({"path": "color", "op": "any_icontains", "value": 42},),
        ({"path": "color", "op": "eq", "value": "red", "extra_field": 1},),
    ],
)
def test_raw_filter_invalid_inputs_raise_validation_error(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RawFilter(**kwargs)  # type: ignore[arg-type]


@pytest.mark.spec("SCN-CACHE-032-3")
@pytest.mark.parametrize(
    ("cls", "kwargs"),
    [
        (ObjectQuery, {"domain_name": "A", "domains": ["A"]}),
        (ObjectQuery, {"limit": -1}),
        (ObjectQuery, {"offset": -1}),
        (ObjectQuery, {"limit": True}),
        (ObjectQuery, {"order_by": []}),
        (ObjectQuery, {"order_by": ["raw_data"]}),
        (ObjectQuery, {"order_by": ["-nonexistent"]}),
        (ObjectQuery, {"types": "host"}),
        (ObjectQuery, {"raw_filters": "not-a-list"}),
        (ObjectQuery, {"unknown_param": 1}),
        (ServiceQuery, {"domain_name": "A", "domains": ["B"]}),
        (ServiceQuery, {"port": 443}),
        (ServiceQuery, {"protocol": 6}),
        (ObjectQuery, {"case_insensitive": "true"}),
        (ObjectQuery, {"case_insensitive": 1}),
        (ObjectQuery, {"case_insensitive": None}),
        (ServiceQuery, {"case_insensitive": "yes"}),
    ],
)
def test_query_invalid_configurations_fail_closed(
    cls: type[ObjectQuery] | type[ServiceQuery], kwargs: dict[str, object]
) -> None:
    with pytest.raises(ValidationError):
        cls(**kwargs)  # type: ignore[arg-type]


def test_pure_python_evaluator_semantics_and_sorting() -> None:
    raw = {
        "flag": True,
        "count": 1,
        "label": "true",
        "empty": None,
        "nested": {"note": "Hello World"},
        "arr": [True, 1, "Alpha", "beta-1"],
    }
    assert matches_raw_filter(raw, RawFilter(path="flag", op="eq", value=True))
    assert not matches_raw_filter(raw, RawFilter(path="flag", op="eq", value=1))
    assert not matches_raw_filter(raw, RawFilter(path="count", op="eq", value=True))
    assert matches_raw_filter(raw, RawFilter(path="count", op="eq", value=1))
    assert not matches_raw_filter(raw, RawFilter(path="label", op="eq", value=True))
    assert matches_raw_filter(raw, RawFilter(path="empty", op="eq", value=None))
    assert matches_raw_filter(raw, RawFilter(path="missing", op="eq", value=None))
    assert not matches_raw_filter(raw, RawFilter(path="missing", op="ne", value="x"))
    assert not matches_raw_filter(raw, RawFilter(path="empty", op="ne", value="x"))
    assert matches_raw_filter(raw, RawFilter(path="label", op="ne", value="false"))
    assert matches_raw_filter(raw, RawFilter(path="label", op="ne", value=None))
    assert not matches_raw_filter(raw, RawFilter(path="empty", op="exists", value=True))
    assert matches_raw_filter(raw, RawFilter(path="empty", op="exists", value=False))
    assert matches_raw_filter(raw, RawFilter(path="nested.note", op="contains", value="World"))
    assert not matches_raw_filter(raw, RawFilter(path="nested.note", op="contains", value="world"))
    assert matches_raw_filter(raw, RawFilter(path="nested.note", op="icontains", value="world"))
    assert matches_raw_filter(raw, RawFilter(path="arr", op="any_eq", value=True))
    assert matches_raw_filter(raw, RawFilter(path="arr", op="any_contains", value="Alpha"))
    assert not matches_raw_filter(raw, RawFilter(path="arr", op="any_contains", value="alpha"))
    assert matches_raw_filter(raw, RawFilter(path="arr", op="any_icontains", value="alpha"))

    assert matches_name_pattern("web_100%[prod]", "web_100%[prod]")
    assert matches_name_pattern("web_01", "WEB_??")
    assert not matches_name_pattern("web_01", "web_?")

    o1 = CPObject(uid="u2", name="b", type="host", mgmt_name="m", domain_name="d", tags=["Prod"], raw_data=raw)
    o2 = CPObject(uid="u1", name="a", type="host", mgmt_name="m", domain_name="d", tags=["Dev"], raw_data={})
    assert matches_object_query(o1, ObjectQuery(tags=["prod"]))
    assert not matches_object_query(o2, ObjectQuery(tags=["prod"]))
    assert [o.uid for o in sort_entities_by_order([o1, o2], ("name",))] == ["u1", "u2"]
    assert [o.uid for o in sort_entities_by_order([o1, o2], ("-name",))] == ["u2", "u1"]

    s1 = CPService(
        uid="s1", name="https", type="service-tcp", mgmt_name="m", domain_name="d", port="443", protocol="TCP"
    )
    s_none = CPService(uid="s2", name="icmp", type="service-icmp", mgmt_name="m", domain_name="d", protocol=None)
    s_empty = CPService(uid="s3", name="empty", type="service-other", mgmt_name="m", domain_name="d", protocol="")
    assert matches_service_query(s1, ServiceQuery(port="443", protocol="tcp"))
    assert not matches_service_query(s1, ServiceQuery(port="80", protocol="tcp"))
    assert not matches_service_query(s_none, ServiceQuery(protocol=""))
    assert matches_service_query(s_empty, ServiceQuery(protocol=""))


@pytest.mark.spec("SCN-CACHE-036-1")
def test_case_insensitive_object_and_service_query_evaluators() -> None:
    obj_ascii = CPObject(uid="Uid-AbC-1", name="Web_Server_Alpha", type="host", mgmt_name="m", domain_name="d")
    obj_uni = CPObject(uid="Uid-Юни-2", name="Привет_Сеть", type="network", mgmt_name="m", domain_name="d")
    assert not matches_object_query(obj_ascii, ObjectQuery(names=["web_server_alpha"]))
    assert matches_object_query(obj_ascii, ObjectQuery(names=["web_server_alpha"], case_insensitive=True))
    assert matches_object_query(obj_ascii, ObjectQuery(uids=["uid-abc-1"], case_insensitive=True))
    assert matches_object_query(obj_uni, ObjectQuery(names=["привет_сеть"], case_insensitive=True))
    assert matches_object_query(obj_uni, ObjectQuery(uids=["uid-юни-2"], case_insensitive=True))

    svc = CPService(
        uid="Svc-Uid-1", name="Custom_HTTPS", type="service-tcp", mgmt_name="m", domain_name="d", port="443"
    )
    assert not matches_service_query(svc, ServiceQuery(names=["custom_https"]))
    assert matches_service_query(svc, ServiceQuery(names=["custom_https"], case_insensitive=True))
    assert matches_service_query(svc, ServiceQuery(uids=["svc-uid-1"], case_insensitive=True))


@pytest.mark.spec("SCN-CACHE-040-1")
def test_match_identifiers_and_max_scanned_rows_validate_fail_closed() -> None:
    """SCN-CACHE-040-1: New pushdown fields validate types fail-closed and default to off/unlimited."""
    with pytest.raises(ValidationError, match="max_scanned_rows"):
        ObjectQuery(max_scanned_rows=-1)
    with pytest.raises(ValidationError, match="max_scanned_rows"):
        ServiceQuery(max_scanned_rows="many")
    with pytest.raises(ValidationError, match="match_identifiers"):
        ServiceQuery(match_identifiers="yes")
    assert ObjectQuery(max_scanned_rows=0).max_scanned_rows == 0
    assert ServiceQuery().match_identifiers is False
    assert ServiceQuery().max_scanned_rows is None


@pytest.mark.spec("SCN-CACHE-040-3")
def test_match_identifiers_evaluator_matches_composite_ids_only_when_opted_in() -> None:
    """SCN-CACHE-040-3: The pure-Python evaluator mirrors the SQL identifier widening 1-to-1."""
    obj = CPObject(
        id="mds1:Corp:tok-h",
        mgmt_name="mds1",
        domain_name="Corp",
        uid="tok-h",
        name="hidden-host",
        type="host",
        ipv4_address="10.80.0.1",
    )
    assert not matches_object_query(obj, ObjectQuery(name_pattern="tok-h"))
    assert matches_object_query(obj, ObjectQuery(name_pattern="tok-h", match_identifiers=True))
    svc = CPService(
        id="mds1:Corp:tok-s",
        mgmt_name="mds1",
        domain_name="Corp",
        uid="tok-s",
        name="sneaky-svc",
        type="service-tcp",
        port="8080",
        protocol="tcp",
    )
    assert not matches_service_query(svc, ServiceQuery(name_pattern="mds1:corp:tok-s"))
    assert matches_service_query(svc, ServiceQuery(name_pattern="mds1:corp:tok-s", match_identifiers=True))
