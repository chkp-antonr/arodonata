"""Unit tests for SQLite & PostgreSQL cache query compilation (`query_compiler.py`)."""

from __future__ import annotations

import pytest
from sqlalchemy.dialects import postgresql, sqlite

from arodonata.adapters.storage.cache.query_compiler import (
    compile_object_query,
    compile_service_query,
    escape_like_literal,
    name_pattern_to_like,
)
from arodonata.core.models.query import ObjectQuery, RawFilter, ServiceQuery


@pytest.mark.spec("SCN-CACHE-033-4")
def test_postgresql_compilation_uses_parameterized_jsonb_and_no_interpolation() -> None:
    pg_dialect = postgresql.dialect()
    sentinel = "'; DROP TABLE arodonata_objects; --"
    q = ObjectQuery(
        mgmt_name="mds1",
        domain_name="Corp",
        types=["host"],
        name_pattern="web_%_?*",
        raw_filters=[
            RawFilter(path="nat-settings.auto-rule", op="eq", value=True),
            RawFilter(path="comments", op="ne", value=sentinel),
            RawFilter(path="ipv4-address", op="contains", value="10.0"),
            RawFilter(path="comments", op="icontains", value="PROD_%"),
            RawFilter(path="color", op="in", value=["blue", 1, True]),
            RawFilter(path="meta.owner", op="exists", value=True),
            RawFilter(path="meta.deprecated", op="exists", value=False),
        ],
        limit=10,
        offset=5,
        order_by=["-name"],
    )
    compiled = compile_object_query(q, dialect_name="postgresql")
    assert not compiled.needs_post_filter
    assert not compiled.short_circuit_empty

    sql_compiled = compiled.stmt.compile(dialect=pg_dialect)
    sql_text = str(sql_compiled)
    params = sql_compiled.params

    # No user value string interpolation in SQL text.
    assert sentinel not in sql_text
    assert "DROP TABLE" not in sql_text
    assert "UNION ALL" in sql_text
    assert "NOT (EXISTS" in sql_text
    assert "JOIN arodonata_shared_objects" in sql_text
    assert "CAST(arodonata_objects.raw_data AS JSONB)" in sql_text
    assert "CAST(arodonata_shared_objects.raw_data AS JSONB)" in sql_text
    assert "jsonb_extract_path(" in sql_text
    assert "jsonb_typeof(" in sql_text
    assert "jsonb_extract_path_text(" in sql_text
    assert "ESCAPE '\\'" in sql_text or "ESCAPE" in sql_text
    assert "LIMIT" in sql_text
    assert "OFFSET" in sql_text
    assert "ORDER BY arodonata_objects_union.name DESC, arodonata_objects_union.uid ASC" in sql_text

    # Sentinel value and JSON-encoded scalars live strictly in bind parameters.
    assert any(isinstance(v, str) and sentinel in v for v in params.values())
    assert "true" in params.values()
    assert "1" in params.values()

    # Global-only scope omits the local branch entirely and compiles a single shared+ref branch.
    q_global = ObjectQuery(mgmt_name="mds1", domain_name="Global", types=["host"], limit=5)
    global_sql = str(compile_object_query(q_global, dialect_name="postgresql").stmt.compile(dialect=pg_dialect))
    assert "UNION ALL" not in global_sql
    assert "FROM arodonata_object_refs" in global_sql
    assert "arodonata_objects " not in global_sql


@pytest.mark.spec("SCN-CACHE-033-4")
def test_postgresql_service_query_compiles_port_protocol_and_array_post_filter() -> None:
    pg_dialect = postgresql.dialect()
    q = ServiceQuery(
        mgmt_name="mds1",
        port="443",
        protocol="TCP",
        raw_filters=[RawFilter(path="members", op="any_eq", value="u1")],
        limit=20,
        offset=2,
    )
    compiled = compile_service_query(q, dialect_name="postgresql")
    assert compiled.needs_post_filter
    sql_text = str(compiled.stmt.compile(dialect=pg_dialect))
    assert "UNION ALL" in sql_text
    assert "arodonata_services.port =" in sql_text
    assert "arodonata_shared_services.port =" in sql_text
    assert "lower(arodonata_services.protocol) =" in sql_text
    assert "lower(arodonata_shared_services.protocol) =" in sql_text
    assert "jsonb_typeof(" in sql_text
    # LIMIT / OFFSET must be omitted when post-filter is active.
    assert "LIMIT" not in sql_text
    assert "OFFSET" not in sql_text


@pytest.mark.spec("SCN-CACHE-033-2")
def test_sqlite_compilation_uses_json_type_and_defers_unicode_case_folding() -> None:
    sq_dialect = sqlite.dialect()
    q = ObjectQuery(
        raw_filters=[
            RawFilter(path="flag", op="eq", value=True),
            RawFilter(path="count", op="eq", value=1),
            RawFilter(path="label", op="eq", value="true"),
            RawFilter(path="note", op="contains", value="Case"),
        ],
    )
    compiled = compile_object_query(q, dialect_name="sqlite")
    assert not compiled.needs_post_filter
    sql_text = str(compiled.stmt.compile(dialect=sq_dialect))
    assert "json_type(" in sql_text
    assert "json_extract(" in sql_text
    assert "instr(" in sql_text

    # Non-ASCII name_pattern or icontains defers to Python post-filter on SQLite.
    q_uni_name = ObjectQuery(name_pattern="Сервер*", limit=5)
    c_uni_name = compile_object_query(q_uni_name, dialect_name="sqlite")
    assert c_uni_name.needs_post_filter
    assert "LIMIT" not in str(c_uni_name.stmt.compile(dialect=sq_dialect))

    q_uni_ic = ObjectQuery(raw_filters=[RawFilter(path="comments", op="icontains", value="Блок")], limit=5)
    c_uni_ic = compile_object_query(q_uni_ic, dialect_name="sqlite")
    assert c_uni_ic.needs_post_filter


def test_like_escaping_and_short_circuit_empty() -> None:
    assert escape_like_literal(r"a\b%c_d") == r"a\\b\%c\_d"
    assert name_pattern_to_like("100%_raw") == r"%100\%\_raw%"
    assert name_pattern_to_like("web_%_*_?") == r"web\_\%\_%\_" + "_"

    assert compile_object_query(ObjectQuery(types=[])).short_circuit_empty
    assert compile_object_query(ObjectQuery(limit=0)).short_circuit_empty
    assert compile_object_query(ObjectQuery(raw_filters=[RawFilter(path="a", op="in", value=[])])).short_circuit_empty


@pytest.mark.spec("SCN-CACHE-036-1")
def test_case_insensitive_in_compilation_for_postgresql_and_sqlite_udf() -> None:
    pg_dialect = postgresql.dialect()
    sq_dialect = sqlite.dialect()

    # Pure ASCII: both dialects emit parameterized lower(...) IN (...), zero post-filter.
    q_ascii = ObjectQuery(names=["Web_A"], uids=["UID-1"], case_insensitive=True)
    c_pg = compile_object_query(q_ascii, dialect_name="postgresql")
    c_sq = compile_object_query(q_ascii, dialect_name="sqlite")
    assert not c_pg.needs_post_filter
    assert not c_sq.needs_post_filter
    pg_sql = str(c_pg.stmt.compile(dialect=pg_dialect))
    sq_sql = str(c_sq.stmt.compile(dialect=sq_dialect))
    assert "lower(arodonata_objects.name) IN" in pg_sql
    assert "lower(arodonata_objects.uid) IN" in pg_sql
    assert "lower(arodonata_objects.name) IN" in sq_sql
    assert "lower(arodonata_objects.uid) IN" in sq_sql

    # Non-ASCII: PostgreSQL uses lower(...) IN (...); SQLite uses arodonata_lower(...) IN (...) (no post-filter).
    q_uni = ServiceQuery(names=["Сервер_Юникод"], uids=["UID-Кирилл"], case_insensitive=True)
    c_uni_pg = compile_service_query(q_uni, dialect_name="postgresql")
    c_uni_sq = compile_service_query(q_uni, dialect_name="sqlite")
    assert not c_uni_pg.needs_post_filter
    assert not c_uni_sq.needs_post_filter
    assert "lower(arodonata_services.name) IN" in str(c_uni_pg.stmt.compile(dialect=pg_dialect))
    assert "lower(arodonata_shared_services.name) IN" in str(c_uni_pg.stmt.compile(dialect=pg_dialect))
    sq_uni_sql = str(c_uni_sq.stmt.compile(dialect=sq_dialect))
    assert "arodonata_lower(arodonata_services.name) IN" in sq_uni_sql
    assert "arodonata_lower(arodonata_shared_services.name) IN" in sq_uni_sql
    assert "arodonata_lower(arodonata_service_refs.uid) IN" in sq_uni_sql


@pytest.mark.spec("SCN-CACHE-040-3")
def test_match_identifiers_pushes_composite_identifier_predicates_on_both_branches() -> None:
    """SCN-CACHE-040-3: `match_identifiers` ORs `id` and the composite id columns on local and shared branches."""
    for dialect in (sqlite.dialect(), postgresql.dialect()):
        q = ObjectQuery(name_pattern="mds1:Corp:web", match_identifiers=True, limit=5)
        compiled = compile_object_query(q, dialect_name=dialect.name)
        assert not compiled.needs_post_filter
        sql_text = str(compiled.stmt.compile(dialect=dialect)).lower()
        assert "lower(arodonata_objects.name) like" in sql_text
        assert "lower(arodonata_objects.id) like" in sql_text
        assert "lower(arodonata_objects.object_id) like" in sql_text
        # Shared branch derives the composite identifier from the ref projection with COALESCE guards.
        assert "coalesce(arodonata_object_refs.mgmt_name" in sql_text
        assert "coalesce(arodonata_shared_objects.name" in sql_text
        assert "||" in sql_text

        svc_q = ServiceQuery(name_pattern="mds1:Corp:s", match_identifiers=True, limit=5)
        svc_sql = str(compile_service_query(svc_q, dialect_name=dialect.name).stmt.compile(dialect=dialect)).lower()
        assert "lower(arodonata_services.service_id) like" in svc_sql
        assert "coalesce(arodonata_service_refs.mgmt_name" in svc_sql

    plain = ObjectQuery(name_pattern="mds1:Corp:web", limit=5)
    plain_sql = str(
        compile_object_query(plain, dialect_name="postgresql").stmt.compile(dialect=postgresql.dialect())
    ).lower()
    assert "object_id) like" not in plain_sql
    assert "coalesce(arodonata_object_refs.mgmt_name" not in plain_sql

    uni = ServiceQuery(name_pattern="сервер*", match_identifiers=True, port="443", limit=5)
    assert compile_service_query(uni, dialect_name="sqlite").needs_post_filter
