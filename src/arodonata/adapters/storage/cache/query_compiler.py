"""Dialect-aware SQLAlchemy query compiler for `ObjectQuery`, `ServiceQuery`, and `RawFilter`.

Isolated strictly inside `adapters/storage` so `arodonata.core` and downstream callers
never import SQLAlchemy or depend on SQLite/PostgreSQL JSON dialects.
"""

from __future__ import annotations

import json
import typing
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, Table, and_, cast, exists, false, func, literal, not_, or_, select, union_all
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import aliased
from sqlalchemy.sql.elements import ColumnElement

from arodonata.adapters.storage.tables import (
    CPObjectRecord,
    CPServiceRecord,
    ObjectRefRecord,
    ServiceRefRecord,
    SharedObjectRecord,
    SharedServiceRecord,
)
from arodonata.core.models.query import (
    CacheQueryBase,
    ObjectQuery,
    RawFilter,
    ServiceQuery,
    effective_order_by,
)


@dataclass(frozen=True)
class CompiledCacheQuery:
    """Result of compiling a typed cache query for a target SQL dialect."""

    stmt: Select[Any]
    needs_post_filter: bool
    short_circuit_empty: bool


def escape_like_literal(text: str) -> str:
    """Escape SQL `LIKE` special characters (`\\`, `%`, `_`) using `\\` as escape character."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def name_pattern_to_like(pattern: str) -> str:
    """Translate a case-insensitive substring or `*`/`?` glob pattern into an escaped SQL `LIKE` pattern."""
    pat_lower = pattern.lower()
    if "*" not in pat_lower and "?" not in pat_lower:
        return f"%{escape_like_literal(pat_lower)}%"
    escaped = escape_like_literal(pat_lower)
    return escaped.replace("*", "%").replace("?", "_")


def _sqlite_json_path(segments: tuple[str, ...]) -> str:
    """Format validated path segments into a SQLite JSON1 path (`$."seg1"."seg2"`)."""
    return "$." + ".".join(f'"{seg}"' for seg in segments)


def _sqlite_eq_expr(raw_col: Any, json_path: str, val: Any) -> ColumnElement[bool]:
    """Build a strictly typed SQLite JSON1 equality expression for a non-None scalar."""
    jtype = func.json_type(raw_col, json_path)
    jval = func.json_extract(raw_col, json_path)
    if isinstance(val, bool):
        return jtype == ("true" if val else "false")
    if isinstance(val, (int, float)):
        return and_(jtype.in_(("integer", "real")), jval == val)
    return and_(jtype == "text", jval == val)


def _compile_sqlite_raw_filter(raw_col: Any, rf: RawFilter) -> tuple[ColumnElement[bool] | None, bool]:
    """Compile a `RawFilter` for SQLite JSON1, returning `(sql_expr_or_none, needs_post_filter)`."""
    json_path = _sqlite_json_path(rf.segments)
    jtype = func.json_type(raw_col, json_path)
    jval = func.json_extract(raw_col, json_path)
    op = rf.op
    val = rf.value

    if op == "exists":
        if bool(val):
            return and_(jtype.is_not(None), jtype != "null"), False
        return or_(jtype.is_(None), jtype == "null"), False

    if op == "eq":
        if val is None:
            return or_(jtype.is_(None), jtype == "null"), False
        return _sqlite_eq_expr(raw_col, json_path, val), False

    if op == "ne":
        if val is None:
            return and_(jtype.is_not(None), jtype != "null"), False
        return and_(jtype.is_not(None), jtype != "null", not_(_sqlite_eq_expr(raw_col, json_path, val))), False

    if op == "in":
        if not val:
            return false(), False
        return or_(*[_sqlite_eq_expr(raw_col, json_path, cand) for cand in val]), False

    if op == "contains":
        return and_(jtype == "text", func.instr(jval, val) > 0), False

    if op == "icontains":
        if not val.isascii():
            # SQLite LOWER() only case-folds ASCII; pre-filter by JSON type and defer to Python.
            return (jtype == "text"), True
        like_pat = f"%{escape_like_literal(val.lower())}%"
        return and_(jtype == "text", func.lower(jval).like(like_pat, escape="\\")), False

    # any_eq, any_contains, any_icontains -> pre-filter arrays in SQL and evaluate in Python.
    return (jtype == "array"), True


def _pg_eq_expr(node: Any, val: Any) -> ColumnElement[bool]:
    """Build a strictly typed PostgreSQL JSONB equality expression for a non-None scalar."""
    return and_(node.is_not(None), node == cast(literal(json.dumps(val)), JSONB))


def _compile_pg_raw_filter(raw_col: Any, rf: RawFilter) -> tuple[ColumnElement[bool] | None, bool]:
    """Compile a `RawFilter` for PostgreSQL using `CAST(raw_data AS JSONB)` and bind parameters."""
    raw_jsonb = cast(raw_col, JSONB)
    node = func.jsonb_extract_path(raw_jsonb, *rf.segments)
    jtype = func.jsonb_typeof(node)
    op = rf.op
    val = rf.value

    if op == "exists":
        if bool(val):
            return and_(node.is_not(None), jtype != "null"), False
        return or_(node.is_(None), jtype == "null"), False

    if op == "eq":
        if val is None:
            return or_(node.is_(None), jtype == "null"), False
        return _pg_eq_expr(node, val), False

    if op == "ne":
        if val is None:
            return and_(node.is_not(None), jtype != "null"), False
        return and_(node.is_not(None), jtype != "null", node != cast(literal(json.dumps(val)), JSONB)), False

    if op == "in":
        if not val:
            return false(), False
        return or_(*[_pg_eq_expr(node, cand) for cand in val]), False

    if op == "contains":
        text_val = func.jsonb_extract_path_text(raw_jsonb, *rf.segments)
        like_pat = f"%{escape_like_literal(val)}%"
        return and_(jtype == "string", text_val.like(like_pat, escape="\\")), False

    if op == "icontains":
        text_val = func.jsonb_extract_path_text(raw_jsonb, *rf.segments)
        like_pat = f"%{escape_like_literal(val)}%"
        return and_(jtype == "string", text_val.ilike(like_pat, escape="\\")), False

    # any_eq, any_contains, any_icontains -> pre-filter arrays in SQL and evaluate in Python.
    return (jtype == "array"), True


def _compile_in_tokens(
    col: Any,
    values: Sequence[str],
    *,
    case_insensitive: bool,
    dialect_name: str,
) -> Any:
    """Build parameterized exact or case-insensitive `IN (...)` predicate without dropping non-ASCII SQLite tokens."""
    if not case_insensitive:
        return col.in_(list(values))
    lowered = [v.lower() for v in values]
    if dialect_name == "postgresql" or all(v.isascii() for v in values):
        return func.lower(col).in_(lowered)
    return func.arodonata_lower(col).in_(lowered)


def _select_shared_branch_columns(
    local_table: Table,
    shared_table: Table,
    ref_table: Table,
) -> list[Any]:
    """Project matching column names/types across shared + ref tables to align with `local_table`."""
    cols: list[Any] = []
    for col in local_table.columns:
        cname = col.name
        if cname == "id":
            cols.append(ref_table.c.id.label("id"))
        elif cname in ("object_id", "service_id"):
            cols.append(literal("").label(cname))
        elif cname in ("mgmt_name", "domain_name", "uid", "type", "original_domain"):
            cols.append(ref_table.c[cname].label(cname))
        else:
            cols.append(shared_table.c[cname].label(cname))
    return cols


def _is_global_only_scope(query: CacheQueryBase) -> bool:
    """Return `True` when `query` targets strictly `domain_name == 'Global'` (no local rows possible)."""
    if query.domain_name == "Global":
        return True
    return query.domains is not None and len(query.domains) > 0 and set(query.domains) == {"Global"}


def _composite_identifier(mgmt_col: Any, domain_col: Any, name_col: Any) -> Any:
    """Build a `COALESCE`-wrapped `mgmt:domain:name` SQL concatenation mirroring `format_composite_id()`."""
    empty = literal("")
    return (
        func.coalesce(mgmt_col, empty)
        .op("||")(literal(":"))
        .op("||")(func.coalesce(domain_col, empty))
        .op("||")(literal(":"))
        .op("||")(func.coalesce(name_col, empty))
    )


def _apply_common_branch_filters(
    stmt: Select[Any],
    query: CacheQueryBase,
    *,
    dialect_name: str,
    mgmt_col: Any,
    shared_mgmt_col: Any | None,
    domain_col: Any,
    type_col: Any,
    name_col: Any,
    uid_col: Any,
    raw_col: Any,
    id_col: Any,
    comp_id_col: Any,
) -> tuple[Select[Any], bool]:
    """Push `CacheQueryBase` filters onto a single local or shared branch prior to `UNION ALL`."""
    needs_post_filter = False
    if query.mgmt_name is not None:
        stmt = stmt.where(mgmt_col == query.mgmt_name)
        if shared_mgmt_col is not None:
            stmt = stmt.where(shared_mgmt_col == query.mgmt_name)
    if query.domain_name is not None:
        stmt = stmt.where(domain_col == query.domain_name)
    elif query.exclude_global:
        stmt = stmt.where(domain_col != "Global")
    if query.domains is not None:
        stmt = stmt.where(domain_col.in_(list(query.domains)))
    if query.types is not None:
        stmt = stmt.where(type_col.in_(list(query.types)))
    if query.names is not None:
        stmt = stmt.where(
            _compile_in_tokens(
                name_col,
                query.names,
                case_insensitive=query.case_insensitive,
                dialect_name=dialect_name,
            )
        )
    if query.uids is not None:
        stmt = stmt.where(
            _compile_in_tokens(
                uid_col,
                query.uids,
                case_insensitive=query.case_insensitive,
                dialect_name=dialect_name,
            )
        )

    if query.tags is not None:
        needs_post_filter = True

    if query.name_pattern is not None:
        if dialect_name != "postgresql" and not query.name_pattern.isascii():
            # SQLite LOWER() only case-folds ASCII; defer non-ASCII name_pattern to Python post-filter.
            needs_post_filter = True
        else:
            like_pat = name_pattern_to_like(query.name_pattern)
            like_preds = [func.lower(name_col).like(like_pat, escape="\\")]
            if query.match_identifiers:
                like_preds.append(func.lower(id_col).like(like_pat, escape="\\"))
                like_preds.append(func.lower(comp_id_col).like(like_pat, escape="\\"))
            stmt = stmt.where(or_(*like_preds))

    is_pg = dialect_name == "postgresql"
    for rf in query.raw_filters:
        expr, rf_post = _compile_pg_raw_filter(raw_col, rf) if is_pg else _compile_sqlite_raw_filter(raw_col, rf)
        if expr is not None:
            stmt = stmt.where(expr)
        if rf_post:
            needs_post_filter = True

    return stmt, needs_post_filter


def _should_short_circuit_empty(query: CacheQueryBase) -> bool:
    if query.limit == 0:
        return True
    for seq in (query.domains, query.types, query.names, query.uids, query.tags):
        if seq is not None and len(seq) == 0:
            return True
    return any(rf.op == "in" and len(rf.value) == 0 for rf in query.raw_filters)


def _finalize_union_query(
    local_cls: type[CPObjectRecord] | type[CPServiceRecord],
    local_stmt: Select[Any] | None,
    shared_stmt: Select[Any],
    *,
    query: CacheQueryBase,
    needs_post_filter: bool,
    subquery_name: str,
) -> CompiledCacheQuery:
    """Wrap local and/or shared branch into `aliased(local_cls, subq)` with outer `ORDER BY` + pagination."""
    if local_stmt is None:
        subq = shared_stmt.subquery(subquery_name)
    else:
        subq = union_all(local_stmt, shared_stmt).subquery(subquery_name)

    entity = aliased(local_cls, subq, adapt_on_names=True)
    stmt: Select[Any] = select(entity)
    order_clauses: list[Any] = []
    for col_name, is_desc in effective_order_by(query.order_by):
        col_attr = getattr(entity, col_name)
        order_clauses.append(col_attr.desc() if is_desc else col_attr.asc())
    stmt = stmt.order_by(*order_clauses)

    if not needs_post_filter:
        if query.offset > 0:
            stmt = stmt.offset(query.offset)
        if query.limit is not None:
            stmt = stmt.limit(query.limit)

    return CompiledCacheQuery(stmt=stmt, needs_post_filter=needs_post_filter, short_circuit_empty=False)


def _compile_two_branch_base(
    *,
    local_cls: type[CPObjectRecord] | type[CPServiceRecord],
    shared_cls: type[SharedObjectRecord] | type[SharedServiceRecord],
    ref_cls: type[ObjectRefRecord] | type[ServiceRefRecord],
    query: CacheQueryBase,
    dialect_name: str,
) -> tuple[Select[Any] | None, Select[Any], bool] | None:
    """Build filtered local + shared `Select` branches prior to service-specific filters and `UNION ALL`."""
    if _should_short_circuit_empty(query):
        return None

    local_table: Table = typing.cast(Any, local_cls).__table__
    shared_table: Table = typing.cast(Any, shared_cls).__table__
    ref_table: Table = typing.cast(Any, ref_cls).__table__
    comp_col_name = "service_id" if "service_id" in local_table.columns else "object_id"

    local_stmt: Select[Any] | None = None
    local_post = False
    if not _is_global_only_scope(query):
        raw_local = select(*local_table.columns).where(
            ~exists(select(literal(1)).where(ref_table.c.id == local_table.c.id))
        )
        local_stmt, local_post = _apply_common_branch_filters(
            raw_local,
            query,
            dialect_name=dialect_name,
            mgmt_col=local_table.c.mgmt_name,
            shared_mgmt_col=None,
            domain_col=local_table.c.domain_name,
            type_col=local_table.c.type,
            name_col=local_table.c.name,
            uid_col=local_table.c.uid,
            raw_col=local_table.c.raw_data,
            id_col=local_table.c.id,
            comp_id_col=local_table.c[comp_col_name],
        )

    shared_cols = _select_shared_branch_columns(local_table, shared_table, ref_table)
    raw_shared = select(*shared_cols).select_from(
        ref_table.join(
            shared_table,
            and_(
                ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                ref_table.c.uid == shared_table.c.uid,
            ),
        )
    )
    shared_stmt, shared_post = _apply_common_branch_filters(
        raw_shared,
        query,
        dialect_name=dialect_name,
        mgmt_col=ref_table.c.mgmt_name,
        shared_mgmt_col=shared_table.c.mgmt_name,
        domain_col=ref_table.c.domain_name,
        type_col=ref_table.c.type,
        name_col=shared_table.c.name,
        uid_col=ref_table.c.uid,
        raw_col=shared_table.c.raw_data,
        id_col=ref_table.c.id,
        comp_id_col=_composite_identifier(ref_table.c.mgmt_name, ref_table.c.domain_name, shared_table.c.name),
    )
    return local_stmt, shared_stmt, (shared_post or local_post)


def compile_object_query(query: ObjectQuery, *, dialect_name: str = "sqlite") -> CompiledCacheQuery:
    """Compile an `ObjectQuery` into a dialect-aware `UNION ALL` + `JOIN` query over local and shared objects."""
    branches = _compile_two_branch_base(
        local_cls=CPObjectRecord,
        shared_cls=SharedObjectRecord,
        ref_cls=ObjectRefRecord,
        query=query,
        dialect_name=dialect_name,
    )
    if branches is None:
        return CompiledCacheQuery(
            stmt=select(CPObjectRecord).where(false()),
            needs_post_filter=False,
            short_circuit_empty=True,
        )
    local_stmt, shared_stmt, needs_post_filter = branches
    return _finalize_union_query(
        CPObjectRecord,
        local_stmt,
        shared_stmt,
        query=query,
        needs_post_filter=needs_post_filter,
        subquery_name="arodonata_objects_union",
    )


def compile_service_query(query: ServiceQuery, *, dialect_name: str = "sqlite") -> CompiledCacheQuery:
    """Compile a `ServiceQuery` into a dialect-aware `UNION ALL` + `JOIN` query over local and shared services."""
    branches = _compile_two_branch_base(
        local_cls=CPServiceRecord,
        shared_cls=SharedServiceRecord,
        ref_cls=ServiceRefRecord,
        query=query,
        dialect_name=dialect_name,
    )
    if branches is None:
        return CompiledCacheQuery(
            stmt=select(CPServiceRecord).where(false()),
            needs_post_filter=False,
            short_circuit_empty=True,
        )
    local_stmt, shared_stmt, needs_post_filter = branches

    local_table: Table = CPServiceRecord.__table__  # type: ignore[attr-defined]
    shared_table: Table = SharedServiceRecord.__table__  # type: ignore[attr-defined]

    if query.port is not None:
        if local_stmt is not None:
            local_stmt = local_stmt.where(local_table.c.port == query.port)
        shared_stmt = shared_stmt.where(shared_table.c.port == query.port)
    if query.protocol is not None:
        if dialect_name != "postgresql" and not query.protocol.isascii():
            needs_post_filter = True
        else:
            proto_lower = query.protocol.lower()
            if local_stmt is not None:
                local_stmt = local_stmt.where(func.lower(local_table.c.protocol) == proto_lower)
            shared_stmt = shared_stmt.where(func.lower(shared_table.c.protocol) == proto_lower)

    return _finalize_union_query(
        CPServiceRecord,
        local_stmt,
        shared_stmt,
        query=query,
        needs_post_filter=needs_post_filter,
        subquery_name="arodonata_services_union",
    )


__all__ = [
    "CompiledCacheQuery",
    "compile_object_query",
    "compile_service_query",
    "escape_like_literal",
    "name_pattern_to_like",
]
