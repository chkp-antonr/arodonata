"""Dialect-aware SQLAlchemy query compiler for `ObjectQuery`, `ServiceQuery`, and `RawFilter`.

Isolated strictly inside `adapters/storage` so `arodonata.core` and downstream callers
never import SQLAlchemy or depend on SQLite/PostgreSQL JSON dialects.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Select, and_, cast, false, func, literal, not_, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql.elements import ColumnElement

from arodonata.adapters.storage.tables import CPObjectRecord, CPServiceRecord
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


def _compile_base_query(
    model_cls: type[CPObjectRecord] | type[CPServiceRecord],
    query: CacheQueryBase,
    *,
    dialect_name: str,
) -> CompiledCacheQuery:
    """Compile shared `CacheQueryBase` predicates, `RawFilter`s, ordering, and pagination."""
    stmt: Select[Any] = select(model_cls)
    needs_post_filter = False

    if query.limit == 0:
        return CompiledCacheQuery(stmt=stmt.where(false()), needs_post_filter=False, short_circuit_empty=True)

    for seq in (query.domains, query.types, query.names, query.uids, query.tags):
        if seq is not None and len(seq) == 0:
            return CompiledCacheQuery(stmt=stmt.where(false()), needs_post_filter=False, short_circuit_empty=True)

    for rf in query.raw_filters:
        if rf.op == "in" and len(rf.value) == 0:
            return CompiledCacheQuery(stmt=stmt.where(false()), needs_post_filter=False, short_circuit_empty=True)

    if query.mgmt_name is not None:
        stmt = stmt.where(model_cls.mgmt_name == query.mgmt_name)  # type: ignore[arg-type]
    if query.domain_name is not None:
        stmt = stmt.where(model_cls.domain_name == query.domain_name)  # type: ignore[arg-type]
    elif query.exclude_global:
        stmt = stmt.where(model_cls.domain_name != "Global")  # type: ignore[arg-type]
    if query.domains is not None:
        stmt = stmt.where(model_cls.domain_name.in_(list(query.domains)))  # type: ignore[attr-defined]
    if query.types is not None:
        stmt = stmt.where(model_cls.type.in_(list(query.types)))  # type: ignore[attr-defined]
    if query.names is not None:
        stmt = stmt.where(
            _compile_in_tokens(
                model_cls.name,
                query.names,
                case_insensitive=query.case_insensitive,
                dialect_name=dialect_name,
            )
        )
    if query.uids is not None:
        stmt = stmt.where(
            _compile_in_tokens(
                model_cls.uid,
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
            stmt = stmt.where(func.lower(model_cls.name).like(like_pat, escape="\\"))

    is_pg = dialect_name == "postgresql"
    for rf in query.raw_filters:
        expr, rf_post = (
            _compile_pg_raw_filter(model_cls.raw_data, rf)
            if is_pg
            else _compile_sqlite_raw_filter(model_cls.raw_data, rf)
        )
        if expr is not None:
            stmt = stmt.where(expr)
        if rf_post:
            needs_post_filter = True

    order_clauses: list[Any] = []
    for col_name, is_desc in effective_order_by(query.order_by):
        col_attr = getattr(model_cls, col_name)
        order_clauses.append(col_attr.desc() if is_desc else col_attr.asc())
    stmt = stmt.order_by(*order_clauses)

    return CompiledCacheQuery(stmt=stmt, needs_post_filter=needs_post_filter, short_circuit_empty=False)


def _finalize_pagination(compiled: CompiledCacheQuery, query: CacheQueryBase) -> CompiledCacheQuery:
    """Apply SQL `OFFSET`/`LIMIT` only when no Python post-filter is required."""
    if compiled.short_circuit_empty or compiled.needs_post_filter:
        return compiled
    stmt = compiled.stmt
    if query.offset > 0:
        stmt = stmt.offset(query.offset)
    if query.limit is not None:
        stmt = stmt.limit(query.limit)
    return CompiledCacheQuery(stmt=stmt, needs_post_filter=False, short_circuit_empty=False)


def compile_object_query(query: ObjectQuery, *, dialect_name: str = "sqlite") -> CompiledCacheQuery:
    """Compile an `ObjectQuery` into a dialect-aware SQLAlchemy `Select` over `CPObjectRecord`."""
    compiled = _compile_base_query(CPObjectRecord, query, dialect_name=dialect_name)
    return _finalize_pagination(compiled, query)


def compile_service_query(query: ServiceQuery, *, dialect_name: str = "sqlite") -> CompiledCacheQuery:
    """Compile a `ServiceQuery` into a dialect-aware SQLAlchemy `Select` over `CPServiceRecord`."""
    compiled = _compile_base_query(CPServiceRecord, query, dialect_name=dialect_name)
    if compiled.short_circuit_empty:
        return compiled
    stmt = compiled.stmt
    needs_post_filter = compiled.needs_post_filter

    if query.port is not None:
        stmt = stmt.where(CPServiceRecord.port == query.port)  # type: ignore[arg-type]
    if query.protocol is not None:
        if dialect_name != "postgresql" and not query.protocol.isascii():
            needs_post_filter = True
        else:
            stmt = stmt.where(func.lower(CPServiceRecord.protocol) == query.protocol.lower())

    return _finalize_pagination(
        CompiledCacheQuery(stmt=stmt, needs_post_filter=needs_post_filter, short_circuit_empty=False),
        query,
    )


__all__ = [
    "CompiledCacheQuery",
    "compile_object_query",
    "compile_service_query",
    "escape_like_literal",
    "name_pattern_to_like",
]
