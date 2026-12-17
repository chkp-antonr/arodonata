"""SQL-pushed, keyset-paginated legacy shared-cache migration helpers (`ADR-013`, `ADR-018`)."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import datetime
from typing import Any, cast

from sqlalchemy import Connection, String, Table, and_, case, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.sql.elements import ColumnElement

from arodonata.adapters.storage.tables import _ensure_utc
from arodonata.core.models.common import utc_now

_SQL_BIND_CHUNK_SIZE = 500
_SHARED_DOMAIN_TYPES_SQL: tuple[str, str] = ("global domain", "data domain")


def chunked_sequence[T](items: Sequence[T], size: int = _SQL_BIND_CHUNK_SIZE) -> Iterator[Sequence[T]]:
    """Yield contiguous slices of `items` bounded by `size` to stay below SQLite's bind-parameter ceiling."""
    step = max(1, int(size))
    for start in range(0, len(items), step):
        yield items[start : start + step]


def build_dialect_upsert_stmt(
    table: Table,
    batch: Sequence[dict[str, Any]],
    *,
    dialect_name: str,
    where_factory: Callable[[Any], Any] | None = None,
) -> Any:
    """Build a SQLite or PostgreSQL `INSERT ... ON CONFLICT (pk) DO UPDATE` statement with optional `WHERE`."""
    insert_fn = pg_insert if dialect_name == "postgresql" else sqlite_insert
    pk_cols = [c.name for c in table.primary_key.columns]
    non_pk_cols = [c.name for c in table.columns if c.name not in pk_cols]
    stmt: Any = insert_fn(table).values(list(batch))
    update_map = {col_name: getattr(stmt.excluded, col_name) for col_name in non_pk_cols}
    where_clause = where_factory(stmt.excluded) if where_factory is not None else None
    return stmt.on_conflict_do_update(
        index_elements=pk_cols,
        set_=update_map,
        where=where_clause,
    )


def _legacy_row_to_shared_and_ref(
    row: Mapping[str, Any],
    *,
    shared_col_names: frozenset[str],
    source_authority: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Project a legacy `arodonata_objects` or `arodonata_services` row into canonical shared + ref dicts."""
    mgmt_name = str(row["mgmt_name"])
    domain_name = str(row["domain_name"])
    uid = str(row["uid"])
    updated_at = _ensure_utc(row.get("updated_at")) or utc_now()

    shared_row: dict[str, Any] = {}
    for col_name in shared_col_names:
        if col_name == "id":
            shared_row["id"] = f"{mgmt_name}:{uid}"
        elif col_name == "source_authority":
            shared_row["source_authority"] = source_authority
        elif col_name == "updated_at":
            shared_row["updated_at"] = updated_at
        else:
            shared_row[col_name] = row.get(col_name)

    ref_row = {
        "id": str(row["id"]),
        "mgmt_name": mgmt_name,
        "domain_name": domain_name,
        "uid": uid,
        "type": str(row["type"]),
        "original_domain": row.get("original_domain"),
        "updated_at": updated_at,
    }
    return shared_row, ref_row


def build_legacy_shared_candidate_where(
    local_table: Table,
    *,
    dialect_name: str,
    global_pass: bool,
) -> ColumnElement[bool]:
    """Build a dialect-safe SQL `WHERE` clause selecting legacy shared candidate rows without fetching local CMA blobs."""
    if global_pass:
        return local_table.c.domain_name == "Global"

    orig_cond = and_(
        local_table.c.original_domain.is_not(None),
        func.trim(local_table.c.original_domain) != "",
        func.trim(local_table.c.original_domain) != local_table.c.domain_name,
    )

    if dialect_name == "postgresql":
        domain_type_expr: Any = local_table.c.raw_data.op("->")("domain").op("->>", return_type=String)("domain-type")
    else:
        domain_type_expr = case(
            (
                func.json_valid(local_table.c.raw_data) == 1,
                func.json_extract(local_table.c.raw_data, '$.domain."domain-type"'),
            ),
            else_=None,
        )

    domain_type_cond = func.lower(func.trim(domain_type_expr)).in_(_SHARED_DOMAIN_TYPES_SQL)
    return and_(
        local_table.c.domain_name != "Global",
        or_(orig_cond, domain_type_cond),
    )


def migrate_legacy_shared_table_batch_sync(
    sync_conn: Connection,
    *,
    local_table: Table,
    shared_table: Table,
    ref_table: Table,
    global_pass: bool,
    last_id: str | None,
    batch_size: int,
) -> tuple[int, str | None]:
    """Migrate a single keyset-paginated batch (`<= batch_size`) of legacy shared rows.

    Returns `(migrated_in_batch, next_last_id)` where `next_last_id` is `None` once the pass is exhausted.
    """
    from arodonata.adapters.storage.cache.mappers import is_shared_row_dict

    dialect_name = sync_conn.dialect.name
    limit = max(1, int(batch_size))
    source_authority = "global_authoritative" if global_pass else "cma_inferred"

    stmt = select(local_table).where(
        build_legacy_shared_candidate_where(
            local_table,
            dialect_name=dialect_name,
            global_pass=global_pass,
        )
    )
    if last_id is not None:
        stmt = stmt.where(local_table.c.id > last_id)
    stmt = stmt.order_by(local_table.c.id.asc()).limit(limit)

    batch_rows = sync_conn.execute(stmt).mappings().all()
    if not batch_rows:
        return 0, None

    next_last_id: str | None = str(batch_rows[-1]["id"]) if len(batch_rows) >= limit else None

    candidates = (
        batch_rows if global_pass else [row for row in batch_rows if is_shared_row_dict(cast(Mapping[str, Any], row))]
    )
    if not candidates:
        return 0, next_last_id

    shared_col_names = frozenset(col.name for col in shared_table.columns)
    shared_winners: dict[str, tuple[tuple[datetime, str], dict[str, Any]]] = {}
    ref_rows: list[dict[str, Any]] = []
    migrated_ids: list[str] = []

    for row in candidates:
        shared_row, ref_row = _legacy_row_to_shared_and_ref(
            cast(Mapping[str, Any], row),
            shared_col_names=shared_col_names,
            source_authority=source_authority,
        )
        sort_key = (_ensure_utc(row.get("updated_at")) or datetime.min, str(row["id"]))
        shared_pk = str(shared_row["id"])
        prev = shared_winners.get(shared_pk)
        if prev is None or sort_key >= prev[0]:
            shared_winners[shared_pk] = (sort_key, shared_row)
        ref_rows.append(ref_row)
        migrated_ids.append(str(row["id"]))

    ordered_shared = [pair[1] for pair in sorted(shared_winners.values(), key=lambda entry: str(entry[1]["id"]))]
    ordered_refs = sorted(ref_rows, key=lambda r: str(r["id"]))

    where_factory = (
        None
        if global_pass
        else lambda excluded: and_(
            shared_table.c.source_authority != "global_authoritative",
            shared_table.c.updated_at <= excluded.updated_at,
        )
    )

    for chunk in chunked_sequence(ordered_shared, _SQL_BIND_CHUNK_SIZE):
        sync_conn.execute(
            build_dialect_upsert_stmt(
                shared_table,
                chunk,
                dialect_name=dialect_name,
                where_factory=where_factory,
            )
        )
    for chunk in chunked_sequence(ordered_refs, _SQL_BIND_CHUNK_SIZE):
        sync_conn.execute(
            build_dialect_upsert_stmt(
                ref_table,
                chunk,
                dialect_name=dialect_name,
            )
        )
    for id_chunk in chunked_sequence(migrated_ids, _SQL_BIND_CHUNK_SIZE):
        sync_conn.execute(delete(local_table).where(local_table.c.id.in_(list(id_chunk))))

    return len(migrated_ids), next_last_id
