"""Objects and services CRUD operations for `SqlCacheAdapter` (`ObjectCachePort` / `ServiceCachePort`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from sqlalchemy import and_, delete, select, union
from sqlmodel import SQLModel

from arodonata.adapters.storage.cache._base import SqlCacheBase
from arodonata.adapters.storage.cache.mappers import (
    _cp_object_to_ref_row,
    _cp_object_to_row,
    _cp_object_to_shared_row,
    _cp_service_to_ref_row,
    _cp_service_to_row,
    _cp_service_to_shared_row,
    _record_to_cp_object,
    _record_to_cp_service,
    _shared_and_ref_to_cp_object,
    _shared_and_ref_to_cp_service,
    is_shared_object,
    is_shared_service,
)
from arodonata.adapters.storage.cache.query_compiler import (
    CompiledCacheQuery,
    compile_object_query,
    compile_service_query,
)
from arodonata.adapters.storage.database import chunked_sequence
from arodonata.adapters.storage.tables import (
    CPObjectRecord,
    CPServiceRecord,
    ObjectRefRecord,
    ServiceRefRecord,
    SharedObjectRecord,
    SharedServiceRecord,
)
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import ValidationError
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.query import (
    ObjectQuery,
    ServiceQuery,
    matches_object_query,
    matches_service_query,
)
from arodonata.core.models.services import CPService
from arodonata.core.telemetry import span_attrs, traced

_GET_OBJECTS_STREAM_CHUNK_SIZE = 1000


class InventoryCacheMixin(SqlCacheBase):
    """Implements `ObjectCachePort` and `ServiceCachePort` over SQL storage."""

    @staticmethod
    def _resolve_typed_query[Q: (ObjectQuery, ServiceQuery)](
        query_cls: type[Q],
        fn_name: str,
        *,
        query: Q | None,
        mgmt_name: str | None,
        domain_name: str | None,
        domains: Sequence[str] | None,
        types: Sequence[str] | None,
        names: Sequence[str] | None,
        uids: Sequence[str] | None,
        exclude_global: bool,
        limit: int | None,
    ) -> Q:
        """Resolve flat filter kwargs into `query_cls`, rejecting any mix with an explicit `query=`."""
        if query is not None:
            if (
                mgmt_name is not None
                or domain_name is not None
                or domains is not None
                or types is not None
                or names is not None
                or uids is not None
                or exclude_global
                or limit is not None
            ):
                raise ValidationError(f"Cannot pass 'query' together with flat filter arguments on {fn_name}()")
            return query
        eff_limit = max(0, int(limit)) if limit is not None else None
        return query_cls(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=eff_limit,
        )

    async def _stream_cache_query[T: (CPObject, CPService), Q: (ObjectQuery, ServiceQuery)](
        self,
        compiled: CompiledCacheQuery,
        resolved: Q,
        *,
        record_to_model: Callable[[Any], T],
        matches_fn: Callable[[T, Q], bool],
        close_label: str,
    ) -> list[T]:
        """Stream query results in 1,000-row partitions expunging every ORM row inline (`INV-CACHE-004`)."""
        if compiled.short_circuit_empty:
            return []
        items: list[T] = []
        async with self._db.session() as session:
            stream = await session.stream_scalars(
                compiled.stmt,
                execution_options={"yield_per": _GET_OBJECTS_STREAM_CHUNK_SIZE},
            )
            try:
                matched_seen = 0
                examined = 0
                max_scanned = resolved.max_scanned_rows
                done = False
                async for partition in stream.partitions(_GET_OBJECTS_STREAM_CHUNK_SIZE):
                    for rec in partition:
                        item = record_to_model(rec)
                        session.expunge(rec)
                        if compiled.needs_post_filter:
                            examined += 1
                            if max_scanned is not None and examined > max_scanned:
                                raise ValidationError(
                                    f"Cache query post-filter scan exceeded max_scanned_rows ({max_scanned}). "
                                    "Narrow your query filters."
                                )
                            if not matches_fn(item, resolved):
                                continue
                            if matched_seen < resolved.offset:
                                matched_seen += 1
                                continue
                            matched_seen += 1
                            items.append(item)
                            if resolved.limit is not None and len(items) >= resolved.limit:
                                done = True
                                break
                        else:
                            items.append(item)
                    if done:
                        break
            finally:
                await shielded_best_effort(
                    stream.close(),
                    label=close_label,
                )
        return items

    async def _get_entity_by_uid[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        uid: str,
        *,
        local_cls: type[SQLModel],
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        from_local: Callable[[Any], T],
        from_shared_and_ref: Callable[[Any, Any], T],
    ) -> T | None:
        key = f"{mgmt_name}:{domain_name}:{uid}"
        ref_table: Any = ref_cls.__table__  # type: ignore[attr-defined]
        shared_table: Any = shared_cls.__table__  # type: ignore[attr-defined]
        async with self._db.session() as session:
            shared_stmt = (
                select(ref_cls, shared_cls)
                .join(
                    shared_cls,
                    and_(
                        ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                        ref_table.c.uid == shared_table.c.uid,
                    ),
                )
                .where(ref_table.c.id == key)
                .limit(1)
            )
            pair = (await session.execute(shared_stmt)).first()
            if pair is not None:
                return from_shared_and_ref(pair[0], pair[1])
            if domain_name == "Global":
                return None
            rec = await session.get(local_cls, key)
            return from_local(rec) if rec is not None else None

    @traced
    async def get_objects(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        domains: Sequence[str] | None = None,
        types: Sequence[str] | None = None,
        names: Sequence[str] | None = None,
        uids: Sequence[str] | None = None,
        exclude_global: bool = False,
        limit: int | None = None,
        query: ObjectQuery | None = None,
    ) -> list[CPObject]:
        """Query cached network objects across local and deduplicated shared tables."""
        resolved = self._resolve_typed_query(
            ObjectQuery,
            "get_objects",
            query=query,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=limit,
        )
        span_attrs(
            mgmt_name=resolved.mgmt_name,
            domain=resolved.domain_name,
            types=list(resolved.types) if resolved.types else None,
        )
        dialect_name = self._db.engine.dialect.name
        compiled = compile_object_query(resolved, dialect_name=dialect_name)
        return await self._stream_cache_query(
            compiled,
            resolved,
            record_to_model=_record_to_cp_object,
            matches_fn=matches_object_query,
            close_label="InventoryCacheMixin.get_objects stream.close",
        )

    @traced
    async def has_cached_objects(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        domains: Sequence[str] | None = None,
    ) -> bool:
        """Return `True` if at least one cached network object exists for the scope (`SELECT id ... LIMIT 1`)."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name)
        if domains is not None and not domains:
            return False

        def _scoped_stmt(model_cls: type[SQLModel]) -> Any:
            table: Any = model_cls.__table__  # type: ignore[attr-defined]
            stmt = select(table.c.id)
            if mgmt_name is not None:
                stmt = stmt.where(table.c.mgmt_name == mgmt_name)
            if domain_name is not None:
                stmt = stmt.where(table.c.domain_name == domain_name)
            if domains is not None:
                stmt = stmt.where(table.c.domain_name.in_(list(domains)))
            return stmt.limit(1)

        is_global_only = domain_name == "Global" or (domains is not None and set(domains) == {"Global"})
        async with self._db.session() as session:
            if not is_global_only and (await session.execute(_scoped_stmt(CPObjectRecord))).first() is not None:
                return True
            return (await session.execute(_scoped_stmt(ObjectRefRecord))).first() is not None

    @traced
    async def list_distinct_object_domains(
        self,
        mgmt_name: str,
        *,
        exclude_global: bool = True,
        limit: int | None = None,
    ) -> list[str]:
        """Return distinct cached `domain_name` values for `mgmt_name` without hydrating objects."""
        span_attrs(mgmt_name=mgmt_name, exclude_global=exclude_global)
        if limit is not None and limit <= 0:
            return []

        def _dom_stmt(model_cls: type[SQLModel]) -> Any:
            table: Any = model_cls.__table__  # type: ignore[attr-defined]
            s = select(table.c.domain_name.label("domain_name")).where(
                table.c.mgmt_name == mgmt_name,
                table.c.domain_name != "",
            )
            if exclude_global:
                s = s.where(table.c.domain_name != "Global")
            return s

        combined = union(_dom_stmt(CPObjectRecord), _dom_stmt(ObjectRefRecord)).subquery("distinct_object_domains")
        stmt = select(combined.c.domain_name).order_by(combined.c.domain_name)
        if limit is not None:
            stmt = stmt.limit(max(0, int(limit)))
        async with self._db.session() as session:
            rows = (await session.execute(stmt)).scalars().all()
            return [str(r) for r in rows if r]

    @traced
    async def get_object_by_uid(
        self,
        mgmt_name: str,
        domain_name: str,
        uid: str,
    ) -> CPObject | None:
        """Fetch a single cached `CPObject` by `(mgmt_name, domain_name, uid)` across local and shared tables."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, uid=uid)
        return await self._get_entity_by_uid(
            mgmt_name,
            domain_name,
            uid,
            local_cls=CPObjectRecord,
            shared_cls=SharedObjectRecord,
            ref_cls=ObjectRefRecord,
            from_local=_record_to_cp_object,
            from_shared_and_ref=_shared_and_ref_to_cp_object,
        )

    async def _replace_domain_entities[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        entities: Sequence[T],
        *,
        types: Sequence[str],
        sync_states: Sequence[DomainSyncState] | None,
        entity_kind: str,
        local_cls: type[SQLModel],
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        is_shared_fn: Callable[[T], bool],
        to_local_row: Callable[[T], dict[str, Any]],
        to_shared_row: Callable[[T], dict[str, Any]],
        to_ref_row: Callable[[T], dict[str, Any]],
    ) -> int:
        type_list = list(types)
        if not type_list:
            return 0
        type_set = set(type_list)
        deduped: dict[str, T] = {
            (e.id or f"{e.mgmt_name}:{e.domain_name}:{e.uid}"): e for e in entities if e.type in type_set
        }
        unique_entities: list[T] = list(deduped.values())

        local_items: list[T] = []
        shared_rows: list[dict[str, Any]] = []
        ref_rows: list[dict[str, Any]] = []
        for item in unique_entities:
            if is_shared_fn(item):
                shared_rows.append(to_shared_row(item))
                ref_rows.append(to_ref_row(item))
            else:
                local_items.append(item)

        mgmts_to_lock = [mgmt_name, *(item.mgmt_name for item in unique_entities)]
        local_table: Any = local_cls.__table__  # type: ignore[attr-defined]
        ref_table: Any = ref_cls.__table__  # type: ignore[attr-defined]

        async with self._db.session() as session:
            await self._acquire_shared_advisory_locks(session, mgmts_to_lock, (entity_kind,))
            for type_chunk in chunked_sequence(sorted(set(type_list))):
                await session.execute(
                    delete(local_cls).where(
                        local_table.c.mgmt_name == mgmt_name,
                        local_table.c.domain_name == domain_name,
                        local_table.c.type.in_(list(type_chunk)),
                    )
                )
                await session.execute(
                    delete(ref_cls).where(
                        ref_table.c.mgmt_name == mgmt_name,
                        ref_table.c.domain_name == domain_name,
                        ref_table.c.type.in_(list(type_chunk)),
                    )
                )
            deleted_cross_type_uids: dict[str, list[str]] = {}
            if local_items:
                deleted_refs = await self._delete_by_column_chunked(
                    session,
                    ref_cls,
                    "id",
                    [item.id or f"{item.mgmt_name}:{item.domain_name}:{item.uid}" for item in local_items],
                )
                if deleted_refs > 0:
                    for item in local_items:
                        deleted_cross_type_uids.setdefault(item.mgmt_name, []).append(item.uid)
                await self._insert_rows_batched(session, local_cls, local_items, to_local_row)
            if shared_rows:
                await self._delete_by_column_chunked(
                    session,
                    local_cls,
                    "id",
                    [str(row["id"]) for row in ref_rows],
                )
                await self._upsert_shared_rows(session, shared_cls, shared_rows)
                await self._dialect_upsert(session, ref_cls, ref_rows, sort_by_pk=True)

            if domain_name == "Global":
                await self._demote_unreferenced_global_authority_by_types(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=mgmt_name,
                    types=type_list,
                )
            await self._gc_orphaned_shared_by_types(
                session,
                shared_cls=shared_cls,
                ref_cls=ref_cls,
                mgmt_name=mgmt_name,
                types=type_list,
            )
            for gc_mgmt, gc_uids in sorted(deleted_cross_type_uids.items()):
                await self._gc_orphaned_shared_by_uids(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=gc_mgmt,
                    uids=gc_uids,
                )
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(unique_entities)

    async def _upsert_entities[T: (CPObject, CPService)](
        self,
        entities: Sequence[T],
        *,
        sync_states: Sequence[DomainSyncState] | None,
        entity_kind: str,
        local_cls: type[SQLModel],
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        is_shared_fn: Callable[[T], bool],
        to_local_row: Callable[[T], dict[str, Any]],
        to_shared_row: Callable[[T], dict[str, Any]],
        to_ref_row: Callable[[T], dict[str, Any]],
    ) -> int:
        if not entities and not sync_states:
            return 0
        deduped: dict[str, T] = {(e.id or f"{e.mgmt_name}:{e.domain_name}:{e.uid}"): e for e in entities}
        unique_entities: list[T] = list(deduped.values())

        local_rows: list[dict[str, Any]] = []
        local_pks: list[str] = []
        local_gc_by_mgmt: dict[str, list[str]] = {}
        shared_rows: list[dict[str, Any]] = []
        ref_rows: list[dict[str, Any]] = []
        shared_pks: list[str] = []

        for item in unique_entities:
            pk = item.id or f"{item.mgmt_name}:{item.domain_name}:{item.uid}"
            if is_shared_fn(item):
                shared_rows.append(to_shared_row(item))
                ref_rows.append(to_ref_row(item))
                shared_pks.append(pk)
            else:
                local_rows.append(to_local_row(item))
                local_pks.append(pk)
                local_gc_by_mgmt.setdefault(item.mgmt_name, []).append(item.uid)

        mgmts_to_lock = [item.mgmt_name for item in unique_entities]
        async with self._db.session() as session:
            if unique_entities:
                await self._acquire_shared_advisory_locks(session, mgmts_to_lock, (entity_kind,))
            if local_pks:
                await self._delete_by_column_chunked(session, ref_cls, "id", local_pks)
                await self._dialect_upsert(session, local_cls, local_rows)
            if shared_pks:
                await self._delete_by_column_chunked(session, local_cls, "id", shared_pks)
                await self._upsert_shared_rows(session, shared_cls, shared_rows)
                await self._dialect_upsert(session, ref_cls, ref_rows, sort_by_pk=True)
            for mgmt, uids in sorted(local_gc_by_mgmt.items()):
                await self._gc_orphaned_shared_by_uids(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=mgmt,
                    uids=uids,
                )
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(entities)

    async def _delete_entities_by_uids(
        self,
        mgmt_name: str,
        domain_name: str,
        uids: Sequence[str],
        *,
        entity_kind: str,
        local_cls: type[SQLModel],
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
    ) -> int:
        uid_list = list(dict.fromkeys(uids))
        if not uid_list:
            return 0
        local_table: Any = local_cls.__table__  # type: ignore[attr-defined]
        ref_table: Any = ref_cls.__table__  # type: ignore[attr-defined]
        async with self._db.session() as session:
            await self._acquire_shared_advisory_locks(session, (mgmt_name,), (entity_kind,))
            deleted_local = await self._delete_by_column_chunked(
                session,
                local_cls,
                "uid",
                uid_list,
                extra_filters=(local_table.c.mgmt_name == mgmt_name, local_table.c.domain_name == domain_name),
            )
            deleted_refs = await self._delete_by_column_chunked(
                session,
                ref_cls,
                "uid",
                uid_list,
                extra_filters=(ref_table.c.mgmt_name == mgmt_name, ref_table.c.domain_name == domain_name),
            )
            if domain_name == "Global":
                await self._demote_unreferenced_global_authority_by_uids(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=mgmt_name,
                    uids=uid_list,
                )
            await self._gc_orphaned_shared_by_uids(
                session,
                shared_cls=shared_cls,
                ref_cls=ref_cls,
                mgmt_name=mgmt_name,
                uids=uid_list,
            )
            await session.commit()
            return deleted_local + deleted_refs

    async def _apply_entity_diff[T: (CPObject, CPService)](
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        deleted_uids: Sequence[str],
        entities: Sequence[T],
        sync_states: Sequence[DomainSyncState] | None,
        entity_kind: str,
        local_cls: type[SQLModel],
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        is_shared_fn: Callable[[T], bool],
        to_local_row: Callable[[T], dict[str, Any]],
        to_shared_row: Callable[[T], dict[str, Any]],
        to_ref_row: Callable[[T], dict[str, Any]],
    ) -> int:
        del_list = list(deleted_uids)
        if not del_list and not entities and not sync_states:
            return 0

        deduped: dict[str, T] = {(e.id or f"{e.mgmt_name}:{e.domain_name}:{e.uid}"): e for e in entities}
        unique_entities: list[T] = list(deduped.values())

        local_rows: list[dict[str, Any]] = []
        local_pks: list[str] = []
        local_gc_by_mgmt: dict[str, list[str]] = {}
        shared_rows: list[dict[str, Any]] = []
        ref_rows: list[dict[str, Any]] = []
        shared_pks: list[str] = []

        for item in unique_entities:
            pk = item.id or f"{item.mgmt_name}:{item.domain_name}:{item.uid}"
            if is_shared_fn(item):
                shared_rows.append(to_shared_row(item))
                ref_rows.append(to_ref_row(item))
                shared_pks.append(pk)
            else:
                local_rows.append(to_local_row(item))
                local_pks.append(pk)
                local_gc_by_mgmt.setdefault(item.mgmt_name, []).append(item.uid)

        mgmts_to_lock = [mgmt_name, *(item.mgmt_name for item in unique_entities)]
        local_table: Any = local_cls.__table__  # type: ignore[attr-defined]
        ref_table: Any = ref_cls.__table__  # type: ignore[attr-defined]

        async with self._db.session() as session:
            await self._acquire_shared_advisory_locks(session, mgmts_to_lock, (entity_kind,))
            if del_list:
                await self._delete_by_column_chunked(
                    session,
                    local_cls,
                    "uid",
                    del_list,
                    extra_filters=(local_table.c.mgmt_name == mgmt_name, local_table.c.domain_name == domain_name),
                )
                await self._delete_by_column_chunked(
                    session,
                    ref_cls,
                    "uid",
                    del_list,
                    extra_filters=(ref_table.c.mgmt_name == mgmt_name, ref_table.c.domain_name == domain_name),
                )
            if local_pks:
                await self._delete_by_column_chunked(session, ref_cls, "id", local_pks)
                await self._dialect_upsert(session, local_cls, local_rows)
            if shared_pks:
                await self._delete_by_column_chunked(session, local_cls, "id", shared_pks)
                await self._upsert_shared_rows(session, shared_cls, shared_rows)
                await self._dialect_upsert(session, ref_cls, ref_rows, sort_by_pk=True)

            if domain_name == "Global" and del_list:
                await self._demote_unreferenced_global_authority_by_uids(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=mgmt_name,
                    uids=del_list,
                )
            if del_list:
                local_gc_by_mgmt.setdefault(mgmt_name, []).extend(del_list)
            for mgmt, uids in sorted(local_gc_by_mgmt.items()):
                await self._gc_orphaned_shared_by_uids(
                    session,
                    shared_cls=shared_cls,
                    ref_cls=ref_cls,
                    mgmt_name=mgmt,
                    uids=uids,
                )
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(entities) + len(del_list)

    @traced
    async def replace_domain_objects(
        self,
        mgmt_name: str,
        domain_name: str,
        objects: Sequence[CPObject],
        *,
        types: Sequence[str],
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically replace objects of `types` for `(mgmt_name, domain_name)` without deleting other types."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=list(types), count=len(objects))
        return await self._replace_domain_entities(
            mgmt_name,
            domain_name,
            objects,
            types=types,
            sync_states=sync_states,
            entity_kind="objects",
            local_cls=CPObjectRecord,
            shared_cls=SharedObjectRecord,
            ref_cls=ObjectRefRecord,
            is_shared_fn=is_shared_object,
            to_local_row=_cp_object_to_row,
            to_shared_row=_cp_object_to_shared_row,
            to_ref_row=_cp_object_to_ref_row,
        )

    @traced
    async def upsert_objects(
        self,
        objects: Sequence[CPObject],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Insert or update `CPObject` rows across local and deduplicated shared tables."""
        if not objects and not sync_states:
            return 0
        span_attrs(count=len(objects))
        return await self._upsert_entities(
            objects,
            sync_states=sync_states,
            entity_kind="objects",
            local_cls=CPObjectRecord,
            shared_cls=SharedObjectRecord,
            ref_cls=ObjectRefRecord,
            is_shared_fn=is_shared_object,
            to_local_row=_cp_object_to_row,
            to_shared_row=_cp_object_to_shared_row,
            to_ref_row=_cp_object_to_ref_row,
        )

    @traced
    async def delete_objects_by_uids(
        self,
        mgmt_name: str,
        domain_name: str,
        uids: Sequence[str],
    ) -> int:
        """Delete `CPObject` rows matching `uids` in `(mgmt_name, domain_name)` and GC orphaned shared rows."""
        if not uids:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(uids))
        return await self._delete_entities_by_uids(
            mgmt_name,
            domain_name,
            uids,
            entity_kind="objects",
            local_cls=CPObjectRecord,
            shared_cls=SharedObjectRecord,
            ref_cls=ObjectRefRecord,
        )

    @traced
    async def apply_object_diff(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        deleted_uids: Sequence[str] = (),
        objects: Sequence[CPObject] = (),
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically delete `deleted_uids`, upsert `objects`, and update `sync_states` in one transaction."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, deleted=len(deleted_uids), upserted=len(objects))
        return await self._apply_entity_diff(
            mgmt_name,
            domain_name,
            deleted_uids=deleted_uids,
            entities=objects,
            sync_states=sync_states,
            entity_kind="objects",
            local_cls=CPObjectRecord,
            shared_cls=SharedObjectRecord,
            ref_cls=ObjectRefRecord,
            is_shared_fn=is_shared_object,
            to_local_row=_cp_object_to_row,
            to_shared_row=_cp_object_to_shared_row,
            to_ref_row=_cp_object_to_ref_row,
        )

    @traced
    async def get_services(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        domains: Sequence[str] | None = None,
        types: Sequence[str] | None = None,
        names: Sequence[str] | None = None,
        uids: Sequence[str] | None = None,
        exclude_global: bool = False,
        limit: int | None = None,
        query: ServiceQuery | None = None,
    ) -> list[CPService]:
        """Query cached service objects across local and deduplicated shared tables in 1,000-row chunks."""
        resolved = self._resolve_typed_query(
            ServiceQuery,
            "get_services",
            query=query,
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=limit,
        )
        span_attrs(
            mgmt_name=resolved.mgmt_name,
            domain=resolved.domain_name,
            types=list(resolved.types) if resolved.types else None,
        )
        dialect_name = self._db.engine.dialect.name
        compiled = compile_service_query(resolved, dialect_name=dialect_name)
        return await self._stream_cache_query(
            compiled,
            resolved,
            record_to_model=_record_to_cp_service,
            matches_fn=matches_service_query,
            close_label="InventoryCacheMixin.get_services stream.close",
        )

    @traced
    async def get_service_by_uid(
        self,
        mgmt_name: str,
        domain_name: str,
        uid: str,
    ) -> CPService | None:
        """Fetch a single cached `CPService` by `(mgmt_name, domain_name, uid)` across local and shared tables."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, uid=uid)
        return await self._get_entity_by_uid(
            mgmt_name,
            domain_name,
            uid,
            local_cls=CPServiceRecord,
            shared_cls=SharedServiceRecord,
            ref_cls=ServiceRefRecord,
            from_local=_record_to_cp_service,
            from_shared_and_ref=_shared_and_ref_to_cp_service,
        )

    @traced
    async def replace_domain_services(
        self,
        mgmt_name: str,
        domain_name: str,
        services: Sequence[CPService],
        *,
        types: Sequence[str],
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically replace services of `types` for `(mgmt_name, domain_name)` without deleting other types."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=list(types), count=len(services))
        return await self._replace_domain_entities(
            mgmt_name,
            domain_name,
            services,
            types=types,
            sync_states=sync_states,
            entity_kind="services",
            local_cls=CPServiceRecord,
            shared_cls=SharedServiceRecord,
            ref_cls=ServiceRefRecord,
            is_shared_fn=is_shared_service,
            to_local_row=_cp_service_to_row,
            to_shared_row=_cp_service_to_shared_row,
            to_ref_row=_cp_service_to_ref_row,
        )

    @traced
    async def upsert_services(
        self,
        services: Sequence[CPService],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Insert or update `CPService` rows across local and deduplicated shared tables."""
        if not services and not sync_states:
            return 0
        span_attrs(count=len(services))
        return await self._upsert_entities(
            services,
            sync_states=sync_states,
            entity_kind="services",
            local_cls=CPServiceRecord,
            shared_cls=SharedServiceRecord,
            ref_cls=ServiceRefRecord,
            is_shared_fn=is_shared_service,
            to_local_row=_cp_service_to_row,
            to_shared_row=_cp_service_to_shared_row,
            to_ref_row=_cp_service_to_ref_row,
        )

    @traced
    async def delete_services_by_uids(
        self,
        mgmt_name: str,
        domain_name: str,
        uids: Sequence[str],
    ) -> int:
        """Delete `CPService` rows matching `uids` in `(mgmt_name, domain_name)` and GC orphaned shared rows."""
        if not uids:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(uids))
        return await self._delete_entities_by_uids(
            mgmt_name,
            domain_name,
            uids,
            entity_kind="services",
            local_cls=CPServiceRecord,
            shared_cls=SharedServiceRecord,
            ref_cls=ServiceRefRecord,
        )

    @traced
    async def apply_service_diff(
        self,
        mgmt_name: str,
        domain_name: str,
        *,
        deleted_uids: Sequence[str] = (),
        services: Sequence[CPService] = (),
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically delete `deleted_uids`, upsert `services`, and update `sync_states` in one transaction."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, deleted=len(deleted_uids), upserted=len(services))
        return await self._apply_entity_diff(
            mgmt_name,
            domain_name,
            deleted_uids=deleted_uids,
            entities=services,
            sync_states=sync_states,
            entity_kind="services",
            local_cls=CPServiceRecord,
            shared_cls=SharedServiceRecord,
            ref_cls=ServiceRefRecord,
            is_shared_fn=is_shared_service,
            to_local_row=_cp_service_to_row,
            to_shared_row=_cp_service_to_shared_row,
            to_ref_row=_cp_service_to_ref_row,
        )
