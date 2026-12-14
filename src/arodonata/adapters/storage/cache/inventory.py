"""Objects, services, and gateway/VSX asset CRUD operations for `SqlCacheAdapter`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import delete, func, or_, select, update
from sqlmodel import col

from arodonata.adapters.storage.cache._base import SqlCacheBase
from arodonata.adapters.storage.cache.mappers import (
    _asset_to_row,
    _cp_object_to_row,
    _cp_service_to_row,
    _record_to_asset,
    _record_to_cp_object,
    _record_to_cp_service,
)
from arodonata.adapters.storage.cache.query_compiler import compile_object_query, compile_service_query
from arodonata.adapters.storage.tables import AssetRecord, CPObjectRecord, CPServiceRecord
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import ValidationError
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import expand_asset_types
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

_VSX_LINK_UPDATE_COLUMNS: frozenset[str] = frozenset(
    {
        "parent_uid",
        "parent_name",
        "parent_id",
        "parent_asset_id",
        "virtual_system_uids",
        "virtual_system_asset_ids",
        "interfaces",
        "raw_data",
    }
)


class InventoryCacheMixin(SqlCacheBase):
    """Implements `ObjectCachePort`, `ServiceCachePort`, and `AssetCachePort` over SQL storage."""

    @staticmethod
    def _resolve_object_query(
        *,
        query: ObjectQuery | None,
        mgmt_name: str | None,
        domain_name: str | None,
        domains: Sequence[str] | None,
        types: Sequence[str] | None,
        names: Sequence[str] | None,
        uids: Sequence[str] | None,
        exclude_global: bool,
        limit: int | None,
    ) -> ObjectQuery:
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
                raise ValidationError("Cannot pass 'query' together with flat filter arguments on get_objects()")
            return query
        eff_limit = max(0, int(limit)) if limit is not None else None
        return ObjectQuery(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=eff_limit,
        )

    @staticmethod
    def _resolve_service_query(
        *,
        query: ServiceQuery | None,
        mgmt_name: str | None,
        domain_name: str | None,
        domains: Sequence[str] | None,
        types: Sequence[str] | None,
        names: Sequence[str] | None,
        uids: Sequence[str] | None,
        exclude_global: bool,
        limit: int | None,
    ) -> ServiceQuery:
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
                raise ValidationError("Cannot pass 'query' together with flat filter arguments on get_services()")
            return query
        eff_limit = max(0, int(limit)) if limit is not None else None
        return ServiceQuery(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            domains=domains,
            types=types,
            names=names,
            uids=uids,
            exclude_global=exclude_global,
            limit=eff_limit,
        )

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
        """Query cached network objects from `arodonata_objects`."""
        resolved = self._resolve_object_query(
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
        if compiled.short_circuit_empty:
            return []
        items: list[CPObject] = []
        async with self._db.session() as session:
            stream = await session.stream_scalars(
                compiled.stmt,
                execution_options={"yield_per": _GET_OBJECTS_STREAM_CHUNK_SIZE},
            )
            try:
                matched_seen = 0
                done = False
                async for partition in stream.partitions(_GET_OBJECTS_STREAM_CHUNK_SIZE):
                    for rec in partition:
                        obj = _record_to_cp_object(rec)
                        session.expunge(rec)
                        if compiled.needs_post_filter:
                            if not matches_object_query(obj, resolved):
                                continue
                            if matched_seen < resolved.offset:
                                matched_seen += 1
                                continue
                            matched_seen += 1
                            items.append(obj)
                            if resolved.limit is not None and len(items) >= resolved.limit:
                                done = True
                                break
                        else:
                            items.append(obj)
                    if done:
                        break
            finally:
                await shielded_best_effort(
                    stream.close(),
                    label="InventoryCacheMixin.get_objects stream.close",
                )
        return items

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
        async with self._db.session() as session:
            stmt = select(col(CPObjectRecord.id))
            if mgmt_name is not None:
                stmt = stmt.where(col(CPObjectRecord.mgmt_name) == mgmt_name)
            if domain_name is not None:
                stmt = stmt.where(col(CPObjectRecord.domain_name) == domain_name)
            if domains is not None:
                if not domains:
                    return False
                stmt = stmt.where(col(CPObjectRecord.domain_name).in_(list(domains)))
            stmt = stmt.limit(1)
            return (await session.execute(stmt)).first() is not None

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
        async with self._db.session() as session:
            stmt = select(col(CPObjectRecord.domain_name)).where(
                col(CPObjectRecord.mgmt_name) == mgmt_name,
                col(CPObjectRecord.domain_name) != "",
            )
            if exclude_global:
                stmt = stmt.where(col(CPObjectRecord.domain_name) != "Global")
            stmt = stmt.distinct().order_by(col(CPObjectRecord.domain_name))
            if limit is not None:
                stmt = stmt.limit(max(0, int(limit)))
            rows = (await session.execute(stmt)).scalars().all()
            return [str(r) for r in rows if r]

    @traced
    async def get_object_by_uid(
        self,
        mgmt_name: str,
        domain_name: str,
        uid: str,
    ) -> CPObject | None:
        """Fetch a single cached `CPObject` by `(mgmt_name, domain_name, uid)`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, uid=uid)
        key = f"{mgmt_name}:{domain_name}:{uid}"
        async with self._db.session() as session:
            rec = await session.get(CPObjectRecord, key)
            return _record_to_cp_object(rec) if rec is not None else None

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
        type_list = list(types)
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=type_list, count=len(objects))
        if not type_list:
            return 0
        type_set = set(type_list)
        deduped_objects: dict[str, CPObject] = {
            (o.id or f"{o.mgmt_name}:{o.domain_name}:{o.uid}"): o for o in objects if o.type in type_set
        }
        unique_objects = list(deduped_objects.values())
        del deduped_objects

        async with self._db.session() as session:
            await session.execute(
                delete(CPObjectRecord).where(
                    CPObjectRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                    CPObjectRecord.domain_name == domain_name,  # type: ignore[arg-type]
                    CPObjectRecord.type.in_(type_list),  # type: ignore[attr-defined]
                )
            )
            await self._insert_rows_batched(session, CPObjectRecord, unique_objects, _cp_object_to_row)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(unique_objects)

    @traced
    async def upsert_objects(
        self,
        objects: Sequence[CPObject],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Insert or update `CPObject` rows in `arodonata_objects`."""
        if not objects and not sync_states:
            return 0
        span_attrs(count=len(objects))
        rows = [_cp_object_to_row(obj) for obj in objects]
        async with self._db.session() as session:
            await self._dialect_upsert(session, CPObjectRecord, rows)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(objects)

    @traced
    async def delete_objects_by_uids(
        self,
        mgmt_name: str,
        domain_name: str,
        uids: Sequence[str],
    ) -> int:
        """Delete `CPObject` rows matching `uids` in `(mgmt_name, domain_name)`."""
        uid_list = list(uids)
        if not uid_list:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(uid_list))
        async with self._db.session() as session:
            result = await session.execute(
                delete(CPObjectRecord).where(
                    CPObjectRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                    CPObjectRecord.domain_name == domain_name,  # type: ignore[arg-type]
                    CPObjectRecord.uid.in_(uid_list),  # type: ignore[attr-defined]
                )
            )
            await session.commit()
            return int(result.rowcount or 0)  # type: ignore[attr-defined]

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
        del_list = list(deleted_uids)
        rows = [_cp_object_to_row(obj) for obj in objects]
        if not del_list and not rows and not sync_states:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, deleted=len(del_list), upserted=len(rows))
        async with self._db.session() as session:
            if del_list:
                await session.execute(
                    delete(CPObjectRecord).where(
                        CPObjectRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                        CPObjectRecord.domain_name == domain_name,  # type: ignore[arg-type]
                        CPObjectRecord.uid.in_(del_list),  # type: ignore[attr-defined]
                    )
                )
            if rows:
                await self._dialect_upsert(session, CPObjectRecord, rows)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(rows) + len(del_list)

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
        """Query cached service objects from `arodonata_services`."""
        resolved = self._resolve_service_query(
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
        if compiled.short_circuit_empty:
            return []
        async with self._db.session() as session:
            rows = (await session.execute(compiled.stmt)).scalars().all()
            items = [_record_to_cp_service(r) for r in rows]
        if compiled.needs_post_filter:
            items = [svc for svc in items if matches_service_query(svc, resolved)]
            end = (resolved.offset + resolved.limit) if resolved.limit is not None else None
            items = items[resolved.offset : end]
        return items

    @traced
    async def get_service_by_uid(
        self,
        mgmt_name: str,
        domain_name: str,
        uid: str,
    ) -> CPService | None:
        """Fetch a single cached `CPService` by `(mgmt_name, domain_name, uid)`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, uid=uid)
        key = f"{mgmt_name}:{domain_name}:{uid}"
        async with self._db.session() as session:
            rec = await session.get(CPServiceRecord, key)
            return _record_to_cp_service(rec) if rec is not None else None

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
        type_list = list(types)
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=type_list, count=len(services))
        if not type_list:
            return 0
        type_set = set(type_list)
        deduped_services: dict[str, CPService] = {
            (s.id or f"{s.mgmt_name}:{s.domain_name}:{s.uid}"): s for s in services if s.type in type_set
        }
        unique_services = list(deduped_services.values())
        del deduped_services

        async with self._db.session() as session:
            await session.execute(
                delete(CPServiceRecord).where(
                    CPServiceRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                    CPServiceRecord.domain_name == domain_name,  # type: ignore[arg-type]
                    CPServiceRecord.type.in_(type_list),  # type: ignore[attr-defined]
                )
            )
            await self._insert_rows_batched(session, CPServiceRecord, unique_services, _cp_service_to_row)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(unique_services)

    @traced
    async def upsert_services(
        self,
        services: Sequence[CPService],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Insert or update `CPService` rows in `arodonata_services`."""
        if not services and not sync_states:
            return 0
        span_attrs(count=len(services))
        rows = [_cp_service_to_row(svc) for svc in services]
        async with self._db.session() as session:
            await self._dialect_upsert(session, CPServiceRecord, rows)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(services)

    @traced
    async def delete_services_by_uids(
        self,
        mgmt_name: str,
        domain_name: str,
        uids: Sequence[str],
    ) -> int:
        """Delete `CPService` rows matching `uids` in `(mgmt_name, domain_name)`."""
        uid_list = list(uids)
        if not uid_list:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(uid_list))
        async with self._db.session() as session:
            result = await session.execute(
                delete(CPServiceRecord).where(
                    CPServiceRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                    CPServiceRecord.domain_name == domain_name,  # type: ignore[arg-type]
                    CPServiceRecord.uid.in_(uid_list),  # type: ignore[attr-defined]
                )
            )
            await session.commit()
            return int(result.rowcount or 0)  # type: ignore[attr-defined]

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
        del_list = list(deleted_uids)
        rows = [_cp_service_to_row(svc) for svc in services]
        if not del_list and not rows and not sync_states:
            return 0
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, deleted=len(del_list), upserted=len(rows))
        async with self._db.session() as session:
            if del_list:
                await session.execute(
                    delete(CPServiceRecord).where(
                        CPServiceRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                        CPServiceRecord.domain_name == domain_name,  # type: ignore[arg-type]
                        CPServiceRecord.uid.in_(del_list),  # type: ignore[attr-defined]
                    )
                )
            if rows:
                await self._dialect_upsert(session, CPServiceRecord, rows)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(rows) + len(del_list)

    @traced
    async def get_assets(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        domains: Sequence[str] | None = None,
        types: Sequence[str] | None = None,
        roles: Sequence[str] | None = None,
        platforms: Sequence[str] | None = None,
        is_policy_target: bool | None = None,
        is_execution_target: bool | None = None,
        exclude_global: bool = False,
        limit: int | None = None,
    ) -> list[Asset]:
        """Query cached gateway/cluster/VSX/server assets from `arodonata_assets`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=list(types) if types else None)
        async with self._db.session() as session:
            stmt = select(AssetRecord)
            if mgmt_name is not None:
                stmt = stmt.where(AssetRecord.mgmt_name == mgmt_name)  # type: ignore[arg-type]
            if domain_name is not None:
                stmt = stmt.where(AssetRecord.domain_name == domain_name)  # type: ignore[arg-type]
            elif exclude_global:
                stmt = stmt.where(AssetRecord.domain_name != "Global")  # type: ignore[arg-type]
            if domains is not None:
                if not domains:
                    return []
                stmt = stmt.where(AssetRecord.domain_name.in_(list(domains)))  # type: ignore[attr-defined]
            if types is not None:
                expanded_types = expand_asset_types(types)
                if not expanded_types:
                    return []
                lowered_types = [t.lower() for t in expanded_types]
                stmt = stmt.where(func.lower(col(AssetRecord.type)).in_(lowered_types))
            norm_roles_set: set[str] | None = None
            norm_plats_set: set[str] | None = None
            if roles is not None:
                role_items = [roles] if isinstance(roles, str) else list(roles)
                norm_roles = [str(r).strip().lower().replace("-", "_") for r in role_items if str(r or "").strip()]
                if not norm_roles:
                    return []
                norm_roles_set = set(norm_roles)
                stmt = stmt.where(
                    or_(
                        func.lower(col(AssetRecord.asset_role)).in_(norm_roles),
                        col(AssetRecord.asset_role).is_(None),
                    )
                )
            if platforms is not None:
                plat_items = [platforms] if isinstance(platforms, str) else list(platforms)
                norm_plats = [str(p).strip().lower().replace("-", "_") for p in plat_items if str(p or "").strip()]
                if not norm_plats:
                    return []
                norm_plats_set = set(norm_plats)
                stmt = stmt.where(
                    or_(
                        func.lower(col(AssetRecord.platform_family)).in_(norm_plats),
                        col(AssetRecord.platform_family).is_(None),
                    )
                )
            if is_policy_target is not None:
                stmt = stmt.where(
                    or_(
                        col(AssetRecord.is_policy_target) == bool(is_policy_target),
                        col(AssetRecord.is_policy_target).is_(None),
                    )
                )
            if is_execution_target is not None:
                stmt = stmt.where(
                    or_(
                        col(AssetRecord.is_execution_target) == bool(is_execution_target),
                        col(AssetRecord.is_execution_target).is_(None),
                    )
                )
            stmt = stmt.order_by(AssetRecord.name, AssetRecord.uid)
            has_classification_filter = (
                norm_roles_set is not None
                or norm_plats_set is not None
                or is_policy_target is not None
                or is_execution_target is not None
            )
            if not has_classification_filter:
                if limit is not None:
                    stmt = stmt.limit(max(0, int(limit)))
                rows = (await session.execute(stmt)).scalars().all()
                return [_record_to_asset(r) for r in rows]

            def _matches_hydrated(asset: Asset) -> bool:
                if norm_roles_set is not None and asset.asset_role.lower() not in norm_roles_set:
                    return False
                if norm_plats_set is not None and asset.platform_family.lower() not in norm_plats_set:
                    return False
                if is_policy_target is not None and asset.is_policy_target is not bool(is_policy_target):
                    return False
                return not (
                    is_execution_target is not None and asset.is_execution_target is not bool(is_execution_target)
                )

            if limit is None:
                rows = (await session.execute(stmt)).scalars().all()
                return [a for a in (_record_to_asset(r) for r in rows) if _matches_hydrated(a)]

            target_limit = max(0, int(limit))
            if target_limit == 0:
                return []
            chunk_size = max(target_limit, 500)
            offset = 0
            matched: list[Asset] = []
            while len(matched) < target_limit:
                chunk_rows = (await session.execute(stmt.limit(chunk_size).offset(offset))).scalars().all()
                if not chunk_rows:
                    break
                for r in chunk_rows:
                    hydrated = _record_to_asset(r)
                    if _matches_hydrated(hydrated):
                        matched.append(hydrated)
                        if len(matched) >= target_limit:
                            break
                if len(chunk_rows) < chunk_size:
                    break
                offset += len(chunk_rows)
            return matched

    @traced
    async def replace_domain_assets(
        self,
        mgmt_name: str,
        domain_name: str,
        assets: Sequence[Asset],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically replace all cached assets for `(mgmt_name, domain_name)`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(assets))
        deduped_assets: dict[str, Asset] = {(a.id or f"{a.mgmt_name}:{a.domain_name}:{a.uid}"): a for a in assets}
        unique_assets = list(deduped_assets.values())
        del deduped_assets

        async with self._db.session() as session:
            await session.execute(
                delete(AssetRecord).where(
                    AssetRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                    AssetRecord.domain_name == domain_name,  # type: ignore[arg-type]
                )
            )
            await self._insert_rows_batched(session, AssetRecord, unique_assets, _asset_to_row)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(unique_assets)

    @traced
    async def upsert_assets(
        self,
        assets: Sequence[Asset],
    ) -> int:
        """Insert or update `Asset` rows in `arodonata_assets`."""
        if not assets:
            return 0
        span_attrs(count=len(assets))
        rows = [_asset_to_row(asset) for asset in assets]
        async with self._db.session() as session:
            await self._dialect_upsert(session, AssetRecord, rows)
            await session.commit()
        return len(assets)

    @traced
    async def update_assets_vsx_links(
        self,
        patches: Sequence[tuple[str, datetime, Mapping[str, Any]]],
    ) -> int:
        """Conditionally update VSX-linking columns on existing `arodonata_assets` rows.

        Each patch is `(row_id, expected_updated_at, column_values)`. Only existing rows whose
        `updated_at` matches `expected_updated_at` are updated, preventing concurrent per-domain
        asset refreshes from being clobbered or deleted assets from being resurrected.
        """
        if not patches:
            return 0
        span_attrs(count=len(patches))
        updated_rows = 0
        async with self._db.session() as session:
            for row_id, expected_updated_at, col_values in patches:
                safe_values = {k: v for k, v in col_values.items() if k in _VSX_LINK_UPDATE_COLUMNS}
                if not safe_values:
                    continue
                stmt = (
                    update(AssetRecord)
                    .where(
                        AssetRecord.id == row_id,  # type: ignore[arg-type]
                        AssetRecord.updated_at == expected_updated_at,  # type: ignore[arg-type]
                    )
                    .values(**safe_values)
                )
                res = await session.execute(stmt)
                updated_rows += int(getattr(res, "rowcount", 0) or 0)
            await session.commit()
        return updated_rows
