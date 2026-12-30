"""Gateway/cluster/VSX/server asset CRUD operations for `SqlCacheAdapter` (`AssetCachePort`, `DA-033`)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, and_, delete, func, or_, select, update
from sqlmodel import col

from arodonata.adapters.storage.cache._base import SqlCacheBase
from arodonata.adapters.storage.cache.mappers import (
    _VS_CHILD_RECORD_TYPES,
    _asset_to_row,
    _record_to_asset,
)
from arodonata.adapters.storage.tables import AssetRecord
from arodonata.core.context import shielded_best_effort
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import expand_asset_types
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.telemetry import span_attrs, traced

_GET_ASSETS_STREAM_CHUNK_SIZE = 1000

_VS_CHILD_RECORD_TYPES_LOWER: tuple[str, ...] = tuple(sorted({t.lower() for t in _VS_CHILD_RECORD_TYPES}))


def _vs_child_candidate_pred() -> ColumnElement[bool]:
    """SQL predicate admitting pre-upgrade L2 Virtual Switch candidate rows for read-time self-healing (`DA-015`)."""
    return and_(
        func.lower(col(AssetRecord.type)).in_(_VS_CHILD_RECORD_TYPES_LOWER),
        func.lower(col(AssetRecord.asset_role)) == "virtual_system",
    )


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


class AssetCacheMixin(SqlCacheBase):
    """Implements `AssetCachePort` over SQL storage with streamed, identity-map-bounded hydration."""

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
        """Query cached gateway/cluster/VSX/server assets from `arodonata_assets`.

        Streams results in 1,000-row partitions expunging every hydrated `AssetRecord` inline
        (mirroring `_stream_cache_query()` under `DA-033`) so classification self-healing over
        large domains never retains ORM rows in `session.identity_map` across chunks.
        """
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, types=list(types) if types else None)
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
            role_pred: ColumnElement[bool] = or_(
                func.lower(col(AssetRecord.asset_role)).in_(norm_roles),
                col(AssetRecord.asset_role).is_(None),
            )
            if "virtual_switch" in norm_roles_set:
                # DA-015 (SCN-CACHE-029-4): Pre-upgrade cache rows persisted before the L2 Virtual
                # Switch reclassification still carry `asset_role='virtual_system'`; admit VS child
                # candidates so `_record_to_asset()` self-heals and `_matches_hydrated()` filters.
                role_pred = or_(role_pred, _vs_child_candidate_pred())
            stmt = stmt.where(role_pred)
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
            policy_pred: ColumnElement[bool] = or_(
                col(AssetRecord.is_policy_target) == bool(is_policy_target),
                col(AssetRecord.is_policy_target).is_(None),
            )
            if is_policy_target is False:
                # DA-015 (SCN-CACHE-029-4): Pre-upgrade `is_policy_target=True` L2 Virtual Switch
                # rows are admitted on `is_policy_target=False` queries so read-time hydration can
                # reclassify them to `False`; `_matches_hydrated()` performs authoritative filtering.
                policy_pred = or_(policy_pred, _vs_child_candidate_pred())
            stmt = stmt.where(policy_pred)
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

        def _matches_hydrated(asset: Asset) -> bool:
            if norm_roles_set is not None and asset.asset_role.lower() not in norm_roles_set:
                return False
            if norm_plats_set is not None and asset.platform_family.lower() not in norm_plats_set:
                return False
            if is_policy_target is not None and asset.is_policy_target is not bool(is_policy_target):
                return False
            return not (is_execution_target is not None and asset.is_execution_target is not bool(is_execution_target))

        matches_fn: Callable[[Asset], bool] | None = _matches_hydrated if has_classification_filter else None
        target_limit: int | None = None
        if limit is not None:
            if matches_fn is None:
                stmt = stmt.limit(max(0, int(limit)))
            else:
                target_limit = max(0, int(limit))
                if target_limit == 0:
                    return []

        items: list[Asset] = []
        async with self._db.session() as session:
            stream = await session.stream_scalars(
                stmt,
                execution_options={"yield_per": _GET_ASSETS_STREAM_CHUNK_SIZE},
            )
            try:
                done = False
                async for partition in stream.partitions(_GET_ASSETS_STREAM_CHUNK_SIZE):
                    for rec in partition:
                        asset = _record_to_asset(rec)
                        session.expunge(rec)
                        if matches_fn is not None and not matches_fn(asset):
                            continue
                        items.append(asset)
                        if target_limit is not None and len(items) >= target_limit:
                            done = True
                            break
                    if done:
                        break
            finally:
                await shielded_best_effort(
                    stream.close(),
                    label="AssetCacheMixin.get_assets stream.close",
                )
        return items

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
