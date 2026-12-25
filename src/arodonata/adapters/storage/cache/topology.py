"""Gateway interface topology and administrator annotation operations for `SqlCacheAdapter`."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import arlogi
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import and_, delete, or_, select
from sqlmodel import col

from arodonata.adapters.storage.cache._base import SqlCacheBase
from arodonata.adapters.storage.cache.mappers import (
    _record_to_topology_annotation,
    _record_to_topology_entry,
    _record_to_topology_network_exclusion,
    _topology_annotation_to_row,
    _topology_entry_to_row,
    _topology_network_exclusion_to_row,
)
from arodonata.adapters.storage.tables import (
    GatewayTopologyRecord,
    TopologyAnnotationRecord,
    TopologyNetworkExclusionRecord,
)
from arodonata.core.errors import ValidationError
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.topology import (
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyNetworkExclusion,
)
from arodonata.core.primitives import canonicalize_cidr_or_range
from arodonata.core.telemetry import span_attrs, traced

logger = arlogi.get_logger(__name__)


class TopologyCacheMixin(SqlCacheBase):
    """Implements `TopologyCachePort` over SQL storage."""

    @traced
    async def get_gateway_topology(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        gateway_uids: Sequence[str] | None = None,
        gateway_names: Sequence[str] | None = None,
        topology_zone: str | None = None,
        source_types: Sequence[str] | None = None,
    ) -> list[GatewayTopologyEntry]:
        """Query cached gateway interface topology intervals from `arodonata_gateway_topology`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, topology_zone=topology_zone)
        async with self._db.session() as session:
            stmt = select(GatewayTopologyRecord)
            if mgmt_name is not None:
                stmt = stmt.where(GatewayTopologyRecord.mgmt_name == mgmt_name)  # type: ignore[arg-type]
            if domain_name is not None:
                stmt = stmt.where(GatewayTopologyRecord.domain_name == domain_name)  # type: ignore[arg-type]
            if gateway_uids is not None:
                if not gateway_uids:
                    return []
                stmt = stmt.where(GatewayTopologyRecord.gateway_uid.in_(list(gateway_uids)))  # type: ignore[attr-defined]
            if gateway_names is not None:
                if not gateway_names:
                    return []
                stmt = stmt.where(GatewayTopologyRecord.gateway_name.in_(list(gateway_names)))  # type: ignore[attr-defined]
            if topology_zone is not None:
                stmt = stmt.where(GatewayTopologyRecord.topology_zone == topology_zone)  # type: ignore[arg-type]
            if source_types is not None:
                if not source_types:
                    return []
                stmt = stmt.where(GatewayTopologyRecord.source_type.in_(list(source_types)))  # type: ignore[attr-defined]
            stmt = stmt.order_by(
                col(GatewayTopologyRecord.mgmt_name),
                col(GatewayTopologyRecord.domain_name),
                col(GatewayTopologyRecord.gateway_name),
                col(GatewayTopologyRecord.interface_name),
                col(GatewayTopologyRecord.ip_version),
                col(GatewayTopologyRecord.ip_first_hex),
            )
            rows = (await session.execute(stmt)).scalars().all()
            entries: list[GatewayTopologyEntry] = []
            for r in rows:
                try:
                    entries.append(_record_to_topology_entry(r))
                except (ValueError, PydanticValidationError) as exc:
                    logger.warning(
                        f"Skipping corrupted legacy GatewayTopologyRecord id={r.id!r}: {exc}",
                        record_id=r.id,
                    )
            return entries

    @traced
    async def replace_domain_topology(
        self,
        mgmt_name: str,
        domain_name: str,
        entries: Sequence[GatewayTopologyEntry],
        *,
        gateway_uids: Sequence[str] | None = None,
        source_types: Sequence[str] | None = None,
        active_gateway_uids: Sequence[str] | None = None,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Atomically replace cached gateway topology entries for `(mgmt_name, domain_name)` (optionally scoped by `gateway_uids` and `source_types`)."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, count=len(entries))
        # Deduplicate entries by primary key `id` to prevent duplicate PK errors within the same domain batch.
        deduped: dict[str, GatewayTopologyEntry] = {entry.id: entry for entry in entries}

        async with self._db.session() as session:
            del_stmt = delete(GatewayTopologyRecord).where(
                GatewayTopologyRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                GatewayTopologyRecord.domain_name == domain_name,  # type: ignore[arg-type]
            )
            if gateway_uids is not None:
                if gateway_uids:
                    del_stmt = del_stmt.where(GatewayTopologyRecord.gateway_uid.in_(list(gateway_uids)))  # type: ignore[attr-defined]
                else:
                    if sync_states:
                        await self._upsert_sync_states_in_session(session, sync_states)
                        await session.commit()
                    return 0
            if source_types is not None:
                if source_types:
                    del_stmt = del_stmt.where(GatewayTopologyRecord.source_type.in_(list(source_types)))  # type: ignore[attr-defined]
                else:
                    if sync_states:
                        await self._upsert_sync_states_in_session(session, sync_states)
                        await session.commit()
                    return 0

            await session.execute(del_stmt)

            # On a full domain refresh (`gateway_uids is None`) scoped by `source_types` (e.g. `STATIC_TOPOLOGY_SOURCES`),
            # also prune orphan rows (such as `LIVE_ROUTE_SOURCES`) for gateways that no longer exist in the domain.
            if gateway_uids is None and source_types is not None:
                valid_gw_uids = (
                    list(active_gateway_uids)
                    if active_gateway_uids is not None
                    else sorted({e.gateway_uid for e in deduped.values()})
                )
                if valid_gw_uids:
                    await session.execute(
                        delete(GatewayTopologyRecord).where(
                            GatewayTopologyRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                            GatewayTopologyRecord.domain_name == domain_name,  # type: ignore[arg-type]
                            GatewayTopologyRecord.gateway_uid.notin_(valid_gw_uids),  # type: ignore[attr-defined]
                        )
                    )
                else:
                    await session.execute(
                        delete(GatewayTopologyRecord).where(
                            GatewayTopologyRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                            GatewayTopologyRecord.domain_name == domain_name,  # type: ignore[arg-type]
                        )
                    )

            deduped_entries = list(deduped.values())
            await self._insert_rows_batched(session, GatewayTopologyRecord, deduped_entries, _topology_entry_to_row)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(deduped)

    @traced
    async def upsert_gateway_topology(
        self,
        entries: Sequence[GatewayTopologyEntry],
        *,
        sync_states: Sequence[DomainSyncState] | None = None,
    ) -> int:
        """Insert or update `GatewayTopologyEntry` rows in `arodonata_gateway_topology`."""
        if not entries and not sync_states:
            return 0
        span_attrs(count=len(entries))
        rows = [_topology_entry_to_row(entry) for entry in entries]
        async with self._db.session() as session:
            await self._dialect_upsert(session, GatewayTopologyRecord, rows)
            if sync_states:
                await self._upsert_sync_states_in_session(session, sync_states)
            await session.commit()
        return len(entries)

    @traced
    async def get_topology_annotations(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        gateway_uids: Sequence[str] | None = None,
        interface_name: str | None = None,
    ) -> list[TopologyAnnotation]:
        """Query persistent administrator topology annotations from `arodonata_topology_annotations`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name)
        async with self._db.session() as session:
            stmt = select(TopologyAnnotationRecord)
            if mgmt_name is not None:
                stmt = stmt.where(TopologyAnnotationRecord.mgmt_name == mgmt_name)  # type: ignore[arg-type]
            if domain_name is not None:
                stmt = stmt.where(TopologyAnnotationRecord.domain_name == domain_name)  # type: ignore[arg-type]
            if gateway_uids is not None:
                if not gateway_uids:
                    return []
                stmt = stmt.where(TopologyAnnotationRecord.gateway_uid.in_(list(gateway_uids)))  # type: ignore[attr-defined]
            if interface_name is not None:
                stmt = stmt.where(TopologyAnnotationRecord.interface_name == interface_name)  # type: ignore[arg-type]
            stmt = stmt.order_by(
                col(TopologyAnnotationRecord.mgmt_name),
                col(TopologyAnnotationRecord.domain_name),
                col(TopologyAnnotationRecord.gateway_uid),
                col(TopologyAnnotationRecord.interface_name),
                col(TopologyAnnotationRecord.cidr_or_range),
            )
            rows = (await session.execute(stmt)).scalars().all()
            annotations: list[TopologyAnnotation] = []
            for r in rows:
                try:
                    annotations.append(_record_to_topology_annotation(r))
                except (ValueError, PydanticValidationError) as exc:
                    logger.warning(
                        f"Skipping corrupted legacy TopologyAnnotationRecord id={r.id!r}: {exc}",
                        record_id=r.id,
                    )
            return annotations

    @traced
    async def upsert_topology_annotations(
        self,
        annotations: Sequence[TopologyAnnotation],
    ) -> int:
        """Insert or update `TopologyAnnotation` rows in `arodonata_topology_annotations`."""
        if not annotations:
            return 0
        span_attrs(count=len(annotations))
        rows = [_topology_annotation_to_row(ann) for ann in annotations]
        async with self._db.session() as session:
            # Remove stale legacy rows that share the same logical key + canonical CIDR under a non-canonical ID
            logical_keys = {(a.mgmt_name, a.domain_name, a.gateway_uid, a.interface_name) for a in annotations}
            incoming_by_logical: dict[tuple[str, str, str, str, str], str] = {
                (a.mgmt_name, a.domain_name, a.gateway_uid, a.interface_name, a.cidr_or_range): a.id
                for a in annotations
            }
            if logical_keys:
                predicates = [
                    and_(
                        TopologyAnnotationRecord.mgmt_name == m,  # type: ignore[arg-type]
                        TopologyAnnotationRecord.domain_name == d,  # type: ignore[arg-type]
                        TopologyAnnotationRecord.gateway_uid == g,  # type: ignore[arg-type]
                        TopologyAnnotationRecord.interface_name == iface,  # type: ignore[arg-type]
                    )
                    for m, d, g, iface in sorted(logical_keys)
                ]
                existing_rows = (
                    (await session.execute(select(TopologyAnnotationRecord).where(or_(*predicates)))).scalars().all()
                )
                stale_ids: list[str] = []
                for ex in existing_rows:
                    canon_cidr = (
                        "*" if (ex.cidr_or_range or "").strip() == "*" else canonicalize_cidr_or_range(ex.cidr_or_range)
                    )
                    target_id = incoming_by_logical.get(
                        (ex.mgmt_name, ex.domain_name, ex.gateway_uid, ex.interface_name, canon_cidr)
                    )
                    if target_id is not None and ex.id != target_id:
                        stale_ids.append(ex.id)
                if stale_ids:
                    await session.execute(
                        delete(TopologyAnnotationRecord).where(
                            TopologyAnnotationRecord.id.in_(stale_ids)  # type: ignore[attr-defined]
                        )
                    )
            await self._dialect_upsert(session, TopologyAnnotationRecord, rows)
            await session.commit()
        return len(annotations)

    @traced
    async def delete_topology_annotations(
        self,
        annotation_ids: Sequence[str],
    ) -> int:
        """Delete `TopologyAnnotation` rows matching `annotation_ids`."""
        clean_ids = [i.strip() for i in annotation_ids if i and i.strip()]
        if not clean_ids:
            return 0
        span_attrs(count=len(clean_ids))
        async with self._db.session() as session:
            res = await session.execute(
                delete(TopologyAnnotationRecord).where(
                    TopologyAnnotationRecord.id.in_(clean_ids)  # type: ignore[attr-defined]
                )
            )
            await session.commit()
            return int(getattr(res, "rowcount", 0) or 0)

    @traced
    async def get_topology_network_exclusions(
        self,
        mgmt_name: str | None = None,
        domain_name: str | None = None,
        *,
        scope: str | None = None,
        gateway_uids: Sequence[str] | None = None,
        enabled_only: bool = False,
        include_global: bool = True,
    ) -> list[TopologyNetworkExclusion]:
        """Query persistent global and per-gateway network exclusions from `arodonata_topology_network_exclusions`."""
        span_attrs(mgmt_name=mgmt_name, domain=domain_name, scope=scope)
        if scope is not None and (not isinstance(scope, str) or scope not in ("global", "gateway")):
            raise ValidationError("scope must be 'global' or 'gateway' when provided.")
        async with self._db.session() as session:
            stmt = select(TopologyNetworkExclusionRecord)
            if enabled_only:
                stmt = stmt.where(TopologyNetworkExclusionRecord.enabled == True)  # type: ignore[arg-type]  # noqa: E712

            gw_predicates: list[Any] = []
            if mgmt_name is not None:
                gw_predicates.append(
                    or_(
                        TopologyNetworkExclusionRecord.mgmt_name == mgmt_name,  # type: ignore[arg-type]
                        TopologyNetworkExclusionRecord.mgmt_name == "*",  # type: ignore[arg-type]
                    )
                )
            if domain_name is not None:
                gw_predicates.append(TopologyNetworkExclusionRecord.domain_name == domain_name)
            if gateway_uids is not None:
                if not gateway_uids:
                    if scope == "gateway" or not include_global:
                        return []
                    stmt = stmt.where(TopologyNetworkExclusionRecord.scope == "global")  # type: ignore[arg-type]
                    gw_predicates = []
                else:
                    gw_predicates.append(
                        TopologyNetworkExclusionRecord.gateway_uid.in_(list(gateway_uids))  # type: ignore[attr-defined]
                    )

            if scope == "global":
                stmt = stmt.where(TopologyNetworkExclusionRecord.scope == "global")  # type: ignore[arg-type]
            elif scope == "gateway":
                stmt = stmt.where(TopologyNetworkExclusionRecord.scope == "gateway")  # type: ignore[arg-type]
                for pred in gw_predicates:
                    stmt = stmt.where(pred)
            elif gw_predicates:
                gw_cond = and_(
                    TopologyNetworkExclusionRecord.scope == "gateway",  # type: ignore[arg-type]
                    *gw_predicates,
                )
                if include_global:
                    stmt = stmt.where(
                        or_(
                            TopologyNetworkExclusionRecord.scope == "global",  # type: ignore[arg-type]
                            gw_cond,
                        )
                    )
                else:
                    stmt = stmt.where(gw_cond)
            elif not include_global:
                stmt = stmt.where(TopologyNetworkExclusionRecord.scope != "global")  # type: ignore[arg-type]

            stmt = stmt.order_by(
                col(TopologyNetworkExclusionRecord.scope),
                col(TopologyNetworkExclusionRecord.mgmt_name),
                col(TopologyNetworkExclusionRecord.domain_name),
                col(TopologyNetworkExclusionRecord.gateway_name),
                col(TopologyNetworkExclusionRecord.gateway_uid),
                col(TopologyNetworkExclusionRecord.ip_version),
                col(TopologyNetworkExclusionRecord.ip_first_hex),
                col(TopologyNetworkExclusionRecord.ip_last_hex),
                col(TopologyNetworkExclusionRecord.cidr_or_range),
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [_record_to_topology_network_exclusion(r) for r in rows]

    @traced
    async def upsert_topology_network_exclusions(
        self,
        exclusions: Sequence[TopologyNetworkExclusion],
    ) -> int:
        """Insert or update `TopologyNetworkExclusion` rows in `arodonata_topology_network_exclusions`."""
        if not exclusions:
            return 0
        span_attrs(count=len(exclusions))
        rows = [_topology_network_exclusion_to_row(item) for item in exclusions]
        async with self._db.session() as session:
            logical_keys = {(e.scope, e.mgmt_name, e.domain_name, e.gateway_uid) for e in exclusions}
            incoming_by_logical: dict[tuple[str, str, str, str, int, str], str] = {
                (e.scope, e.mgmt_name, e.domain_name, e.gateway_uid, int(e.ip_version), e.cidr_or_range): e.id
                for e in exclusions
            }
            if logical_keys:
                predicates = [
                    and_(
                        TopologyNetworkExclusionRecord.scope == s,  # type: ignore[arg-type]
                        TopologyNetworkExclusionRecord.mgmt_name == m,  # type: ignore[arg-type]
                        TopologyNetworkExclusionRecord.domain_name == d,  # type: ignore[arg-type]
                        TopologyNetworkExclusionRecord.gateway_uid == g,  # type: ignore[arg-type]
                    )
                    for s, m, d, g in sorted(logical_keys)
                ]
                existing_rows = (
                    (await session.execute(select(TopologyNetworkExclusionRecord).where(or_(*predicates))))
                    .scalars()
                    .all()
                )
                stale_ids: list[str] = []
                for ex in existing_rows:
                    canon_cidr = canonicalize_cidr_or_range(ex.cidr_or_range)
                    ex_ver = 6 if int(getattr(ex, "ip_version", 4) or 4) == 6 else 4
                    target_id = incoming_by_logical.get(
                        (ex.scope, ex.mgmt_name, ex.domain_name, ex.gateway_uid, ex_ver, canon_cidr)
                    )
                    if target_id is not None and ex.id != target_id:
                        stale_ids.append(ex.id)
                if stale_ids:
                    await session.execute(
                        delete(TopologyNetworkExclusionRecord).where(
                            TopologyNetworkExclusionRecord.id.in_(stale_ids)  # type: ignore[attr-defined]
                        )
                    )
            await self._dialect_upsert(session, TopologyNetworkExclusionRecord, rows)
            await session.commit()
        return len(exclusions)

    @traced
    async def delete_topology_network_exclusions(
        self,
        exclusion_ids: Sequence[str],
    ) -> int:
        """Delete `TopologyNetworkExclusion` rows matching `exclusion_ids`."""
        clean_ids = [i.strip() for i in exclusion_ids if i and i.strip()]
        if not clean_ids:
            return 0
        span_attrs(count=len(clean_ids))
        async with self._db.session() as session:
            res = await session.execute(
                delete(TopologyNetworkExclusionRecord).where(
                    TopologyNetworkExclusionRecord.id.in_(clean_ids)  # type: ignore[attr-defined]
                )
            )
            await session.commit()
            return int(getattr(res, "rowcount", 0) or 0)
