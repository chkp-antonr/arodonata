"""Record <-> domain model and row-dict converters for control, inventory, and topology tables."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.adapters.storage.tables import (
    AssetRecord,
    CPObjectRecord,
    CPServiceRecord,
    DomainRecord,
    DomainSyncStateRecord,
    GatewayTopologyRecord,
    ObjectRefRecord,
    ServiceRefRecord,
    SharedObjectRecord,
    SharedServiceRecord,
    SIDCacheRecord,
    TopologyAnnotationRecord,
    TopologyNetworkExclusionRecord,
    _ensure_utc,
)
from arodonata.core.models.assets import Asset, classify_asset
from arodonata.core.models.common import utc_now
from arodonata.core.models.domains import DomainInfo, DomainSyncState, SIDCacheEntry
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.models.topology import (
    GatewayTopologyEntry,
    TopologyAnnotation,
    TopologyNetworkExclusion,
)
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT, effective_range_prefix_len, ip_int_to_hex


def _record_to_domain(rec: DomainRecord) -> DomainInfo:
    return DomainInfo(
        id=rec.id,
        mgmt_name=rec.mgmt_name,
        uid=rec.uid,
        name=rec.name,
        domain_type=rec.domain_type,
        active_ip=rec.active_ip,
        active_mds_ip=rec.active_mds_ip,
        standby_ips=list(rec.standby_ips or []),
        servers=list(rec.servers or []),
        is_global=bool(rec.is_global),
        raw_data=dict(rec.raw_data or {}),
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
    )


def _domain_to_row(dom: DomainInfo) -> dict[str, Any]:
    return {
        "id": dom.id or f"{dom.mgmt_name}:{dom.name}",
        "mgmt_name": dom.mgmt_name,
        "uid": dom.uid,
        "name": dom.name,
        "domain_type": dom.domain_type,
        "active_ip": dom.active_ip,
        "active_mds_ip": dom.active_mds_ip,
        "standby_ips": list(dom.standby_ips),
        "servers": list(dom.servers),
        "is_global": dom.is_global or dom.name == "Global",
        "raw_data": dict(dom.raw_data),
        "updated_at": _ensure_utc(dom.updated_at) or utc_now(),
    }


def _record_to_sid_entry(rec: SIDCacheRecord) -> SIDCacheEntry:
    now = utc_now()
    # SQLite stores naive UTC datetimes in some drivers; normalize to UTC.
    return SIDCacheEntry(
        id=rec.id,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        sid=rec.sid,
        server_ip=rec.server_ip,
        tls_identity_host=rec.tls_identity_host,
        session_uid=rec.session_uid,
        auth_identity=rec.auth_identity,
        created_at=_ensure_utc(rec.created_at) or now,
        last_used_at=_ensure_utc(rec.last_used_at) or now,
        expires_at=_ensure_utc(rec.expires_at),
    )


def _sid_entry_to_row(entry: SIDCacheEntry) -> dict[str, Any]:
    row_id = entry.id or (
        f"{entry.mgmt_name}:{entry.domain_name}:{entry.auth_identity}"
        if entry.auth_identity
        else f"{entry.mgmt_name}:{entry.domain_name}"
    )
    return {
        "id": row_id,
        "mgmt_name": entry.mgmt_name,
        "domain_name": entry.domain_name,
        "sid": entry.sid,
        "server_ip": entry.server_ip,
        "tls_identity_host": entry.tls_identity_host,
        "session_uid": entry.session_uid,
        "auth_identity": entry.auth_identity,
        "created_at": _ensure_utc(entry.created_at) or utc_now(),
        "last_used_at": _ensure_utc(entry.last_used_at) or utc_now(),
        "expires_at": _ensure_utc(entry.expires_at),
    }


def _record_to_sync_state(rec: DomainSyncStateRecord) -> DomainSyncState:
    return DomainSyncState(
        id=rec.id,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        scope=rec.scope,  # type: ignore[arg-type]
        item_type=rec.item_type,
        last_published_at=_ensure_utc(rec.last_published_at),
        last_session_uid=rec.last_session_uid,
        synced_at=_ensure_utc(rec.synced_at),
        status=rec.status,  # type: ignore[arg-type]
        object_count=rec.object_count,
        last_error=rec.last_error,
    )


def _sync_state_to_row(state: DomainSyncState) -> dict[str, Any]:
    return {
        "id": state.id or DomainSyncState.make_id(state.mgmt_name, state.domain_name, state.scope, state.item_type),
        "mgmt_name": state.mgmt_name,
        "domain_name": state.domain_name,
        "scope": state.scope,
        "item_type": state.item_type,
        "last_published_at": _ensure_utc(state.last_published_at),
        "last_session_uid": state.last_session_uid,
        "synced_at": _ensure_utc(state.synced_at),
        "status": state.status,
        "object_count": state.object_count,
        "last_error": state.last_error,
    }


_SHARED_DOMAIN_TYPES: frozenset[str] = frozenset({"global domain", "data domain"})


def _is_shared_entity(
    domain_name: str,
    original_domain: str | None,
    raw_data: Mapping[str, Any] | str | None,
) -> bool:
    """Return `True` when an entity belongs to `"Global"` or a cross-domain/built-in catalog."""
    if domain_name == "Global":
        return True
    orig = (original_domain or "").strip() if isinstance(original_domain, str) else ""
    if orig and orig != domain_name:
        return True
    parsed_raw: Mapping[str, Any] | None
    if isinstance(raw_data, Mapping):
        parsed_raw = raw_data
    elif isinstance(raw_data, str) and raw_data:
        try:
            loaded = json.loads(raw_data)
            parsed_raw = loaded if isinstance(loaded, Mapping) else None
        except Exception:
            parsed_raw = None
    else:
        parsed_raw = None
    if isinstance(parsed_raw, Mapping):
        dom_meta = parsed_raw.get("domain")
        if isinstance(dom_meta, Mapping):
            dom_type = str(dom_meta.get("domain-type") or "").strip().lower()
            if dom_type in _SHARED_DOMAIN_TYPES:
                return True
    return False


def is_shared_object(obj: CPObject) -> bool:
    """Return `True` if `obj` (`CPObject`) routes to `arodonata_shared_objects` + `arodonata_object_refs`."""
    return _is_shared_entity(obj.domain_name, obj.original_domain, obj.raw_data)


def is_shared_service(svc: CPService) -> bool:
    """Return `True` if `svc` (`CPService`) routes to `arodonata_shared_services` + `arodonata_service_refs`."""
    return _is_shared_entity(svc.domain_name, svc.original_domain, svc.raw_data)


def is_shared_row_dict(row: Mapping[str, Any]) -> bool:
    """Return `True` if a raw DB row mapping matches the shared routing predicate (`D2` / `D5`)."""
    return _is_shared_entity(
        str(row.get("domain_name") or ""),
        row.get("original_domain"),
        row.get("raw_data"),
    )


def _resolve_source_authority(domain_name: str) -> str:
    """Return `global_authoritative` for `"Global"` rows and `cma_inferred` otherwise."""
    return "global_authoritative" if domain_name == "Global" else "cma_inferred"


def _extract_raw_str_list(raw_val: Any) -> list[str]:
    if not isinstance(raw_val, list):
        return []
    out: list[str] = []
    for item in raw_val:
        if isinstance(item, str) and item:
            out.append(item)
        elif isinstance(item, dict):
            name = item.get("name") or item.get("uid")
            if isinstance(name, str) and name:
                out.append(name)
    return out


def _cp_object_from_fields(
    *,
    row_id: str,
    object_id: str,
    uid: str,
    name: str,
    obj_type: str,
    mgmt_name: str,
    domain_name: str,
    original_domain: str | None,
    ipv4_address: str | None,
    ipv6_address: str | None,
    subnet4: str | None,
    mask_length4: int | None,
    subnet_mask: str | None,
    ipv4_address_first: str | None,
    ipv4_address_last: str | None,
    subnet6: str | None,
    mask_length6: int | None,
    ipv6_address_first: str | None,
    ipv6_address_last: str | None,
    fqdn: str | None,
    is_sub_domain: bool | None,
    members: Sequence[str] | None,
    comments: str,
    color: str | None,
    tags: Sequence[str] | None,
    nat_settings: Mapping[str, Any] | None,
    raw_data: Mapping[str, Any] | None,
    updated_at: Any,
) -> CPObject:
    raw = dict(raw_data or {})
    raw_url_list = raw.get("url-list") if "url-list" in raw else raw.get("url_list")
    url_list = [str(u) for u in raw_url_list if str(u)] if isinstance(raw_url_list, list) else []
    raw_regex = (
        raw.get("urls-defined-as-regular-expression")
        if "urls-defined-as-regular-expression" in raw
        else raw.get("urls_defined_as_regular_expression")
    )
    raw_additional_cats = (
        raw.get("additional-categories") if "additional-categories" in raw else raw.get("additional_categories")
    )
    additional_categories = _extract_raw_str_list(raw_additional_cats)
    groups = _extract_raw_str_list(raw.get("groups"))
    return CPObject(
        id=row_id,
        object_id=object_id or f"{mgmt_name}:{domain_name}:{name}",
        uid=uid,
        name=name,
        type=obj_type,
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        original_domain=original_domain,
        ipv4_address=ipv4_address,
        ipv6_address=ipv6_address,
        subnet4=subnet4,
        mask_length4=mask_length4,
        subnet_mask=subnet_mask,
        ipv4_address_first=ipv4_address_first,
        ipv4_address_last=ipv4_address_last,
        subnet6=subnet6,
        mask_length6=mask_length6,
        ipv6_address_first=ipv6_address_first,
        ipv6_address_last=ipv6_address_last,
        fqdn=fqdn,
        is_sub_domain=is_sub_domain,
        primary_category=raw.get("primary-category") or raw.get("primary_category"),
        additional_categories=additional_categories,
        url_list=url_list,
        urls_defined_as_regular_expression=bool(raw_regex) if raw_regex is not None else None,
        description=str(raw.get("description") or ""),
        groups=groups,
        members=list(members or []),
        comments=comments,
        color=color,
        tags=list(tags or []),
        nat_settings=dict(nat_settings or {}),
        raw_data=raw,
        updated_at=_ensure_utc(updated_at) or utc_now(),
    )


def _record_to_cp_object(rec: CPObjectRecord) -> CPObject:
    return _cp_object_from_fields(
        row_id=rec.id,
        object_id=rec.object_id,
        uid=rec.uid,
        name=rec.name,
        obj_type=rec.type,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        original_domain=rec.original_domain,
        ipv4_address=rec.ipv4_address,
        ipv6_address=rec.ipv6_address,
        subnet4=rec.subnet4,
        mask_length4=rec.mask_length4,
        subnet_mask=rec.subnet_mask,
        ipv4_address_first=rec.ipv4_address_first,
        ipv4_address_last=rec.ipv4_address_last,
        subnet6=rec.subnet6,
        mask_length6=rec.mask_length6,
        ipv6_address_first=rec.ipv6_address_first,
        ipv6_address_last=rec.ipv6_address_last,
        fqdn=rec.fqdn,
        is_sub_domain=rec.is_sub_domain,
        members=rec.members,
        comments=rec.comments,
        color=rec.color,
        tags=rec.tags,
        nat_settings=rec.nat_settings,
        raw_data=rec.raw_data,
        updated_at=rec.updated_at,
    )


def _shared_and_ref_to_cp_object(ref: ObjectRefRecord, shared: SharedObjectRecord) -> CPObject:
    """Hydrate a domain-scoped `CPObject` from `(ObjectRefRecord, SharedObjectRecord)`."""
    return _cp_object_from_fields(
        row_id=ref.id,
        object_id=f"{ref.mgmt_name}:{ref.domain_name}:{shared.name}",
        uid=ref.uid,
        name=shared.name,
        obj_type=ref.type,
        mgmt_name=ref.mgmt_name,
        domain_name=ref.domain_name,
        original_domain=ref.original_domain,
        ipv4_address=shared.ipv4_address,
        ipv6_address=shared.ipv6_address,
        subnet4=shared.subnet4,
        mask_length4=shared.mask_length4,
        subnet_mask=shared.subnet_mask,
        ipv4_address_first=shared.ipv4_address_first,
        ipv4_address_last=shared.ipv4_address_last,
        subnet6=shared.subnet6,
        mask_length6=shared.mask_length6,
        ipv6_address_first=shared.ipv6_address_first,
        ipv6_address_last=shared.ipv6_address_last,
        fqdn=shared.fqdn,
        is_sub_domain=shared.is_sub_domain,
        members=shared.members,
        comments=shared.comments,
        color=shared.color,
        tags=shared.tags,
        nat_settings=shared.nat_settings,
        raw_data=shared.raw_data,
        updated_at=shared.updated_at or ref.updated_at,
    )


def _cp_object_to_row(obj: CPObject) -> dict[str, Any]:
    raw = dict(obj.raw_data)
    raw.pop("primary_category", None)
    if obj.primary_category is not None:
        raw["primary-category"] = obj.primary_category
    else:
        raw.pop("primary-category", None)

    raw.pop("additional_categories", None)
    if obj.additional_categories:
        raw["additional-categories"] = list(obj.additional_categories)
    else:
        raw.pop("additional-categories", None)

    raw.pop("url_list", None)
    if obj.url_list:
        raw["url-list"] = list(obj.url_list)
    else:
        raw.pop("url-list", None)

    raw.pop("urls_defined_as_regular_expression", None)
    if obj.urls_defined_as_regular_expression is not None:
        raw["urls-defined-as-regular-expression"] = obj.urls_defined_as_regular_expression
    else:
        raw.pop("urls-defined-as-regular-expression", None)

    if obj.description:
        raw["description"] = obj.description
    else:
        raw.pop("description", None)

    if obj.groups:
        raw["groups"] = list(obj.groups)
    else:
        raw.pop("groups", None)

    return {
        "id": obj.id or f"{obj.mgmt_name}:{obj.domain_name}:{obj.uid}",
        "object_id": obj.object_id or f"{obj.mgmt_name}:{obj.domain_name}:{obj.name}",
        "uid": obj.uid,
        "name": obj.name,
        "type": obj.type,
        "mgmt_name": obj.mgmt_name,
        "domain_name": obj.domain_name,
        "original_domain": obj.original_domain or obj.domain_name,
        "ipv4_address": obj.ipv4_address,
        "ipv6_address": obj.ipv6_address,
        "subnet4": obj.subnet4,
        "mask_length4": obj.mask_length4,
        "subnet_mask": obj.subnet_mask,
        "ipv4_address_first": obj.ipv4_address_first,
        "ipv4_address_last": obj.ipv4_address_last,
        "subnet6": obj.subnet6,
        "mask_length6": obj.mask_length6,
        "ipv6_address_first": obj.ipv6_address_first,
        "ipv6_address_last": obj.ipv6_address_last,
        "fqdn": obj.fqdn,
        "is_sub_domain": obj.is_sub_domain,
        "members": list(obj.members),
        "comments": obj.comments,
        "color": obj.color,
        "tags": list(obj.tags),
        "nat_settings": dict(obj.nat_settings),
        "raw_data": raw,
        "updated_at": _ensure_utc(obj.updated_at) or utc_now(),
    }


def _cp_object_to_shared_row(obj: CPObject, *, source_authority: str | None = None) -> dict[str, Any]:
    """Build a canonical row dictionary for `arodonata_shared_objects` from `obj`."""
    row = _cp_object_to_row(obj)
    row.pop("object_id", None)
    row.pop("domain_name", None)
    row["id"] = f"{obj.mgmt_name}:{obj.uid}"
    row["source_authority"] = source_authority or _resolve_source_authority(obj.domain_name)
    return row


def _cp_object_to_ref_row(obj: CPObject) -> dict[str, Any]:
    """Build a lightweight per-domain reference row dictionary for `arodonata_object_refs`."""
    return {
        "id": obj.id or f"{obj.mgmt_name}:{obj.domain_name}:{obj.uid}",
        "mgmt_name": obj.mgmt_name,
        "domain_name": obj.domain_name,
        "uid": obj.uid,
        "type": obj.type,
        "original_domain": obj.original_domain or obj.domain_name,
        "updated_at": _ensure_utc(obj.updated_at) or utc_now(),
    }


def _record_to_cp_service(rec: CPServiceRecord) -> CPService:
    return CPService(
        id=rec.id,
        service_id=rec.service_id or f"{rec.mgmt_name}:{rec.domain_name}:{rec.name}",
        uid=rec.uid,
        name=rec.name,
        type=rec.type,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        original_domain=rec.original_domain,
        port=rec.port,
        protocol=rec.protocol,
        icmp_type=rec.icmp_type,
        icmp_code=rec.icmp_code,
        members=list(rec.members or []),
        session_timeout=rec.session_timeout,
        match_for_any=rec.match_for_any,
        comments=rec.comments,
        color=rec.color,
        tags=list(rec.tags or []),
        raw_data=dict(rec.raw_data or {}),
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
    )


def _shared_and_ref_to_cp_service(ref: ServiceRefRecord, shared: SharedServiceRecord) -> CPService:
    """Hydrate a domain-scoped `CPService` from `(ServiceRefRecord, SharedServiceRecord)`."""
    return CPService(
        id=ref.id,
        service_id=f"{ref.mgmt_name}:{ref.domain_name}:{shared.name}",
        uid=ref.uid,
        name=shared.name,
        type=ref.type,
        mgmt_name=ref.mgmt_name,
        domain_name=ref.domain_name,
        original_domain=ref.original_domain,
        port=shared.port,
        protocol=shared.protocol,
        icmp_type=shared.icmp_type,
        icmp_code=shared.icmp_code,
        members=list(shared.members or []),
        session_timeout=shared.session_timeout,
        match_for_any=shared.match_for_any,
        comments=shared.comments,
        color=shared.color,
        tags=list(shared.tags or []),
        raw_data=dict(shared.raw_data or {}),
        updated_at=_ensure_utc(shared.updated_at or ref.updated_at) or utc_now(),
    )


def _cp_service_to_shared_row(svc: CPService, *, source_authority: str | None = None) -> dict[str, Any]:
    """Build a canonical row dictionary for `arodonata_shared_services` from `svc`."""
    row = _cp_service_to_row(svc)
    row.pop("service_id", None)
    row.pop("domain_name", None)
    row["id"] = f"{svc.mgmt_name}:{svc.uid}"
    row["source_authority"] = source_authority or _resolve_source_authority(svc.domain_name)
    return row


def _cp_service_to_ref_row(svc: CPService) -> dict[str, Any]:
    """Build a lightweight per-domain reference row dictionary for `arodonata_service_refs`."""
    return {
        "id": svc.id or f"{svc.mgmt_name}:{svc.domain_name}:{svc.uid}",
        "mgmt_name": svc.mgmt_name,
        "domain_name": svc.domain_name,
        "uid": svc.uid,
        "type": svc.type,
        "original_domain": svc.original_domain or svc.domain_name,
        "updated_at": _ensure_utc(svc.updated_at) or utc_now(),
    }


def _cp_service_to_row(svc: CPService) -> dict[str, Any]:
    return {
        "id": svc.id or f"{svc.mgmt_name}:{svc.domain_name}:{svc.uid}",
        "service_id": svc.service_id or f"{svc.mgmt_name}:{svc.domain_name}:{svc.name}",
        "uid": svc.uid,
        "name": svc.name,
        "type": svc.type,
        "mgmt_name": svc.mgmt_name,
        "domain_name": svc.domain_name,
        "original_domain": svc.original_domain or svc.domain_name,
        "port": svc.port,
        "protocol": svc.protocol,
        "icmp_type": svc.icmp_type,
        "icmp_code": svc.icmp_code,
        "members": list(svc.members),
        "session_timeout": svc.session_timeout,
        "match_for_any": svc.match_for_any,
        "comments": svc.comments,
        "color": svc.color,
        "tags": list(svc.tags),
        "raw_data": dict(svc.raw_data),
        "updated_at": _ensure_utc(svc.updated_at) or utc_now(),
    }


_VS_CHILD_RECORD_TYPES: frozenset[str] = frozenset(
    {"virtual-system", "vs-netobj", "CpmiVsNetobj", "CpmiVsClusterNetobj"}
)


def _record_to_asset(rec: AssetRecord) -> Asset:
    extra_kwargs: dict[str, Any] = {}
    if rec.management_blades is not None:
        extra_kwargs["management_blades"] = dict(rec.management_blades)
    if rec.asset_role is not None:
        extra_kwargs["asset_role"] = rec.asset_role
    if rec.platform_family is not None:
        extra_kwargs["platform_family"] = rec.platform_family
    if rec.is_policy_target is not None:
        extra_kwargs["is_policy_target"] = bool(rec.is_policy_target)
    if rec.is_execution_target is not None:
        extra_kwargs["is_execution_target"] = bool(rec.is_execution_target)

    asset = Asset(
        id=rec.id,
        asset_id=rec.asset_id or f"{rec.mgmt_name}:{rec.domain_name}:{rec.name}",
        uid=rec.uid,
        name=rec.name,
        type=rec.type,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        ipv4_address=rec.ipv4_address,
        ipv6_address=rec.ipv6_address,
        version=rec.version,
        os_name=rec.os_name,
        hardware=rec.hardware,
        sic_status=rec.sic_status,
        parent_uid=rec.parent_uid,
        parent_name=rec.parent_name,
        parent_id=rec.parent_id,
        parent_asset_id=rec.parent_asset_id,
        member_uids=list(rec.member_uids or []),
        member_asset_ids=list(rec.member_asset_ids or []),
        virtual_system_uids=list(rec.virtual_system_uids or []),
        virtual_system_asset_ids=list(rec.virtual_system_asset_ids or []),
        interfaces=list(rec.interfaces or []),
        network_security_blades=dict(rec.network_security_blades or {}),
        comments=rec.comments,
        color=rec.color,
        raw_data=dict(rec.raw_data or {}),
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
        **extra_kwargs,
    )
    if asset.type.strip() in _VS_CHILD_RECORD_TYPES and asset.asset_role == "virtual_system":
        return classify_asset(asset)
    return asset


def _asset_to_row(asset: Asset) -> dict[str, Any]:
    return {
        "id": asset.id or f"{asset.mgmt_name}:{asset.domain_name}:{asset.uid}",
        "asset_id": asset.asset_id or f"{asset.mgmt_name}:{asset.domain_name}:{asset.name}",
        "uid": asset.uid,
        "name": asset.name,
        "type": asset.type,
        "mgmt_name": asset.mgmt_name,
        "domain_name": asset.domain_name,
        "ipv4_address": asset.ipv4_address,
        "ipv6_address": asset.ipv6_address,
        "version": asset.version,
        "os_name": asset.os_name,
        "hardware": asset.hardware,
        "sic_status": asset.sic_status,
        "parent_uid": asset.parent_uid,
        "parent_name": asset.parent_name,
        "parent_id": asset.parent_id,
        "parent_asset_id": asset.parent_asset_id,
        "member_uids": list(asset.member_uids),
        "member_asset_ids": list(asset.member_asset_ids),
        "virtual_system_uids": list(asset.virtual_system_uids),
        "virtual_system_asset_ids": list(asset.virtual_system_asset_ids),
        "interfaces": list(asset.interfaces),
        "network_security_blades": dict(asset.network_security_blades),
        "management_blades": dict(asset.management_blades),
        "asset_role": asset.asset_role,
        "platform_family": asset.platform_family,
        "is_policy_target": bool(asset.is_policy_target),
        "is_execution_target": bool(asset.is_execution_target),
        "comments": asset.comments,
        "color": asset.color,
        "raw_data": dict(asset.raw_data),
        "updated_at": _ensure_utc(asset.updated_at) or utc_now(),
    }


def _record_to_topology_entry(rec: GatewayTopologyRecord) -> GatewayTopologyEntry:
    first_int = int(rec.ip_first_hex, 16) if getattr(rec, "ip_first_hex", "") else int(rec.ip_first_int or 0)
    last_int = int(rec.ip_last_hex, 16) if getattr(rec, "ip_last_hex", "") else int(rec.ip_last_int or 0)
    ip_ver = (
        6
        if (
            int(getattr(rec, "ip_version", 4) or 4) == 6
            or ":" in (rec.cidr_or_range or "")
            or first_int > MAX_IPV4_INT
            or last_int > MAX_IPV4_INT
        )
        else 4
    )
    plen = int(rec.prefix_len)
    if (
        ip_ver == 6
        and plen == 32
        and 0 <= first_int <= last_int <= MAX_IPV6_INT
        and (last_int - first_int + 1) != (1 << 96)
    ):
        plen = effective_range_prefix_len(first_int, last_int, bits=128)
    return GatewayTopologyEntry(
        id=rec.id,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        gateway_id=rec.gateway_id,
        gateway_asset_id=rec.gateway_asset_id,
        gateway_uid=rec.gateway_uid,
        gateway_name=rec.gateway_name,
        gateway_type=rec.gateway_type,
        interface_name=rec.interface_name,
        ip_version=ip_ver,  # type: ignore[arg-type]
        interface_ipv4=rec.interface_ipv4,
        interface_mask_length=rec.interface_mask_length,
        interface_ipv6=rec.interface_ipv6,
        interface_ipv6_mask_length=rec.interface_ipv6_mask_length,
        topology_zone=rec.topology_zone,  # type: ignore[arg-type]
        leads_to_dmz=bool(rec.leads_to_dmz),
        anti_spoofing_mode=(rec.anti_spoofing_mode or "unknown"),  # type: ignore[arg-type]
        source_type=rec.source_type,  # type: ignore[arg-type]
        source_ref=rec.source_ref,
        cidr_or_range=rec.cidr_or_range,
        ip_first_int=first_int,
        ip_last_int=last_int,
        prefix_len=plen,
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
    )


def _topology_entry_to_row(entry: GatewayTopologyEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "mgmt_name": entry.mgmt_name,
        "domain_name": entry.domain_name,
        "gateway_id": entry.gateway_id,
        "gateway_asset_id": entry.gateway_asset_id,
        "gateway_uid": entry.gateway_uid,
        "gateway_name": entry.gateway_name,
        "gateway_type": entry.gateway_type,
        "interface_name": entry.interface_name,
        "ip_version": int(entry.ip_version),
        "interface_ipv4": entry.interface_ipv4,
        "interface_mask_length": entry.interface_mask_length,
        "interface_ipv6": entry.interface_ipv6,
        "interface_ipv6_mask_length": entry.interface_ipv6_mask_length,
        "topology_zone": entry.topology_zone,
        "leads_to_dmz": entry.leads_to_dmz,
        "anti_spoofing_mode": entry.anti_spoofing_mode,
        "source_type": entry.source_type,
        "source_ref": entry.source_ref,
        "cidr_or_range": entry.cidr_or_range,
        "ip_first_hex": ip_int_to_hex(entry.ip_first_int),
        "ip_last_hex": ip_int_to_hex(entry.ip_last_int),
        "ip_first_int": int(entry.ip_first_int) if entry.ip_version == 4 else None,
        "ip_last_int": int(entry.ip_last_int) if entry.ip_version == 4 else None,
        "prefix_len": int(entry.prefix_len),
        "updated_at": _ensure_utc(entry.updated_at) or utc_now(),
    }


def _record_to_topology_annotation(rec: TopologyAnnotationRecord) -> TopologyAnnotation:
    return TopologyAnnotation(
        id=rec.id,
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        gateway_uid=rec.gateway_uid,
        gateway_name=rec.gateway_name,
        interface_name=rec.interface_name,
        cidr_or_range=rec.cidr_or_range,
        trust_static_topology=rec.trust_static_topology,
        disposition=rec.disposition,  # type: ignore[arg-type]
        topology_zone=rec.topology_zone,  # type: ignore[arg-type]
        zone=rec.zone,
        site=rec.site,
        comment=rec.comment,
        custom_metadata=dict(rec.custom_metadata or {}),
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
    )


def _topology_annotation_to_row(ann: TopologyAnnotation) -> dict[str, Any]:
    return {
        "id": ann.id,
        "mgmt_name": ann.mgmt_name,
        "domain_name": ann.domain_name,
        "gateway_uid": ann.gateway_uid,
        "gateway_name": ann.gateway_name,
        "interface_name": ann.interface_name,
        "cidr_or_range": ann.cidr_or_range,
        "trust_static_topology": ann.trust_static_topology,
        "disposition": ann.disposition,
        "topology_zone": ann.topology_zone,
        "zone": ann.zone,
        "site": ann.site,
        "comment": ann.comment,
        "custom_metadata": dict(ann.custom_metadata),
        "updated_at": _ensure_utc(ann.updated_at) or utc_now(),
    }


def _record_to_topology_network_exclusion(rec: TopologyNetworkExclusionRecord) -> TopologyNetworkExclusion:
    ip_ver = 6 if int(getattr(rec, "ip_version", 4) or 4) == 6 else 4
    first_int = int(rec.ip_first_hex, 16) if getattr(rec, "ip_first_hex", "") else int(rec.ip_first_int or 0)
    last_int = int(rec.ip_last_hex, 16) if getattr(rec, "ip_last_hex", "") else int(rec.ip_last_int or 0)
    return TopologyNetworkExclusion(
        id=rec.id,
        scope=rec.scope,  # type: ignore[arg-type]
        mgmt_name=rec.mgmt_name,
        domain_name=rec.domain_name,
        gateway_uid=rec.gateway_uid,
        gateway_name=rec.gateway_name,
        ip_version=ip_ver,  # type: ignore[arg-type]
        cidr_or_range=rec.cidr_or_range,
        ip_first_int=first_int,
        ip_last_int=last_int,
        enabled=bool(rec.enabled),
        comment=rec.comment,
        updated_at=_ensure_utc(rec.updated_at) or utc_now(),
    )


def _topology_network_exclusion_to_row(exc: TopologyNetworkExclusion) -> dict[str, Any]:
    return {
        "id": exc.id,
        "scope": exc.scope,
        "mgmt_name": exc.mgmt_name,
        "domain_name": exc.domain_name,
        "gateway_uid": exc.gateway_uid,
        "gateway_name": exc.gateway_name,
        "ip_version": int(exc.ip_version),
        "cidr_or_range": exc.cidr_or_range,
        "ip_first_hex": ip_int_to_hex(exc.ip_first_int),
        "ip_last_hex": ip_int_to_hex(exc.ip_last_int),
        "ip_first_int": int(exc.ip_first_int) if exc.ip_version == 4 else None,
        "ip_last_int": int(exc.ip_last_int) if exc.ip_version == 4 else None,
        "enabled": bool(exc.enabled),
        "comment": exc.comment,
        "updated_at": _ensure_utc(exc.updated_at) or utc_now(),
    }
