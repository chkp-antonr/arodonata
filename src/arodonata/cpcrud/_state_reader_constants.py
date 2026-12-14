"""Constant tables and normalization helpers shared across CPCRUD state readers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from arodonata.core.domain_target import GlobalDomain, SystemData, classify_domain_key
from arodonata.core.errors import ArodonataError, ServerIdentityError, ValidationError, redact_sid
from arodonata.core.errors import is_not_found_error as is_not_found_error
from arodonata.core.models.common import parse_cp_publish_timestamp, to_naive_utc, utc_now
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.ports import ApiPort
from arodonata.core.primitives import canonicalize_ip_str, mask_to_prefix_len
from arodonata.cpcrud.models import DomainStamp

OBJECT_ITEM_TYPES: frozenset[str] = frozenset(
    {
        "host",
        "network",
        "address-range",
        "dns-domain",
        "group",
        "application-site",
    }
)

SERVICE_ITEM_TYPES: frozenset[str] = frozenset(
    {
        "service-tcp",
        "service-udp",
        "service-icmp",
        "service-icmp6",
        "service-other",
        "service-group",
    }
)

TYPE_TO_SHOW_SINGLE_CMD: dict[str, str] = {
    "host": "show-host",
    "network": "show-network",
    "address-range": "show-address-range",
    "dns-domain": "show-dns-domain",
    "group": "show-group",
    "application-site": "show-application-site",
    "service-tcp": "show-service-tcp",
    "service-udp": "show-service-udp",
    "service-icmp": "show-service-icmp",
    "service-icmp6": "show-service-icmp6",
    "service-other": "show-service-other",
    "service-group": "show-service-group",
}

TYPE_TO_SHOW_PLURAL_CMD: dict[str, str] = {
    "host": "show-hosts",
    "network": "show-networks",
    "address-range": "show-address-ranges",
    "dns-domain": "show-dns-domains",
    "group": "show-groups",
    "application-site": "show-application-sites",
    "service-tcp": "show-services-tcp",
    "service-udp": "show-services-udp",
    "service-icmp": "show-services-icmp",
    "service-icmp6": "show-services-icmp6",
    "service-other": "show-services-other",
    "service-group": "show-service-groups",
}


class StateLookupError(ArodonataError):
    """Raised when a cache or live API state lookup fails during planning."""


def normalize_app_site_url_key(url: str, *, is_regex: bool) -> str:
    """Return canonical comparison key for an `application-site` URL entry (case-folded when `is_regex=False`)."""
    clean = str(url).strip()
    return clean if is_regex else clean.lower()


def _is_command_not_recognized(code: str | None, error_message: str | None) -> bool:
    """Return `True` when an adapter reports Check Point `generic_err_command_not_recognized`."""
    haystack = f"{code or ''} {error_message or ''}".lower()
    return "command_not_recognized" in haystack


_RULE_ENTITY_TYPES: frozenset[str] = frozenset({"rule", "access-rule", "nat-rule", "https-rule", "threat-rule"})


def match_deleted_entity_overlay(
    *,
    uid: str | None,
    name: str | None,
    entity_type: str | None,
    virt_objects: Mapping[str, Any],
    virt_services: Mapping[str, Any],
    del_objects: set[str],
    del_services: set[str],
    rule_buckets: Sequence[tuple[set[str], Mapping[str, Any]]],
    target_rule_bucket: tuple[set[str], Mapping[str, Any]] | None = None,
) -> bool:
    """Return `True` when `(uid, name, entity_type)` resolves as virtually deleted in overlay state."""
    is_rule_type = entity_type is not None and entity_type.strip().lower() in _RULE_ENTITY_TYPES
    scoped_rule_buckets: Sequence[tuple[set[str], Mapping[str, Any]]] = (
        [target_rule_bucket] if target_rule_bucket is not None else rule_buckets
    )
    if uid:
        uid_key = f"uid:{uid}"
        if is_rule_type:
            return any(uid_key in r_del for r_del, _ in scoped_rule_buckets)
        if entity_type:
            if uid_key in del_objects or uid_key in del_services:
                return True
            if uid_key in virt_objects or uid_key in virt_services:
                return False
            return False
        return (
            uid_key in del_objects
            or uid_key in del_services
            or any(uid_key in r_del for r_del, _ in scoped_rule_buckets)
        )
    if not name:
        return False
    if entity_type and not is_rule_type:
        typed_key = f"name:{entity_type}:{name}"
        return typed_key in del_objects or typed_key in del_services
    rule_name_key = f"name:{name}"
    if any(rule_name_key in r_del for r_del, _ in scoped_rule_buckets):
        return True
    if not entity_type:
        return any(k.startswith("name:") and k.rsplit(":", 1)[-1] == name for k in del_objects | del_services)
    return False


def _sync_state_matches_stamp(
    sync_state: DomainSyncState | None,
    stamp: DomainStamp | None,
) -> bool:
    """Return `True` iff `sync_state` is `"ok"` and matches `stamp`'s session UID and publish timestamp."""
    if sync_state is None or sync_state.status != "ok":
        return False
    if stamp is None or not stamp.readable:
        return False

    # Both last_published_at and last_session_uid must match when present on the stamp
    if stamp.last_session_uid is not None:
        if sync_state.last_session_uid != stamp.last_session_uid:
            return False
    elif sync_state.last_session_uid is not None:
        return False

    if stamp.last_published_at is not None:
        if to_naive_utc(sync_state.last_published_at) != to_naive_utc(stamp.last_published_at):
            return False
    elif sync_state.last_published_at is not None:
        return False

    # Require at least one non-None identifier on the stamp to trust the cache
    return stamp.last_session_uid is not None or stamp.last_published_at is not None


def normalize_mask_length(
    mask_length: int | float | str | None,
    subnet_mask: str | None = None,
    *,
    strict: bool = False,
    ip_version: Literal[4, 6] = 4,
) -> int | None:
    """Normalize a mask length (`0..32` IPv4, `0..128` IPv6) or dotted-quad IPv4 netmask into an int prefix length.

    When `strict=True`, explicitly supplied invalid `mask_length` or `subnet_mask` values raise
    `ValidationError` instead of silently returning `None`.
    """
    if ip_version == 6:
        if mask_length is not None:
            parsed6 = mask_to_prefix_len(mask_length, max_prefix_len=128)
            if parsed6 is not None:
                return parsed6
            if strict:
                raise ValidationError(
                    f"Invalid IPv6 mask_length6 value {mask_length!r}: expected prefix length 0..128."
                )
        return None
    if mask_length is not None:
        parsed = mask_to_prefix_len(mask_length)
        if parsed is not None:
            return parsed
        if strict:
            raise ValidationError(
                f"Invalid IPv4 mask_length4 value {mask_length!r}: expected prefix length 0..32 or contiguous netmask."
            )
    if subnet_mask is not None and str(subnet_mask).strip():
        parsed_sub = mask_to_prefix_len(subnet_mask, allow_prefix_int=False)
        if parsed_sub is not None:
            return parsed_sub
        if strict:
            raise ValidationError(
                f"Invalid IPv4 subnet_mask value {subnet_mask!r}: expected contiguous dotted-quad netmask."
            )
    return None


def _clean_opt_str(val: Any) -> str | None:
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def extract_host_ips(spec: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """Extract `(ipv4, ipv6)` from explicit or generic `ip-address` host spec fields, canonicalizing IPv6."""
    import ipaddress

    ipv4 = _clean_opt_str(spec.get("ipv4_address") or spec.get("ipv4-address"))
    raw_ipv6 = _clean_opt_str(spec.get("ipv6_address") or spec.get("ipv6-address"))
    ipv6 = canonicalize_ip_str(raw_ipv6) if raw_ipv6 is not None else None

    gen = _clean_opt_str(spec.get("ip_address") or spec.get("ip-address"))
    if gen is not None:
        try:
            addr = ipaddress.ip_address(gen.strip("[]").strip())
            if addr.version == 6:
                if ipv6 is None:
                    ipv6 = addr.compressed
            elif ipv4 is None:
                ipv4 = str(addr)
        except ValueError:
            if ipv4 is None:
                ipv4 = gen

    return ipv4, ipv6


def extract_network_subnets(
    spec: Mapping[str, Any],
    *,
    existing: CPObject | None = None,
    strict_mask: bool = True,
) -> tuple[str | None, int | None, str | None, int | None]:
    """Extract `(subnet4, mask_length4, subnet6, mask_length6)` from explicit or generic network spec fields."""
    import ipaddress

    sub4 = _clean_opt_str(spec.get("subnet4"))
    raw_sub6 = _clean_opt_str(spec.get("subnet6"))
    sub6 = canonicalize_ip_str(raw_sub6) if raw_sub6 is not None else None

    gen_sub = _clean_opt_str(spec.get("subnet"))
    if gen_sub is not None:
        try:
            addr = ipaddress.ip_address(gen_sub.strip("[]").strip())
            if addr.version == 6:
                if sub6 is None:
                    sub6 = addr.compressed
            elif sub4 is None:
                sub4 = str(addr)
        except ValueError:
            if sub4 is None:
                sub4 = gen_sub

    raw_m4 = spec.get("mask_length4") if "mask_length4" in spec else spec.get("mask-length4")
    raw_submask = spec.get("subnet_mask") or spec.get("subnet-mask")
    raw_m6 = spec.get("mask_length6") if "mask_length6" in spec else spec.get("mask-length6")
    raw_gen_m = spec.get("mask_length") if "mask_length" in spec else spec.get("mask-length")

    if raw_gen_m is not None:
        route_to_v6 = (sub6 is not None and sub4 is None) or (
            sub6 is None
            and sub4 is None
            and existing is not None
            and bool(existing.subnet6)
            and not bool(existing.subnet4)
        )
        if route_to_v6:
            if raw_m6 is None:
                raw_m6 = raw_gen_m
        elif raw_m4 is None:
            raw_m4 = raw_gen_m

    m4 = normalize_mask_length(raw_m4, raw_submask, strict=strict_mask, ip_version=4)
    m6 = normalize_mask_length(raw_m6, None, strict=strict_mask, ip_version=6)
    return sub4, m4, sub6, m6


def extract_range_bounds(spec: Mapping[str, Any]) -> tuple[str | None, str | None, str | None, str | None]:
    """Extract `(ipv4_first, ipv4_last, ipv6_first, ipv6_last)` from explicit or generic range fields."""
    import ipaddress

    f4 = _clean_opt_str(spec.get("ipv4_address_first") or spec.get("ipv4-address-first"))
    l4 = _clean_opt_str(spec.get("ipv4_address_last") or spec.get("ipv4-address-last"))
    raw_f6 = _clean_opt_str(spec.get("ipv6_address_first") or spec.get("ipv6-address-first"))
    raw_l6 = _clean_opt_str(spec.get("ipv6_address_last") or spec.get("ipv6-address-last"))
    f6 = canonicalize_ip_str(raw_f6) if raw_f6 is not None else None
    l6 = canonicalize_ip_str(raw_l6) if raw_l6 is not None else None

    for raw_gen, is_first in (
        (_clean_opt_str(spec.get("ip_address_first") or spec.get("ip-address-first")), True),
        (_clean_opt_str(spec.get("ip_address_last") or spec.get("ip-address-last")), False),
    ):
        if raw_gen is None:
            continue
        try:
            addr = ipaddress.ip_address(raw_gen.strip("[]").strip())
            if addr.version == 6:
                if is_first and f6 is None:
                    f6 = addr.compressed
                elif not is_first and l6 is None:
                    l6 = addr.compressed
            else:
                if is_first and f4 is None:
                    f4 = str(addr)
                elif not is_first and l4 is None:
                    l4 = str(addr)
        except ValueError:
            if is_first and f4 is None:
                f4 = raw_gen
            elif not is_first and l4 is None:
                l4 = raw_gen

    return f4, l4, f6, l6


def _is_global_domain_name(domain_name: str | None) -> bool:
    """Return `True` when `domain_name` classifies as `GlobalDomain` (`ADR-003`)."""
    if not domain_name or not domain_name.strip():
        return False
    return isinstance(classify_domain_key(domain_name, None), GlobalDomain)


def _is_local_mdsm_domain(domain_name: str) -> bool:
    """Return `True` when `domain_name` identifies a local MDSM domain eligible for `Global` inheritance."""
    if not domain_name or not domain_name.strip():
        return False
    return not isinstance(classify_domain_key(domain_name, None), (GlobalDomain, SystemData))


async def fetch_domain_stamp(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str = "",
    *,
    known_sids: Sequence[str] | None = None,
    captured_at: datetime | None = None,
) -> DomainStamp:
    """Read `show-last-published-session` and return a SID-redacted `DomainStamp`."""
    eff_captured_at = captured_at if captured_at is not None else utc_now()
    try:
        res = await api.api_call(
            mgmt_name,
            "show-last-published-session",
            {},
            domain=domain_name or None,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        return DomainStamp(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            readable=False,
            error=redact_sid(str(exc), known_sids=known_sids),
            captured_at=eff_captured_at,
        )

    if not res.success:
        raw_err = res.error_message or res.error_code or f"HTTP {res.status_code}"
        return DomainStamp(
            mgmt_name=mgmt_name,
            domain_name=domain_name,
            readable=False,
            error=redact_sid(raw_err, known_sids=known_sids),
            captured_at=eff_captured_at,
        )

    data = res.data if isinstance(res.data, dict) else {}
    uid_raw = data.get("uid")
    session_uid = str(uid_raw).strip() if isinstance(uid_raw, str) and uid_raw.strip() else None
    pub_at = parse_cp_publish_timestamp(data.get("publish-time") or data.get("last-modify-time"))
    return DomainStamp(
        mgmt_name=mgmt_name,
        domain_name=domain_name,
        last_session_uid=session_uid,
        last_published_at=pub_at,
        readable=True,
        captured_at=eff_captured_at,
    )


def _apply_fetched_entity_overlay[T: (CPObject, CPService)](
    entity_type: str,
    fetched: T | None,
    del_set: set[str],
    virt_map: dict[str, T],
) -> T | None:
    """Reconcile a fetched cache/API entity against intra-plan virtual updates and deletions."""
    if fetched is None:
        return None
    if fetched.uid and f"uid:{fetched.uid}" in del_set:
        return None
    if fetched.uid and (uid_override := virt_map.get(f"uid:{fetched.uid}")) is not None:
        return uid_override
    if f"name:{entity_type}:{fetched.name}" in del_set:
        return None
    if (name_override := virt_map.get(f"name:{entity_type}:{fetched.name}")) is not None:
        return name_override
    return fetched


def _apply_live_entity_overlay[T: (CPObject, CPService)](
    entity_type: str,
    domain_name: str,
    parsed: T,
    del_set: set[str],
    virt_map: dict[str, T],
    global_del_set: set[str],
    global_virt_map: dict[str, T],
) -> T | None:
    """Apply `Global` (when inherited) and local intra-plan overlays to a live-fetched entity."""
    eff: T | None = parsed
    if _is_local_mdsm_domain(domain_name) and _is_global_domain_name(parsed.original_domain):
        eff = _apply_fetched_entity_overlay(entity_type, parsed, global_del_set, global_virt_map)
        if eff is None:
            return None
    return _apply_fetched_entity_overlay(entity_type, eff, del_set, virt_map)


def _match_cached_names[T: (CPObject, CPService)](
    entity_type: str,
    requested_name: str,
    lookup_names: Sequence[str],
    items: Sequence[T],
    del_set: set[str],
    virt_map: dict[str, T],
) -> T | None:
    """Resolve the highest-priority name in `lookup_names` from cached `items` and overlay maps."""
    for target_name in lookup_names:
        if target_name != requested_name:
            if f"name:{entity_type}:{target_name}" in del_set:
                return None
            if (dot_virt := virt_map.get(f"name:{entity_type}:{target_name}")) is not None:
                return dot_virt
        for item in items:
            if (
                item.name == target_name
                and (resolved := _apply_fetched_entity_overlay(entity_type, item, del_set, virt_map)) is not None
            ):
                return resolved
    return None


def _merge_entity_overlay[T: (CPObject, CPService)](
    entity_type: str,
    base_list: list[T],
    del_set: set[str],
    virt_map: dict[str, T],
) -> list[T]:
    """Merge intra-plan virtual creations, updates, and deletions onto `base_list`."""
    result: list[T] = []
    seen_names: set[str] = set()
    for item in base_list:
        if (item.uid and f"uid:{item.uid}" in del_set) or f"name:{entity_type}:{item.name}" in del_set:
            continue
        override = (virt_map.get(f"uid:{item.uid}") if item.uid else None) or virt_map.get(
            f"name:{entity_type}:{item.name}"
        )
        eff = override if override is not None else item
        if eff.name not in seen_names:
            result.append(eff)
            seen_names.add(eff.name)

    for key, virt_item in virt_map.items():
        if key.startswith(f"name:{entity_type}:") and virt_item.name not in seen_names:
            result.append(virt_item)
            seen_names.add(virt_item.name)

    return result


def _record_virtual_entity[T: (CPObject, CPService)](
    virtual_store: dict[tuple[str, str], dict[str, T]],
    deleted_store: dict[tuple[str, str], set[str]],
    entity: T,
    *,
    previous_name: str | None = None,
) -> None:
    """Record a virtual entity creation or update in `(virtual_store, deleted_store)`."""
    dom_key = (entity.mgmt_name, entity.domain_name)
    bucket = virtual_store.setdefault(dom_key, {})
    deleted = deleted_store.setdefault(dom_key, set())
    if previous_name and previous_name != entity.name:
        deleted.add(f"name:{entity.type}:{previous_name}")
        bucket.pop(f"name:{entity.type}:{previous_name}", None)
    bucket[f"name:{entity.type}:{entity.name}"] = entity
    if entity.uid:
        bucket[f"uid:{entity.uid}"] = entity
        deleted.discard(f"uid:{entity.uid}")
    deleted.discard(f"name:{entity.type}:{entity.name}")


def _record_virtual_entity_delete(
    virtual_store: dict[tuple[str, str], dict[str, Any]],
    deleted_store: dict[tuple[str, str], set[str]],
    mgmt_name: str,
    domain_name: str,
    *,
    entity_type: str,
    name: str | None = None,
    uid: str | None = None,
) -> None:
    """Record a virtual entity deletion in `(virtual_store, deleted_store)`."""
    dom_key = (mgmt_name, domain_name)
    bucket = virtual_store.setdefault(dom_key, {})
    deleted = deleted_store.setdefault(dom_key, set())
    if name:
        deleted.add(f"name:{entity_type}:{name}")
        bucket.pop(f"name:{entity_type}:{name}", None)
    if uid:
        deleted.add(f"uid:{uid}")
        bucket.pop(f"uid:{uid}", None)


def _lookup_virtual_entity_by_names[T: (CPObject, CPService)](
    entity_type: str,
    lookup_names: Sequence[str],
    del_set: set[str],
    virt_map: dict[str, T],
) -> tuple[bool, T | None]:
    """Return `(matched_deleted_or_found, entity)` for ordered virtual overlay name checks."""
    for target_name in lookup_names:
        if f"name:{entity_type}:{target_name}" in del_set:
            return True, None
        if (virt := virt_map.get(f"name:{entity_type}:{target_name}")) is not None:
            return True, virt
    return False, None


def _lookup_virtual_entity_by_uid[T: (CPObject, CPService)](
    entity_type: str,
    uid: str,
    del_set: set[str],
    virt_map: dict[str, T],
) -> tuple[bool, T | None]:
    """Return `(matched_deleted_or_found, entity)` for virtual overlay UID checks."""
    if f"uid:{uid}" in del_set:
        return True, None
    if (virt := virt_map.get(f"uid:{uid}")) is not None and virt.type == entity_type:
        return True, virt
    return False, None


def _merge_entity_overlays_for_domain[T: (CPObject, CPService)](
    domain_name: str,
    entity_type: str,
    base_list: list[T],
    del_set: set[str],
    virt_map: dict[str, T],
    g_del: set[str],
    g_virt: dict[str, T],
    *,
    global_base_list: list[T] | None = None,
) -> list[T]:
    """Apply optional `Global` (for MDSM local domains) and local intra-plan overlays cleanly."""
    if not _is_local_mdsm_domain(domain_name):
        return _merge_entity_overlay(entity_type, base_list, del_set, virt_map)

    if global_base_list is not None:
        local_items = list(base_list)
        global_items = list(global_base_list)
    else:
        local_items = [item for item in base_list if not _is_global_domain_name(item.original_domain)]
        global_items = [item for item in base_list if _is_global_domain_name(item.original_domain)]

    if global_base_list is not None or g_del or g_virt:
        eff_global = _merge_entity_overlay(entity_type, global_items, g_del, g_virt)
        local_names = {item.name for item in local_items}
        combined = local_items + [g for g in eff_global if g.name not in local_names]
    else:
        combined = base_list

    return _merge_entity_overlay(entity_type, combined, del_set, virt_map)


async def _query_filtered_objects_live(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    *,
    obj_type: str,
    filter_text: str,
    ip_only: bool,
    memo: dict[tuple[str, str, str, str, bool], list[dict[str, Any]]],
) -> list[dict[str, Any]] | None:
    """Query `show-objects` for cold-cache value lookups; returns `None` on `command_not_recognized`."""
    memo_key = (mgmt_name, domain_name, obj_type, filter_text, ip_only)
    if memo_key in memo:
        return list(memo[memo_key])

    query_payload: dict[str, Any] = {"type": obj_type, "filter": filter_text}
    if ip_only:
        query_payload["ip-only"] = True

    try:
        q_res = await api.api_query(
            mgmt_name,
            "show-objects",
            domain=domain_name or None,
            details_level="standard",
            payload=query_payload,
        )
    except ServerIdentityError:
        raise
    except Exception as exc:
        raise StateLookupError(f"Live API query (show-objects) failed in {mgmt_name}:{domain_name}: {exc}") from exc

    if not q_res.success:
        if _is_command_not_recognized(q_res.code, q_res.error_message):
            return None
        reason = q_res.error_message or q_res.code or "show-objects query failed"
        raise StateLookupError(f"Live API query (show-objects) failed in {mgmt_name}:{domain_name}: {reason}")

    if q_res.code == "paging_inconsistent":
        reason = q_res.error_message or q_res.code
        raise StateLookupError(f"Live API query (show-objects) failed in {mgmt_name}:{domain_name}: {reason}")

    raw_items = [raw for raw in q_res.objects if isinstance(raw, dict)]
    memo[memo_key] = list(raw_items)
    return raw_items


async def _live_single_lookup_api(
    api: ApiPort,
    mgmt_name: str,
    domain_name: str,
    entity_type: str,
    payload: dict[str, Any],
    label: str,
) -> dict[str, Any] | None:
    """Invoke `show-<type>` with single-key `payload`; returns `None` on not-found."""
    cmd = TYPE_TO_SHOW_SINGLE_CMD[entity_type]
    try:
        res = await api.api_call(mgmt_name, cmd, payload, domain=domain_name or None)
    except ServerIdentityError:
        raise
    except Exception as exc:
        raise StateLookupError(
            f"Live API lookup ({cmd}) failed for {label} in {mgmt_name}:{domain_name}: {exc}"
        ) from exc
    if not res.success:
        if is_not_found_error(res.status_code, res.error_code, res.error_message):
            return None
        raise StateLookupError(
            f"Live API lookup ({cmd}) failed for {label} in {mgmt_name}:{domain_name}: "
            f"{res.error_message or res.error_code or f'HTTP {res.status_code}'}"
        )
    return res.data if isinstance(res.data, dict) and res.data else None
