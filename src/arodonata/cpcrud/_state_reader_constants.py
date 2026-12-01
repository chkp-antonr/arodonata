"""Constant tables and normalization helpers shared across CPCRUD state readers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.context import SYSTEM_DOMAIN_KEY
from arodonata.core.errors import ArodonataError, ValidationError
from arodonata.core.errors import is_not_found_error as is_not_found_error
from arodonata.core.models.common import to_naive_utc
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.objects import CPObject
from arodonata.core.models.services import CPService
from arodonata.core.primitives import mask_to_prefix_len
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
) -> bool:
    """Return `True` when `(uid, name, entity_type)` resolves as virtually deleted in overlay state."""
    if uid:
        uid_key = f"uid:{uid}"
        if uid_key in del_objects or uid_key in del_services or any(uid_key in r_del for r_del, _ in rule_buckets):
            return True
        if uid_key in virt_objects or uid_key in virt_services or any(uid_key in r_virt for _, r_virt in rule_buckets):
            return False
    if not name:
        return False
    if entity_type:
        typed_key = f"name:{entity_type}:{name}"
        if typed_key in del_objects or typed_key in del_services:
            return True
    elif any(k.startswith("name:") and k.rsplit(":", 1)[-1] == name for k in del_objects | del_services):
        return True
    rule_name_key = f"name:{name}"
    return any(rule_name_key in r_del for r_del, _ in rule_buckets)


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
) -> int | None:
    """Normalize a mask length or dotted-quad subnet mask into an integer prefix length (0..32).

    When `strict=True`, explicitly supplied invalid `mask_length` or `subnet_mask` values raise
    `ValidationError` instead of silently returning `None`.
    """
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


def _is_local_mdsm_domain(domain_name: str) -> bool:
    """Return `True` when `domain_name` identifies a local MDSM domain eligible for `Global` inheritance."""
    return bool(domain_name) and domain_name not in ("Global", SYSTEM_DOMAIN_KEY)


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
    if _is_local_mdsm_domain(domain_name) and parsed.original_domain == "Global":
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
