"""Member-reference resolution and group-membership diffing helpers for `compute_object_diff()` (split from `differ.py`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.cpcrud._validation import (
    DiffSafetyError as DiffSafetyError,
)
from arodonata.cpcrud._validation import (
    check_no_contradictory_delta,
    validate_member_items,
)
from arodonata.cpcrud.models import FieldChange


def resolve_member_reference(
    ref: str,
    name_resolutions: Mapping[str, str] | None = None,
) -> str:
    """Substitute any auto-named or reused object/service name for `ref`."""
    clean = ref.strip()
    if name_resolutions and clean in name_resolutions:
        return name_resolutions[clean]
    return clean


def parse_existing_member_entries(
    existing_members: Sequence[str],
    raw_data: Mapping[str, Any] | None,
    *,
    key: str = "members",
) -> list[dict[str, Any]]:
    """Normalize existing group `members` or `groups` into ordered `{uid, name, ...}` dicts."""
    raw_members = raw_data.get(key) if isinstance(raw_data, Mapping) else None
    if isinstance(raw_members, list):
        entries: list[dict[str, Any]] = []
        for item in raw_members:
            if isinstance(item, Mapping):
                entry = dict(item)
                uid_val = str(entry.get("uid") or "").strip()
                name_val = str(entry.get("name") or "").strip()
                if uid_val:
                    entry["uid"] = uid_val
                else:
                    entry.pop("uid", None)
                if name_val:
                    entry["name"] = name_val
                else:
                    entry.pop("name", None)
                if uid_val or name_val:
                    entries.append(entry)
            elif isinstance(item, str) and item.strip():
                entries.append({"name": item.strip()})
        if entries or len(raw_members) == 0:
            return entries
    return [{"name": str(m).strip()} for m in existing_members if str(m).strip()]


def _resolve_existing_member_names(
    existing_members: Sequence[str],
    raw_data: Mapping[str, Any] | None,
    *,
    key: str = "members",
) -> list[str]:
    """Resolve existing group `members` or `groups` into a list of names (or UIDs if names are unavailable)."""
    return [
        str(entry.get("name") or entry.get("uid"))
        for entry in parse_existing_member_entries(existing_members, raw_data, key=key)
        if entry.get("name") or entry.get("uid")
    ]


def _extract_existing_group_ids(raw_data: Mapping[str, Any] | None) -> list[str]:
    """Extract existing parent group UIDs/names from `raw_data['groups']`."""
    raw_grps = raw_data.get("groups") if isinstance(raw_data, Mapping) else None
    if not isinstance(raw_grps, list):
        return []
    out: list[str] = []
    for item in raw_grps:
        if isinstance(item, Mapping):
            val = str(item.get("uid") or item.get("name") or "").strip()
        else:
            val = str(item or "").strip()
        if val:
            out.append(val)
    return out


def _build_member_uid_to_name_map(
    existing_members: Sequence[str],
    raw_data: Mapping[str, Any],
    current_names: Sequence[str],
    *,
    key: str = "members",
) -> dict[str, str]:
    uid_to_name: dict[str, str] = {}
    for elem in parse_existing_member_entries(existing_members, raw_data, key=key):
        u = str(elem.get("uid") or "").strip()
        n = str(elem.get("name") or "").strip()
        if u and n:
            uid_to_name[u] = n
    if len(existing_members) == len(current_names):
        for u, n in zip(existing_members, current_names, strict=False):
            if u and n and u not in uid_to_name:
                uid_to_name[str(u)] = str(n)
    return uid_to_name


def _compute_group_members_diff(
    desired: Mapping[str, Any],
    existing_members: Sequence[str],
    raw_data: Mapping[str, Any],
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
    name_resolutions: Mapping[str, str] | None = None,
    *,
    field_key: str = "members",
) -> None:
    if field_key not in desired or desired[field_key] is None:
        return

    req_members = desired[field_key]
    current_names = _resolve_existing_member_names(existing_members, raw_data, key=field_key)
    current_uids = set(existing_members)
    current_set = set(current_names) | current_uids

    if isinstance(req_members, list):
        cleaned_members = validate_member_items(field_key, req_members)
        resolved_req = [resolve_member_reference(m, name_resolutions) for m in cleaned_members]
        uid_to_name = _build_member_uid_to_name_map(existing_members, raw_data, current_names, key=field_key)
        canonical_req = [uid_to_name.get(m, m) for m in resolved_req]
        # Compare order-insensitively across both resolved names and UIDs
        if (
            set(resolved_req) != set(current_names)
            and set(resolved_req) != current_uids
            and set(canonical_req) != set(current_names)
        ):
            canonical_req_set = set(canonical_req)
            added_items = list(
                dict.fromkeys(m for m in canonical_req if m not in current_set and m not in set(current_names))
            )
            removed_items = list(dict.fromkeys(m for m in current_names if m not in canonical_req_set))
            diffs[field_key] = FieldChange(
                field=field_key,
                old_value=list(current_names),
                new_value=resolved_req,
                added_items=added_items,
                removed_items=removed_items,
            )
            update_payload[field_key] = resolved_req
    elif isinstance(req_members, dict):
        to_add = [
            resolve_member_reference(m, name_resolutions)
            for m in validate_member_items(f"{field_key}.add", req_members.get("add"))
        ]
        to_remove = [
            resolve_member_reference(m, name_resolutions)
            for m in validate_member_items(f"{field_key}.remove", req_members.get("remove"))
        ]
        check_no_contradictory_delta(field_key, to_add, to_remove)
        missing_adds = list(dict.fromkeys(m for m in to_add if m not in current_set))
        present_removes = list(dict.fromkeys(m for m in to_remove if m in current_set))
        if missing_adds or present_removes:
            member_op: dict[str, list[str]] = {}
            if missing_adds:
                member_op["add"] = missing_adds
            if present_removes:
                member_op["remove"] = present_removes
            diffs[field_key] = FieldChange(
                field=field_key,
                old_value=list(current_names),
                new_value=member_op,
                added_items=missing_adds,
                removed_items=present_removes,
            )
            update_payload[field_key] = member_op
