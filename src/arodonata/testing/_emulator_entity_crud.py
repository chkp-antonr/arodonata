"""Entity CRUD, group membership synchronization, and rename propagation for the replay emulator."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping
from typing import Any

from arodonata.core.models.common import ApiCallResult

from ._emulator_entity_fields import _apply_entity_fields, _normalize_subnet_fields
from ._emulator_lookup import (
    collect_blocking_references,
    ensure_entity_bucket,
    find_effective_object,
    global_read_only_error,
    is_global_owned,
    refresh_entity_bucket_counts,
)
from ._emulator_models import (
    CMD_TO_ENTITY_ACTION,
    ENTITY_SPECS,
    EntitySpec,
    cp_error,
    cp_ok,
    format_domain_meta,
    format_timestamp,
)
from ._emulator_projection import (
    NETWORK_NAMESPACE_TYPES,
    SERVICE_NAMESPACE_TYPES,
    project_details_level,
)

__all__ = ["_normalize_subnet_fields", "handle_entity_crud"]


def _check_name_conflict(
    dom_files: Mapping[str, Any],
    name: str,
    spec: EntitySpec,
    *,
    exclude_uid: str | None = None,
) -> dict[str, Any] | None:
    """Return an existing object sharing `name` inside the same Check Point namespace."""
    namespace = SERVICE_NAMESPACE_TYPES if spec.is_service else NETWORK_NAMESPACE_TYPES
    for cand_spec in ENTITY_SPECS:
        if cand_spec.obj_type not in namespace:
            continue
        items = dom_files.get(cand_spec.plural_show, {}).get("objects", [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            if exclude_uid and item.get("uid") == exclude_uid:
                continue
            if item.get("name") == name:
                return item
    return None


def _check_uid_conflict(
    dom_files: Mapping[str, Any],
    global_files: Mapping[str, Any],
    uid: str,
) -> bool:
    """Return `True` when `uid` is already assigned to an object in this domain or in `Global`."""
    for file_map in (dom_files, global_files):
        for cand_spec in ENTITY_SPECS:
            items = file_map.get(cand_spec.plural_show, {}).get("objects", [])
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict) and item.get("uid") == uid:
                    return True
    return False


def _propagate_object_rename(dom_files: dict[str, Any], renamed_obj: Mapping[str, Any]) -> None:
    """Propagate an object's updated `name` into local group `members`, reverse `groups`, and `objects-dictionary`."""
    obj_uid = str(renamed_obj["uid"])
    new_name = str(renamed_obj["name"])

    for cand_spec in ENTITY_SPECS:
        items = dom_files.get(cand_spec.plural_show, {}).get("objects", [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            for field in ("members", "groups", "include", "except"):
                ref_list = item.get(field)
                if not isinstance(ref_list, list):
                    continue
                for entry in ref_list:
                    if isinstance(entry, dict) and entry.get("uid") == obj_uid:
                        entry["name"] = new_name

    for rb_cmd in ("show-access-rulebase", "show-nat-rulebase", "show-https-rulebase", "show-threat-rulebase"):
        rb_store = dom_files.get(rb_cmd, {})
        if not isinstance(rb_store, dict):
            continue
        for layer_val in rb_store.values():
            if not isinstance(layer_val, dict):
                continue
            for dict_entry in layer_val.get("objects-dictionary", []):
                if isinstance(dict_entry, dict) and dict_entry.get("uid") == obj_uid:
                    dict_entry["name"] = new_name


def _snapshot_entity_buckets(dom_files: Mapping[str, Any]) -> dict[str, Any]:
    """Deep-copy all entity buckets in `dom_files` for atomic rollback on validation errors."""
    return {
        cand_spec.plural_show: copy.deepcopy(dom_files[cand_spec.plural_show])
        for cand_spec in ENTITY_SPECS
        if cand_spec.plural_show in dom_files
    }


def _restore_entity_buckets(dom_files: dict[str, Any], snapshots: Mapping[str, Any]) -> None:
    """Restore `dom_files` entity buckets from an atomic pre-mutation snapshot."""
    for b_key, b_val in snapshots.items():
        dom_files[b_key] = b_val


def handle_entity_crud(
    command: str,
    req: Mapping[str, Any],
    *,
    dom_name: str,
    dom_files: dict[str, Any],
    global_files: Mapping[str, Any],
    all_domains_effective: Mapping[str, Mapping[str, Any]],
    uid_allocator: Callable[[str], str],
    now_ms: int,
    user_name: str,
    locked_uids_out: set[str],
) -> tuple[ApiCallResult, str | None] | None:
    """Execute `show-*`, `add-*`, `set-*`, `delete-*` for all 12 `ENTITY_SPECS` types."""
    mapping = CMD_TO_ENTITY_ACTION.get(command)
    if mapping is None:
        return None
    spec, action = mapping
    details_level = str(req.get("details-level") or "standard")

    if action == "show":
        lookup = str(req.get("uid") or req.get("name") or "")
        found = find_effective_object(
            dom_files,
            global_files,
            dom_name,
            lookup,
            preferred_spec=spec,
            include_extras=False,
        )
        if found is None:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested object [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )
        obj, _, found_spec = found
        if found_spec is not None and found_spec.obj_type != spec.obj_type:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested {spec.obj_type} [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )
        return cp_ok(project_details_level(obj, details_level)), None

    if action == "add":
        name = str(req.get("name") or "").strip()
        if not name:
            return cp_error("err_validation_failed", f"{command}: 'name' is required", status_code=400), None

        conflict = _check_name_conflict(dom_files, name, spec)
        if conflict is not None:
            if bool(req.get("set-if-exists", False)):
                set_req = dict(req)
                set_req["uid"] = conflict["uid"]
                return handle_entity_crud(
                    spec.set_cmd,
                    set_req,
                    dom_name=dom_name,
                    dom_files=dom_files,
                    global_files=global_files,
                    all_domains_effective=all_domains_effective,
                    uid_allocator=uid_allocator,
                    now_ms=now_ms,
                    user_name=user_name,
                    locked_uids_out=locked_uids_out,
                )
            return (
                cp_error(
                    "err_validation_failed",
                    f"More than one object named [{name}] exists",
                    status_code=400,
                ),
                None,
            )

        explicit_uid = str(req.get("uid") or "").strip()
        if explicit_uid and _check_uid_conflict(dom_files, global_files, explicit_uid):
            return (
                cp_error(
                    "err_validation_failed",
                    f"More than one object with uid [{explicit_uid}] exists",
                    status_code=400,
                ),
                None,
            )
        assigned_uid = explicit_uid or uid_allocator(spec.obj_type)
        ts = format_timestamp(now_ms)
        new_obj: dict[str, Any] = {
            "uid": assigned_uid,
            "name": name,
            "type": spec.obj_type,
            "domain": format_domain_meta(dom_name),
            "color": str(req.get("color") or "black"),
            "comments": str(req.get("comments") or ""),
            "tags": [],
            "groups": [],
            "meta-info": {
                "lock": "unlocked",
                "validation-state": "ok",
                "creator": user_name,
                "creation-time": dict(ts),
                "last-modifier": user_name,
                "last-modify-time": dict(ts),
            },
        }
        for k, default_v in spec.default_fields:
            new_obj[k] = copy.deepcopy(default_v)
        if spec.is_group:
            new_obj["members"] = []

        bucket = ensure_entity_bucket(dom_files, spec)
        add_snapshots = (
            _snapshot_entity_buckets(dom_files) if ((spec.is_group and "members" in req) or "groups" in req) else None
        )
        bucket.append(new_obj)
        err = _apply_entity_fields(
            new_obj,
            req,
            spec,
            dom_files=dom_files,
            global_files=global_files,
            dom_name=dom_name,
            locked_uids_out=locked_uids_out,
        )
        if err is not None:
            if add_snapshots is not None:
                _restore_entity_buckets(dom_files, add_snapshots)
            else:
                bucket.remove(new_obj)
            return err, None
        refresh_entity_bucket_counts(dom_files, spec)
        locked_uids_out.add(assigned_uid)
        return cp_ok(project_details_level(new_obj, details_level)), assigned_uid

    if action == "set":
        lookup = str(req.get("uid") or req.get("name") or "")
        found = find_effective_object(
            dom_files,
            global_files,
            dom_name,
            lookup,
            preferred_spec=spec,
            include_extras=False,
        )
        if found is None:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested object [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )
        obj, owning_dom, found_spec = found
        if is_global_owned(obj, owning_dom, dom_name):
            return global_read_only_error(lookup, dom_name), None
        if found_spec is not None and found_spec.obj_type != spec.obj_type:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested {spec.obj_type} [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )

        obj_uid = str(obj["uid"])
        locked_uids_out.add(obj_uid)
        orig_obj = copy.deepcopy(obj)
        set_snapshots = (
            _snapshot_entity_buckets(dom_files) if ((spec.is_group and "members" in req) or "groups" in req) else None
        )
        new_name = str(req.get("new-name") or "").strip()
        renamed = bool(new_name and new_name != obj.get("name"))
        if renamed:
            conflict = _check_name_conflict(dom_files, new_name, spec, exclude_uid=obj_uid)
            if conflict is not None:
                return (
                    cp_error(
                        "err_validation_failed",
                        f"More than one object named [{new_name}] exists",
                        status_code=400,
                    ),
                    None,
                )
            obj["name"] = new_name

        err = _apply_entity_fields(
            obj,
            req,
            spec,
            dom_files=dom_files,
            global_files=global_files,
            dom_name=dom_name,
            locked_uids_out=locked_uids_out,
        )
        if err is not None:
            if set_snapshots is not None:
                _restore_entity_buckets(dom_files, set_snapshots)
            else:
                obj.clear()
                obj.update(orig_obj)
            return err, None
        if renamed:
            _propagate_object_rename(dom_files, obj)

        meta = obj.setdefault("meta-info", {})
        if isinstance(meta, dict):
            meta["last-modifier"] = user_name
            meta["last-modify-time"] = format_timestamp(now_ms)
        return cp_ok(project_details_level(obj, details_level)), obj_uid

    if action == "delete":
        lookup = str(req.get("uid") or req.get("name") or "")
        found = find_effective_object(
            dom_files,
            global_files,
            dom_name,
            lookup,
            preferred_spec=spec,
            include_extras=False,
        )
        if found is None:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested object [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )
        obj, owning_dom, found_spec = found
        if is_global_owned(obj, owning_dom, dom_name):
            return global_read_only_error(lookup, dom_name), None
        if found_spec is not None and found_spec.obj_type != spec.obj_type:
            return (
                cp_error(
                    "generic_err_object_not_found",
                    f"Requested {spec.obj_type} [{lookup}] not found",
                    status_code=404,
                ),
                None,
            )

        obj_uid = str(obj["uid"])
        blocking = collect_blocking_references(
            obj_uid,
            dom_name=dom_name,
            dom_files=dom_files,
            all_domains_effective=all_domains_effective,
        )
        if blocking:
            return (
                cp_error(
                    "generic_err_object_cannot_be_deleted",
                    f"Object [{obj.get('name', obj_uid)}] cannot be deleted because it is still referenced",
                    status_code=400,
                    blocking_errors=[{"message": msg} for msg in blocking],
                ),
                None,
            )

        locked_uids_out.add(obj_uid)
        bucket_list = ensure_entity_bucket(dom_files, spec)
        bucket_list[:] = [o for o in bucket_list if o.get("uid") != obj_uid]
        refresh_entity_bucket_counts(dom_files, spec)
        return cp_ok({"message": "OK"}), obj_uid

    return None
