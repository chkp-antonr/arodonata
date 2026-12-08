"""Entity field application, subnet/IPv6 normalization, and group membership sync for the replay emulator."""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Mapping
from typing import Any

from arodonata.core.models.common import ApiCallResult
from arodonata.core.primitives import canonicalize_ipv6, mask_to_prefix_len, prefix_len_to_mask

from ._emulator_lookup import (
    as_list,
    ensure_entity_bucket,
    find_effective_object,
    find_in_scope,
    global_read_only_error,
    is_global_owned,
    ref_uid,
)
from ._emulator_models import ENTITY_SPECS, OBJ_TYPE_TO_SPEC, EntitySpec, cp_error
from ._emulator_projection import extract_ref_uids, make_object_summary


def _sync_member_refs_on_group_list(
    group_obj: dict[str, Any],
    member_refs: list[Any],
    *,
    dom_files: dict[str, Any],
    global_files: Mapping[str, Any],
    dom_name: str,
    spec: EntitySpec,
) -> ApiCallResult | None:
    resolved_members: list[dict[str, Any]] = []
    seen: set[str] = set()
    for ref in member_refs:
        lookup = str(ref.get("uid") or ref.get("name") or "") if isinstance(ref, Mapping) else str(ref)
        found = find_effective_object(dom_files, global_files, dom_name, lookup, include_extras=False)
        if found is None:
            return cp_error(
                "generic_err_object_not_found",
                f"Member object [{lookup}] not found in {dom_name}",
                status_code=404,
            )
        m_obj, m_owner, _ = found
        m_uid = str(m_obj["uid"])
        if spec.is_group and m_uid == group_obj.get("uid"):
            return cp_error("err_validation_failed", "Group cannot contain itself", status_code=400)
        if m_uid not in seen:
            seen.add(m_uid)
            resolved_members.append(make_object_summary(m_obj, default_domain=m_owner))

    old_uids = extract_ref_uids(group_obj.get("members"))
    new_uids = {str(m["uid"]) for m in resolved_members}
    group_obj["members"] = resolved_members

    # Keep reverse `groups` field consistent on local domain objects
    grp_summary = make_object_summary(group_obj, default_domain=dom_name)
    g_uid = str(group_obj["uid"])
    for cand_spec in ENTITY_SPECS:
        items = dom_files.get(cand_spec.plural_show, {}).get("objects", [])
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            i_uid = str(item.get("uid") or "")
            if i_uid in (old_uids - new_uids):
                cur_groups = [g for g in item.get("groups", []) if ref_uid(g) != g_uid]
                item["groups"] = cur_groups
            elif i_uid in new_uids:
                cur_groups = list(item.get("groups", []))
                if all(ref_uid(g) != g_uid for g in cur_groups):
                    cur_groups.append(copy.deepcopy(grp_summary))
                    item["groups"] = cur_groups
    return None


def _sync_object_groups_field(
    obj: dict[str, Any],
    groups_spec: Any,
    *,
    dom_files: dict[str, Any],
    global_files: Mapping[str, Any],
    dom_name: str,
    target_group_spec: EntitySpec,
    locked_uids_out: set[str] | None = None,
) -> ApiCallResult | None:
    """Apply `groups` list or `{add, remove}` onto local group objects."""
    obj_uid = str(obj["uid"])
    cur_uids = [ref_uid(g) for g in obj.get("groups", []) if ref_uid(g)]
    if isinstance(groups_spec, Mapping) and ("add" in groups_spec or "remove" in groups_spec):
        to_remove: set[str] = set()
        for rem_ref in as_list(groups_spec.get("remove")):
            hit = find_in_scope(dom_files, ref_uid(rem_ref), preferred_spec=target_group_spec, include_extras=False)
            to_remove.add(str(hit[0]["uid"]) if hit else ref_uid(rem_ref))
        desired = [u for u in cur_uids if u not in to_remove]
        refs_to_add = as_list(groups_spec.get("add"))
    else:
        desired = []
        refs_to_add = as_list(groups_spec)

    for g_ref in refs_to_add:
        eff_hit = find_effective_object(
            dom_files, global_files, dom_name, ref_uid(g_ref), preferred_spec=target_group_spec
        )
        if eff_hit is None:
            return cp_error("generic_err_object_not_found", f"Group [{ref_uid(g_ref)}] not found", status_code=404)
        g_obj, g_owner, found_spec = eff_hit
        if is_global_owned(g_obj, g_owner, dom_name):
            return global_read_only_error(ref_uid(g_ref), dom_name)
        if found_spec != target_group_spec:
            return cp_error(
                "err_validation_failed",
                f"Object [{ref_uid(g_ref)}] is not a {target_group_spec.obj_type}",
                status_code=400,
            )
        g_uid = str(g_obj["uid"])
        if g_uid == obj_uid:
            return cp_error("err_validation_failed", "Group cannot contain itself", status_code=400)
        if g_uid not in desired:
            desired.append(g_uid)

    new_groups_list: list[dict[str, Any]] = []
    for g_obj in ensure_entity_bucket(dom_files, target_group_spec):
        g_uid = str(g_obj.get("uid") or "")
        members = [m for m in g_obj.get("members", []) if isinstance(m, Mapping)]
        if g_uid in desired:
            if all(ref_uid(m) != obj_uid for m in members):
                members.append(make_object_summary(obj, default_domain=dom_name))
                g_obj["members"] = members
                if locked_uids_out is not None:
                    locked_uids_out.add(g_uid)
            new_groups_list.append(make_object_summary(g_obj, default_domain=dom_name))
        else:
            filtered_m = [m for m in members if ref_uid(m) != obj_uid]
            if len(filtered_m) != len(members):
                g_obj["members"] = filtered_m
                if locked_uids_out is not None:
                    locked_uids_out.add(g_uid)
    obj["groups"] = new_groups_list
    return None


def _normalize_subnet_fields(target: dict[str, Any], updates: Mapping[str, Any]) -> None:
    """Keep `subnet4`/`mask-length4`/`subnet-mask` and `subnet6`/`mask-length6` synchronized for network objects."""
    if "subnet4" in updates:
        target["subnet4"] = str(updates["subnet4"])
    if "subnet6" in updates and updates["subnet6"]:
        sub6_raw = str(updates["subnet6"])
        target["subnet6"] = canonicalize_ipv6(sub6_raw) or sub6_raw
    if "subnet" in updates and updates["subnet"]:
        gen_sub = str(updates["subnet"]).strip()
        try:
            addr = ipaddress.ip_address(gen_sub)
            if addr.version == 6:
                target.setdefault("subnet6", addr.compressed)
                if "subnet6" not in updates:
                    target["subnet6"] = addr.compressed
            else:
                if "subnet4" not in updates:
                    target["subnet4"] = str(addr)
        except ValueError:
            if "subnet4" not in updates:
                target["subnet4"] = gen_sub
    if "subnet-mask" in updates and updates["subnet-mask"]:
        mask_str = str(updates["subnet-mask"])
        target["subnet-mask"] = mask_str
        prefix = mask_to_prefix_len(mask_str, allow_prefix_int=False)
        if prefix is not None:
            target["mask-length4"] = prefix
    if "mask-length4" in updates and updates["mask-length4"] is not None:
        plen = int(updates["mask-length4"])
        target["mask-length4"] = plen
        computed_mask = prefix_len_to_mask(plen)
        if computed_mask is not None and "subnet-mask" not in updates:
            target["subnet-mask"] = computed_mask
    if "mask-length6" in updates and updates["mask-length6"] is not None:
        target["mask-length6"] = int(updates["mask-length6"])
    if "mask-length" in updates and updates["mask-length"] is not None:
        plen_gen = int(updates["mask-length"])
        is_v6_net = ("subnet6" in updates) or (
            isinstance(updates.get("subnet"), str) and canonicalize_ipv6(updates["subnet"]) is not None
        )
        if is_v6_net and "mask-length6" not in updates:
            target["mask-length6"] = plen_gen
        elif not is_v6_net and "mask-length4" not in updates:
            target["mask-length4"] = plen_gen
            computed_mask = prefix_len_to_mask(plen_gen)
            if computed_mask is not None and "subnet-mask" not in updates:
                target["subnet-mask"] = computed_mask


def _apply_entity_fields(
    obj: dict[str, Any],
    req: Mapping[str, Any],
    spec: EntitySpec,
    *,
    dom_files: dict[str, Any],
    global_files: Mapping[str, Any],
    dom_name: str,
    locked_uids_out: set[str] | None = None,
) -> ApiCallResult | None:
    ignored = {
        "uid",
        "domain",
        "details-level",
        "set-if-exists",
        "ignore-warnings",
        "ignore-errors",
        "new-name",
        "name",
        "members",
        "groups",
        "tags",
        "url-list",
    }
    if spec.obj_type == "network":
        _normalize_subnet_fields(obj, req)
        ignored |= {"subnet4", "subnet-mask", "mask-length4", "subnet6", "mask-length6", "subnet", "mask-length"}
    elif spec.obj_type == "host":
        if "ipv6-address" in req and isinstance(req["ipv6-address"], str):
            obj["ipv6-address"] = canonicalize_ipv6(req["ipv6-address"]) or req["ipv6-address"].strip()
            ignored.add("ipv6-address")
        if "ip-address" in req and isinstance(req["ip-address"], str):
            raw_ip = req["ip-address"].strip()
            v6 = canonicalize_ipv6(raw_ip)
            if v6 is not None:
                obj["ipv6-address"] = v6
            else:
                obj["ipv4-address"] = raw_ip
            ignored.add("ip-address")
    elif spec.obj_type == "address-range":
        for v6_k in ("ipv6-address-first", "ipv6-address-last"):
            if v6_k in req and isinstance(req[v6_k], str):
                obj[v6_k] = canonicalize_ipv6(req[v6_k]) or req[v6_k].strip()
                ignored.add(v6_k)
        for gen_k, v4_k, v6_k in (
            ("ip-address-first", "ipv4-address-first", "ipv6-address-first"),
            ("ip-address-last", "ipv4-address-last", "ipv6-address-last"),
        ):
            if gen_k in req and isinstance(req[gen_k], str):
                raw_b = req[gen_k].strip()
                v6_b = canonicalize_ipv6(raw_b)
                obj[v6_k if v6_b is not None else v4_k] = v6_b if v6_b is not None else raw_b
                ignored.add(gen_k)

    for key, val in req.items():
        if key in ignored:
            continue
        obj[key] = copy.deepcopy(val)

    if "tags" in req:
        raw_tags = req["tags"]
        if isinstance(raw_tags, Mapping) and ("add" in raw_tags or "remove" in raw_tags):
            cur_tags = list(obj.get("tags", []))
            rem = {str(t) for t in as_list(raw_tags.get("remove"))}
            cur_tags = [t for t in cur_tags if ref_uid(t) not in rem]
            for add_t in as_list(raw_tags.get("add")):
                if add_t not in cur_tags:
                    cur_tags.append(copy.deepcopy(add_t))
            obj["tags"] = cur_tags
        else:
            obj["tags"] = copy.deepcopy(as_list(raw_tags))

    if spec.obj_type == "application-site" and "url-list" in req:
        raw_urls = req["url-list"]
        eff_is_regex = bool(
            req["urls-defined-as-regular-expression"]
            if "urls-defined-as-regular-expression" in req
            else obj.get("urls-defined-as-regular-expression", False)
        )

        def _url_key(raw_u: str) -> str:
            return raw_u if eff_is_regex else raw_u.lower()

        if isinstance(raw_urls, Mapping) and ("add" in raw_urls or "remove" in raw_urls):
            cur_urls = [str(u).strip() for u in as_list(obj.get("url-list")) if str(u).strip()]
            rem_keys = {_url_key(str(u).strip()) for u in as_list(raw_urls.get("remove")) if str(u).strip()}
            kept_urls = [u for u in cur_urls if _url_key(u) not in rem_keys]
            adds = [str(u).strip() for u in as_list(raw_urls.get("add")) if str(u).strip()]
            candidates = [*kept_urls, *adds]
        else:
            candidates = [str(u).strip() for u in as_list(raw_urls) if str(u).strip()]

        seen_url_keys: set[str] = set()
        new_urls: list[str] = []
        for cand in candidates:
            u_key = _url_key(cand)
            if u_key not in seen_url_keys:
                seen_url_keys.add(u_key)
                new_urls.append(cand)
        has_sig = bool(str(req.get("application-signature") or obj.get("application-signature") or "").strip())
        if not new_urls and not has_sig:
            return cp_error(
                "err_validation_failed",
                "application-site url-list cannot be empty without application-signature",
                status_code=400,
            )
        obj["url-list"] = new_urls

    if spec.is_group and "members" in req:
        raw_members = req["members"]
        if isinstance(raw_members, Mapping) and ("add" in raw_members or "remove" in raw_members):
            cur_refs = [copy.deepcopy(m) for m in obj.get("members", [])]
            rem_refs = {ref_uid(r) for r in as_list(raw_members.get("remove"))}
            rem_uids: set[str] = set()
            for r_ref in rem_refs:
                found_rem = find_effective_object(dom_files, global_files, dom_name, r_ref, include_extras=False)
                rem_uids.add(str(found_rem[0]["uid"]) if found_rem else r_ref)
            kept: list[Any] = [m for m in cur_refs if ref_uid(m) not in rem_uids and ref_uid(m) not in rem_refs]
            for add_r in as_list(raw_members.get("add")):
                kept.append(add_r)
            err = _sync_member_refs_on_group_list(
                obj, kept, dom_files=dom_files, global_files=global_files, dom_name=dom_name, spec=spec
            )
            if err is not None:
                return err
        else:
            err = _sync_member_refs_on_group_list(
                obj,
                as_list(raw_members),
                dom_files=dom_files,
                global_files=global_files,
                dom_name=dom_name,
                spec=spec,
            )
            if err is not None:
                return err

    if "groups" in req:
        grp_spec = OBJ_TYPE_TO_SPEC["service-group" if spec.is_service else "group"]
        err = _sync_object_groups_field(
            obj,
            req["groups"],
            dom_files=dom_files,
            global_files=global_files,
            dom_name=dom_name,
            target_group_spec=grp_spec,
            locked_uids_out=locked_uids_out,
        )
        if err is not None:
            return err

    return None
