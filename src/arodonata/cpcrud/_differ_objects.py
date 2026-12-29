"""Per-type object diff helpers (`host`, `network`, ranges, application sites, metadata) for `differ.py`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.core.models.objects import CPObject
from arodonata.core.primitives import canonicalize_ip_str
from arodonata.cpcrud._state_reader_constants import (
    extract_host_ips,
    extract_network_subnets,
    extract_range_bounds,
    normalize_app_site_url_key,
    normalize_mask_length,
)
from arodonata.cpcrud._validation import (
    DiffSafetyError as DiffSafetyError,
)
from arodonata.cpcrud._validation import (
    check_no_contradictory_delta,
    extract_strict_bool,
)
from arodonata.cpcrud.models import FieldChange


def _diff_host(
    desired: Mapping[str, Any],
    existing: CPObject,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    req_ipv4, req_ipv6 = extract_host_ips(desired)
    if req_ipv4 is not None and req_ipv4 != existing.ipv4_address:
        diffs["ipv4-address"] = FieldChange(
            field="ipv4-address",
            old_value=existing.ipv4_address,
            new_value=req_ipv4,
        )
        update_payload["ipv4-address"] = req_ipv4

    if req_ipv6 is not None:
        exist_ip6 = canonicalize_ip_str(existing.ipv6_address) or None
        if req_ipv6 != exist_ip6:
            diffs["ipv6-address"] = FieldChange(
                field="ipv6-address",
                old_value=existing.ipv6_address,
                new_value=req_ipv6,
            )
            update_payload["ipv6-address"] = req_ipv6


def _diff_network(
    desired: Mapping[str, Any],
    existing: CPObject,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    req_sub4, norm_req_m4, req_sub6, norm_req_m6 = extract_network_subnets(
        desired,
        existing=existing,
        strict_mask=True,
    )
    if req_sub4 is not None and req_sub4 != existing.subnet4:
        diffs["subnet4"] = FieldChange(
            field="subnet4",
            old_value=existing.subnet4,
            new_value=req_sub4,
        )
        update_payload["subnet4"] = req_sub4

    norm_exist_m4 = normalize_mask_length(existing.mask_length4, existing.subnet_mask)
    if norm_req_m4 is not None and norm_req_m4 != norm_exist_m4:
        diffs["mask-length4"] = FieldChange(
            field="mask-length4",
            old_value=norm_exist_m4,
            new_value=norm_req_m4,
        )
        update_payload["mask-length4"] = norm_req_m4

    if req_sub6 is not None:
        exist_sub6 = canonicalize_ip_str(existing.subnet6) or None
        if req_sub6 != exist_sub6:
            diffs["subnet6"] = FieldChange(
                field="subnet6",
                old_value=existing.subnet6,
                new_value=req_sub6,
            )
            update_payload["subnet6"] = req_sub6

    norm_exist_m6 = normalize_mask_length(existing.mask_length6, ip_version=6)
    if norm_req_m6 is not None and norm_req_m6 != norm_exist_m6:
        diffs["mask-length6"] = FieldChange(
            field="mask-length6",
            old_value=norm_exist_m6,
            new_value=norm_req_m6,
        )
        update_payload["mask-length6"] = norm_req_m6


def _diff_address_range(
    desired: Mapping[str, Any],
    existing: CPObject,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    req_first4, req_last4, req_first6, req_last6 = extract_range_bounds(desired)
    if req_first4 is not None and req_first4 != existing.ipv4_address_first:
        diffs["ipv4-address-first"] = FieldChange(
            field="ipv4-address-first",
            old_value=existing.ipv4_address_first,
            new_value=req_first4,
        )
        update_payload["ipv4-address-first"] = req_first4

    if req_last4 is not None and req_last4 != existing.ipv4_address_last:
        diffs["ipv4-address-last"] = FieldChange(
            field="ipv4-address-last",
            old_value=existing.ipv4_address_last,
            new_value=req_last4,
        )
        update_payload["ipv4-address-last"] = req_last4

    if req_first6 is not None:
        exist_first6 = canonicalize_ip_str(existing.ipv6_address_first) or None
        if req_first6 != exist_first6:
            diffs["ipv6-address-first"] = FieldChange(
                field="ipv6-address-first",
                old_value=existing.ipv6_address_first,
                new_value=req_first6,
            )
            update_payload["ipv6-address-first"] = req_first6

    if req_last6 is not None:
        exist_last6 = canonicalize_ip_str(existing.ipv6_address_last) or None
        if req_last6 != exist_last6:
            diffs["ipv6-address-last"] = FieldChange(
                field="ipv6-address-last",
                old_value=existing.ipv6_address_last,
                new_value=req_last6,
            )
            update_payload["ipv6-address-last"] = req_last6


def _diff_application_site(
    desired: Mapping[str, Any],
    existing: CPObject,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    req_cat = desired.get("primary-category") or desired.get("primary_category")
    if isinstance(req_cat, str) and req_cat.strip():
        clean_cat = req_cat.strip()
        exist_cat = str(
            existing.primary_category
            or (existing.raw_data.get("primary-category") if isinstance(existing.raw_data, dict) else None)
            or ""
        ).strip()
        if clean_cat != exist_cat:
            diffs["primary-category"] = FieldChange(
                field="primary-category",
                old_value=existing.primary_category or exist_cat or None,
                new_value=clean_cat,
            )
            update_payload["primary-category"] = clean_cat

    raw_req_urls = desired.get("url-list") if "url-list" in desired else desired.get("url_list")
    if raw_req_urls is not None:
        raw_exist_urls: Sequence[Any] = existing.url_list
        if not raw_exist_urls and isinstance(existing.raw_data, Mapping):
            fallback_urls = existing.raw_data.get("url-list") or existing.raw_data.get("url_list")
            if isinstance(fallback_urls, list):
                raw_exist_urls = fallback_urls
        exist_urls = list(dict.fromkeys(str(u).strip() for u in raw_exist_urls if str(u).strip()))
        raw_req_regex_for_url = extract_strict_bool(
            desired, "urls-defined-as-regular-expression", "urls_defined_as_regular_expression"
        )
        eff_is_regex = (
            raw_req_regex_for_url
            if raw_req_regex_for_url is not None
            else bool(existing.urls_defined_as_regular_expression)
        )
        req_sig_raw = desired.get("application-signature") or desired.get("application_signature")
        exist_sig_raw = (
            existing.raw_data.get("application-signature") or existing.raw_data.get("application_signature")
            if isinstance(existing.raw_data, Mapping)
            else None
        )
        effective_has_sig = bool(str(req_sig_raw or "").strip() or str(exist_sig_raw or "").strip())
        _compute_url_list_diff(
            existing.name,
            raw_req_urls,
            exist_urls,
            is_regex=eff_is_regex,
            has_signature=effective_has_sig,
            diffs=diffs,
            update_payload=update_payload,
        )

    req_regex = extract_strict_bool(desired, "urls-defined-as-regular-expression", "urls_defined_as_regular_expression")
    if req_regex is not None:
        exist_regex = bool(existing.urls_defined_as_regular_expression)
        if req_regex != exist_regex:
            diffs["urls-defined-as-regular-expression"] = FieldChange(
                field="urls-defined-as-regular-expression",
                old_value=existing.urls_defined_as_regular_expression,
                new_value=req_regex,
            )
            update_payload["urls-defined-as-regular-expression"] = req_regex

    if "description" in desired and desired["description"] is not None:
        req_desc = str(desired["description"])
        exist_desc = str(existing.description or "")
        if req_desc != exist_desc:
            diffs["description"] = FieldChange(
                field="description",
                old_value=existing.description,
                new_value=req_desc,
            )
            update_payload["description"] = req_desc

    req_sig = desired.get("application-signature") or desired.get("application_signature")
    if isinstance(req_sig, str) and req_sig.strip():
        clean_sig = req_sig.strip()
        exist_sig = str(
            (existing.raw_data.get("application-signature") if isinstance(existing.raw_data, dict) else None) or ""
        ).strip()
        if clean_sig != exist_sig:
            diffs["application-signature"] = FieldChange(
                field="application-signature",
                old_value=exist_sig or None,
                new_value=clean_sig,
            )
            update_payload["application-signature"] = clean_sig

    raw_add_cats = (
        desired.get("additional-categories")
        if "additional-categories" in desired
        else desired.get("additional_categories")
    )
    if isinstance(raw_add_cats, list):
        req_add_cats = [str(c).strip() for c in raw_add_cats if str(c).strip()]
        raw_exist_cats = existing.raw_data.get("additional-categories") if isinstance(existing.raw_data, dict) else None
        exist_add_cats = (
            [str(c).strip() for c in raw_exist_cats if str(c).strip()] if isinstance(raw_exist_cats, list) else []
        )
        if set(req_add_cats) != set(exist_add_cats):
            diffs["additional-categories"] = FieldChange(
                field="additional-categories",
                old_value=exist_add_cats,
                new_value=req_add_cats,
            )
            update_payload["additional-categories"] = req_add_cats


def _dedup_urls_by_key(urls: Sequence[str], *, is_regex: bool) -> list[str]:
    seen_keys: set[str] = set()
    out: list[str] = []
    for raw_u in urls:
        clean = str(raw_u).strip()
        if not clean:
            continue
        key = normalize_app_site_url_key(clean, is_regex=is_regex)
        if key not in seen_keys:
            seen_keys.add(key)
            out.append(clean)
    return out


def _compute_url_list_diff(
    obj_name: str,
    raw_req_urls: Any,
    exist_urls: list[str],
    *,
    is_regex: bool = True,
    has_signature: bool,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    exist_by_key = {normalize_app_site_url_key(u, is_regex=is_regex): u for u in exist_urls}
    exist_keys = set(exist_by_key.keys())

    if isinstance(raw_req_urls, list):
        for raw_u in raw_req_urls:
            if not str(raw_u).strip():
                raise DiffSafetyError(f"application-site {obj_name!r} url-list contains a blank entry.")
        merged_raw = _dedup_urls_by_key([str(u) for u in raw_req_urls], is_regex=is_regex)
        merged_urls = [exist_by_key.get(normalize_app_site_url_key(u, is_regex=is_regex), u) for u in merged_raw]
    elif isinstance(raw_req_urls, Mapping):
        raw_add_list = [str(u) for u in (raw_req_urls.get("add") or [])]
        raw_rem_list = [str(u) for u in (raw_req_urls.get("remove") or [])]
        for raw_u in (*raw_add_list, *raw_rem_list):
            if not raw_u.strip():
                raise DiffSafetyError(f"application-site {obj_name!r} url-list 'add'/'remove' contains a blank entry.")
        raw_adds = _dedup_urls_by_key(raw_add_list, is_regex=is_regex)
        add_keys = [normalize_app_site_url_key(u, is_regex=is_regex) for u in raw_adds]
        rem_keys = [normalize_app_site_url_key(u, is_regex=is_regex) for u in raw_rem_list if u.strip()]
        check_no_contradictory_delta("url-list", add_keys, rem_keys)
        rem_key_set = set(rem_keys)
        kept = [u for u in exist_urls if normalize_app_site_url_key(u, is_regex=is_regex) not in rem_key_set]
        merged_urls = _dedup_urls_by_key([*kept, *raw_adds], is_regex=is_regex)
    else:
        return

    if not merged_urls and not has_signature:
        raise DiffSafetyError(
            f"application-site {obj_name!r} cannot have an empty url-list without an application-signature."
        )

    merged_keys = {normalize_app_site_url_key(u, is_regex=is_regex) for u in merged_urls}
    if merged_keys != exist_keys:
        effective_adds = [u for u in merged_urls if normalize_app_site_url_key(u, is_regex=is_regex) not in exist_keys]
        effective_removes = [
            u for u in exist_urls if normalize_app_site_url_key(u, is_regex=is_regex) not in merged_keys
        ]
        diffs["url-list"] = FieldChange(
            field="url-list",
            old_value=list(exist_urls),
            new_value=merged_urls,
            added_items=effective_adds,
            removed_items=effective_removes,
        )
        update_payload["url-list"] = merged_urls


def _compute_common_metadata_diff(
    desired: Mapping[str, Any],
    *,
    existing_comments: str,
    existing_color: str | None,
    existing_tags: Sequence[str],
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    if "comments" in desired and desired["comments"] is not None:
        req_comments = str(desired["comments"])
        if req_comments != (existing_comments or ""):
            diffs["comments"] = FieldChange(
                field="comments",
                old_value=existing_comments,
                new_value=req_comments,
            )
            update_payload["comments"] = req_comments

    if "color" in desired and desired["color"] is not None:
        req_color = str(desired["color"]).strip()
        if req_color.lower() != str(existing_color or "").strip().lower():
            diffs["color"] = FieldChange(
                field="color",
                old_value=existing_color,
                new_value=req_color,
            )
            update_payload["color"] = req_color

    if "tags" in desired and desired["tags"] is not None and isinstance(desired["tags"], list):
        req_tags = sorted(str(t).strip() for t in desired["tags"] if str(t).strip())
        exist_tags = sorted(str(t).strip() for t in existing_tags if str(t).strip())
        if req_tags != exist_tags:
            diffs["tags"] = FieldChange(
                field="tags",
                old_value=list(existing_tags),
                new_value=req_tags,
            )
            update_payload["tags"] = req_tags
