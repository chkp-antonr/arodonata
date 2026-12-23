"""Rule list-cell diff helpers (delta resolution, blank-item validation) for `compute_rule_diff()` (split from `differ.py`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.cpcrud._differ_members import resolve_member_reference
from arodonata.cpcrud._validation import (
    DiffSafetyError as DiffSafetyError,
)
from arodonata.cpcrud._validation import (
    check_no_contradictory_delta,
)
from arodonata.cpcrud.models import FieldChange
from arodonata.cpcrud.rule_identity import (
    deref_rule_list,
    normalize_any_sentinel,
    normalize_traffic_list,
)


def validate_non_blank_rule_items(field_key: str, raw_val: Any) -> None:
    """Reject empty or blank/whitespace-only elements that Check Point or sentinels would coerce to 'Any'."""
    if isinstance(raw_val, str):
        if not raw_val.strip():
            raise DiffSafetyError(
                f"Refusing empty string on rule field {field_key!r}: "
                "an empty or blank rule cell silently widens to 'Any' in Check Point; pass ['Any'] explicitly."
            )
        return
    if isinstance(raw_val, Sequence) and (not raw_val or any(x is None or not str(x).strip() for x in raw_val)):
        raise DiffSafetyError(
            f"Refusing empty or blank item on rule field {field_key!r}: "
            "blank list elements silently widen to 'Any' in Check Point; pass ['Any'] explicitly."
        )


def _resolve_rule_delta_items(
    field_key: str,
    raw_items: Any,
    *,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    name_resolutions: Mapping[str, str] | None,
) -> list[str]:
    if raw_items is None:
        return []
    seq = raw_items if isinstance(raw_items, (list, tuple, set)) else [raw_items]
    for item in seq:
        if item is None or not str(item).strip():
            raise DiffSafetyError(
                f"Refusing blank item in incremental delta on rule field {field_key!r}: "
                "blank elements silently widen to 'Any' in Check Point."
            )
    out: list[str] = []
    for item in seq:
        norm = normalize_any_sentinel(item, eff_obj_dict)
        resolved = resolve_member_reference(norm, name_resolutions)
        if resolved:
            out.append(resolved)
    return list(dict.fromkeys(out))


def _compute_rule_list_cell_diff(
    field_key: str,
    raw_desired_val: Any,
    exist_list: Sequence[str] | None,
    raw_exist: Mapping[str, Any],
    *,
    eff_obj_dict: Mapping[str, Mapping[str, Any]],
    name_resolutions: Mapping[str, str] | None,
    diffs: dict[str, FieldChange],
    update_payload: dict[str, Any],
) -> None:
    is_traffic_field = field_key in ("source", "destination", "service")
    if isinstance(raw_desired_val, Mapping):
        exist_names = deref_rule_list(
            exist_list,
            raw_exist.get(field_key),
            eff_obj_dict,
            default_any=is_traffic_field,
        )
        req_adds = _resolve_rule_delta_items(
            field_key,
            raw_desired_val.get("add"),
            eff_obj_dict=eff_obj_dict,
            name_resolutions=name_resolutions,
        )
        req_removes = _resolve_rule_delta_items(
            field_key,
            raw_desired_val.get("remove"),
            eff_obj_dict=eff_obj_dict,
            name_resolutions=name_resolutions,
        )
        check_no_contradictory_delta(field_key, req_adds, req_removes)

        if any(x.lower() == "any" for x in req_adds):
            raise DiffSafetyError(
                f"Cannot include 'Any' in incremental 'add' on rule field {field_key!r}: "
                "adding 'Any' widens or corrupts the rule cell; pass full list ['Any'] if widening is intended."
            )

        exist_has_any = any(x.lower() == "any" for x in exist_names)
        non_any_adds = [x for x in req_adds if x.lower() != "any"]
        removes_any = any(x.lower() == "any" for x in req_removes)
        if exist_has_any and non_any_adds and not removes_any:
            raise DiffSafetyError(
                f"Cannot add {non_any_adds} to {field_key!r} while it is set to 'Any'; "
                "include 'Any' in 'remove' explicitly when narrowing a rule cell."
            )

        rem_set = set(req_removes)
        kept = [x for x in exist_names if x not in rem_set]
        post_items = list(dict.fromkeys([*kept, *req_adds]))
        if not post_items:
            raise DiffSafetyError(
                f"Refusing to remove all items from rule field {field_key!r}: "
                "an empty rule cell silently widens to 'Any' in Check Point."
            )

        exist_set = set(exist_names)
        post_set = set(post_items)
        effective_adds = [x for x in req_adds if x not in exist_set and x in post_set]
        effective_removes = [x for x in exist_names if x not in post_set]
        if effective_adds or effective_removes:
            # Strip 'Any' sentinel from Check Point wire `remove`; keeping `effective_removes` on FieldChange.
            wire_removes = [x for x in effective_removes if x.lower() != "any"]
            delta_op: dict[str, list[str]] = {}
            if effective_adds:
                delta_op["add"] = effective_adds
            if wire_removes:
                delta_op["remove"] = wire_removes
            diffs[field_key] = FieldChange(
                field=field_key,
                old_value=list(exist_names),
                new_value=delta_op,
                added_items=effective_adds,
                removed_items=effective_removes,
            )
            update_payload[field_key] = delta_op
        return

    validate_non_blank_rule_items(field_key, raw_desired_val)

    norm_des_t = normalize_traffic_list(raw_desired_val, name_resolutions=name_resolutions)
    exist_resolved = deref_rule_list(
        exist_list,
        raw_exist.get(field_key),
        eff_obj_dict,
        default_any=is_traffic_field,
    )
    norm_exist_t = tuple(sorted(dict.fromkeys(exist_resolved)))
    if norm_des_t != norm_exist_t:
        old_set = set(norm_exist_t)
        new_set = set(norm_des_t)
        added_items = [x for x in norm_des_t if x not in old_set]
        removed_items = [x for x in norm_exist_t if x not in new_set]
        diffs[field_key] = FieldChange(
            field=field_key,
            old_value=list(norm_exist_t),
            new_value=list(norm_des_t),
            added_items=added_items,
            removed_items=removed_items,
        )
        update_payload[field_key] = list(norm_des_t)
