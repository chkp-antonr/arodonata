"""Optional per-lab gateway expectation manifest loader and validator for Bucket 8."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from arodonata.core.models.assets import Asset


def load_inventory_expectations(manifest_path: str | Path) -> list[dict[str, Any]]:
    """Load gateway expectations from JSON (a list or ``{"gateways": [...]}``)."""
    path = Path(manifest_path).expanduser()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, Mapping) and "gateways" in raw:
        items = raw["gateways"]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f'Inventory expectations manifest {path} must be a JSON list or {{"gateways": [...]}}')
    if not isinstance(items, list):
        raise ValueError(f"Inventory expectations 'gateways' in {path} must be a list")
    out: list[dict[str, Any]] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, Mapping):
            raise ValueError(f"Inventory expectation entry #{idx} in {path} must be a JSON object")
        name = str(entry.get("name") or "").strip()
        if not name:
            raise ValueError(f"Inventory expectation entry #{idx} in {path} is missing non-empty 'name'")
        out.append(dict(entry))
    return out


def validate_inventory_expectations(
    assets: Sequence[Asset],
    expectations: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Compare cached ``Asset`` records against expected gateway declarations.

    Returns a list of human-readable mismatch strings (empty list means all expectations matched).
    """
    mismatches: list[str] = []
    by_name: dict[str, list[Asset]] = {}
    for asset in assets:
        by_name.setdefault(asset.name, []).append(asset)

    checked_fields = ("asset_role", "platform_family", "is_policy_target", "is_execution_target", "parent_name")
    for spec in expectations:
        name = str(spec["name"]).strip()
        domain_filter = str(spec.get("domain_name") or "").strip() or None
        candidates = by_name.get(name, [])
        if domain_filter is not None:
            candidates = [a for a in candidates if a.domain_name == domain_filter]

        if not candidates:
            scope = f" in domain {domain_filter!r}" if domain_filter else ""
            mismatches.append(f"Expected gateway {name!r}{scope} not found in cached assets")
            continue

        matched_asset = candidates[0]
        for field_name in checked_fields:
            if field_name not in spec or spec[field_name] is None:
                continue
            expected_val = spec[field_name]
            actual_val = getattr(matched_asset, field_name)
            if actual_val != expected_val:
                mismatches.append(
                    f"Gateway {name!r} ({matched_asset.domain_name}): {field_name}={actual_val!r}, "
                    f"expected {expected_val!r}"
                )
    return mismatches
