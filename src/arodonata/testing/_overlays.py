"""Declarative dataset overlay layering, JSON merge, and layered CLI fixture resolution."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

SAFE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")

COLLECTION_KEYS: Final[tuple[str, ...]] = (
    "packages",
    "access-layers",
    "https-layers",
    "threat-layers",
    "nat-rules",
    "sessions",
    "objects",
)

DETAIL_MAP_FILES: Final[frozenset[str]] = frozenset(
    {
        "show-simple-gateway",
        "show-simple-cluster",
        "show-generic-object",
        "show-access-rulebase",
        "show-nat-rulebase",
        "show-https-rulebase",
        "show-threat-rulebase",
    }
)


def validate_safe_token(token: str, *, field_name: str) -> str:
    """Validate a filename/path token against `SAFE_TOKEN_RE` and reject path traversal."""
    clean = str(token or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or not SAFE_TOKEN_RE.match(clean):
        raise ValueError(f"Invalid {field_name} token {token!r}: must match {SAFE_TOKEN_RE.pattern}.")
    return clean


def _is_safe_token(token: str) -> bool:
    clean = str(token or "").strip()
    return bool(clean and "/" not in clean and "\\" not in clean and ".." not in clean and SAFE_TOKEN_RE.match(clean))


def validate_overlay_dirs(overlay_dirs: Sequence[Path | str] | None) -> tuple[Path, ...]:
    """Validate that every overlay path exists and is a directory; return resolved paths."""
    if not overlay_dirs:
        return ()
    resolved: list[Path] = []
    for raw in overlay_dirs:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"Overlay directory does not exist: {path}")
        if not path.is_dir():
            raise NotADirectoryError(f"Overlay path is not a directory: {path}")
        resolved.append(path.resolve())
    return tuple(resolved)


def collect_logs_dirs(dataset_dir: Path, overlay_dirs: Sequence[Path]) -> tuple[Path, ...]:
    """Record existing `logs/` directories across base dataset and overlays (M3 seam)."""
    found: list[Path] = []
    for root in (dataset_dir, *overlay_dirs):
        logs_dir = root / "logs"
        if logs_dir.is_dir():
            found.append(logs_dir.resolve())
    return tuple(found)


def discover_domains(
    dataset_dir: Path,
    overlay_dirs: Sequence[Path],
    base_domains: Sequence[str],
) -> tuple[str, ...]:
    """Discover ordered union of `base_domains`, `dataset_dir/domains/*`, and `<overlay>/domains/*`."""
    ordered: list[str] = []
    seen: set[str] = set()
    for dom in base_domains:
        if dom not in seen:
            ordered.append(dom)
            seen.add(dom)
    for root in (dataset_dir, *overlay_dirs):
        domains_dir = root / "domains"
        if not domains_dir.is_dir():
            continue
        for child in sorted(domains_dir.iterdir(), key=lambda p: p.name):
            if not child.is_dir():
                continue
            name = child.name
            if name in (".", "..") or "/" in name or "\\" in name or ".." in name:
                raise ValueError(f"Unsafe domain directory name {name!r} under {domains_dir}")
            if name not in seen:
                ordered.append(name)
                seen.add(name)
    return tuple(ordered)


def _strip_control_keys(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _strip_control_keys(v) for k, v in value.items() if k not in ("__delete__", "__replace__")}
    if isinstance(value, list):
        return [_strip_control_keys(item) for item in value]
    return copy.deepcopy(value)


def deep_merge_dicts(base: Mapping[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge `patch` into `base`, honoring `{"__replace__": true}`."""
    if patch.get("__replace__") is True:
        return dict(_strip_control_keys(patch))
    out: dict[str, Any] = copy.deepcopy(dict(base))
    for key, val in patch.items():
        if key in ("__replace__", "__delete__"):
            continue
        if isinstance(val, Mapping) and val.get("__replace__") is True:
            out[key] = _strip_control_keys(val)
        elif isinstance(val, Mapping) and isinstance(out.get(key), Mapping):
            out[key] = deep_merge_dicts(out[key], val)
        else:
            out[key] = _strip_control_keys(val)
    return out


def _item_identity(item: Any) -> tuple[str, str] | None:
    if not isinstance(item, Mapping):
        return None
    uid = item.get("uid")
    if isinstance(uid, str) and uid:
        return ("uid", uid)
    name = item.get("name")
    if isinstance(name, str) and name:
        return ("name", name)
    return None


def _upsert_item_list(base_items: Sequence[Any], overlay_items: Sequence[Any]) -> list[Any]:
    items: list[Any] = [copy.deepcopy(item) for item in base_items]
    for raw_item in overlay_items:
        if not isinstance(raw_item, Mapping):
            items.append(copy.deepcopy(raw_item))
            continue
        ident = _item_identity(raw_item)
        is_delete = raw_item.get("__delete__") is True
        cleaned = _strip_control_keys(raw_item)
        match_idx: int | None = None
        if ident is not None:
            id_field, id_val = ident
            for idx, existing in enumerate(items):
                if isinstance(existing, Mapping) and existing.get(id_field) == id_val:
                    match_idx = idx
                    break
            if match_idx is None and id_field == "uid":
                raw_name = raw_item.get("name")
                if isinstance(raw_name, str) and raw_name:
                    for idx, existing in enumerate(items):
                        if isinstance(existing, Mapping) and existing.get("name") == raw_name:
                            match_idx = idx
                            break
        if is_delete:
            if match_idx is not None:
                items.pop(match_idx)
            continue
        if match_idx is not None:
            items[match_idx] = cleaned
        else:
            items.append(cleaned)
    return items


def merge_collection_payload(
    base: Mapping[str, Any],
    overlay: Mapping[str, Any],
    *,
    collection_key: str,
) -> dict[str, Any]:
    """Merge collection JSON by `uid` (fallback `name`), honoring tombstones and recomputing `from`/`to`/`total`."""
    out = copy.deepcopy(dict(base))
    for key, val in overlay.items():
        if key not in (collection_key, "from", "to", "total", "__replace__", "__delete__"):
            out[key] = _strip_control_keys(val)
    if collection_key != "objects":
        out.pop("objects", None)
    raw_base = base.get(collection_key)
    raw_overlay = overlay.get(collection_key)
    if not isinstance(raw_base, list) and collection_key != "objects":
        raw_base = base.get("objects")
    if not isinstance(raw_overlay, list) and collection_key != "objects":
        raw_overlay = overlay.get("objects")
    base_items: list[Any] = raw_base if isinstance(raw_base, list) else []
    overlay_items: list[Any] = raw_overlay if isinstance(raw_overlay, list) else []
    merged_items = _upsert_item_list(base_items, overlay_items)
    out[collection_key] = merged_items
    out["total"] = len(merged_items)
    out["from"] = 1 if merged_items else 0
    out["to"] = len(merged_items)
    return out


def merge_detail_map(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    """Merge detail/rulebase maps by top-level key with deep dict merge, `__replace__`, and `__delete__`."""
    out: dict[str, Any] = copy.deepcopy(dict(base))
    for key, val in overlay.items():
        if isinstance(val, Mapping) and val.get("__delete__") is True:
            out.pop(key, None)
        elif isinstance(val, Mapping) and val.get("__replace__") is True:
            out[key] = _strip_control_keys(val)
        elif isinstance(val, Mapping) and isinstance(out.get(key), Mapping):
            out[key] = deep_merge_dicts(out[key], val)
        else:
            out[key] = _strip_control_keys(val)
    return out


def merge_generic_objects_payload(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    """Merge `show-generic-objects.json` (`class-name -> list`) by `uid`/`name` per class."""
    if isinstance(base.get("objects"), list) or isinstance(overlay.get("objects"), list):
        return merge_collection_payload(base, overlay, collection_key="objects")
    out: dict[str, Any] = copy.deepcopy(dict(base))
    for cls_name, val in overlay.items():
        if isinstance(val, list):
            raw_base_list = out.get(cls_name)
            base_list: list[Any] = raw_base_list if isinstance(raw_base_list, list) else []
            out[cls_name] = _upsert_item_list(base_list, val)
        elif isinstance(val, Mapping) and isinstance(out.get(cls_name), Mapping):
            out[cls_name] = deep_merge_dicts(out[cls_name], val)
        else:
            out[cls_name] = _strip_control_keys(val)
    return out


def _detect_collection_key(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> str | None:
    for key in COLLECTION_KEYS:
        if isinstance(base.get(key), list) or isinstance(overlay.get(key), list):
            return key
    return None


def merge_json_document(stem: str, base: Any, overlay: Any) -> Any:
    """Merge `overlay` JSON onto `base` JSON according to Check Point fixture file category."""
    if not isinstance(base, Mapping) or not isinstance(overlay, Mapping):
        return _strip_control_keys(overlay)
    if stem == "show-generic-objects":
        return merge_generic_objects_payload(base, overlay)
    if stem in DETAIL_MAP_FILES or stem.endswith("-rulebase"):
        return merge_detail_map(base, overlay)
    col_key = _detect_collection_key(base, overlay)
    if col_key is not None:
        return merge_collection_payload(base, overlay, collection_key=col_key)
    return deep_merge_dicts(base, overlay)


def load_layered_json(
    rel_path: Path,
    dataset_dir: Path,
    overlay_dirs: Sequence[Path],
    *,
    stem: str,
    default: Any = None,
) -> Any:
    """Load `rel_path` from `dataset_dir` and fold matching files from `overlay_dirs` in order."""
    current: Any = copy.deepcopy(default)
    has_value = False
    for root in (dataset_dir, *overlay_dirs):
        candidate = root / rel_path
        if not candidate.is_file():
            continue
        parsed = json.loads(candidate.read_text(encoding="utf-8"))
        if not has_value:
            current = (
                merge_json_document(stem, {}, parsed) if isinstance(parsed, Mapping) else _strip_control_keys(parsed)
            )
            has_value = True
        else:
            current = merge_json_document(stem, current, parsed)
    return current


def load_layered_domain_files(
    dom_name: str,
    dataset_dir: Path,
    overlay_dirs: Sequence[Path],
) -> dict[str, Any]:
    """Load and merge all `*.json` files for `dom_name` across `dataset_dir` and `overlay_dirs`."""
    stems: set[str] = set()
    for root in (dataset_dir, *overlay_dirs):
        dom_dir = root / "domains" / dom_name
        if dom_dir.is_dir():
            for json_file in dom_dir.glob("*.json"):
                stems.add(json_file.stem)
    out: dict[str, Any] = {}
    for stem in sorted(stems):
        out[stem] = load_layered_json(
            Path("domains") / dom_name / f"{stem}.json",
            dataset_dir,
            overlay_dirs,
            stem=stem,
        )
    return out


def cli_search_dirs(dataset_dir: Path, overlay_dirs: Sequence[Path]) -> tuple[Path, ...]:
    """Return existing `cli/` directories ordered last-overlay-first -> base-dataset-last."""
    dirs: list[Path] = []
    for root in reversed((dataset_dir, *overlay_dirs)):
        cli_dir = root / "cli"
        if cli_dir.is_dir():
            dirs.append(cli_dir.resolve())
    return tuple(dirs)


def _safe_cli_file(cli_dir: Path, filename: str) -> Path | None:
    candidate = cli_dir / filename
    try:
        resolved = candidate.resolve()
        if not resolved.is_relative_to(cli_dir.resolve()):
            return None
    except OSError:
        return None
    return resolved if resolved.is_file() else None


def resolve_m2_cli_fixture(
    cli_dirs: Sequence[Path],
    *,
    node_name: str,
    command_key: str,
    vsid: int | None = None,
    sgm_id: str | None = None,
) -> str | None:
    """Resolve M2 command-keyed CLI fixture across layered `cli_dirs` (last overlay wins)."""
    if not _is_safe_token(node_name) or not _is_safe_token(command_key):
        return None
    clean_sgm = str(sgm_id).strip() if sgm_id else None
    if clean_sgm is not None and not _is_safe_token(clean_sgm):
        return None

    filenames: list[str] = []
    if clean_sgm is not None and vsid is not None:
        filenames.append(f"{node_name}__sgm_{clean_sgm}__vs_{int(vsid)}__cmd_{command_key}.txt")
    if clean_sgm is not None:
        filenames.append(f"{node_name}__sgm_{clean_sgm}__cmd_{command_key}.txt")
    if vsid is not None:
        filenames.append(f"{node_name}__vs_{int(vsid)}__cmd_{command_key}.txt")
    filenames.append(f"{node_name}__cmd_{command_key}.txt")

    for cli_dir in cli_dirs:
        for fname in filenames:
            found = _safe_cli_file(cli_dir, fname)
            if found is not None:
                return found.read_text(encoding="utf-8")
    return None


def resolve_legacy_cli_fixture(
    cli_dirs: Sequence[Path],
    *,
    node_name: str,
    vsid: int = 0,
) -> str | None:
    """Resolve legacy `<node>__vs_<vsid>.txt` / `<node>__vs_none.txt` across layered `cli_dirs`."""
    if not _is_safe_token(node_name):
        return None
    eff_vsid = int(vsid)
    filenames = [f"{node_name}__vs_{eff_vsid}.txt"]
    if eff_vsid == 0:
        filenames.append(f"{node_name}__vs_none.txt")
    for cli_dir in cli_dirs:
        for fname in filenames:
            found = _safe_cli_file(cli_dir, fname)
            if found is not None:
                return found.read_text(encoding="utf-8")
    return None


def resolve_vsx_stat_fixture(cli_dirs: Sequence[Path], *, node_name: str) -> str | None:
    """Resolve `<node>__vsx_stat_l.txt` across layered `cli_dirs`."""
    if not _is_safe_token(node_name):
        return None
    fname = f"{node_name}__vsx_stat_l.txt"
    for cli_dir in cli_dirs:
        found = _safe_cli_file(cli_dir, fname)
        if found is not None:
            return found.read_text(encoding="utf-8")
    return None


__all__ = [
    "COLLECTION_KEYS",
    "DETAIL_MAP_FILES",
    "SAFE_TOKEN_RE",
    "cli_search_dirs",
    "collect_logs_dirs",
    "deep_merge_dicts",
    "discover_domains",
    "load_layered_domain_files",
    "load_layered_json",
    "merge_collection_payload",
    "merge_detail_map",
    "merge_generic_objects_payload",
    "merge_json_document",
    "resolve_legacy_cli_fixture",
    "resolve_m2_cli_fixture",
    "resolve_vsx_stat_fixture",
    "validate_overlay_dirs",
    "validate_safe_token",
]
