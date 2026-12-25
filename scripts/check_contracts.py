#!/usr/bin/env python3
"""Validate class contracts (`openspec/contracts/*.yaml`), ADR registry (`docs/adr/`), and `INV-*` test traceability."""

from __future__ import annotations

import argparse
import ast
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import yaml

ALLOWED_CONTRACT_KEYS: frozenset[str] = frozenset(
    {
        "component",
        "symbol",
        "intent",
        "adr",
        "boundaries",
        "lifecycle",
        "concurrency",
        "invariants",
        "public_contracts",
        "assumptions",
    }
)
ALLOWED_CONCURRENCY_KEYS: frozenset[str] = frozenset({"model", "cancel_cleanup"})
REQUIRED_CONTRACT_KEYS: frozenset[str] = frozenset(
    {"component", "symbol", "intent", "boundaries", "invariants", "public_contracts"}
)
VALID_CHECK_KINDS: frozenset[str] = frozenset({"unit", "property", "canary", "static"})
VALID_FAIL_MODES: frozenset[str] = frozenset({"raise", "typed_error", "best_effort"})

INV_ID_RE = re.compile(r"^INV-[A-Z0-9]+-\d{3}$")
ADR_ID_RE = re.compile(r"^ADR-(\d{3})$")
ADR_FILENAME_RE = re.compile(r"^ADR-(\d{3})-[a-z0-9][a-z0-9-]*\.md$")
ADR_TITLE_RE = re.compile(r"^#\s+ADR-(\d{3}):\s+\S+", re.MULTILINE)
ADR_STATUS_RE = re.compile(r"\*\*Status:\*\*\s*([^·\n]+)")
ADR_DATE_RE = re.compile(r"\*\*Date:\*\*\s*([^·\n]+)")
ADR_RELATED_RE = re.compile(r"\*\*Related:\*\*\s*([^·\n]+)")
ADR_SUPERSEDED_RE = re.compile(r"^Superseded by ADR-(\d{3})$")
REJECTED_HEADING_RE = re.compile(r"^##\s+Rejected\s+Alternatives\s*$", re.IGNORECASE)
ANY_H2_RE = re.compile(r"^##\s+")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


@dataclass(frozen=True)
class InvariantMarkerUsage:
    inv_id: str | None
    file_path: Path
    line: int
    error: str | None = None


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _format_loc(root: Path, file_path: Path, line: int) -> str:
    try:
        rel = file_path.relative_to(root)
    except ValueError:
        rel = file_path
    return f"{rel}:{line}"


def _has_nonempty_rejected_alternatives(text: str) -> bool:
    in_section = False
    in_fence = False
    body_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            if in_section:
                body_lines.append(line)
            continue
        if in_fence:
            if in_section:
                body_lines.append(line)
            continue
        if not in_section:
            if REJECTED_HEADING_RE.match(stripped):
                in_section = True
            continue
        if ANY_H2_RE.match(stripped):
            break
        body_lines.append(line)
    if not in_section:
        return False
    cleaned = HTML_COMMENT_RE.sub("", "\n".join(body_lines)).strip()
    return bool(cleaned)


def _validate_adrs(root: Path) -> tuple[set[str], list[str]]:
    """Validate `docs/adr/ADR-*.md` and return `(valid_adr_ids, errors)`."""
    adr_dir = root / "docs" / "adr"
    errors: list[str] = []
    seen_numbers: dict[str, Path] = {}
    superseded_refs: list[tuple[str, str, Path]] = []

    if not adr_dir.is_dir():
        return set(), errors

    for path in sorted(adr_dir.glob("ADR-*.md")):
        name_match = ADR_FILENAME_RE.match(path.name)
        if not name_match:
            errors.append(f"docs/adr/{path.name}: filename must match 'ADR-NNN-<kebab-slug>.md'")
            continue
        num = name_match.group(1)
        adr_id = f"ADR-{num}"
        if num in seen_numbers:
            errors.append(f"docs/adr/{path.name}: duplicate ADR number {adr_id} (already in {seen_numbers[num].name})")
            continue
        seen_numbers[num] = path

        text = path.read_text(encoding="utf-8")
        title_match = ADR_TITLE_RE.search(text)
        if not title_match:
            errors.append(f"docs/adr/{path.name}: missing '# {adr_id}: <Title>' heading")
        elif title_match.group(1) != num:
            errors.append(f"docs/adr/{path.name}: title ADR-{title_match.group(1)} does not match filename {adr_id}")

        status_match = ADR_STATUS_RE.search(text)
        date_match = ADR_DATE_RE.search(text)
        related_match = ADR_RELATED_RE.search(text)
        if not status_match:
            errors.append(f"docs/adr/{path.name}: missing '**Status:**' metadata")
        else:
            status = status_match.group(1).strip()
            if status in {"Proposed", "Accepted"}:
                pass
            else:
                sup = ADR_SUPERSEDED_RE.match(status)
                if not sup:
                    errors.append(
                        f"docs/adr/{path.name}: invalid status {status!r} "
                        "(expected 'Proposed', 'Accepted', or 'Superseded by ADR-NNN')"
                    )
                else:
                    target_num = sup.group(1)
                    if target_num == num:
                        errors.append(f"docs/adr/{path.name}: {adr_id} cannot supersede itself")
                    else:
                        superseded_refs.append((adr_id, f"ADR-{target_num}", path))

        if not date_match or not date_match.group(1).strip():
            errors.append(f"docs/adr/{path.name}: missing '**Date:**' metadata")
        if not related_match or not related_match.group(1).strip():
            errors.append(f"docs/adr/{path.name}: missing '**Related:**' metadata")

        if not _has_nonempty_rejected_alternatives(text):
            errors.append(f"docs/adr/{path.name}: missing or empty '## Rejected Alternatives' section")

    adr_ids = {f"ADR-{n}" for n in seen_numbers}
    for src_id, target_id, path in superseded_refs:
        if target_id not in adr_ids:
            errors.append(f"docs/adr/{path.name}: {src_id} is superseded by missing {target_id}")

    return adr_ids, errors


def _load_assumption_ids(root: Path) -> set[str]:
    reg_path = root / "openspec" / "external-assumptions.yaml"
    if not reg_path.is_file():
        return set()
    raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        return set()
    return {str(item["id"]).strip() for item in raw if isinstance(item, Mapping) and item.get("id")}


def _resolve_symbol_module(root: Path, symbol: str) -> tuple[Path | None, str, str]:
    """Return `(module_path, module_dotted_name, class_name)` for `pkg.mod.ClassName`."""
    parts = symbol.split(".")
    if len(parts) < 2:
        return None, "", symbol
    class_name = parts[-1]
    mod_parts = parts[:-1]
    mod_dotted = ".".join(mod_parts)
    src_base = root / "src"
    file_candidate = src_base.joinpath(*mod_parts).with_suffix(".py")
    if file_candidate.is_file():
        return file_candidate, mod_dotted, class_name
    pkg_candidate = src_base.joinpath(*mod_parts, "__init__.py")
    if pkg_candidate.is_file():
        return pkg_candidate, mod_dotted, class_name
    return None, mod_dotted, class_name


def _collect_imported_modules(tree: ast.AST, module_dotted: str, is_package: bool) -> list[tuple[str, int]]:
    """Collect every imported module name (resolving relative imports) at any AST scope."""
    pkg_parts = module_dotted.split(".") if is_package else module_dotted.split(".")[:-1]
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                resolved = node.module or ""
            else:
                up = node.level - 1
                base = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
                resolved = ".".join([*base, node.module]) if node.module else ".".join(base)
            if resolved:
                found.append((resolved, node.lineno))
                for alias in node.names:
                    if alias.name != "*":
                        found.append((f"{resolved}.{alias.name}", node.lineno))
    return found


def _matches_prefix(imported: str, forbidden: str) -> bool:
    return imported == forbidden or imported.startswith(f"{forbidden}.")


def _extract_invariant_ids(node: ast.AST) -> list[str | None]:
    if not isinstance(node, ast.Call):
        return [None]
    ids: list[str | None] = []
    for arg in node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            ids.append(arg.value)
        else:
            ids.append(None)
    for kw in node.keywords:
        if kw.arg == "id":
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                ids.append(kw.value.value)
            else:
                ids.append(None)
    return ids or [None]


def _is_invariant_mark_expr(node: ast.AST) -> bool:
    target = node.func if isinstance(node, ast.Call) else node
    if not isinstance(target, ast.Attribute) or target.attr != "invariant":
        return False
    val = target.value
    if isinstance(val, ast.Attribute) and val.attr == "mark":
        return True
    return isinstance(val, ast.Name) and val.id == "mark"


def _collect_invariant_markers(node: ast.expr, file_path: Path, out: list[InvariantMarkerUsage]) -> None:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            _collect_invariant_markers(elt, file_path, out)
        return
    if _is_invariant_mark_expr(node):
        if not isinstance(node, ast.Call):
            out.append(
                InvariantMarkerUsage(None, file_path, node.lineno, "bare '@pytest.mark.invariant' requires an ID")
            )
            return
        for inv_id in _extract_invariant_ids(node):
            if inv_id is None:
                out.append(
                    InvariantMarkerUsage(
                        None,
                        file_path,
                        node.lineno,
                        "@pytest.mark.invariant(...) requires string literal 'INV-<COMP>-<NNN>' argument(s)",
                    )
                )
            else:
                out.append(InvariantMarkerUsage(inv_id, file_path, node.lineno))


def _scan_invariant_markers(root: Path, errors: list[str]) -> list[InvariantMarkerUsage]:
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return []
    usages: list[InvariantMarkerUsage] = []
    for py_file in sorted(tests_dir.rglob("*.py")):
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        except SyntaxError as exc:
            errors.append(f"{_format_loc(root, py_file, exc.lineno or 1)}: failed to parse test file: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in node.decorator_list:
                    _collect_invariant_markers(dec, py_file, usages)
            elif isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets):
                    _collect_invariant_markers(node.value, py_file, usages)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "param":
                for kw in node.keywords:
                    if kw.arg == "marks":
                        _collect_invariant_markers(kw.value, py_file, usages)
    for usage in usages:
        if usage.error is not None:
            errors.append(f"{_format_loc(root, usage.file_path, usage.line)}: {usage.error}")
    return usages


def _validate_single_contract(
    root: Path,
    contract_path: Path,
    known_adrs: set[str],
    known_assumptions: set[str],
    declared_invs: dict[str, str],
    declared_inv_kinds: dict[str, str],
) -> list[str]:
    label = f"openspec/contracts/{contract_path.name}"
    errors: list[str] = []
    try:
        data = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{label}: invalid YAML: {exc}"]
    if not isinstance(data, Mapping):
        return [f"{label}: contract root must be a YAML mapping"]

    keys = set(data.keys())
    unknown = sorted(keys - ALLOWED_CONTRACT_KEYS)
    if unknown:
        errors.append(f"{label}: unknown top-level key(s): {', '.join(unknown)}")
    missing = sorted(REQUIRED_CONTRACT_KEYS - keys)
    if missing:
        errors.append(f"{label}: missing required top-level key(s): {', '.join(missing)}")
    if errors:
        return errors

    symbol = str(data.get("symbol") or "").strip()
    mod_path, mod_dotted, class_name = _resolve_symbol_module(root, symbol)
    class_node: ast.ClassDef | None = None
    tree: ast.Module | None = None
    if mod_path is None:
        errors.append(f"{label}: symbol {symbol!r} could not be resolved to a module under src/")
    else:
        tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                class_node = node
                break
        if class_node is None:
            errors.append(f"{label}: class {class_name!r} not found in {mod_path.relative_to(root)}")

    boundaries = data.get("boundaries")
    forbidden_imports: list[str] = []
    if not isinstance(boundaries, Mapping) or not isinstance(boundaries.get("forbidden_imports"), list):
        errors.append(f"{label}: 'boundaries.forbidden_imports' must be a list of module prefixes")
    else:
        for item in boundaries["forbidden_imports"]:
            if not isinstance(item, str) or not item.strip():
                errors.append(f"{label}: 'boundaries.forbidden_imports' entries must be non-empty strings")
            else:
                forbidden_imports.append(item.strip())

    if tree is not None and mod_path is not None and forbidden_imports:
        is_pkg = mod_path.name == "__init__.py"
        for imported, lineno in _collect_imported_modules(tree, mod_dotted, is_pkg):
            for forbidden in forbidden_imports:
                if _matches_prefix(imported, forbidden):
                    errors.append(
                        f"{label}: forbidden import {imported!r} (matches {forbidden!r}) "
                        f"at {_format_loc(root, mod_path, lineno)}"
                    )

    concurrency = data.get("concurrency")
    if concurrency is not None:
        if not isinstance(concurrency, Mapping):
            errors.append(f"{label}: 'concurrency' must be a mapping with 'model' and 'cancel_cleanup'")
        else:
            unknown_conc = sorted(set(concurrency.keys()) - ALLOWED_CONCURRENCY_KEYS)
            if unknown_conc:
                errors.append(f"{label}: unknown 'concurrency' key(s): {', '.join(unknown_conc)}")
            for ck in ("model", "cancel_cleanup"):
                val = concurrency.get(ck)
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"{label}: 'concurrency.{ck}' must be a non-empty string")

    invariants = data.get("invariants")
    local_inv_ids: set[str] = set()
    if not isinstance(invariants, list) or not invariants:
        errors.append(f"{label}: 'invariants' must be a non-empty list")
    else:
        for idx, entry in enumerate(invariants):
            if not isinstance(entry, Mapping):
                errors.append(f"{label}: invariants[{idx}] must be a mapping")
                continue
            inv_id = str(entry.get("id") or "").strip()
            if not INV_ID_RE.match(inv_id):
                errors.append(f"{label}: invariants[{idx}] invalid id {inv_id!r} (expected INV-<COMP>-NNN)")
            elif inv_id in declared_invs:
                errors.append(f"{label}: duplicate invariant ID {inv_id} (already in {declared_invs[inv_id]})")
            else:
                declared_invs[inv_id] = contract_path.name
                local_inv_ids.add(inv_id)
            if not str(entry.get("statement") or "").strip():
                errors.append(f"{label}: invariant {inv_id or idx} missing 'statement'")
            check_kind = str(entry.get("check_kind") or "").strip()
            if check_kind not in VALID_CHECK_KINDS:
                errors.append(
                    f"{label}: invariant {inv_id or idx} invalid check_kind {check_kind!r} "
                    f"(expected one of {sorted(VALID_CHECK_KINDS)})"
                )
            elif inv_id and inv_id in local_inv_ids:
                declared_inv_kinds[inv_id] = check_kind

    public_contracts = data.get("public_contracts")
    if not isinstance(public_contracts, list) or not public_contracts:
        errors.append(f"{label}: 'public_contracts' must be a non-empty list")
    else:
        defined_methods: set[str] = set()
        if class_node is not None:
            defined_methods = {
                item.name for item in class_node.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
        for idx, entry in enumerate(public_contracts):
            if not isinstance(entry, Mapping):
                errors.append(f"{label}: public_contracts[{idx}] must be a mapping")
                continue
            method = str(entry.get("method") or "").strip()
            if not method:
                errors.append(f"{label}: public_contracts[{idx}] missing 'method'")
            elif class_node is not None and method not in defined_methods:
                errors.append(f"{label}: public method {class_name}.{method} not found")
            fail_mode = str(entry.get("fail_mode") or "").strip()
            if fail_mode not in VALID_FAIL_MODES:
                errors.append(
                    f"{label}: public_contracts[{idx}] invalid fail_mode {fail_mode!r} "
                    f"(expected one of {sorted(VALID_FAIL_MODES)})"
                )
            forbids = entry.get("forbids")
            if not isinstance(forbids, list) or not all(isinstance(x, str) and x.strip() for x in forbids):
                errors.append(f"{label}: public_contracts[{idx}].forbids must be a list of non-empty strings")
            if "guarantees" in entry:
                guarantees = entry.get("guarantees")
                if (
                    not isinstance(guarantees, list)
                    or not guarantees
                    or not all(isinstance(x, str) and x.strip() for x in guarantees)
                ):
                    errors.append(
                        f"{label}: public_contracts[{idx}].guarantees must be a non-empty list of non-empty strings"
                    )
            if "enforces" in entry:
                enforces = entry.get("enforces")
                if (
                    not isinstance(enforces, list)
                    or not enforces
                    or not all(isinstance(x, str) and x.strip() for x in enforces)
                ):
                    errors.append(f"{label}: public_contracts[{idx}].enforces must be a non-empty list of INV-* IDs")
                else:
                    for inv_ref_raw in enforces:
                        inv_ref = inv_ref_raw.strip()
                        if inv_ref not in local_inv_ids:
                            errors.append(
                                f"{label}: public_contracts[{idx}].enforces references undeclared invariant {inv_ref!r}"
                            )

    assumptions = data.get("assumptions")
    if assumptions is not None:
        if not isinstance(assumptions, list):
            errors.append(f"{label}: 'assumptions' must be a list of EA-* IDs")
        else:
            for ea_id in assumptions:
                ea_str = str(ea_id).strip()
                if ea_str not in known_assumptions:
                    errors.append(f"{label}: assumption {ea_str!r} is missing from openspec/external-assumptions.yaml")

    adrs = data.get("adr")
    if adrs is not None:
        if not isinstance(adrs, list):
            errors.append(f"{label}: 'adr' must be a list of ADR-NNN IDs")
        else:
            for adr_raw in adrs:
                adr_str = str(adr_raw).strip()
                if not ADR_ID_RE.match(adr_str) or adr_str not in known_adrs:
                    errors.append(f"{label}: ADR reference {adr_str!r} has no record under docs/adr/")

    return errors


def run_checks(root: Path | None = None) -> list[str]:
    """Run all ADR registry and class-contract checks and return failure messages."""
    repo_root = (root or _repo_root()).resolve()
    known_adrs, errors = _validate_adrs(repo_root)
    known_assumptions = _load_assumption_ids(repo_root)

    contracts_dir = repo_root / "openspec" / "contracts"
    declared_invs: dict[str, str] = {}
    declared_inv_kinds: dict[str, str] = {}
    if not contracts_dir.is_dir():
        errors.append("Missing contracts directory: openspec/contracts/")
    else:
        contract_files = sorted(contracts_dir.glob("*.yaml"))
        if not contract_files:
            errors.append("No contract YAML files found under openspec/contracts/")
        for contract_path in contract_files:
            errors.extend(
                _validate_single_contract(
                    repo_root,
                    contract_path,
                    known_adrs,
                    known_assumptions,
                    declared_invs,
                    declared_inv_kinds,
                )
            )

    usages = _scan_invariant_markers(repo_root, errors)
    covered_invs: set[str] = set()
    inv_locations: dict[str, set[Path]] = {}
    for usage in usages:
        if usage.inv_id is None:
            continue
        if usage.inv_id not in declared_invs:
            errors.append(
                f"{_format_loc(repo_root, usage.file_path, usage.line)}: "
                f"unknown invariant marker {usage.inv_id!r} (not declared in openspec/contracts/)"
            )
        else:
            covered_invs.add(usage.inv_id)
            try:
                rel_path = usage.file_path.relative_to(repo_root)
            except ValueError:
                rel_path = usage.file_path
            inv_locations.setdefault(usage.inv_id, set()).add(rel_path)

    for inv_id in sorted(set(declared_invs) - covered_invs):
        errors.append(
            f"openspec/contracts/{declared_invs[inv_id]}: uncovered invariant {inv_id} "
            "requires a @pytest.mark.invariant test"
        )

    for inv_id in sorted(covered_invs):
        kind = declared_inv_kinds.get(inv_id)
        locs = inv_locations.get(inv_id, set())
        if kind == "property" and not any(len(p.parts) >= 2 and p.parts[:2] == ("tests", "property") for p in locs):
            errors.append(
                f"openspec/contracts/{declared_invs[inv_id]}: property invariant {inv_id} "
                "requires at least one @pytest.mark.invariant test under tests/property/"
            )
        elif kind == "canary" and Path("tests/property/test_secret_canary.py") not in locs:
            errors.append(
                f"openspec/contracts/{declared_invs[inv_id]}: canary invariant {inv_id} "
                "requires a @pytest.mark.invariant test in tests/property/test_secret_canary.py"
            )

    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate class contracts, ADR registry, and invariant markers.")
    parser.add_argument("--root", type=Path, default=_repo_root(), help="Repository root directory.")
    args = parser.parse_args(argv)

    findings = run_checks(args.root)
    if findings:
        for item in findings:
            print(f"[contracts] {item}", file=sys.stderr)
        print(f"[contracts] FAILED with {len(findings)} finding(s).", file=sys.stderr)
        return 1

    print("[contracts] OK: all ADRs, class contracts, forbidden imports, and invariant markers verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
