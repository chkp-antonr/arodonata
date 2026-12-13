#!/usr/bin/env python3
"""Validate external assumptions registry, evidence links, active OpenSpec designs, and server quirks.

Active change designs must also carry the five-axis `## Adversarial Checklist` whose `ADR Trigger`
row is `Not required` or cites existing `docs/adr/ADR-NNN-*.md` records (REQ-ITEST-043).
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

VALID_STATUSES: frozenset[str] = frozenset(
    {"schema-verified", "live-verified", "docs-verified", "policy", "unverified"}
)
DEFAULT_SCHEMA_VERSIONS: tuple[str, ...] = ("v1.9", "v2", "v2.1", "v2.2")
EA_ID_RE = re.compile(r"\bEA-[A-Za-z0-9][A-Za-z0-9-]*\b")
DOC_URL_RE = re.compile(r"^https?://\S+$")
SPEC_REQ_ID_RE = re.compile(r"^REQ-[A-Z0-9]+-\d+$")
SPEC_DEFINED_ID_RE = re.compile(r"^\*\*ID\*\*:\s*(REQ-[A-Z0-9]+-\d+)\\?\s*$", re.MULTILINE)
SECTION_HEADING_RE = re.compile(r"^##\s+external\s+assumptions\s*$", re.IGNORECASE)
ANY_H2_RE = re.compile(r"^##\s+")
NONE_LINE_RE = re.compile(r"^none(?:\b|\s|[–—:-]|$)", re.IGNORECASE)
CHECKLIST_HEADING_RE = re.compile(r"^##\s+adversarial\s+checklist\s*$", re.IGNORECASE)
CHECKLIST_AXES: tuple[str, ...] = (
    "Fail-Closed",
    "Trust / Secret / Auth Boundary",
    "Concurrency / Cleanup / Idempotency",
    "Real Seam Verification",
    "ADR Trigger",
)
ADR_ID_RE = re.compile(r"\bADR-(\d{3})\b")
ADR_NOT_REQUIRED_RE = re.compile(r"^not\s+required\b", re.IGNORECASE)
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _resolve_live_test_node(root: Path, entry_id: str, node_id: str) -> str | None:
    """Verify `<rel_path>::<test_fn>` (or `<Class>::<method>`) exists under `tests/integration/`."""
    parts = [p.strip() for p in node_id.split("::") if p.strip()]
    if len(parts) < 2:
        return f"{entry_id}: invalid live node id {node_id!r} (expected '<path>::<test_name>')"
    rel_path = parts[0]
    norm_parts = Path(rel_path).parts
    if len(norm_parts) < 3 or norm_parts[0] != "tests" or norm_parts[1] != "integration":
        return f"{entry_id}: live evidence path {rel_path!r} must reside under tests/integration/"
    target_file = root / rel_path
    if not target_file.is_file():
        return f"{entry_id}: live evidence file {rel_path!r} does not exist"
    try:
        tree = ast.parse(target_file.read_text(encoding="utf-8"), filename=str(target_file))
    except SyntaxError as exc:
        return f"{entry_id}: failed to parse {rel_path!r}: {exc}"

    if len(parts) == 2:
        fn_name = parts[1]
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
                return None
        return f"{entry_id}: live test function {fn_name!r} not found in {rel_path!r}"

    cls_name, method_name = parts[1], parts[2]
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == cls_name:
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
                    return None
            return f"{entry_id}: live test method {cls_name}.{method_name} not found in {rel_path!r}"
    return f"{entry_id}: live test class {cls_name!r} not found in {rel_path!r}"


def _resolve_schema_evidence(entry_id: str, schema_spec: Mapping[str, Any], engine: Any) -> list[str]:
    """Resolve schema claim against `ApiReferenceEngine` for each declared version."""
    errors: list[str] = []
    cmd = str(schema_spec.get("command") or "").strip()
    if not cmd:
        return [f"{entry_id}: schema evidence missing 'command'"]

    raw_versions = schema_spec.get("versions")
    versions = (
        [str(v) for v in raw_versions]
        if isinstance(raw_versions, Sequence) and not isinstance(raw_versions, str)
        else list(DEFAULT_SCHEMA_VERSIONS)
    )
    if not versions:
        return [f"{entry_id}: schema evidence versions list cannot be empty"]

    absent_cmd = bool(schema_spec.get("absent_command", False))
    present_fields = [str(f) for f in (schema_spec.get("present_fields") or [])]
    absent_fields = [str(f) for f in (schema_spec.get("absent_fields") or [])]
    required_fields = [str(f) for f in (schema_spec.get("required_fields") or [])]

    for ver in versions:
        desc = engine.describe_command(cmd, version=ver)
        if absent_cmd:
            if desc is not None:
                errors.append(f"{entry_id}: command {cmd!r} unexpectedly exists in schema version {ver!r}")
            continue
        if desc is None:
            errors.append(f"{entry_id}: command {cmd!r} not found in bundled schema version {ver!r}")
            continue
        fields_map = {str(f["name"]): f for f in desc.get("fields", []) if isinstance(f, Mapping) and f.get("name")}
        for fname in present_fields:
            if fname not in fields_map:
                errors.append(f"{entry_id}: expected field {fname!r} missing on {cmd!r} ({ver})")
        for fname in absent_fields:
            if fname in fields_map:
                errors.append(f"{entry_id}: forbidden field {fname!r} unexpectedly present on {cmd!r} ({ver})")
        for fname in required_fields:
            if fname not in fields_map:
                errors.append(f"{entry_id}: required field {fname!r} missing on {cmd!r} ({ver})")
            elif not bool(fields_map[fname].get("required", False)):
                errors.append(f"{entry_id}: field {fname!r} is not marked required on {cmd!r} ({ver})")
    return errors


def _collect_spec_req_ids(root: Path) -> set[str]:
    """Return all canonical ``REQ-...`` identifiers defined under ``openspec/specs/``."""
    specs_dir = root / "openspec" / "specs"
    if not specs_dir.is_dir():
        return set()
    req_ids: set[str] = set()
    for spec_file in specs_dir.rglob("*.md"):
        text = spec_file.read_text(encoding="utf-8")
        req_ids.update(SPEC_DEFINED_ID_RE.findall(text))
    return req_ids


def _resolve_docs_evidence(entry_id: str, evidence: Mapping[str, Any]) -> list[str]:
    """Validate ``evidence.docs`` as a non-empty list of ``http(s)://`` URLs."""
    raw_docs = evidence.get("docs")
    if not isinstance(raw_docs, list) or not raw_docs:
        return [f"{entry_id}: status 'docs-verified' requires a non-empty evidence.docs list of URLs"]
    errors: list[str] = []
    for item in raw_docs:
        if not isinstance(item, str) or not DOC_URL_RE.fullmatch(item.strip()):
            errors.append(f"{entry_id}: invalid docs URL {item!r} in evidence.docs (expected http(s)://...)")
    return errors


def _resolve_policy_evidence(
    root: Path,
    entry_id: str,
    evidence: Mapping[str, Any],
    spec_req_ids: set[str],
) -> list[str]:
    """Validate ``evidence.note`` and resolvable ``evidence.adr`` / ``evidence.spec`` references."""
    errors: list[str] = []
    note = str(evidence.get("note") or "").strip()
    if not note:
        errors.append(f"{entry_id}: status 'policy' requires a non-empty evidence.note")

    raw_adr = evidence.get("adr")
    raw_spec = evidence.get("spec")
    has_adr = isinstance(raw_adr, list) and len(raw_adr) > 0
    has_spec = isinstance(raw_spec, list) and len(raw_spec) > 0

    if raw_adr is not None and not isinstance(raw_adr, list):
        errors.append(f"{entry_id}: evidence.adr must be a list of ADR-NNN identifiers")
    if raw_spec is not None and not isinstance(raw_spec, list):
        errors.append(f"{entry_id}: evidence.spec must be a list of REQ-... identifiers")

    if not has_adr and not has_spec:
        errors.append(f"{entry_id}: status 'policy' requires a non-empty evidence.adr or evidence.spec list")
        return errors

    adr_dir = root / "docs" / "adr"
    if isinstance(raw_adr, list) and raw_adr:
        for item in raw_adr:
            adr_str = str(item).strip()
            match = ADR_ID_RE.fullmatch(adr_str)
            if match is None:
                errors.append(f"{entry_id}: invalid ADR reference {item!r} in evidence.adr (expected ADR-NNN)")
                continue
            number = match.group(1)
            if not any(adr_dir.glob(f"ADR-{number}-*.md")):
                errors.append(f"{entry_id}: evidence.adr cites {adr_str}, which has no record under docs/adr/")

    if isinstance(raw_spec, list) and raw_spec:
        for item in raw_spec:
            req_str = str(item).strip()
            if not SPEC_REQ_ID_RE.fullmatch(req_str):
                errors.append(f"{entry_id}: invalid spec reference {item!r} in evidence.spec (expected REQ-...)")
                continue
            if req_str not in spec_req_ids:
                errors.append(f"{entry_id}: evidence.spec cites {req_str}, which was not found in openspec/specs/")

    return errors


def _validate_registry_entries(
    raw_entries: Any,
    root: Path,
    engine: Any,
) -> tuple[dict[str, dict[str, Any]], set[str], list[str]]:
    """Validate YAML entries, resolve evidence, and return `(by_id, referenced_quirks, errors)`."""
    errors: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    referenced_quirks: set[str] = set()

    if not isinstance(raw_entries, list):
        return by_id, referenced_quirks, ["Registry root must be a YAML list of assumption mappings."]

    spec_req_ids = _collect_spec_req_ids(root)

    for idx, raw in enumerate(raw_entries, start=1):
        if not isinstance(raw, Mapping):
            errors.append(f"Entry #{idx}: expected mapping, got {type(raw).__name__}")
            continue
        entry_id = str(raw.get("id") or "").strip()
        if not entry_id or not EA_ID_RE.fullmatch(entry_id):
            errors.append(f"Entry #{idx}: invalid or missing id {raw.get('id')!r}")
            continue
        if entry_id in by_id:
            errors.append(f"{entry_id}: duplicate assumption ID in registry")
            continue
        statement = str(raw.get("statement") or "").strip()
        if not statement:
            errors.append(f"{entry_id}: missing non-empty 'statement'")
        status = str(raw.get("status") or "").strip()
        if status not in VALID_STATUSES:
            errors.append(f"{entry_id}: invalid status {status!r}; expected one of {sorted(VALID_STATUSES)}")
        evidence = raw.get("evidence")
        if not isinstance(evidence, Mapping):
            errors.append(f"{entry_id}: missing 'evidence' mapping")
        else:
            if status == "schema-verified":
                schema_spec = evidence.get("schema")
                if not isinstance(schema_spec, Mapping):
                    errors.append(f"{entry_id}: status 'schema-verified' requires evidence.schema mapping")
                else:
                    errors.extend(_resolve_schema_evidence(entry_id, schema_spec, engine))
            elif status == "live-verified":
                live_node = evidence.get("live")
                if not isinstance(live_node, str) or not live_node.strip():
                    errors.append(f"{entry_id}: status 'live-verified' requires evidence.live pytest node id")
                else:
                    live_err = _resolve_live_test_node(root, entry_id, live_node.strip())
                    if live_err is not None:
                        errors.append(live_err)
            elif status == "docs-verified":
                errors.extend(_resolve_docs_evidence(entry_id, evidence))
                schema_spec = evidence.get("schema")
                if schema_spec is not None:
                    if not isinstance(schema_spec, Mapping):
                        errors.append(f"{entry_id}: optional evidence.schema must be a mapping")
                    else:
                        errors.extend(_resolve_schema_evidence(entry_id, schema_spec, engine))
            elif status == "policy":
                errors.extend(_resolve_policy_evidence(root, entry_id, evidence, spec_req_ids))
            elif status == "unverified":
                if not evidence.get("none") or not str(evidence.get("note") or "").strip():
                    errors.append(f"{entry_id}: status 'unverified' requires evidence.none and non-empty note")

        quirks_val = raw.get("quirks")
        if quirks_val is not None:
            if not isinstance(quirks_val, list) or not all(isinstance(q, str) and q.strip() for q in quirks_val):
                errors.append(f"{entry_id}: optional 'quirks' field must be a list of non-empty strings")
            else:
                referenced_quirks.update(q.strip() for q in quirks_val)

        by_id[entry_id] = dict(raw)

    return by_id, referenced_quirks, errors


def _extract_section_lines(design_text: str, heading_re: re.Pattern[str]) -> list[str] | None:
    """Return raw lines of the fence-aware H2 section matching `heading_re`, or `None` when absent."""
    in_section = False
    in_fence = False
    section_lines: list[str] = []
    for line in design_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            if in_section:
                section_lines.append(line)
            continue
        if in_fence:
            if in_section:
                section_lines.append(line)
            continue
        if not in_section:
            if heading_re.match(stripped):
                in_section = True
            continue
        if ANY_H2_RE.match(stripped):
            break
        section_lines.append(line)
    return section_lines if in_section else None


def _extract_design_assumptions(design_text: str) -> tuple[bool, bool, list[tuple[str, str]]]:
    """Parse `## External Assumptions` section returning `(found_heading, is_explicit_none, rows)`."""
    section = _extract_section_lines(design_text, SECTION_HEADING_RE)
    if section is None:
        return False, False, []
    section_lines = section

    non_empty = [ln.strip() for ln in section_lines if ln.strip() and not ln.strip().startswith("<!--")]
    if non_empty and NONE_LINE_RE.match(non_empty[0]):
        return True, True, []

    rows: list[tuple[str, str]] = []
    for ln in non_empty:
        if not ln.startswith("|"):
            continue
        cells = [c.strip() for c in ln.strip("|").split("|")]
        if len(cells) < 3:
            continue
        first = cells[0]
        if first.upper() == "ID" or set(first) <= {"-", ":"}:
            continue
        match = EA_ID_RE.search(first)
        if match:
            rows.append((match.group(0), cells[2].strip()))
    return True, False, rows


def _extract_adversarial_checklist(design_text: str) -> dict[str, str] | None:
    """Parse `## Adversarial Checklist` into `{canonical_axis: answer}`, or `None` when the section is absent."""
    section = _extract_section_lines(design_text, CHECKLIST_HEADING_RE)
    if section is None:
        return None
    canonical = {axis.lower(): axis for axis in CHECKLIST_AXES}
    answers: dict[str, str] = {}
    for raw in section:
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        axis = canonical.get(cells[0].lower())
        if axis is not None:
            answers[axis] = HTML_COMMENT_RE.sub("", "|".join(cells[1:])).strip()
    return answers


def _check_adversarial_checklist(root: Path, change_name: str, design_text: str) -> list[str]:
    """Validate checklist presence, all five axes, and ADR Trigger references (REQ-ITEST-043)."""
    prefix = f"change/{change_name}"
    answers = _extract_adversarial_checklist(design_text)
    if answers is None:
        return [f"{prefix}: design.md missing '## Adversarial Checklist' section"]
    errors = [
        f"{prefix}: Adversarial Checklist missing or unanswered axis '{axis}'"
        for axis in CHECKLIST_AXES
        if not answers.get(axis)
    ]
    trigger = answers.get("ADR Trigger")
    if not trigger:
        return errors
    if ADR_NOT_REQUIRED_RE.match(trigger):
        return errors
    adr_numbers = sorted(set(ADR_ID_RE.findall(trigger)))
    if not adr_numbers:
        errors.append(f"{prefix}: ADR Trigger must be 'Not required' or cite one or more ADR-NNN identifiers")
        return errors
    adr_dir = root / "docs" / "adr"
    for number in adr_numbers:
        if not any(adr_dir.glob(f"ADR-{number}-*.md")):
            errors.append(f"{prefix}: ADR Trigger cites ADR-{number}, which has no record under docs/adr/")
    return errors


def _check_active_changes(
    root: Path,
    registry: Mapping[str, Mapping[str, Any]],
) -> list[str]:
    errors: list[str] = []
    changes_dir = root / "openspec" / "changes"
    if not changes_dir.is_dir():
        return errors

    for change_dir in sorted(changes_dir.iterdir()):
        if not change_dir.is_dir() or change_dir.name == "archive":
            continue
        design_path = change_dir / "design.md"
        if not design_path.is_file():
            continue
        design_text = design_path.read_text(encoding="utf-8")
        errors.extend(_check_adversarial_checklist(root, change_dir.name, design_text))
        found, is_none, rows = _extract_design_assumptions(design_text)
        if not found:
            errors.append(f"change/{change_dir.name}: design.md missing '## External Assumptions' section")
            continue
        if is_none:
            continue
        if not rows:
            errors.append(
                f"change/{change_dir.name}: '## External Assumptions' must contain a populated table or explicit 'None' line"
            )
            continue

        tasks_path = change_dir / "tasks.md"
        tasks_text = tasks_path.read_text(encoding="utf-8") if tasks_path.is_file() else ""
        for ea_id, table_status in rows:
            reg_entry = registry.get(ea_id)
            if reg_entry is None:
                errors.append(f"change/{change_dir.name}: {ea_id} referenced in design.md is missing from registry")
                continue
            reg_status = str(reg_entry.get("status") or "")
            is_unverified = reg_status == "unverified" or table_status.lower() == "unverified"
            if is_unverified and not re.search(rf"\b{re.escape(ea_id)}\b", tasks_text):
                errors.append(f"change/{change_dir.name}: unverified assumption {ea_id} must be named in tasks.md")
    return errors


def _default_server_quirks() -> set[str]:
    try:
        from arodonata.testing.profiles import ServerQuirk
    except ImportError:
        return set()
    return {member.name for member in ServerQuirk}


def run_checks(
    root: Path | None = None,
    *,
    registry_path: Path | None = None,
    quirk_names: Iterable[str] | None = None,
    engine: Any | None = None,
) -> list[str]:
    """Run all external-assumption checks and return a list of failure messages."""
    repo_root = (root or _repo_root()).resolve()
    reg_file = registry_path or (repo_root / "openspec" / "external-assumptions.yaml")
    if not reg_file.is_file():
        return [f"Missing external assumptions registry: {reg_file}"]

    raw_data = yaml.safe_load(reg_file.read_text(encoding="utf-8"))
    if engine is None:
        from arodonata.api_reference.engine import ApiReferenceEngine

        engine = ApiReferenceEngine.default()

    registry, referenced_quirks, errors = _validate_registry_entries(raw_data, repo_root, engine)
    errors.extend(_check_active_changes(repo_root, registry))

    quirks_doc = repo_root / "docs" / "troubleshooting" / "checkpoint-api-quirks.md"
    if quirks_doc.is_file():
        quirks_text = quirks_doc.read_text(encoding="utf-8")
        for token in sorted(set(EA_ID_RE.findall(quirks_text))):
            if token not in registry:
                errors.append(f"docs/troubleshooting/checkpoint-api-quirks.md: {token} is missing from registry")

    expected_quirks = {str(q) for q in quirk_names} if quirk_names is not None else _default_server_quirks()
    for quirk in sorted(expected_quirks):
        if quirk not in referenced_quirks:
            errors.append(f"ServerQuirk.{quirk} is not referenced by any entry in external-assumptions.yaml")
    for unknown_quirk in sorted(referenced_quirks - expected_quirks):
        if expected_quirks:
            errors.append(f"Registry quirk reference {unknown_quirk!r} does not match any ServerQuirk member")

    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate OpenSpec external assumptions registry.")
    parser.add_argument("--root", type=Path, default=_repo_root(), help="Repository root directory.")
    parser.add_argument("--registry", type=Path, default=None, help="Explicit path to external-assumptions.yaml.")
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="Print findings without failing (exit 0).",
    )
    args = parser.parse_args(argv)

    findings = run_checks(args.root, registry_path=args.registry)
    if findings:
        for item in findings:
            print(f"[external-assumptions] {item}", file=sys.stderr)
        if args.report_only:
            print(f"[external-assumptions] --report-only: {len(findings)} finding(s) reported.", file=sys.stderr)
            return 0
        print(f"[external-assumptions] FAILED with {len(findings)} finding(s).", file=sys.stderr)
        return 1

    print("[external-assumptions] OK: all registry entries, active designs, and quirks verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
