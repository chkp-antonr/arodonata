"""Unit and spec tests for `scripts/check_external_assumptions.py` (`SCN-ITEST-042-1..5`)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_external_assumptions.py"

_SPEC = importlib.util.spec_from_file_location("check_external_assumptions", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["check_external_assumptions"] = _MOD
_SPEC.loader.exec_module(_MOD)


def _write_registry(root: Path, entries: list[dict[str, Any]]) -> Path:
    reg_path = root / "openspec" / "external-assumptions.yaml"
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.write_text(yaml.safe_dump(entries, sort_keys=False), encoding="utf-8")
    return reg_path


def _write_integration_test(root: Path, rel_path: str, fn_name: str) -> None:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"async def {fn_name}() -> None:\n    pass\n", encoding="utf-8")


@pytest.mark.spec("SCN-ITEST-042-1")
def test_schema_evidence_must_resolve_against_bundled_schema(tmp_path: Path) -> None:
    """SCN-ITEST-042-1: mismatched schema claim fails non-zero naming the entry."""
    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-T1",
                "statement": "Claim that show-sessions accepts from field.",
                "status": "schema-verified",
                "evidence": {
                    "schema": {
                        "command": "show-sessions",
                        "present_fields": ["from"],
                        "versions": ["v1.9", "v2.2"],
                    }
                },
            }
        ],
    )
    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert findings
    assert any("EA-T1" in f and "'from'" in f for f in findings)

    rc_fail = _MOD.main(["--root", str(tmp_path)])
    rc_report = _MOD.main(["--root", str(tmp_path), "--report-only"])
    assert rc_fail == 1
    assert rc_report == 0


@pytest.mark.spec("SCN-ITEST-042-2")
def test_live_evidence_must_name_existing_integration_test(tmp_path: Path) -> None:
    """SCN-ITEST-042-2: missing integration test node causes gate failure naming the entry."""
    _write_integration_test(tmp_path, "tests/integration/b1/test_sample.py", "test_existing_case")
    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-OK",
                "statement": "Valid live test.",
                "status": "live-verified",
                "evidence": {"live": "tests/integration/b1/test_sample.py::test_existing_case"},
            },
            {
                "id": "EA-BAD",
                "statement": "Missing live test.",
                "status": "live-verified",
                "evidence": {"live": "tests/integration/b1/test_sample.py::test_does_not_exist"},
            },
        ],
    )
    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert len(findings) == 1
    assert "EA-BAD" in findings[0]


@pytest.mark.spec("SCN-ITEST-042-3")
def test_unverified_assumption_in_active_change_requires_task(tmp_path: Path) -> None:
    """SCN-ITEST-042-3: unverified ID used in active design.md without task reference fails."""
    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-U1",
                "statement": "Unverified server quirk.",
                "status": "unverified",
                "evidence": {"none": True, "note": "Pending lab run"},
            }
        ],
    )
    change_dir = tmp_path / "openspec" / "changes" / "demo-change"
    change_dir.mkdir(parents=True)
    (change_dir / "design.md").write_text(
        "# Design\n\n## External Assumptions\n\n"
        "| ID | Statement | Status | Evidence |\n"
        "| --- | --- | --- | --- |\n"
        "| EA-U1 | Unverified quirk | unverified | Deferred |\n",
        encoding="utf-8",
    )
    (change_dir / "tasks.md").write_text("# Tasks\n\n- [ ] 1.1 Do unrelated work\n", encoding="utf-8")

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert findings
    assert any("demo-change" in f and "EA-U1" in f for f in findings)

    # Naming EA-U1 in tasks.md clears the finding.
    (change_dir / "tasks.md").write_text("# Tasks\n\n- [ ] 1.1 Verify EA-U1 on lab\n", encoding="utf-8")
    assert _MOD.run_checks(tmp_path, quirk_names=()) == []


@pytest.mark.spec("SCN-ITEST-042-4")
def test_active_design_without_assumptions_section_rejected_and_none_accepted(tmp_path: Path) -> None:
    """SCN-ITEST-042-4: missing section fails, while explicit None section is accepted."""
    _write_registry(tmp_path, [])
    change_missing = tmp_path / "openspec" / "changes" / "missing-sec"
    change_missing.mkdir(parents=True)
    (change_missing / "design.md").write_text("# Design\n\n## Context\n\nNo assumptions heading.\n", encoding="utf-8")

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert len(findings) == 1
    assert "missing-sec" in findings[0]

    # Switching to explicit None clears the finding, and archived designs are skipped.
    (change_missing / "design.md").write_text(
        "# Design\n\n## External Assumptions\n\nNone – this change relies on no Check Point server behavior.\n",
        encoding="utf-8",
    )
    archived = tmp_path / "openspec" / "changes" / "archive" / "old-change"
    archived.mkdir(parents=True)
    (archived / "design.md").write_text("# Old Design\n\nNo section needed in archive.\n", encoding="utf-8")

    assert _MOD.run_checks(tmp_path, quirk_names=()) == []


@pytest.mark.spec("SCN-ITEST-042-5")
def test_every_server_quirk_must_reference_registry_entry(tmp_path: Path) -> None:
    """SCN-ITEST-042-5: unreferenced quirk name causes non-zero failure naming the quirk."""
    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-Q1",
                "statement": "Covers quirk one.",
                "status": "unverified",
                "evidence": {"none": True, "note": "Fixture"},
                "quirks": ["QUIRK_ONE"],
            }
        ],
    )
    findings = _MOD.run_checks(tmp_path, quirk_names=("QUIRK_ONE", "QUIRK_TWO"))
    assert len(findings) == 1
    assert "QUIRK_TWO" in findings[0]
    assert _MOD.run_checks(tmp_path, quirk_names=("QUIRK_ONE",)) == []
