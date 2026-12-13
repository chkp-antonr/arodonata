"""Unit and spec tests for `scripts/check_external_assumptions.py` (`SCN-ITEST-042-1..7`)."""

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


def _checklist(adr_trigger: str = "Not required", *, skip_axis: str | None = None) -> str:
    """Render a valid `## Adversarial Checklist` section, optionally omitting one axis."""
    rows = [
        ("Fail-Closed", "Errors raise."),
        ("Trust / Secret / Auth Boundary", "No secrets rendered."),
        ("Concurrency / Cleanup / Idempotency", "Read-only."),
        ("Real Seam Verification", "Replay profile."),
        ("ADR Trigger", adr_trigger),
    ]
    body = "".join(f"| {axis} | {answer} |\n" for axis, answer in rows if axis != skip_axis)
    return f"\n## Adversarial Checklist\n\n| Axis | Answer |\n| --- | --- |\n{body}"


_NONE_ASSUMPTIONS = "## External Assumptions\n\nNone – this change relies on no Check Point server behavior.\n"


def _write_change(root: Path, name: str, design_body: str) -> Path:
    change_dir = root / "openspec" / "changes" / name
    change_dir.mkdir(parents=True, exist_ok=True)
    (change_dir / "design.md").write_text(f"# Design\n\n{design_body}", encoding="utf-8")
    return change_dir


def _write_adr(root: Path, number: str) -> None:
    adr_dir = root / "docs" / "adr"
    adr_dir.mkdir(parents=True, exist_ok=True)
    (adr_dir / f"ADR-{number}-fixture.md").write_text(f"# ADR-{number}: Fixture\n", encoding="utf-8")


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
        "| EA-U1 | Unverified quirk | unverified | Deferred |\n" + _checklist(),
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
    (change_missing / "design.md").write_text(
        "# Design\n\n## Context\n\nNo assumptions heading.\n" + _checklist(), encoding="utf-8"
    )

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert len(findings) == 1
    assert "missing-sec" in findings[0]

    # Switching to explicit None clears the finding, and archived designs are skipped.
    (change_missing / "design.md").write_text(
        "# Design\n\n## External Assumptions\n\nNone – this change relies on no Check Point server behavior.\n"
        + _checklist(),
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


@pytest.mark.spec("SCN-ITEST-043-1")
def test_active_design_without_adversarial_checklist_rejected(tmp_path: Path) -> None:
    """SCN-ITEST-043-1: an active design lacking the checklist section fails naming the change."""
    _write_registry(tmp_path, [])
    _write_change(tmp_path, "no-checklist", _NONE_ASSUMPTIONS)

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert findings == ["change/no-checklist: design.md missing '## Adversarial Checklist' section"]
    assert _MOD.main(["--root", str(tmp_path)]) == 1


@pytest.mark.spec("SCN-ITEST-043-2")
@pytest.mark.parametrize("axis", _MOD.CHECKLIST_AXES)
def test_missing_checklist_axis_rejected(tmp_path: Path, axis: str) -> None:
    """SCN-ITEST-043-2: omitting any one of the five axes fails naming the change and the axis."""
    _write_registry(tmp_path, [])
    _write_change(tmp_path, "partial-checklist", _NONE_ASSUMPTIONS + _checklist(skip_axis=axis))

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert any("partial-checklist" in f and f"'{axis}'" in f for f in findings)


@pytest.mark.spec("SCN-ITEST-043-2")
def test_unanswered_checklist_axis_rejected(tmp_path: Path) -> None:
    """SCN-ITEST-043-2: a template-only row whose answer is an HTML comment counts as missing."""
    _write_registry(tmp_path, [])
    body = _NONE_ASSUMPTIONS + _checklist().replace("| Replay profile. |", "| <!-- todo --> |")
    _write_change(tmp_path, "blank-axis", body)

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert findings == ["change/blank-axis: Adversarial Checklist missing or unanswered axis 'Real Seam Verification'"]


@pytest.mark.spec("SCN-ITEST-043-3")
def test_adr_trigger_must_resolve_every_cited_record(tmp_path: Path) -> None:
    """SCN-ITEST-043-3: every ADR-NNN in the trigger cell must exist; lists with notes are accepted."""
    _write_registry(tmp_path, [])
    _write_adr(tmp_path, "004")
    _write_change(tmp_path, "multi-adr", _NONE_ASSUMPTIONS + _checklist("ADR-004 (promote to Accepted), ADR-005 (new)"))

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert findings == ["change/multi-adr: ADR Trigger cites ADR-005, which has no record under docs/adr/"]

    _write_adr(tmp_path, "005")
    assert _MOD.run_checks(tmp_path, quirk_names=()) == []


@pytest.mark.spec("SCN-ITEST-043-3")
@pytest.mark.parametrize(
    ("trigger", "accepted"),
    [
        ("Not required", True),
        ("not required – process-only change", True),
        ("ADR-001", True),
        ("Maybe later", False),
    ],
)
def test_adr_trigger_answer_forms(tmp_path: Path, trigger: str, accepted: bool) -> None:
    """SCN-ITEST-043-3: `Not required` or existing identifiers pass; free text without an identifier fails."""
    _write_registry(tmp_path, [])
    _write_adr(tmp_path, "001")
    _write_change(tmp_path, "trigger-forms", _NONE_ASSUMPTIONS + _checklist(trigger))

    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert (findings == []) is accepted


@pytest.mark.spec("SCN-ITEST-043-4")
def test_archived_change_without_checklist_not_reported(tmp_path: Path) -> None:
    """SCN-ITEST-043-4: archived designs predating the checklist are never checked."""
    _write_registry(tmp_path, [])
    archived = tmp_path / "openspec" / "changes" / "archive" / "2026-01-01-legacy"
    archived.mkdir(parents=True)
    (archived / "design.md").write_text("# Design\n\n" + _NONE_ASSUMPTIONS, encoding="utf-8")

    assert _MOD.run_checks(tmp_path, quirk_names=()) == []


def _write_spec_req(root: Path, req_id: str) -> None:
    spec_dir = root / "openspec" / "specs" / "demo"
    spec_dir.mkdir(parents=True, exist_ok=True)
    (spec_dir / "spec.md").write_text(
        f"# Demo\n\n### Requirement: Demo\n\n**ID**: {req_id}\\\n**Intent**: Demo.\n",
        encoding="utf-8",
    )


@pytest.mark.spec("SCN-ITEST-042-6")
def test_docs_verified_requires_valid_http_urls_and_skips_unverified_task_gate(tmp_path: Path) -> None:
    """SCN-ITEST-042-6: `docs-verified` accepts valid URLs and rejects missing/invalid `evidence.docs`."""
    ok_entry = {
        "id": "EA-DOC-OK",
        "statement": "Documented by Check Point.",
        "status": "docs-verified",
        "evidence": {
            "docs": ["https://support.checkpoint.com/results/sk/sk40179"],
            "note": "Official SK article.",
        },
    }
    _write_registry(tmp_path, [ok_entry])
    _write_change(
        tmp_path,
        "docs-change",
        "## External Assumptions\n\n"
        "| ID | Statement | Status | Evidence |\n"
        "| --- | --- | --- | --- |\n"
        "| EA-DOC-OK | Doc fact | docs-verified | sk40179 |\n" + _checklist(),
    )
    assert _MOD.run_checks(tmp_path, quirk_names=()) == []

    _write_registry(
        tmp_path,
        [
            ok_entry,
            {
                "id": "EA-DOC-BAD",
                "statement": "Bad docs evidence.",
                "status": "docs-verified",
                "evidence": {"docs": ["not-a-url"]},
            },
        ],
    )
    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert len(findings) == 1
    assert "EA-DOC-BAD" in findings[0]

    _write_registry(
        tmp_path,
        [
            ok_entry,
            {
                "id": "EA-DOC-EMPTY",
                "statement": "Missing docs list.",
                "status": "docs-verified",
                "evidence": {"note": "No docs field"},
            },
        ],
    )
    findings_empty = _MOD.run_checks(tmp_path, quirk_names=())
    assert len(findings_empty) == 1
    assert "EA-DOC-EMPTY" in findings_empty[0]


@pytest.mark.spec("SCN-ITEST-042-7")
def test_policy_status_requires_note_and_resolvable_adr_or_spec(tmp_path: Path) -> None:
    """SCN-ITEST-042-7: `policy` resolves ADR and spec IDs and rejects missing notes or dangling refs."""
    _write_adr(tmp_path, "001")
    _write_spec_req(tmp_path, "REQ-CLIENT-006")
    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-POL-ADR",
                "statement": "Internal ADR policy.",
                "status": "policy",
                "evidence": {"adr": ["ADR-001"], "note": "ADR-001 invariant."},
            },
            {
                "id": "EA-POL-SPEC",
                "statement": "Internal spec policy.",
                "status": "policy",
                "evidence": {"spec": ["REQ-CLIENT-006"], "note": "Spec invariant."},
            },
        ],
    )
    assert _MOD.run_checks(tmp_path, quirk_names=()) == []

    _write_registry(
        tmp_path,
        [
            {
                "id": "EA-POL-MISSING-ADR",
                "statement": "Dangling ADR.",
                "status": "policy",
                "evidence": {"adr": ["ADR-999"], "note": "Missing ADR."},
            },
            {
                "id": "EA-POL-MISSING-REQ",
                "statement": "Dangling spec.",
                "status": "policy",
                "evidence": {"spec": ["REQ-FAKE-999"], "note": "Missing spec."},
            },
            {
                "id": "EA-POL-NO-NOTE",
                "statement": "Missing note.",
                "status": "policy",
                "evidence": {"adr": ["ADR-001"]},
            },
            {
                "id": "EA-POL-NO-REF",
                "statement": "Missing refs.",
                "status": "policy",
                "evidence": {"note": "No adr or spec"},
            },
        ],
    )
    findings = _MOD.run_checks(tmp_path, quirk_names=())
    assert any("EA-POL-MISSING-ADR" in f for f in findings)
    assert any("EA-POL-MISSING-REQ" in f for f in findings)
    assert any("EA-POL-NO-NOTE" in f for f in findings)
    assert any("EA-POL-NO-REF" in f for f in findings)


def test_repository_designs_pass_adversarial_checklist_gate() -> None:
    """The real repository's active change designs satisfy the checklist gate."""
    errors = _MOD._check_active_changes(REPO_ROOT, {})
    assert not [e for e in errors if "Adversarial Checklist" in e or "ADR Trigger" in e]
