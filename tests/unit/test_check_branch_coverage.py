"""Unit tests for `scripts/check_branch_coverage.py`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import check_branch_coverage as cbc  # noqa: E402


def _sample_payload() -> dict[str, object]:
    return {
        "files": {
            "src/arodonata/a.py": {
                "summary": {
                    "covered_lines": 90,
                    "num_statements": 100,
                    "covered_branches": 18,
                    "num_branches": 20,
                    "missing_branches": 2,
                    "num_partial_branches": 1,
                }
            },
            "src/arodonata/b.py": {
                "summary": {
                    "covered_lines": 70,
                    "num_statements": 100,
                    "covered_branches": 12,
                    "num_branches": 20,
                    "missing_branches": 8,
                    "num_partial_branches": 4,
                }
            },
            "src/arodonata/tiny.py": {
                "summary": {
                    "covered_lines": 5,
                    "num_statements": 5,
                    "covered_branches": 1,
                    "num_branches": 2,
                    "missing_branches": 1,
                    "num_partial_branches": 1,
                }
            },
        }
    }


def test_evaluate_branch_coverage_pass_and_fail(tmp_path: Path) -> None:
    payload = _sample_payload()
    # 31 / 42 = 73.81%
    rep_fail = cbc.evaluate_branch_coverage(payload, min_branch_pct=85.0)
    assert rep_fail.passed is False
    assert round(rep_fail.branch_pct, 2) == 73.81
    assert [f.path for f in rep_fail.lowest_files] == ["src/arodonata/b.py", "src/arodonata/a.py"]

    rep_pass = cbc.evaluate_branch_coverage(payload, min_branch_pct=70.0)
    assert rep_pass.passed is True

    rep_file_fail = cbc.evaluate_branch_coverage(payload, min_branch_pct=70.0, min_file_branch_pct=65.0)
    assert rep_file_fail.passed is False
    assert [f.path for f in rep_file_fail.failing_files] == ["src/arodonata/b.py"]
    assert "FAIL  60.0% src/arodonata/b.py" in cbc.format_report(rep_file_fail)

    cov_json = tmp_path / "cov.json"
    cov_json.write_text(json.dumps(payload), encoding="utf-8")
    assert cbc.main(["--json", str(cov_json), "--min-branch", "70"]) == 0
    assert cbc.main(["--json", str(cov_json), "--min-branch", "85"]) == 1
    assert cbc.main(["--json", str(tmp_path / "missing.json")]) == 2
    assert "73.81% < 85.00% required" in cbc.format_report(rep_fail)
    assert "73.81% >= 70.00% required" in cbc.format_report(rep_pass)


def test_evaluate_and_main_handle_malformed_inputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="top-level value must be a JSON object"):
        cbc.evaluate_branch_coverage([])

    with pytest.raises(ValueError, match="missing 'files' object"):
        cbc.evaluate_branch_coverage({"files": []})

    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    assert cbc.main(["--json", str(list_json)]) == 2
    assert "ERROR: Failed to read or parse coverage JSON" in capsys.readouterr().err

    broken_json = tmp_path / "broken.json"
    broken_json.write_text("{not valid json", encoding="utf-8")
    assert cbc.main(["--json", str(broken_json)]) == 2
    assert "ERROR: Failed to read or parse coverage JSON" in capsys.readouterr().err

    assert cbc.main(["--json", str(tmp_path)]) == 2
    assert "ERROR: Failed to read or parse coverage JSON" in capsys.readouterr().err
