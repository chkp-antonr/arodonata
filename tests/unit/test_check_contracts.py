"""Unit and spec tests for `scripts/check_contracts.py` (`SCN-ITEST-044-1..2`, `SCN-ITEST-045-1..4`)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_contracts.py"

_SPEC = importlib.util.spec_from_file_location("check_contracts", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["check_contracts"] = _MOD
_SPEC.loader.exec_module(_MOD)


def _write_fixture_repo(
    root: Path,
    *,
    source_code: str | None = None,
    contract_overrides: dict[str, Any] | None = None,
    test_code: str | None = None,
    test_rel_path: str = "tests/unit/test_sample.py",
    adr_status: str = "Accepted",
    assumptions: list[dict[str, Any]] | None = None,
) -> None:
    src_file = root / "src" / "arodonata" / "sample" / "service.py"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text(
        source_code
        if source_code is not None
        else "class SampleService:\n    async def run(self) -> None:\n        pass\n",
        encoding="utf-8",
    )

    adr_file = root / "docs" / "adr" / "ADR-001-sample.md"
    adr_file.parent.mkdir(parents=True, exist_ok=True)
    adr_file.write_text(
        f"# ADR-001: Sample\n\n**Status:** {adr_status} · **Date:** 2026-12-13 · **Related:** REQ-TEST-001\n\n"
        "## Rejected Alternatives\n\n- Simpler option.\n",
        encoding="utf-8",
    )

    ea_file = root / "openspec" / "external-assumptions.yaml"
    ea_file.parent.mkdir(parents=True, exist_ok=True)
    ea_file.write_text(
        yaml.safe_dump(
            assumptions if assumptions is not None else [{"id": "EA-001", "statement": "Sample"}],
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    contract: dict[str, Any] = {
        "component": "SampleService",
        "symbol": "arodonata.sample.service.SampleService",
        "intent": "Fixture service.",
        "adr": ["ADR-001"],
        "boundaries": {"forbidden_imports": ["arodonata.mcp", "sqlalchemy"]},
        "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "unit"}],
        "public_contracts": [{"method": "run", "forbids": ["silent drop"], "fail_mode": "raise"}],
        "assumptions": ["EA-001"],
    }
    if contract_overrides:
        contract.update(contract_overrides)
    contract_file = root / "openspec" / "contracts" / "SampleService.yaml"
    contract_file.parent.mkdir(parents=True, exist_ok=True)
    contract_file.write_text(yaml.safe_dump(contract, sort_keys=False), encoding="utf-8")

    test_file = root / test_rel_path
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        test_code
        if test_code is not None
        else ('import pytest\n\n@pytest.mark.invariant("INV-SAMPLE-001")\ndef test_inv() -> None:\n    assert True\n'),
        encoding="utf-8",
    )


def test_valid_fixture_repo_passes(tmp_path: Path) -> None:
    """A well-formed fixture repo passes with zero findings and exit code 0."""
    _write_fixture_repo(tmp_path)
    assert _MOD.run_checks(tmp_path) == []
    assert _MOD.main(["--root", str(tmp_path)]) == 0


@pytest.mark.spec("SCN-ITEST-044-1")
def test_malformed_adr_rejected(tmp_path: Path) -> None:
    """SCN-ITEST-044-1: unknown status, duplicate number, or missing Rejected Alternatives fails."""
    _write_fixture_repo(tmp_path, adr_status="Draft")
    findings = _MOD.run_checks(tmp_path)
    assert any("ADR-001-sample.md" in f and "invalid status" in f for f in findings)

    # Duplicate ADR number
    _write_fixture_repo(tmp_path, adr_status="Accepted")
    (tmp_path / "docs" / "adr" / "ADR-001-duplicate.md").write_text(
        "# ADR-001: Dup\n\n**Status:** Accepted · **Date:** 2026-12-13 · **Related:** EA-001\n\n"
        "## Rejected Alternatives\n\n- None.\n",
        encoding="utf-8",
    )
    findings_dup = _MOD.run_checks(tmp_path)
    assert any("duplicate ADR number ADR-001" in f for f in findings_dup)

    # Missing Rejected Alternatives
    (tmp_path / "docs" / "adr" / "ADR-001-duplicate.md").unlink()
    (tmp_path / "docs" / "adr" / "ADR-001-sample.md").write_text(
        "# ADR-001: Sample\n\n**Status:** Accepted · **Date:** 2026-12-13 · **Related:** EA-001\n\n"
        "## Decision\n\nSomething.\n",
        encoding="utf-8",
    )
    findings_missing = _MOD.run_checks(tmp_path)
    assert any("Rejected Alternatives" in f for f in findings_missing)


@pytest.mark.spec("SCN-ITEST-044-2")
def test_superseded_adr_must_name_existing_successor(tmp_path: Path) -> None:
    """SCN-ITEST-044-2: Superseded by ADR-NNN fails when ADR-NNN is absent."""
    _write_fixture_repo(tmp_path, adr_status="Superseded by ADR-099")
    findings = _MOD.run_checks(tmp_path)
    assert any("ADR-001" in f and "ADR-099" in f for f in findings)

    (tmp_path / "docs" / "adr" / "ADR-099-successor.md").write_text(
        "# ADR-099: Successor\n\n**Status:** Accepted · **Date:** 2026-12-13 · **Related:** ADR-001\n\n"
        "## Rejected Alternatives\n\n- Keep ADR-001.\n",
        encoding="utf-8",
    )
    assert _MOD.run_checks(tmp_path) == []


@pytest.mark.spec("SCN-ITEST-045-1")
def test_missing_symbol_or_public_method_rejected(tmp_path: Path) -> None:
    """SCN-ITEST-045-1: missing class symbol or missing public method fails naming both."""
    _write_fixture_repo(tmp_path, contract_overrides={"symbol": "arodonata.sample.missing.Ghost"})
    findings = _MOD.run_checks(tmp_path)
    assert any("SampleService.yaml" in f and "Ghost" in f for f in findings)

    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "public_contracts": [{"method": "nonexistent_method", "forbids": ["bad"], "fail_mode": "raise"}]
        },
    )
    findings_method = _MOD.run_checks(tmp_path)
    assert any("SampleService.yaml" in f and "nonexistent_method" in f for f in findings_method)


@pytest.mark.spec("SCN-ITEST-045-2")
def test_forbidden_import_at_any_scope_rejected(tmp_path: Path) -> None:
    """SCN-ITEST-045-2: importing a forbidden module prefix inside a function fails."""
    code = (
        "class SampleService:\n"
        "    async def run(self) -> None:\n"
        "        from arodonata.mcp.config import ArodonataMCPSettings\n"
        "        _ = ArodonataMCPSettings\n"
    )
    _write_fixture_repo(tmp_path, source_code=code)
    findings = _MOD.run_checks(tmp_path)
    assert any("SampleService.yaml" in f and "arodonata.mcp" in f for f in findings)


@pytest.mark.spec("SCN-ITEST-045-3")
def test_invariant_traceability_both_directions(tmp_path: Path) -> None:
    """SCN-ITEST-045-3: uncovered INV-* and unknown @pytest.mark.invariant both fail."""
    _write_fixture_repo(tmp_path, test_code="def test_plain() -> None:\n    assert True\n")
    findings_uncovered = _MOD.run_checks(tmp_path)
    assert any("uncovered invariant INV-SAMPLE-001" in f for f in findings_uncovered)

    _write_fixture_repo(
        tmp_path,
        test_code=(
            "import pytest\n\n"
            '@pytest.mark.invariant("INV-SAMPLE-001")\n'
            '@pytest.mark.invariant("INV-GHOST-999")\n'
            "def test_inv() -> None:\n"
            "    assert True\n"
        ),
    )
    findings_unknown = _MOD.run_checks(tmp_path)
    assert any("unknown invariant marker 'INV-GHOST-999'" in f for f in findings_unknown)


@pytest.mark.spec("SCN-ITEST-045-4")
def test_assumption_and_adr_references_must_resolve(tmp_path: Path) -> None:
    """SCN-ITEST-045-4: missing EA-* or ADR-* reference fails naming the contract and ID."""
    _write_fixture_repo(tmp_path, contract_overrides={"assumptions": ["EA-999"]})
    findings_ea = _MOD.run_checks(tmp_path)
    assert any("SampleService.yaml" in f and "EA-999" in f for f in findings_ea)

    _write_fixture_repo(tmp_path, contract_overrides={"adr": ["ADR-099"]})
    findings_adr = _MOD.run_checks(tmp_path)
    assert any("SampleService.yaml" in f and "ADR-099" in f for f in findings_adr)


@pytest.mark.spec("SCN-ITEST-049-1")
def test_contract_schema_v2_guarantees_enforces_and_concurrency(tmp_path: Path) -> None:
    """SCN-ITEST-049-1: optional v2 fields (guarantees, enforces, concurrency) validate cleanly."""
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "concurrency": {
                "model": "stateless async facade",
                "cancel_cleanup": "releases transient buffers cleanly",
            },
            "public_contracts": [
                {
                    "method": "run",
                    "forbids": ["silent drop"],
                    "guarantees": ["always returns or raises explicitly"],
                    "enforces": ["INV-SAMPLE-001"],
                    "fail_mode": "raise",
                }
            ],
        },
    )
    assert _MOD.run_checks(tmp_path) == []

    # Undeclared invariant in enforces must fail
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "public_contracts": [
                {
                    "method": "run",
                    "forbids": ["silent drop"],
                    "enforces": ["INV-SAMPLE-999"],
                    "fail_mode": "raise",
                }
            ],
        },
    )
    findings_enforces = _MOD.run_checks(tmp_path)
    assert any("enforces" in f and "INV-SAMPLE-999" in f for f in findings_enforces)

    # Malformed guarantees and concurrency must fail
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "concurrency": {"model": "", "extra_key": "bad"},
            "public_contracts": [
                {
                    "method": "run",
                    "forbids": ["silent drop"],
                    "guarantees": [],
                    "fail_mode": "raise",
                }
            ],
        },
    )
    findings_bad = _MOD.run_checks(tmp_path)
    assert any("concurrency.model" in f for f in findings_bad)
    assert any("concurrency.cancel_cleanup" in f for f in findings_bad)
    assert any("unknown 'concurrency' key" in f for f in findings_bad)
    assert any("guarantees" in f for f in findings_bad)


@pytest.mark.spec("SCN-ITEST-049-2")
def test_contract_schema_v2_check_kind_location_enforcement(tmp_path: Path) -> None:
    """SCN-ITEST-049-2: property invariants require tests/property/ and canary invariants require test_secret_canary.py."""
    # check_kind=property marked only in tests/unit/ must fail
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "property"}],
        },
        test_rel_path="tests/unit/test_sample.py",
    )
    findings_prop = _MOD.run_checks(tmp_path)
    assert any("INV-SAMPLE-001" in f and "tests/property/" in f for f in findings_prop)

    # Moving marker to tests/property/ passes
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "property"}],
        },
        test_rel_path="tests/property/test_sample_prop.py",
    )
    assert _MOD.run_checks(tmp_path) == []

    # check_kind=canary marked in tests/property/test_other.py (not test_secret_canary.py) must fail
    (tmp_path / "tests" / "property" / "test_sample_prop.py").unlink()
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "canary"}],
        },
        test_rel_path="tests/property/test_other.py",
    )
    findings_canary = _MOD.run_checks(tmp_path)
    assert any("INV-SAMPLE-001" in f and "tests/property/test_secret_canary.py" in f for f in findings_canary)

    # Marking in tests/property/test_secret_canary.py passes
    _write_fixture_repo(
        tmp_path,
        contract_overrides={
            "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "canary"}],
        },
        test_rel_path="tests/property/test_secret_canary.py",
    )
    assert _MOD.run_checks(tmp_path) == []


@pytest.mark.spec("SCN-ITEST-045-2")
@pytest.mark.parametrize(
    "import_stmt",
    [
        "from arodonata import mcp",
        "from arodonata import mcp as m",
        "from .. import mcp",
        "from .. import mcp as m",
    ],
)
def test_forbidden_parent_package_and_relative_submodule_imports_rejected(
    tmp_path: Path,
    import_stmt: str,
) -> None:
    """SCN-ITEST-045-2 (DA-014): `from <pkg> import <submod>` and relative `from .. import <submod>` are caught."""
    _write_fixture_repo(
        tmp_path,
        source_code=f"{import_stmt}\n\nclass SampleService:\n    async def run(self) -> None:\n        pass\n",
        contract_overrides={
            "boundaries": {"forbidden_imports": ["arodonata.mcp"]},
        },
    )
    findings = _MOD.run_checks(tmp_path)
    assert any("arodonata.mcp" in f for f in findings), findings
