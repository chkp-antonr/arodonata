"""Property and harness tests for SID leak guard (`tests/conftest.py`) and redaction helpers (P6)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import arlogi
import pytest
from hypothesis import given
from hypothesis import strategies as st

from arodonata.core.errors import REDACTED_PLACEHOLDER, redact_sid
from arodonata.core.models.topology import GatewayCliResult
from arodonata.core.services.gateway_exec._cprid_executor import (
    finalize_cli_result,
    format_cli_error,
    scrub_known_sids,
)
from arodonata.core.services.gateway_exec.parser import parse_bundle_stdout

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PROP_LOG = arlogi.get_logger("arodonata.property.test_redaction")


def _safe_sid_strings() -> st.SearchStrategy[str]:
    """Generate realistic SID strings of length >= 8 that never overlap `REDACTED_PLACEHOLDER`."""
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
    return st.text(alphabet=alphabet, min_size=8, max_size=28).filter(
        lambda s: s not in REDACTED_PLACEHOLDER and REDACTED_PLACEHOLDER not in s
    )


def test_arlogi_logger_propagates_to_caplog(caplog: pytest.LogCaptureFixture) -> None:
    """Verify `arodonata.*` `arlogi` loggers propagate directly to pytest `caplog.records` (Task 5.1)."""
    with caplog.at_level("INFO", logger="arodonata.property.test_redaction"):
        _PROP_LOG.info("arlogi propagation probe ok", probe_field="probe-value")
    assert any("arlogi propagation probe ok" in rec.getMessage() for rec in caplog.records)


@pytest.mark.spec("SCN-ITEST-038-1")
def test_sid_leak_guard_fails_when_mock_sid_logged(tmp_path: Path) -> None:
    """Logging a `FileReplayApiMock` canary SID during an unmarked test fails at teardown."""
    test_file = tmp_path / "test_leak_sample.py"
    test_file.write_text(
        "import arlogi\n"
        "log = arlogi.get_logger('arodonata.leak_probe')\n"
        "def test_logs_canary() -> None:\n"
        "    log.warning('leaked session mock-sid-Branch-99')\n",
        encoding="utf-8",
    )
    conftest_copy = tmp_path / "conftest.py"
    conftest_copy.write_text((_REPO_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"--rootdir={tmp_path}",
            "--override-ini=markers=sid_visible(reason): exempt test",
            str(test_file),
        ],
        cwd=tmp_path,
        env=dict(os.environ),
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "mock-sid-" in combined
    assert "arodonata.leak_probe" in combined


@pytest.mark.spec("SCN-ITEST-038-2")
def test_sid_visible_marker_without_reason_fails_collection(tmp_path: Path) -> None:
    """Using `@pytest.mark.sid_visible` without a reason fails during pytest collection."""
    test_file = tmp_path / "test_missing_reason_sample.py"
    test_file.write_text(
        "import pytest\n\n@pytest.mark.sid_visible\ndef test_exempt_without_reason() -> None:\n    pass\n",
        encoding="utf-8",
    )
    conftest_copy = tmp_path / "conftest.py"
    conftest_copy.write_text((_REPO_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            f"--rootdir={tmp_path}",
            "--override-ini=markers=sid_visible(reason): exempt test",
            "--collect-only",
            str(test_file),
        ],
        cwd=tmp_path,
        env=dict(os.environ),
        capture_output=True,
        text=True,
        check=False,
    )
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "sid_visible" in combined
    assert "reason" in combined.lower()


@pytest.mark.property
@pytest.mark.spec("SCN-ITEST-038-3")
@pytest.mark.invariant("INV-GWEXEC-004")
@given(
    known_sids=st.lists(_safe_sid_strings(), min_size=1, max_size=5),
    chunks=st.lists(
        st.text(
            alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"), min_size=0, max_size=15
        ),
        min_size=2,
        max_size=7,
    ),
)
def test_redact_sid_and_scrub_helpers_remove_all_known_sids(
    known_sids: list[str],
    chunks: list[str],
) -> None:
    """Arbitrary text with embedded SIDs loses every known SID under `redact_sid()` and gateway/topology scrubbers."""
    # Ensure no non-SID separator creates a split SID substring; test interleaved injection
    interleaved_parts: list[str] = []
    for idx, chunk in enumerate(chunks):
        interleaved_parts.append(chunk)
        interleaved_parts.append(known_sids[idx % len(known_sids)])
    raw_text = "|".join(interleaved_parts)

    redacted = redact_sid(raw_text, known_sids=known_sids)
    scrubbed = scrub_known_sids(raw_text, known_sids)
    cli_err = format_cli_error("ssh err " + raw_text, "cprid err " + raw_text, known_sids=known_sids)
    res = finalize_cli_result(
        GatewayCliResult(
            success=False,
            stdout=raw_text,
            stderr=raw_text,
            error_message=raw_text,
            bundle_stdout=raw_text,
            exit_code=1,
            executor="ssh",
        ),
        known_sids=known_sids,
    )
    bundle_out = (
        "===ARODONATA_EXEC_BUNDLE_START===\n"
        "===ARODONATA_SGM_START id=local===\n"
        "===ARODONATA_VS_START vsid=0 name=VS0===\n"
        "===ARODONATA_CMD_START probe===\n"
        f"{raw_text}\n"
        "===ARODONATA_CMD_END probe rc=0===\n"
        "===ARODONATA_VS_END===\n"
        "===ARODONATA_SGM_END===\n"
        "===ARODONATA_EXEC_BUNDLE_END===\n"
    )
    parsed = parse_bundle_stdout(bundle_out, known_secrets=known_sids)
    cmd_stdout = parsed["local"].vs_results["0"].commands["probe"].stdout

    for sid in known_sids:
        assert sid not in redacted
        assert sid not in scrubbed
        assert sid not in cli_err
        assert sid not in res.stdout
        assert sid not in res.stderr
        assert sid not in (res.error_message or "")
        assert sid not in (res.bundle_stdout or "")
        assert sid not in cmd_stdout
