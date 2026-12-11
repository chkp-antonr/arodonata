"""Unit tests for gateway-execution output demultiplexing, SGM deduplication, and SID redaction."""

from __future__ import annotations

import pytest

from arodonata.core.errors import REDACTED_PLACEHOLDER
from arodonata.core.models.gateway_exec import (
    CommandExecutionResult,
    NodeExecutionResult,
    SgmExecutionResult,
    VsExecutionResult,
)
from arodonata.core.models.topology import GatewayCliResult
from arodonata.core.services.gateway_exec.parser import (
    parse_bundle_stdout,
    scrub_cli_result,
    scrub_node_result,
    slice_sgms_for_vs,
)


@pytest.mark.spec("SCN-GWEXEC-003-1")
def test_parse_bundle_stdout_preserves_per_sgm_drift_by_default() -> None:
    """SCN-GWEXEC-003-1: Interleaved [sgm_id] streams preserve per-SGM drift verbatim when dedupe_sgms=False."""
    interleaved = "\n".join(
        [
            "===ARODONATA_EXEC_BUNDLE_START===",
            "===ARODONATA_GEXEC_START===",
            "[1_01] ===ARODONATA_VS_START vsid=1 name=VS_App===",
            "[1_02] ===ARODONATA_VS_START vsid=1 name=VS_App===",
            "[2_01] ===ARODONATA_VS_START vsid=1 name=VS_App===",
            "[1_01] ===ARODONATA_CMD_START bgp===",
            "[1_02] ===ARODONATA_CMD_START bgp===",
            "[2_01] ===ARODONATA_CMD_START bgp===",
            "[1_01] neighbor 10.0.0.2 remote-as 65001",
            "[1_02] neighbor 10.0.0.2 remote-as 65001",
            "[2_01] neighbor 10.0.0.2 remote-as 65099",
            "[1_01] ===ARODONATA_CMD_END bgp rc=0===",
            "[1_02] ===ARODONATA_CMD_END bgp rc=0===",
            "[2_01] ===ARODONATA_CMD_END bgp rc=1===",
            "[1_01] ===ARODONATA_VS_END===",
            "[1_02] ===ARODONATA_VS_END===",
            "[2_01] ===ARODONATA_VS_END===",
            "===ARODONATA_GEXEC_END===",
            "===ARODONATA_EXEC_BUNDLE_END===",
        ]
    )

    sgms = parse_bundle_stdout(interleaved, dedupe_sgms=False)
    assert list(sgms.keys()) == ["1_01", "1_02", "2_01"]
    assert sgms["1_01"].vs_results["1"].commands["bgp"].stdout == "neighbor 10.0.0.2 remote-as 65001"
    assert sgms["1_01"].vs_results["1"].commands["bgp"].success is True
    assert sgms["1_02"].vs_results["1"].commands["bgp"].stdout == "neighbor 10.0.0.2 remote-as 65001"
    assert sgms["2_01"].vs_results["1"].commands["bgp"].stdout == "neighbor 10.0.0.2 remote-as 65099"
    assert sgms["2_01"].vs_results["1"].commands["bgp"].exit_code == 1
    assert sgms["2_01"].vs_results["1"].commands["bgp"].success is False
    assert sgms["2_01"].success is False


@pytest.mark.spec("SCN-GWEXEC-003-2")
def test_parse_bundle_stdout_dedupe_sgms_collapses_identical_slices_with_header_normalization() -> None:
    """SCN-GWEXEC-003-2: dedupe_sgms=True collapses identical SGMs (ignoring export headers) while preserving drift."""
    raw = "\n".join(
        [
            "===ARODONATA_EXEC_BUNDLE_START===",
            "===ARODONATA_SGM_START id=global===",
            "===ARODONATA_CMD_START gver===",
            "R82.20 Jumbo Take 10",
            "===ARODONATA_CMD_END gver rc=0===",
            "===ARODONATA_SGM_END===",
            "===ARODONATA_GEXEC_START===",
            "[1_01] ===ARODONATA_VS_START vsid=0 name=VS0===",
            "[1_01] ===ARODONATA_CMD_START cfg===",
            "[1_01] # Configuration of sgm-1_01",
            "[1_01] # Exported on 2026-12-11",
            "[1_01] set ntp active on",
            "[1_01] ===ARODONATA_CMD_END cfg rc=0===",
            "[1_01] ===ARODONATA_VS_END===",
            "[1_02] ===ARODONATA_VS_START vsid=0 name=VS0===",
            "[1_02] ===ARODONATA_CMD_START cfg===",
            "[1_02] # Configuration of sgm-1_02",
            "[1_02] # Exported on 2026-12-11",
            "[1_02] set ntp active on",
            "[1_02] ===ARODONATA_CMD_END cfg rc=0===",
            "[1_02] ===ARODONATA_VS_END===",
            "[2_01] ===ARODONATA_VS_START vsid=0 name=VS0===",
            "[2_01] ===ARODONATA_CMD_START cfg===",
            "[2_01] # Configuration of sgm-2_01",
            "[2_01] set ntp active off",
            "[2_01] ===ARODONATA_CMD_END cfg rc=0===",
            "[2_01] ===ARODONATA_VS_END===",
            "===ARODONATA_GEXEC_END===",
            "===ARODONATA_EXEC_BUNDLE_END===",
        ]
    )

    deduped = parse_bundle_stdout(raw, dedupe_sgms=True, normalize_dedupe_headers=True)
    assert "global" in deduped
    assert "1_01" in deduped
    assert "1_02" not in deduped
    assert "2_01" in deduped
    assert deduped["1_01"].matching_sgm_ids == ["1_01", "1_02"]
    assert deduped["2_01"].matching_sgm_ids == ["2_01"]

    # Without header normalization, differing header comments prevent collapsing
    raw_strict = parse_bundle_stdout(raw, dedupe_sgms=True, normalize_dedupe_headers=False)
    assert set(raw_strict.keys()) == {"global", "1_01", "1_02", "2_01"}

    # Slice by VS name & missing VS
    sliced, ok, err_code, _ = slice_sgms_for_vs(deduped, vs_name="VS0")
    assert ok is True and err_code is None and "1_01" in sliced and "global" in sliced
    _, ok_missing, err_missing, _ = slice_sgms_for_vs(deduped, vsid=99, vs_name="VS_MISSING")
    assert ok_missing is False and err_missing == "vs_not_found_in_bundle"


@pytest.mark.spec("SCN-GWEXEC-003-3")
def test_secret_and_sid_redaction_across_outcome_and_cli_result_fields() -> None:
    """SCN-GWEXEC-003-3: Active SIDs, cached SIDs, and SSH secrets are scrubbed across every text field."""
    active_sid = "ACTIVE-WRITE-SID-123456"
    cached_sid = "CACHED-RO-SID-987654"
    ssh_pw = "SuperSshPassword!2026"
    ssh_pp = "KeyPassphrase#99"
    secrets = [active_sid, cached_sid, ssh_pw, ssh_pp]

    node = NodeExecutionResult(
        mgmt_name="mds1",
        domain_name="DomA",
        gateway_name="gw1",
        node_name="gw1",
        success=False,
        error_message=f"failed with {active_sid} and {ssh_pw}",
        stderr=f"auth token {cached_sid} rejected",
        raw_stdout=f"output leaked {ssh_pp}",
        warnings=[f"warning {active_sid}"],
        sgms={
            "1_01": SgmExecutionResult(
                sgm_id="1_01",
                error=f"sgm err {ssh_pw}",
                raw_stdout=f"raw {cached_sid}",
                commands={
                    "c1": CommandExecutionResult(command_key="c1", stdout=f"cmd {ssh_pp}", stderr=f"e {active_sid}")
                },
                vs_results={
                    "1": VsExecutionResult(
                        vsid=1,
                        vs_name="VS1",
                        error=f"vs err {cached_sid}",
                        raw_stdout=f"vs raw {ssh_pw}",
                        commands={"c2": CommandExecutionResult(command_key="c2", stdout=f"vscmd {active_sid}")},
                    )
                },
            )
        },
    )
    scrubbed_node = scrub_node_result(node, secrets)
    dumped = scrubbed_node.model_dump_json()
    for secret in secrets:
        assert secret not in dumped
    assert REDACTED_PLACEHOLDER in dumped

    cli_res = GatewayCliResult(
        success=False,
        stdout=f"stdout {active_sid}",
        stderr=f"stderr {ssh_pw}",
        error_message=f"err {ssh_pp}",
        bundle_stdout=f"bundle {cached_sid}",
    )
    scrubbed_cli = scrub_cli_result(cli_res, secrets)
    cli_json = scrubbed_cli.model_dump_json()
    for secret in secrets:
        assert secret not in cli_json
    assert REDACTED_PLACEHOLDER in cli_json
