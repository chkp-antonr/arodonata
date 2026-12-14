"""Fast (<2s) negative-injection barrier smoke drills proving CI guardrails fail closed."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import BaseModel

from arodonata import PeerAddressBlockedError, PeerAddressPolicy, TransportError
from arodonata.testing import FileReplayApiMock
from tests.property.test_secret_canary import CANARY_SECRET, _find_unregistered

REPO_ROOT = Path(__file__).resolve().parents[2]
_CONTRACTS_SPEC = importlib.util.spec_from_file_location(
    "arodonata_check_contracts_drill",
    REPO_ROOT / "scripts" / "check_contracts.py",
)
assert _CONTRACTS_SPEC is not None and _CONTRACTS_SPEC.loader is not None
_CONTRACTS_MOD = importlib.util.module_from_spec(_CONTRACTS_SPEC)
sys.modules["arodonata_check_contracts_drill"] = _CONTRACTS_MOD
_CONTRACTS_SPEC.loader.exec_module(_CONTRACTS_MOD)


def test_drill_secret_canary_catches_unregistered_leaking_model() -> None:
    """Barrier drill: an unregistered password model fails discovery and leaks in repr()."""

    class _InjectedLeakModel(BaseModel):
        username: str = "admin"
        password: str = CANARY_SECRET

    missing = _find_unregistered({_InjectedLeakModel})
    assert any("_InjectedLeakModel.password" in item for item in missing)
    assert CANARY_SECRET in repr(_InjectedLeakModel())


async def test_drill_api_contract_gate_rejects_invalid_enum() -> None:
    """Barrier drill: FileReplayApiMock(enforce_api_contract=True) rejects invalid enum values."""
    mock = FileReplayApiMock(enforce_api_contract=True)
    res = await mock.api_call("mds", "show-hosts", {"details-level": "minimal"}, domain="Global")
    assert res.success is False
    assert res.status_code == 400


def test_drill_contract_checker_catches_forbidden_import(tmp_path: Path) -> None:
    """Barrier drill: check_contracts.run_checks catches forbidden imports in a contracted class."""
    src_file = tmp_path / "src" / "arodonata" / "sample" / "service.py"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text(
        "import sqlalchemy\n\nclass SampleService:\n    async def run(self) -> None:\n        pass\n",
        encoding="utf-8",
    )

    adr_file = tmp_path / "docs" / "adr" / "ADR-001-sample.md"
    adr_file.parent.mkdir(parents=True, exist_ok=True)
    adr_file.write_text(
        "# ADR-001: Sample\n\n**Status:** Accepted · **Date:** 2026-12-13\n\n## Rejected Alternatives\n\n- None.\n",
        encoding="utf-8",
    )

    ea_file = tmp_path / "openspec" / "external-assumptions.yaml"
    ea_file.parent.mkdir(parents=True, exist_ok=True)
    ea_file.write_text(
        yaml.safe_dump([{"id": "EA-001", "statement": "Sample assumption."}], sort_keys=False),
        encoding="utf-8",
    )

    contract: dict[str, Any] = {
        "component": "SampleService",
        "symbol": "arodonata.sample.service.SampleService",
        "intent": "Fixture service.",
        "adr": ["ADR-001"],
        "boundaries": {"forbidden_imports": ["sqlalchemy"]},
        "invariants": [{"id": "INV-SAMPLE-001", "statement": "Must hold.", "check_kind": "unit"}],
        "public_contracts": [{"method": "run", "forbids": ["silent drop"], "fail_mode": "raise"}],
        "assumptions": ["EA-001"],
    }
    contract_file = tmp_path / "openspec" / "contracts" / "SampleService.yaml"
    contract_file.parent.mkdir(parents=True, exist_ok=True)
    contract_file.write_text(yaml.safe_dump(contract, sort_keys=False), encoding="utf-8")

    test_file = tmp_path / "tests" / "unit" / "test_sample.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        'import pytest\n\n@pytest.mark.invariant("INV-SAMPLE-001")\ndef test_sample() -> None:\n    assert True\n',
        encoding="utf-8",
    )

    findings = _CONTRACTS_MOD.run_checks(tmp_path)
    assert any("forbidden import 'sqlalchemy'" in msg for msg in findings)


def test_drill_transport_failure_rejects_contradictory_flags() -> None:
    """Barrier drill: TransportError rejects contradictory phase and request_sent combinations."""
    with pytest.raises(ValueError):
        TransportError("boom", phase="connect", request_sent=True)


def test_drill_gateway_exec_n2_guard_and_ssh_host_injection_fail_closed() -> None:
    """Barrier drill: nested N^2 global wrappers in all_sgms and SSH newline host injection fail closed."""
    from arodonata import GatewayCommand, GatewayCommandBundle
    from arodonata.adapters.ssh.host_key_verifiers import _validate_ssh_host_token
    from arodonata.core.errors import TrustStoreError, ValidationError

    with pytest.raises(ValidationError):
        GatewayCommandBundle(
            name="drill-n2",
            sgm_scope="all_sgms",
            commands={"cap": GatewayCommand(command="g_cppcap -i eth0")},
        )
    with pytest.raises(TrustStoreError):
        _validate_ssh_host_token("192.0.2.1 ssh-ed25519 AAAA\n* ")


def test_drill_peer_address_policy_blocks_ssrf_and_ipv4_mapped() -> None:
    """Barrier drill: PeerAddressPolicy blocks IPv4-mapped loopback and unpinned hostnames."""
    policy = PeerAddressPolicy(pinned_ips={"mds.corp": ["10.0.0.5"]}, require_pinned_hostnames=True)
    with pytest.raises(PeerAddressBlockedError):
        policy.validate_peer_ip("::ffff:127.0.0.1", host="mds.corp", port=443)
    with pytest.raises(PeerAddressBlockedError):
        policy.validate_peer_ip("10.0.0.5", host="evil.corp", port=443)
