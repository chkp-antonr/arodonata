"""Enterprise raw dataset generator, file-backed replay mocks, and HTTPS mock server (`arodonata.testing`)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from arodonata.testing._emulator_models import CommandOverrideHandler, ReplayCallContext
from arodonata.testing.conformance import (
    GatewayTransportFactory,
    SshHostKeyConformanceScenario,
    assert_gateway_transport_port_conformance,
    assert_ssh_host_key_verifier_conformance,
)
from arodonata.testing.contract import (
    CONTRACT_WAIVERS,
    MOCK_EXTENSION_COMMANDS,
    ApiContractChecker,
    ApiContractViolation,
    ApiContractViolationError,
    ContractCheckingApiPort,
)
from arodonata.testing.dataset_generator import (
    ALL_DOMAINS,
    DATASET_VERSION,
    DEFAULT_DATASET_DIR,
    DEFAULT_SEED,
    USER_DOMAINS,
    ensure_enterprise_raw_dataset,
    generate_enterprise_raw_dataset,
)
from arodonata.testing.kit import make_replay_client, replay_client
from arodonata.testing.profiles import (
    ALL_PROFILES,
    MDSM_DEFAULT,
    MDSM_NO_SHOW_OBJECTS,
    MDSM_R82_CHANGES,
    STANDALONE_SMS,
    STANDALONE_SMS_NO_SHOW_DOMAINS,
    ServerKind,
    ServerProfile,
    ServerQuirk,
)
from arodonata.testing.replay_mock import (
    FileReplayApiMock,
    FileReplayCliMock,
    ReplayStateSnapshot,
)

if TYPE_CHECKING:
    from arodonata.testing.mock_server import CheckPointReplayHttpServer


def __getattr__(name: str) -> Any:
    if name == "CheckPointReplayHttpServer":
        from arodonata.testing.mock_server import CheckPointReplayHttpServer

        return CheckPointReplayHttpServer
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ALL_DOMAINS",
    "ALL_PROFILES",
    "CONTRACT_WAIVERS",
    "DATASET_VERSION",
    "DEFAULT_DATASET_DIR",
    "DEFAULT_SEED",
    "MDSM_DEFAULT",
    "MDSM_NO_SHOW_OBJECTS",
    "MDSM_R82_CHANGES",
    "MOCK_EXTENSION_COMMANDS",
    "STANDALONE_SMS",
    "STANDALONE_SMS_NO_SHOW_DOMAINS",
    "USER_DOMAINS",
    "ApiContractChecker",
    "ApiContractViolation",
    "ApiContractViolationError",
    "CheckPointReplayHttpServer",
    "CommandOverrideHandler",
    "ContractCheckingApiPort",
    "FileReplayApiMock",
    "FileReplayCliMock",
    "GatewayTransportFactory",
    "ReplayCallContext",
    "ReplayStateSnapshot",
    "ServerKind",
    "ServerProfile",
    "ServerQuirk",
    "SshHostKeyConformanceScenario",
    "assert_gateway_transport_port_conformance",
    "assert_ssh_host_key_verifier_conformance",
    "ensure_enterprise_raw_dataset",
    "generate_enterprise_raw_dataset",
    "make_replay_client",
    "replay_client",
]
