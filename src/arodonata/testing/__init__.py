"""Enterprise raw dataset generator, file-backed replay mocks, and HTTPS mock server (`arodonata.testing`)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from arodonata.testing._cli_hooks import (
    CliCallContext,
    CliCommandHandler,
    CliCommandOverride,
    CliHookResult,
)
from arodonata.testing._emulator_models import ApiHookHandler, CommandOverrideHandler, ReplayCallContext
from arodonata.testing._extensions import MockExtension
from arodonata.testing._faults import ApiFaultRule, CpridNodeFault, MockFaultState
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
    MDSM_CPRID_ONLY,
    MDSM_CPRID_REPO_ONLY,
    MDSM_DEFAULT,
    MDSM_HYBRID,
    MDSM_NO_SHOW_OBJECTS,
    MDSM_R82_CHANGES,
    STANDALONE_SMS,
    STANDALONE_SMS_NO_SHOW_DOMAINS,
    TRANSPORT_CPRID_ONLY,
    TRANSPORT_CPRID_REPO_ONLY,
    TRANSPORT_HYBRID,
    TRANSPORT_SSH_ONLY,
    ServerKind,
    ServerProfile,
    ServerQuirk,
    TransportProfile,
    get_profile,
    get_transport_profile,
    list_profiles,
    list_transport_profiles,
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
    "MDSM_CPRID_ONLY",
    "MDSM_CPRID_REPO_ONLY",
    "MDSM_DEFAULT",
    "MDSM_HYBRID",
    "MDSM_NO_SHOW_OBJECTS",
    "MDSM_R82_CHANGES",
    "MOCK_EXTENSION_COMMANDS",
    "STANDALONE_SMS",
    "STANDALONE_SMS_NO_SHOW_DOMAINS",
    "TRANSPORT_CPRID_ONLY",
    "TRANSPORT_CPRID_REPO_ONLY",
    "TRANSPORT_HYBRID",
    "TRANSPORT_SSH_ONLY",
    "USER_DOMAINS",
    "ApiContractChecker",
    "ApiContractViolation",
    "ApiContractViolationError",
    "ApiFaultRule",
    "ApiHookHandler",
    "CheckPointReplayHttpServer",
    "CliCallContext",
    "CliCommandHandler",
    "CliCommandOverride",
    "CliHookResult",
    "CommandOverrideHandler",
    "ContractCheckingApiPort",
    "CpridNodeFault",
    "FileReplayApiMock",
    "FileReplayCliMock",
    "GatewayTransportFactory",
    "MockExtension",
    "MockFaultState",
    "ReplayCallContext",
    "ReplayStateSnapshot",
    "ServerKind",
    "ServerProfile",
    "ServerQuirk",
    "SshHostKeyConformanceScenario",
    "TransportProfile",
    "assert_gateway_transport_port_conformance",
    "assert_ssh_host_key_verifier_conformance",
    "ensure_enterprise_raw_dataset",
    "generate_enterprise_raw_dataset",
    "get_profile",
    "get_transport_profile",
    "list_profiles",
    "list_transport_profiles",
    "make_replay_client",
    "replay_client",
]
