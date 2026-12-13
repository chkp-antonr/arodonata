"""Consumer testing kit factories (`make_replay_client`, `replay_client`) backed by `FileReplayApiMock`."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine

from arodonata.client import ArodonataClient
from arodonata.core.config import ArodonataSettings
from arodonata.testing._emulator_models import CommandOverrideHandler
from arodonata.testing.dataset_generator import DEFAULT_DATASET_DIR
from arodonata.testing.profiles import MDSM_DEFAULT, ServerProfile
from arodonata.testing.replay_mock import FileReplayApiMock


def make_replay_client(
    *,
    profile: ServerProfile | None = None,
    mgmt_name: str = "mds",
    api_key: str = "test-replay-key",
    dataset_dir: Path | str = DEFAULT_DATASET_DIR,
    mock: FileReplayApiMock | None = None,
    command_overrides: Mapping[str, CommandOverrideHandler] | None = None,
    enforce_api_contract: bool | None = None,
    engine: AsyncEngine | str | None = None,
    settings_overrides: Mapping[str, Any] | None = None,
) -> ArodonataClient:
    """Build a real `ArodonataClient` backed by `FileReplayApiMock` and in-memory SQLite.

    Supports both synchronous DI factory injection and `async with make_replay_client(...) as client:`.
    """
    if mock is None:
        eff_profile = profile if profile is not None else MDSM_DEFAULT
        eff_enforce = True if enforce_api_contract is None else bool(enforce_api_contract)
        eff_mock = FileReplayApiMock(
            dataset_dir=dataset_dir,
            profile=eff_profile,
            enforce_api_contract=eff_enforce,
        )
    else:
        if profile is not None and mock.profile != profile:
            raise ValueError(
                f"Conflicting profile={profile.name!r} passed alongside mock with profile={mock.profile.name!r}."
            )
        if enforce_api_contract is not None and bool(enforce_api_contract) != mock.enforce_api_contract:
            raise ValueError(
                f"Conflicting enforce_api_contract={enforce_api_contract!r} passed alongside mock with "
                f"enforce_api_contract={mock.enforce_api_contract!r}."
            )
        eff_mock = mock

    if command_overrides:
        for cmd_name, handler in command_overrides.items():
            eff_mock.register_command_override(cmd_name, handler)

    settings_kwargs: dict[str, Any] = {
        "mgmt_names": [mgmt_name],
        "mgmt_servers": ["127.0.0.1"],
        "api_keys": [api_key],
        "tls_trust": "lab-memory",
        "database_url": "sqlite+aiosqlite:///:memory:",
        "persist_sid_cache": False,
    }
    if settings_overrides:
        settings_kwargs.update(settings_overrides)
    settings = ArodonataSettings(**settings_kwargs)
    return ArodonataClient(
        settings=settings,
        api=eff_mock,
        gateway_cli=eff_mock.cli_mock,
        engine=engine,
    )


@asynccontextmanager
async def replay_client(
    *,
    profile: ServerProfile | None = None,
    mgmt_name: str = "mds",
    api_key: str = "test-replay-key",
    dataset_dir: Path | str = DEFAULT_DATASET_DIR,
    mock: FileReplayApiMock | None = None,
    command_overrides: Mapping[str, CommandOverrideHandler] | None = None,
    enforce_api_contract: bool | None = None,
    engine: AsyncEngine | str | None = None,
    settings_overrides: Mapping[str, Any] | None = None,
) -> AsyncIterator[ArodonataClient]:
    """Async context manager yielding an initialized `ArodonataClient` over `FileReplayApiMock` with guaranteed `close()`."""
    client = make_replay_client(
        profile=profile,
        mgmt_name=mgmt_name,
        api_key=api_key,
        dataset_dir=dataset_dir,
        mock=mock,
        command_overrides=command_overrides,
        enforce_api_contract=enforce_api_contract,
        engine=engine,
        settings_overrides=settings_overrides,
    )
    async with client:
        yield client


__all__ = [
    "make_replay_client",
    "replay_client",
]
