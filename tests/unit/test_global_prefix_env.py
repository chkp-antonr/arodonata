"""Unit tests for `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` environment variable resolution."""

from typing import Any

import pytest

from arodonata import ArodonataClient, ArodonataSettings
from arodonata.cpcrud import Outcome
from arodonata.testing import FileReplayApiMock


def test_global_object_prefix_env_var_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` is resolved when set."""
    monkeypatch.setenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "g_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "g_"


def test_global_object_prefix_env_var_when_not_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `global_object_prefix` defaults to `None` when env var is not set."""
    monkeypatch.delenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix is None


def test_global_object_prefix_env_var_with_custom_value(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` accepts any custom value."""
    monkeypatch.setenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "GLOBAL_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "GLOBAL_"


def test_cpcrud_global_object_prefix_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `CPCRUD_GLOBAL_OBJECT_PREFIX` is used as fallback when `ARODONATA_` version is not set."""
    monkeypatch.delenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    monkeypatch.setenv("CPCRUD_GLOBAL_OBJECT_PREFIX", "g_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "g_"


@pytest.mark.spec("SCN-CONFIG-006-4")
async def test_global_object_prefix_env_var_drives_plan_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """`ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` flows into `CPCRUDService.plan()` default naming for Global."""
    monkeypatch.setenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "g_")
    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert plan.actions[0].outcome == Outcome.CREATE
        assert plan.actions[0].name == "g_Host_1.1.1.1"


@pytest.mark.spec("SCN-CONFIG-006-5")
async def test_global_object_prefix_unset_keeps_default_plan_naming(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX`, Global domain planning uses unprefixed default names."""
    monkeypatch.delenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    monkeypatch.delenv("CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    api_mock = FileReplayApiMock()
    settings = ArodonataSettings(mgmt_name="mds1", mgmt_ip="127.0.0.1", api_key="mock-key")
    async with ArodonataClient(settings=settings, api=api_mock) as client:
        template: dict[str, Any] = {
            "version": 1,
            "mgmt_name": "mds1",
            "domain": "Global",
            "objects": [{"type": "host", "ipv4-address": "1.1.1.1"}],
        }
        plan = await client.cpcrud.plan(template, validate_schema=False)
        assert plan.actions[0].outcome == Outcome.CREATE
        assert plan.actions[0].name == "Host_1.1.1.1"
