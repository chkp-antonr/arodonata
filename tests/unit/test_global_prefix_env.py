"""Unit tests for ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX environment variable resolution."""

import os
import pytest

from arodonata.core.config import ArodonataSettings


@pytest.mark.unit
def test_global_object_prefix_env_var_when_set(monkeypatch):
    """Verify ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX is resolved when set."""
    monkeypatch.setenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "g_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "g_"


@pytest.mark.unit
def test_global_object_prefix_env_var_when_not_set(monkeypatch):
    """Verify global_object_prefix defaults to None when env var is not set."""
    monkeypatch.delenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix is None


@pytest.mark.unit
def test_global_object_prefix_env_var_with_custom_value(monkeypatch):
    """Verify ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX accepts any custom value."""
    monkeypatch.setenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", "GLOBAL_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "GLOBAL_"


@pytest.mark.unit
def test_cpcrud_global_object_prefix_fallback(monkeypatch):
    """Verify CPCRUD_GLOBAL_OBJECT_PREFIX is used as fallback when ARODONATA_ version is not set."""
    monkeypatch.delenv("ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX", raising=False)
    monkeypatch.setenv("CPCRUD_GLOBAL_OBJECT_PREFIX", "g_")
    settings = ArodonataSettings()
    assert settings.cpcrud_naming_prefixes.global_object_prefix == "g_"
