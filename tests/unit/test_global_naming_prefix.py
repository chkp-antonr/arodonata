"""Unit tests for NamingPrefixes global_object_prefix field and apply_global_prefix method."""

import pytest

from arodonata.core.config import NamingPrefixes


@pytest.mark.unit
def test_naming_prefixes_default_global_object_prefix_is_none():
    """Verify global_object_prefix defaults to None (disabled)."""
    prefixes = NamingPrefixes()
    assert prefixes.global_object_prefix is None


@pytest.mark.unit
def test_naming_prefixes_global_object_prefix_can_be_set():
    """Verify global_object_prefix can be set to a custom value."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    assert prefixes.global_object_prefix == "g_"


@pytest.mark.unit
def test_apply_global_prefix_when_disabled():
    """Verify apply_global_prefix returns name unchanged when global_object_prefix is None."""
    prefixes = NamingPrefixes()  # global_object_prefix=None
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "Net_10.1.1.0_24"
    assert prefixes.apply_global_prefix("grpMyGroup") == "grpMyGroup"


@pytest.mark.unit
def test_apply_global_prefix_when_enabled():
    """Verify apply_global_prefix prepends prefix when global_object_prefix is set."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "g_Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "g_Net_10.1.1.0_24"
    assert prefixes.apply_global_prefix("grpMyGroup") == "g_grpMyGroup"
    assert prefixes.apply_global_prefix("TCP_443") == "g_TCP_443"


@pytest.mark.unit
def test_apply_global_prefix_with_custom_prefix():
    """Verify apply_global_prefix works with any custom prefix."""
    prefixes = NamingPrefixes(global_object_prefix="GLOBAL_")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "GLOBAL_Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "GLOBAL_Net_10.1.1.0_24"


@pytest.mark.unit
def test_apply_global_prefix_with_empty_prefix():
    """Verify apply_global_prefix returns name unchanged when prefix is empty string."""
    prefixes = NamingPrefixes(global_object_prefix="")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "Host_1.1.1.1"