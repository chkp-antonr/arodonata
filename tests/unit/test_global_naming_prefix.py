"""Unit tests for `NamingPrefixes` `global_object_prefix` field, `apply_global_prefix()`, and mapping keys."""

import pytest

from arodonata.core.config import NamingPrefixes


def test_naming_prefixes_default_global_object_prefix_is_none() -> None:
    """Verify `global_object_prefix` defaults to `None` (disabled)."""
    prefixes = NamingPrefixes()
    assert prefixes.global_object_prefix is None


def test_naming_prefixes_global_object_prefix_can_be_set() -> None:
    """Verify `global_object_prefix` can be set to a custom value."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    assert prefixes.global_object_prefix == "g_"


def test_apply_global_prefix_when_disabled() -> None:
    """Verify `apply_global_prefix` returns name unchanged when `global_object_prefix` is `None`."""
    prefixes = NamingPrefixes()  # global_object_prefix=None
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "Net_10.1.1.0_24"
    assert prefixes.apply_global_prefix("grpMyGroup") == "grpMyGroup"


def test_apply_global_prefix_when_enabled() -> None:
    """Verify `apply_global_prefix` prepends prefix when `global_object_prefix` is set."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "g_Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "g_Net_10.1.1.0_24"
    assert prefixes.apply_global_prefix("grpMyGroup") == "g_grpMyGroup"
    assert prefixes.apply_global_prefix("TCP_443") == "g_TCP_443"


def test_apply_global_prefix_with_custom_prefix() -> None:
    """Verify `apply_global_prefix` works with any custom prefix."""
    prefixes = NamingPrefixes(global_object_prefix="GLOBAL_")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "GLOBAL_Host_1.1.1.1"
    assert prefixes.apply_global_prefix("Net_10.1.1.0_24") == "GLOBAL_Net_10.1.1.0_24"


def test_apply_global_prefix_with_empty_prefix() -> None:
    """Verify `apply_global_prefix` returns name unchanged when prefix is empty string."""
    prefixes = NamingPrefixes(global_object_prefix="")
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "Host_1.1.1.1"


def test_from_mapping_accepts_kebab_case_global_object_prefix() -> None:
    """Verify `NamingPrefixes.from_mapping` resolves kebab-case `global-object-prefix` to `global_object_prefix`."""
    prefixes = NamingPrefixes.from_mapping({"global-object-prefix": "g_"})
    assert prefixes.global_object_prefix == "g_"
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "g_Host_1.1.1.1"


def test_from_mapping_accepts_snake_case_global_object_prefix() -> None:
    """Verify `NamingPrefixes.from_mapping` resolves snake-case `global_object_prefix` directly."""
    prefixes = NamingPrefixes.from_mapping({"global_object_prefix": "g_"})
    assert prefixes.global_object_prefix == "g_"


def test_from_mapping_global_object_prefix_null_disables() -> None:
    """Verify `NamingPrefixes.from_mapping` with explicit `None` keeps the prefix disabled."""
    prefixes = NamingPrefixes.from_mapping({"global-object-prefix": None})
    assert prefixes.global_object_prefix is None
    assert prefixes.apply_global_prefix("Host_1.1.1.1") == "Host_1.1.1.1"


@pytest.mark.parametrize(
    ("mapping", "expected"),
    [
        ({"global-object-prefix": "g_"}, "g_"),
        ({"global_object_prefix": "g_"}, "g_"),
        ({"global-object-prefix": None}, None),
    ],
)
def test_from_mapping_global_prefix_mapping_matrix(mapping: dict[str, object], expected: str | None) -> None:
    """Verify kebab/snake/null `global-object-prefix` mapping keys all resolve consistently."""
    assert NamingPrefixes.from_mapping(mapping).global_object_prefix == expected
