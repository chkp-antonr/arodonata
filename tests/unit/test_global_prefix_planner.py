"""Unit tests for global domain prefix application in CPCRUD planner."""

import pytest

from arodonata.core.config import NamingPrefixes
from arodonata.core.domain_target import classify_domain_key


@pytest.mark.unit
def test_classify_domain_key_detects_global():
    """Verify classify_domain_key correctly identifies Global domain."""
    global_domain = classify_domain_key("Global", None)
    assert global_domain.__class__.__name__ == "GlobalDomain"


@pytest.mark.unit
def test_classify_domain_key_detects_local():
    """Verify classify_domain_key correctly identifies local domains."""
    local_domain = classify_domain_key("Corp", None)
    assert local_domain.__class__.__name__ != "GlobalDomain"


@pytest.mark.unit
def test_apply_global_prefix_in_object_context():
    """Verify prefix is applied to auto-generated names in Global domain context."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    
    # Simulate auto-generated name
    auto_name = "Host_1.1.1.1"
    
    # Check domain classification
    domain_class = classify_domain_key("Global", None)
    is_global = domain_class.__class__.__name__ == "GlobalDomain"
    
    # Apply prefix if in Global domain
    if is_global:
        result_name = prefixes.apply_global_prefix(auto_name)
    else:
        result_name = auto_name
    
    assert result_name == "g_Host_1.1.1.1"


@pytest.mark.unit
def test_apply_global_prefix_not_applied_to_local_domain():
    """Verify prefix is NOT applied to auto-generated names in local domain context."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    
    # Simulate auto-generated name
    auto_name = "Host_1.1.1.1"
    
    # Check domain classification
    domain_class = classify_domain_key("Corp", None)
    is_global = domain_class.__class__.__name__ == "GlobalDomain"
    
    # Apply prefix only if in Global domain
    if is_global:
        result_name = prefixes.apply_global_prefix(auto_name)
    else:
        result_name = auto_name
    
    # Should NOT have prefix in local domain
    assert result_name == "Host_1.1.1.1"


@pytest.mark.unit
def test_apply_global_prefix_disabled_by_default():
    """Verify prefix is NOT applied when global_object_prefix is None."""
    prefixes = NamingPrefixes()  # global_object_prefix=None by default
    
    # Simulate auto-generated name
    auto_name = "Host_1.1.1.1"
    
    # Check domain classification
    domain_class = classify_domain_key("Global", None)
    is_global = domain_class.__class__.__name__ == "GlobalDomain"
    
    # Apply prefix only if configured and in Global domain
    if is_global and prefixes.global_object_prefix:
        result_name = prefixes.apply_global_prefix(auto_name)
    else:
        result_name = auto_name
    
    # Should NOT have prefix when disabled
    assert result_name == "Host_1.1.1.1"


@pytest.mark.unit
def test_global_prefix_applies_to_all_entity_types():
    """Verify global prefix applies to hosts, networks, ranges, groups, and services."""
    prefixes = NamingPrefixes(global_object_prefix="g_")
    
    test_cases = [
        ("Host_1.1.1.1", "g_Host_1.1.1.1"),
        ("Net_10.1.1.0_24", "g_Net_10.1.1.0_24"),
        ("IPR_10.1.1.1-10.1.1.9", "g_IPR_10.1.1.1-10.1.1.9"),
        ("grpMyGroup", "g_grpMyGroup"),
        ("TCP_443", "g_TCP_443"),
    ]
    
    for input_name, expected_output in test_cases:
        result = prefixes.apply_global_prefix(input_name)
        assert result == expected_output, f"Failed for {input_name}: got {result}, expected {expected_output}"
