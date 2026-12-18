#!/usr/bin/env python3
"""
Example: Global Domain Object Prefix Feature

This script demonstrates the global domain object prefix feature,
which automatically prepends a prefix to all auto-generated object
names in the MDSM Global domain.
"""

import asyncio
import os

from arodonata import ArodonataClient, ArodonataSettings, NamingPrefixes


async def main():
    """Demonstrate global domain prefix feature."""
    
    # Example 1: Without prefix (default behavior)
    print("=" * 60)
    print("Example 1: Global prefix DISABLED (default)")
    print("=" * 60)
    
    settings = ArodonataSettings()
    prefixes = NamingPrefixes()  # global_object_prefix=None by default
    
    print(f"global_object_prefix: {prefixes.global_object_prefix}")
    print(f"apply_global_prefix('Host_1.1.1.1'): {prefixes.apply_global_prefix('Host_1.1.1.1')}")
    print()
    
    # Example 2: With prefix enabled
    print("=" * 60)
    print("Example 2: Global prefix ENABLED")
    print("=" * 60)
    
    prefixes_with_global = NamingPrefixes(global_object_prefix="g_")
    
    print(f"global_object_prefix: {prefixes_with_global.global_object_prefix}")
    print(f"apply_global_prefix('Host_1.1.1.1'): {prefixes_with_global.apply_global_prefix('Host_1.1.1.1')}")
    print(f"apply_global_prefix('Net_10.1.1.0_24'): {prefixes_with_global.apply_global_prefix('Net_10.1.1.0_24')}")
    print()
    
    # Example 3: Environment variable configuration
    print("=" * 60)
    print("Example 3: Via environment variable")
    print("=" * 60)
    
    os.environ["ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX"] = "g_"
    settings_from_env = ArodonataSettings()
    
    print(f"From env: {settings_from_env.cpcrud_naming_prefixes.global_object_prefix}")
    print()
    
    # Example 4: Using with CPCRUD planner
    print("=" * 60)
    print("Example 4: CPCRUD planning with global prefix")
    print("=" * 60)
    
    # Note: This is a conceptual example. Actual usage requires
    # a configured ArodonataClient with Check Point connection.
    
    template_global = {
        "domain": "Global",
        "steps": [
            {
                "type": "host",
                "ipv4-address": "1.1.1.1"
                # No explicit name - will be auto-generated
            }
        ]
    }
    
    template_local = {
        "domain": "Corp",  # Local domain
        "steps": [
            {
                "type": "host",
                "ipv4-address": "1.1.1.1"
            }
        ]
    }
    
    print("Template for Global domain:")
    print(f"  {template_global}")
    print("  -> Auto-generated name: g_Host_1.1.1.1 (with prefix)")
    print()
    
    print("Template for Corp domain:")
    print(f"  {template_local}")
    print("  -> Auto-generated name: Host_1.1.1.1 (no prefix)")
    print()
    
    # Example 5: Explicit names are not affected
    print("=" * 60)
    print("Example 5: Explicit names are NOT affected")
    print("=" * 60)
    
    template_explicit = {
        "domain": "Global",
        "steps": [
            {
                "type": "host",
                "name": "MyCustomHost",  # Explicit name
                "ipv4-address": "1.1.1.1"
            }
        ]
    }
    
    print("Template with explicit name:")
    print(f"  {template_explicit}")
    print("  -> Name: MyCustomHost (no prefix, even in Global domain)")
    print()


if __name__ == "__main__":
    asyncio.run(main())
