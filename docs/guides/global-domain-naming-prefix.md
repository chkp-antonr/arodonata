# Global Domain Object Prefix

## Overview

The Global Domain Object Prefix feature allows you to automatically prepend a configurable prefix to all auto-generated object and service names in the MDSM `Global` domain. This helps prevent naming conflicts and enforces organizational naming conventions.

## Feature Status

- **Status**: Available (opt-in)
- **Default**: Disabled (`global_object_prefix=None`)
- **Scope**: Applies to all object types in the Global domain (hosts, networks, address ranges, groups, services)

## Configuration

### Environment Variable

Set `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` to enable the feature:

```bash
# In your .env file or environment
ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX=g_
```

### Python Configuration

```python
from arodonata import ArodonataSettings, NamingPrefixes

# Via ArodonataSettings (auto-resolved from environment)
settings = ArodonataSettings()
prefixes = settings.cpcrud_naming_prefixes

# Or configure programmatically
prefixes = NamingPrefixes(global_object_prefix="g_")
```

## Behavior

### When Global Prefix is Enabled

```python
# Example: Planning objects in Global domain
template = {
    "domain": "Global",
    "objects": [
        {
            "type": "host",
            "ipv4-address": "1.1.1.1"
            # No explicit name - will be auto-generated
        }
    ]
}

plan = client.cpcrud.plan(template)
# Result: Host named "g_Host_1.1.1.1" (with prefix)
```

### When Global Prefix is Disabled (Default)

```python
# Same template, but global_object_prefix=None (default)
template = {
    "domain": "Global",
    "objects": [
        {
            "type": "host",
            "ipv4-address": "1.1.1.1"
        }
    ]
}

plan = client.cpcrud.plan(template)
# Result: Host named "Host_1.1.1.1" (no prefix)
```

## Important Notes

### Only Auto-Generated Names Are Affected

The global prefix **only applies** to auto-generated names. Explicitly named objects are never modified:

```python
# This will NOT get the prefix (explicit name)
template = {
    "domain": "Global",
    "objects": [
        {
            "type": "host",
            "name": "MyCustomHost",  # Explicit name
            "ipv4-address": "1.1.1.1"
        }
    ]
}
# Result: Host named "MyCustomHost" (no prefix)

# This WILL get the prefix (auto-generated name)
template = {
    "domain": "Global",
    "objects": [
        {
            "type": "host",
            "ipv4-address": "1.1.1.1"
            # No "name" field - will be auto-generated
        }
    ]
}
# Result: Host named "g_Host_1.1.1.1" (with prefix)
```

### Only Global Domain Is Affected

The global prefix does **not** apply to local domains:

```python
# Global domain - prefix applies
template = {"domain": "Global", ...}
# Auto-generated name: "g_Host_1.1.1.1"

# Local domain - no prefix
template = {"domain": "Corp", ...}
# Auto-generated name: "Host_1.1.1.1" (no prefix)
```

### Applies to All Object Types

When enabled, the prefix applies to:

- **Hosts**: `g_Host_1.1.1.1`
- **Networks**: `g_Net_10.1.1.0_24`
- **Address Ranges**: `g_IPR_10.1.1.1-10.1.1.9`
- **Groups**: `g_grpMyGroup`
- **Services (TCP/UDP)**: `g_TCP_443`, `g_UDP_53`
- **Services (ICMP)**: `g_ICMP_8`, `g_ICMP6_128`

## Use Cases

### 1. Distinguishing Global Objects from Local Objects

In MDSM environments where Global domain objects coexist with local domain objects, a prefix helps quickly identify the origin of each object:

```
Global domain:     g_Host_1.1.1.1
Corp domain:       Host_1.1.1.1
```

### 2. Enforcing Naming Conventions

Organizations can enforce consistent naming conventions across all Global domain objects:

```
g_Net_10.1.1.0_24      # Network in Global domain
g_IPR_10.1.1.1-10.1.1.9  # Address range in Global domain
```

### 3. Preventing Naming Conflicts

When the same IP address or port needs to be used in both Global and local domains, the prefix prevents naming conflicts:

```
Global: g_Host_1.1.1.1
Corp:   Host_1.1.1.1
```

## Best Practices

1. **Use consistent prefixes**: Choose a prefix that clearly indicates the purpose (e.g., `g_`, `global_`, `GL_`)
2. **Document the prefix**: Ensure team members understand what the prefix means
3. **Test before deploying**: Verify the prefix works correctly in your environment
4. **Consider existing objects**: If you already have Global domain objects, plan a migration strategy

## Migration from Existing Objects

If you have existing Global domain objects without the prefix and want to add it:

1. **Plan the migration**: Identify all objects that need renaming
2. **Check for dependencies**: Ensure renaming won't break rules or references
3. **Use CPCRUD update operations**: Rename objects using the CPCRUD API
4. **Verify after migration**: Ensure all references are updated correctly

## Troubleshooting

### Prefix Not Applied

**Problem**: Objects in Global domain are not getting the prefix.

**Solution**:

1. Verify `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` is set in your environment
2. Check that `global_object_prefix` is not `None` in your `NamingPrefixes` configuration
3. Ensure the object is being auto-generated (no explicit `name` field)
4. Verify the target domain is actually `Global`

### Prefix Applied to Wrong Objects

**Problem**: Prefix is being applied to objects it shouldn't.

**Solution**:

1. Check that you're targeting the `Global` domain (not a local domain)
2. Verify the object doesn't have an explicit `name` field
3. Review your template configuration

## Related Documentation

- [CPCRUD User Guide](../user-guide/cpcrud.md)
- [Naming Prefixes Configuration](../configuration/naming-prefixes.md)
- [MDSM Domain Management](../architecture/mdsm-domains.md)
