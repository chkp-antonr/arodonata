# Proposal

## Why

When creating objects in the MDSM `Global` domain, some customers need an additional prefix (e.g., `g_`) to distinguish Global objects from local domain objects (e.g., `g_Host_1.1.1.1` instead of `Host_1.1.1.1`), while others prefer the standard naming. Currently, `NamingPrefixes` applies static prefixes without domain-awareness, making it impossible to conditionally apply domain-specific naming conventions during CPCRUD auto-naming or shorthand expression parsing. This change adds **optional, configurable** domain-specific prefix support that can be enabled or disabled per deployment.

## What Changes

- Add **optional** `global_object_prefix` field to `NamingPrefixes` (single prefix for all object types in Global domain)
- Modify `CPCRUDService.plan()` to detect when target domain is `Global` and prepend the prefix to all auto-generated names
- Extend environment variable configuration to support `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` (e.g., `g_`)
- Ensure **zero breaking changes**: existing templates work without modification; feature is opt-in only

## Capabilities

### New Capabilities

None - this extends existing capabilities.

### Modified Capabilities

- `cpcrud`: Add domain-aware prefix selection for object auto-naming when planning operations in the `Global` domain
- `configuration`: Extend `NamingPrefixes` and environment variable resolution to support domain-based prefix overrides

## Impact

- **Affected code**:
  - `src/arodonata/core/config.py` (NamingPrefixes class)
  - `src/arodonata/cpcrud/_planner_entity_steps.py` (plan_object_step, plan_service_step)
  - `src/arodonata/cpcrud/_planner_object_matching.py` (_find_object_value_matches)
  - `src/arodonata/cpcrud/expressions.py` (parse_object_expression, parse_service_expression, parse_group_expression)
  - `src/arodonata/cpcrud/planner.py` (Planner.decide)
  - `src/arodonata/cpcrud/service.py` (CPCRUDService.plan)
- **External assumptions**: None - this is a pure naming convention feature with no Check Point API or server behavior changes
