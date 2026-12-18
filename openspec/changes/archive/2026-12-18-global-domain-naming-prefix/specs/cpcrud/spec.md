# Spec Delta

## ADDED Requirements

### Requirement: Global Domain Object Prefix Application

**ID**: REQ-CPCRUD-038\
**Intent**: Enable automatic prefix application to all auto-generated object names in the MDSM `Global` domain when configured, to prevent naming conflicts and enforce organizational naming conventions.\
**Non-goals**: Read-only protection for inherited Global entities (`REQ-CPCRUD-025`), shorthand expression parsing (`REQ-CPCRUD-002`).

When `CPCRUDService.plan()` auto-names a newly created object or service in the `Global` domain, the system SHALL prepend the configured `global_object_prefix` (e.g., `"g_"`) to the auto-generated name when the prefix is set, or use the default naming when the prefix is `None` (disabled).

#### Scenario: SCN-CPCRUD-038-1 — Global domain auto-naming applies prefix when configured

- **GIVEN** a CPCRUD template targeting the `Global` domain with a `host` operation (no explicit `name`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and no existing object matches the IP address
- **THEN** the planned `add-host` action SHALL generate a name with the prefix prepended (e.g., `g_Host_1.1.1.1` instead of `Host_1.1.1.1`)
- **AND** the planned action's `name` field SHALL reflect the prefixed name

#### Scenario: SCN-CPCRUD-038-2 — Local domain auto-naming uses default naming (no prefix)

- **GIVEN** a CPCRUD template targeting a local MDSM domain (e.g., `"Corp"`) with a `host` operation and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and no existing object matches the IP address
- **THEN** the planned `add-host` action SHALL generate a name using default naming (e.g., `Host_1.1.1.1`)
- **AND** the global prefix SHALL NOT apply to local domains

#### Scenario: SCN-CPCRUD-038-3 — Global domain prefix is disabled by default

- **GIVEN** a CPCRUD template targeting the `Global` domain with `naming_prefixes` configured WITHOUT `global_object_prefix` (or `global_object_prefix=None`)
- **WHEN** `CPCRUDService.plan()` runs and auto-naming is required
- **THEN** the system SHALL use default naming (e.g., `Host_1.1.1.1`, `Net_10.1.1.0_24`)
- **AND** existing templates and configurations SHALL continue to work without modification

#### Scenario: SCN-CPCRUD-038-4 — Prefix applies to all auto-named entity types (networks, ranges, services)

- **GIVEN** a CPCRUD template targeting the `Global` domain with `network`, `address-range`, and `service-tcp` operations (no explicit `name`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and auto-naming is required for all operations
- **THEN** all planned actions SHALL have the prefix prepended to their auto-generated names
- **AND** examples: `g_Net_10.1.1.0_24`, `g_IPR_10.1.1.1-10.1.1.9`, `g_TCP_443`
- **AND** `NamingPrefixes(global_object_prefix="g_").apply_global_prefix("grpMyGroup")` SHALL equal `"g_grpMyGroup"` for group shorthand names

#### Scenario: SCN-CPCRUD-038-5 — Prefix does not apply to explicitly named objects

- **GIVEN** a CPCRUD template targeting the `Global` domain with a `host` operation that has an explicit `name` field (e.g., `"name": "MyHost"`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs
- **THEN** the planned action SHALL use the explicit name `"MyHost"` without the prefix
- **AND** the prefix SHALL only apply to auto-generated names (when `name` is omitted)
