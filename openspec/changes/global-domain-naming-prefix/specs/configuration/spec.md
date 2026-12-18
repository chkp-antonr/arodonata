# Spec Delta

## MODIFIED Requirements

### Requirement: Environment-Backed CPCRUD Naming Profile Configuration

**ID**: REQ-CONFIG-006\
**Intent**: Allow operators to standardize CPCRUD auto-naming prefixes and suffixes via environment variables without passing overrides on every call, including domain-specific overrides for the `Global` domain.\
**Non-goals**: Shorthand parsing and conflict resolution logic (`REQ-CPCRUD-002`, `REQ-CPCRUD-003`).

`ArodonataSettings` SHALL resolve a default `cpcrud_naming_prefixes` profile from explicit constructor arguments and `ARODONATA_CPCRUD_*` (falling back to `CPCRUD_*`) environment variables without loading `.env` files implicitly, covering host, network, range, group, service, and application-site formatting options. The system SHALL support optional `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` environment variable that, when set, prepends the prefix to all auto-generated object names in the `Global` domain.

#### Scenario: SCN-CONFIG-006-1 — Environment variables populate CPCRUD naming profile defaults

- **GIVEN** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"`, `ARODONATA_CPCRUD_RANGE_SEPARATOR="_"`, and `ARODONATA_CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ`
- **AND** `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_GROUP=""`, `ARODONATA_CPCRUD_AUTO_NAME_SUFFIX_GROUP="_Grp"`, `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_APP_SITE="Site_"`, and `ARODONATA_CPCRUD_APP_SITE_WILDCARD_MARKER="_"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes` SHALL reflect those configured prefixes, suffixes, range separator, compression flag, and wildcard marker without reading `.env` files

#### Scenario: SCN-CONFIG-006-2 — Secondary CPCRUD environment aliases are accepted when ARODONATA_CPCRUD variables are absent

- **GIVEN** `CPCRUD_AUTO_NAME_PREFIX_RANGE="Range_"` and `CPCRUD_RANGE_COMPRESS_OCTETS="true"` in `os.environ` without `ARODONATA_CPCRUD_*` counterparts
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `cpcrud_naming_prefixes` SHALL resolve those `CPCRUD_*` values as fallback defaults while prioritizing `ARODONATA_CPCRUD_*` and explicit constructor arguments

#### Scenario: SCN-CONFIG-006-3 — CPCRUDService planning uses ArodonataSettings naming profile by default

- **GIVEN** an `ArodonataClient` configured with `settings.cpcrud_naming_prefixes`
- **WHEN** `client.cpcrud.plan(template)` runs without an explicit `naming_prefixes` argument or template `naming_prefixes` block
- **THEN** `CPCRUDService.plan()` SHALL apply `settings.cpcrud_naming_prefixes` when auto-naming newly created objects and services

#### Scenario: SCN-CONFIG-006-4 — Global domain object prefix applies to all objects when configured

- **GIVEN** `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX="g_"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes.global_object_prefix` SHALL equal `"g_"`
- **AND** when planning any object in the `Global` domain, the system SHALL prepend `"g_"` to the auto-generated name (e.g., `g_Host_1.1.1.1`, `g_Net_10.1.1.0_24`, `g_grpMyGroup`)

#### Scenario: SCN-CONFIG-006-5 — Global domain object prefix is disabled by default

- **GIVEN** `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` is **not set** in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** `settings.cpcrud_naming_prefixes.global_object_prefix` SHALL be `None`
- **AND** planning objects in the `Global` domain SHALL use the same naming as local domains (no prefix added)