# Spec Delta: rulebase-and-numbering

## MODIFIED Requirements

### Requirement: UID-Strict Single-Package Layer Resolution and Explicit Global Layer Classification

**ID**: REQ-RULE-012\
**Intent**: Prevent Global/Local layer name collisions, compact package stubs, and `Global*`-prefixed local layer names from corrupting rulebase sync, placeholder parenting, and SmartConsole numbering.\
**Non-goals**: Altering placeholder expansion offsets (`REQ-RULE-003`) or rule pagination limits (`REQ-RULE-005`).

Rulebase collection MUST match package layer metadata by UID precedence, enrich compact `show-packages` stubs with `show-*-layers` metadata before `pkg_domain_layers` classification, merge non-empty `raw_meta` on duplicate layer keys, honor explicit `is-global`/`domain` metadata over name heuristics, and never self-assign or self-parent a layer on placeholders.

#### Scenario: SCN-RULE-012-1 — Single-package sync distinguishes Local and Global layers sharing the same name

- **GIVEN** a policy package containing both a Global layer and a Local layer named `"Network"` with distinct UIDs
- **WHEN** `get_package_rulebase(..., cache_mode="smart")` triggers single-package slice collection
- **THEN** resolving the Local `"Network"` layer SHALL match its own UID metadata rather than the Global `"Network"` dict
- **AND** `number_package_rulebase()` SHALL preserve the Local `"Network"` layer as a candidate local domain layer for placeholder expansion

#### Scenario: SCN-RULE-012-2 — Explicit local domain or is-global=False overrides name-prefix heuristic

- **GIVEN** a local layer named `"Global_Internet"` carrying `domain={"name": "Corp", "domain-type": "domain"}` or `is-global=False`
- **WHEN** rulebase collection classifies the layer
- **THEN** the layer SHALL be classified as local (`is_global=False`) and included in local package rulebase numbering

#### Scenario: SCN-RULE-012-3 — Domain snapshot collection enriches compact package stubs with show-*-layers metadata and prevents placeholder self-parenting

- **GIVEN** a domain where `show-packages` embeds compact layer stubs (`uid`, `name="Network"`, `position`) for both Global and Local layers while `show-access-layers`/`show-https-layers`/`show-threat-layers` carry full `domain`, `is-global`, `shared`, and `implicit-cleanup-action` metadata
- **WHEN** `collect_domain_rulebase_snapshot()` collects the domain and `number_layer_rulebase()` expands the Global placeholder
- **THEN** package-attached layers SHALL retain `is_global`, `shared`, and `implicit_cleanup_action` from `show-*-layers` without discarding `raw_meta` on duplicate keys
- **AND** placeholder fallback resolution SHALL exclude `eff_uid`, never self-parent `parent_layer_uid = eff_uid`, and accurately expand the Local `"Network"` layer
