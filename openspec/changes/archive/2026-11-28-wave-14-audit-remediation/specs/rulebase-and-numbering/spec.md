# Spec Delta

## ADDED Requirements

### Requirement: UID-Strict Single-Package Layer Resolution and Explicit Global Layer Classification

**ID**: REQ-RULE-012\
**Intent**: Prevent Global/Local layer name collisions and `Global*`-prefixed local layer names from corrupting single-package rulebase sync and SmartConsole numbering.\
**Non-goals**: Altering placeholder expansion offsets (`REQ-RULE-003`) or rule pagination limits (`REQ-RULE-005`).

Single-package rulebase collection MUST match embedded package layer metadata by exact UID precedence before falling back to layer name when UIDs do not conflict. Global-layer classification MUST honor explicit `is-global` booleans and explicit non-Global `domain` metadata before applying the `"global*"` name-prefix heuristic.

#### Scenario: SCN-RULE-012-1 — Single-package sync distinguishes Local and Global layers sharing the same name

- **GIVEN** a policy package containing both a Global layer and a Local layer named `"Network"` with distinct UIDs
- **WHEN** `get_package_rulebase(..., cache_mode="smart")` triggers single-package slice collection
- **THEN** resolving the Local `"Network"` layer SHALL match its own UID metadata rather than the Global `"Network"` dict
- **AND** `number_package_rulebase()` SHALL preserve the Local `"Network"` layer as a candidate local domain layer for placeholder expansion

#### Scenario: SCN-RULE-012-2 — Explicit local domain or is-global=False overrides name-prefix heuristic

- **GIVEN** a local layer named `"Global_Internet"` carrying `domain={"name": "Corp", "domain-type": "domain"}` or `is-global=False`
- **WHEN** rulebase collection classifies the layer
- **THEN** the layer SHALL be classified as local (`is_global=False`) and included in local package rulebase numbering
