# Spec Delta

## ADDED Requirements

### Requirement: Inherited Global Value-Conflict Parity, Integer Rule Anchors, Staged Safety, and Prefixed Service Shorthands

**ID**: REQ-CPCRUD-029\
**Intent**: Ensure MDSM Global inheritance parity in CPCRUD lookups, accurate integer rule placement, fail-safe staged cleanup, and prefixed custom service parsing.\
**Non-goals**: Changing `on_ip_conflict` defaults or introducing new CPCRUD operation verbs.

Local MDSM CPCRUD value-conflict and single lookups SHALL honor inherited `Global` entities and `Global` virtual overlays, integer rule positions SHALL anchor virtual rules at the requested 1-based slot, staged provenance checks and shielded discards SHALL preserve cancellation, TLS errors, and SID redaction, and `parse_service_expression()` SHALL accept `<PrefixedCustomName>:<Value>` shorthands.

#### Scenario: SCN-CPCRUD-029-1 — Local MDSM value-conflict lookups and single lookups honor inherited Global entities and Global virtual overlays

- **GIVEN** an MDSM local domain with fresh cache alongside a fresh or stale `Global` slice (or planned `Global` virtual objects/services)
- **WHEN** `CPCRUDService.plan()` performs a value-conflict lookup or cold-cache single lookup in the local domain
- **THEN** fresh local + fresh `Global` slices SHALL detect inherited `Global` value conflicts (`Outcome.REUSE`/`Outcome.ERROR`) and stale/cold `Global` slices SHALL fall back to live queries
- **AND** cold-cache local lookups SHALL still resolve planned `Global` virtual entities

#### Scenario: SCN-CPCRUD-029-2 — Integer rule position anchors place virtual rules at the requested 1-based slot

- **GIVEN** a rulebase layer where Step 1 plans a rule with an integer `position: 1`
- **WHEN** Step 2 plans a subsequent rule with `position: "bottom"` in the same plan
- **THEN** the Step 1 virtual rule SHALL occupy 1-based index `0` (`position=1`) in the virtual rulebase so `"bottom"` anchors below existing rules rather than above Step 1

#### Scenario: SCN-CPCRUD-029-3 — Staged provenance inspection and shielded discard preserve cancellation, TLS errors, and SID redaction, and prefixed custom service shorthands parse cleanly

- **GIVEN** a transport failure during staged `show-session {}`, a cancellation or `ServerIdentityError` during `discard`, or a custom service expression prefixed with `TCP_`/`UDP_`/`ICMP_`/`ICMP6_`
- **WHEN** `adopt_staged_session()`, `apply(no_publish=True)`, or `parse_service_expression()` executes
- **THEN** staged `show-session {}` failures SHALL return a SID-redacted `ApiCallResult(success=False)` while propagating `ServerIdentityError`, and `discard` SHALL propagate `CancelledError` and `ServerIdentityError`
- **AND** `parse_service_expression("TCP_App_HTTPS:tcp/8443")` and sibling prefixed custom names SHALL parse as custom-named services while rejecting bare invalid `TCP_70000`
