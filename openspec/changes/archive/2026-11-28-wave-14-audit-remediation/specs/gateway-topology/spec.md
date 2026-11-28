# Spec Delta

## ADDED Requirements

### Requirement: Broadened Topology SID Scrubbing, Gateway-Wide Annotations, and Strict Bundle Failure Isolation

**ID**: REQ-TOPO-026\
**Intent**: Prevent bare Global WriteSession or cached RO SID leaks across topology/sync error paths, honor gateway-wide ('*', '*') annotations, and prevent failed VSX bundle tasks from flipping followers to success=True.\
**Non-goals**: Changing Gaia route parsing rules (`REQ-TOPO-025`) or topology scoring weights (`REQ-TOPO-010`).

Topology and sync error-redaction paths MUST include both cached read-only SIDs and server-wide active `WriteSession` SIDs (including `'Global'`) in `known_sids`. Gateway-wide `('*', '*')` `TopologyAnnotation` records MUST apply `disposition` and IPAM metadata across candidate matching, reconciliation, and IPAM prefix export. Failed VSX `run-script` tasks with `error_code=None` MUST resolve to `"vsx_bundle_run_failed"` so coalesced followers are never flipped to `success=True`.

#### Scenario: SCN-TOPO-026-1 — Server-wide WriteSession and cached RO SIDs are redacted and failed VSX bundles stay failed

- **GIVEN** an active `'Global'` `WriteSession` or cached read-only SID on `"mds1"`, or a failed VSX bundle script task with `error_code=None` containing a per-VS error marker
- **WHEN** topology refresh, CLI route collection, or `DomainSyncCoordinator` records an error, or `extract_vs_slice_from_bundle()` parses the failed bundle
- **THEN** bare SIDs SHALL be scrubbed from logs, `GatewayCliResult`, `GatewayRouteCollectionStatus`, `DomainSyncFailedEvent`, and `last_error`
- **AND** `extract_vs_slice_from_bundle()` SHALL emit `error_code="vsx_bundle_run_failed"` so follower VSs remain `success=False`

#### Scenario: SCN-TOPO-026-2 — Gateway-wide ('*', '*') TopologyAnnotation disposition and IPAM fields take effect

- **GIVEN** a persisted `TopologyAnnotation` for `gw-dr-1` with default `interface_name="*"` and `cidr_or_range="*"`, `disposition="standby_dynamic"` (or `"ignore"`), and `zone`/`site`/`comment` metadata
- **WHEN** `find_affected_gateways()`, `export_topology_prefixes()`, or `reconcile_gateway_topology()` executes
- **THEN** the gateway-wide disposition and IPAM fields SHALL apply as fallback whenever no more-specific interface or CIDR annotation matches
