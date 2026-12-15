# Spec Delta

## ADDED Requirements

### Requirement: Reconciler Routing-Defined vs Undefined Interface Split and Actionable Report Helpers

**ID**: REQ-TOPO-044\
**Intent**: Prevent undefined, empty, missing, or external interfaces from being misclassified as `resolved_by_routing` and provide non-breaking actionable report helpers.\
**Non-goals**: Removing `resolved_by_routing` from `TopologyReconciliationReport.discrepancies` or changing Pydantic serialization schemas.

Only non-external interfaces whose normalized `behind_mode` is routing-defined (`"routing"`, `"defined by routes"`, or exact `"route"`/`"routes"`, excluding `"not defined"` and empty) SHALL emit `resolved_by_routing` (`severity="info"`). Undefined, empty, missing, or external interfaces MUST emit `missing_in_topology` (`"info"` when suppressed, else `"warning"`). `is_actionable`, `actionable_discrepancies`, and `active_discrepancies_count` SHALL be plain `@property` accessors preserving `model_dump()`.

#### Scenario: SCN-TOPO-044-1 — Routing-defined interfaces emit resolved_by_routing while undefined, empty, missing, and external interfaces emit missing_in_topology

- **GIVEN** a policy-enforcing gateway with cached live routes across interfaces configured as `network defined by routing`, `defined by routes`, `not defined`, empty `behind_mode`, missing in SmartConsole, and `is_external=True` with stale `behind_mode`
- **WHEN** `reconcile_gateway_topology()` executes
- **THEN** only the non-external `network defined by routing` and `defined by routes` interfaces SHALL emit `resolved_by_routing` (`severity="info"`, `is_actionable=False`)
- **AND** `not defined`, empty, missing, and `is_external=True` interfaces SHALL emit `missing_in_topology` (`severity="warning"`, `is_actionable=True`, or `severity="info"` / `is_actionable=False` when suppressed by annotation or `trust_static_topology=False`)

#### Scenario: SCN-TOPO-044-2 — Actionable discrepancy helpers filter non-actionable items without altering Pydantic serialization

- **GIVEN** a `TopologyReconciliationReport` containing `resolved_by_routing`, suppressed `info` discrepancies, and unsuppressed `warning` discrepancies
- **WHEN** callers inspect `report.actionable_discrepancies`, `report.active_discrepancies_count`, `model_dump()`, and `model_json_schema()`
- **THEN** `report.discrepancies` SHALL retain `resolved_by_routing`, `report.actionable_discrepancies` SHALL contain only unsuppressed non-`info` non-`resolved_by_routing` items, and `report.active_discrepancies_count` SHALL equal `len(report.actionable_discrepancies)`
- **AND** `model_dump()` and `model_json_schema()` keys on `TopologyDiscrepancy` and `TopologyReconciliationReport` SHALL remain unchanged

### Requirement: Hybrid Static and Routing-Defined Live Route Prediction in find_affected_gateways

**ID**: REQ-TOPO-045\
**Intent**: Allow static-filtered gateway prediction to include cached live routes exclusively on non-external routing-defined interfaces without polluting static topology or distorting LPM scoring.\
**Non-goals**: Synthesizing static entries from live routes in `extractor.py` or triggering live MDSM/SSH/CPRID route collection.

`find_affected_gateways()` SHALL accept keyword-only `include_routing_defined_live_routes: bool = False` (raising `ValidationError` on non-`bool`). When `True` with explicit `source_types`, it MUST retain cached `LIVE_ROUTE_SOURCES` strictly on non-external routing-defined interfaces scoped by `(mgmt_name, domain_name, gateway_uid, interface_name)` with zero extra API/CLI calls, honoring exclusions, prefix caps, annotations, standby, zero-penalty static scoring, single-tier LPM, static-first external fallback, and deterministic live-source tie-breaking.

#### Scenario: SCN-TOPO-045-1 — Selective cached live route inclusion strictly on non-external routing-defined interfaces scoped by 4-tuple

- **GIVEN** cached static topology and live routes (`connected_route`, `ospf_route`, `bgp_route`, `gaia_static_route`, IPv4 and IPv6) across routing-defined, `not defined`, empty, `specific`, `interface ip and net mask`, `is_external=True`, and cross-gateway/cross-domain same-named interfaces
- **WHEN** `find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_routing_defined_live_routes=...)` runs with `False` vs `True`
- **THEN** `False` SHALL preserve static-only behavior while `True` SHALL include cached `LIVE_ROUTE_SOURCES` strictly for non-external routing-defined interfaces matching `(mgmt_name, domain_name, gateway_uid, interface_name)`
- **AND** live routes on `not defined`, empty, `specific`, `connected`, `is_external=True`, and other gateways/domains SHALL remain excluded

#### Scenario: SCN-TOPO-045-2 — Hybrid mode honors exclusions, prefix caps, scoring/LPM guards, static-first external fallback, deterministic tie-breaking, zero API/CLI calls, and fail-closed bool validation

- **GIVEN** a gateway combining static-mode interfaces, routing-defined live routes, exclusions, prefix caps, annotations, cluster drift, and external interfaces
- **WHEN** `find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES, include_routing_defined_live_routes=True)` executes (or is passed a non-`bool`)
- **THEN** retained live routes SHALL honor exclusions (`192.0.2.0/24` and gateway exclusions), `min_internal_prefix_len`, `min_internal_ipv6_prefix_len`, `min_confidence`, `include_annotations`, and `include_standby`, with zero extra MDSM API or CLI calls
- **AND** sibling static interfaces SHALL incur zero false `conflict_missing_in_live_routes` penalties, narrower static `/24` SHALL beat broader live BGP `/16`, static `external_interface` SHALL beat live `0.0.0.0/0` (falling back to live `0.0.0.0/0` when absent), `connected_route` SHALL deterministically beat `ospf_route` on identical CIDRs, and non-`bool` inputs SHALL raise `ValidationError`
