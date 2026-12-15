# Spec Delta

## MODIFIED Requirements

### Requirement: Affected Gateway Candidate Discovery Facade

**ID**: REQ-CLIENT-009\
**Intent**: Provide a clean, traced client method for finding affected Check Point gateways and policy packages for traffic flows.\
**Non-goals**: Underlying LPM, confidence-delta, and policy-inference matching algorithms (`REQ-TOPO-011`..`REQ-TOPO-014`).

`ArodonataClient` SHALL expose traced async `find_affected_gateways(sources, destinations, ..., min_confidence=..., include_standby=..., include_policy_inferred=..., source_types=..., include_annotations=..., include_routing_defined_live_routes=False)` delegating to `topology_service` and returning ranked `AffectedGatewayCandidate` Pydantic models.

#### Scenario: SCN-CLIENT-009-1 — Consumer resolves affected gateways and policy packages via ArodonataClient

- **WHEN** `await client.find_affected_gateways(sources=["10.1.1.10"], destinations=["10.2.2.20"], mgmt_name="mds1", include_policy_inferred=True, cache_mode="smart")` is called
- **THEN** `ArodonataClient` SHALL synchronize topology according to `cache_mode`
- **AND** it SHALL return ranked `AffectedGatewayCandidate` models with `mgmt_name`, `domain_name`, `gateway_id`, `gateway_asset_id`, `installed_access_policy`, `policy_packages`, and `access_layers`
- **AND** each candidate SHALL populate `confidence`, `is_standby_path`, `confidence_factors`, `warnings`, and `matched_flows`

#### Scenario: SCN-CLIENT-009-2 — Consumer filters affected gateway candidates to static topology sources without annotations

- **WHEN** `await client.find_affected_gateways(sources, destinations, mgmt_name="mds1", source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False)` is called
- **THEN** `ArodonataClient` SHALL return the static-only `AffectedGatewayCandidate` list without triggering full-domain NAT/HTTPS/Threat rulebase syncs or full-domain `show-hosts` downloads

#### Scenario: SCN-CLIENT-009-3 — Client facade forwards include_routing_defined_live_routes to TopologyService with fail-closed validation

- **WHEN** `await client.find_affected_gateways(sources, destinations, mgmt_name="mds1", source_types=STATIC_TOPOLOGY_SOURCES, include_routing_defined_live_routes=True)` (or a non-`bool` value) is called
- **THEN** `ArodonataClient` SHALL forward `include_routing_defined_live_routes` to `topology_service.find_affected_gateways()` and return hybrid static + routing-defined live candidates
- **AND** passing a non-`bool` value SHALL raise `ValidationError` fail-closed
