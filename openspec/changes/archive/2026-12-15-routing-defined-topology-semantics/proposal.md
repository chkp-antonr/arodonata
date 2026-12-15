# Proposal

## Why

In `TopologyService`, static-vs-live reconciliation previously grouped `not defined`, empty `behind_mode`, missing SmartConsole interfaces, and external interfaces together with routing-defined interfaces (`network defined by routing` / `defined by routes`), silently classifying unconfigured interfaces as informational `resolved_by_routing` instead of actionable `missing_in_topology` warnings. At the same time, downstream callers running static-filtered gateway prediction (`find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES)`) had no way to opt into cached live routes exclusively for routing-defined interfaces without either pulling live routes across all interfaces or distorting static scoring and LPM precedence.

## What Changes

- Add shared pure helpers `_is_routing_defined_behind_mode` and `_is_routing_defined_interface` in `src/arodonata/core/services/topology/_shared.py`, and adopt `_is_routing_defined_behind_mode` in `diagnostics.py` for consistent handling of `"network defined by routing"` and `"defined by routes"`.
- Split `_reconcile_routes_against_static` in `reconciler.py` so only non-external routing-defined interfaces emit `resolved_by_routing` (`severity="info"`), while `not defined`, empty, missing, or external interfaces emit `missing_in_topology` (`severity="info"` when suppressed, else `"warning"`).
- Add plain Python `@property` accessors (`TopologyDiscrepancy.is_actionable`, `TopologyReconciliationReport.actionable_discrepancies`, `TopologyReconciliationReport.active_discrepancies_count`) without changing Pydantic `model_dump()` or JSON schemas (Variant A backward compatibility).
- Add keyword-only `include_routing_defined_live_routes: bool = False` (fail-closed `ValidationError` on non-`bool`) to `find_affected_gateways()` across `policy_matcher.py`, `TopologyService`, and `ArodonataClient`, with 4-tuple cache-only scoping, hybrid zero-penalty static scoring, pure-LPM single-tier comparison, static-first external fallback, and deterministic live-source tie-breaking.
- Publish `ADR-015`, add `INV-TOPO-007` to `openspec/contracts/TopologyService.yaml`, update documentation and `CHANGELOG.md`, and add comprehensive unit tests.

## Capabilities

### New Capabilities

### Modified Capabilities

- `gateway-topology`: Add `REQ-TOPO-044` (reconciler routing-defined vs undefined split and actionable report helpers) and `REQ-TOPO-045` (hybrid static + routing-defined live route prediction in `find_affected_gateways`).
- `client-and-facade`: Update `REQ-CLIENT-009` to document and forward `include_routing_defined_live_routes: bool = False` on `ArodonataClient.find_affected_gateways()`.

## Impact

- Affected modules: `src/arodonata/core/models/topology.py`, `src/arodonata/core/services/topology/{_shared,diagnostics,reconciler,scoring,flow_matching,policy_matcher,service}.py`, `src/arodonata/client/topology.py`.
- Affected governance & docs: `docs/adr/ADR-015-routing-defined-topology-semantics-and-hybrid-prediction.md`, `docs/adr/README.md`, `openspec/contracts/TopologyService.yaml`, `openspec/specs/{gateway-topology,client-and-facade}/spec.md`, `docs/CAPABILITIES.md`, `docs/architecture/caching-and-sync.md`, `CHANGELOG.md`, `docs-notebooklm/`, and plugin references.
- **External assumptions**: none
