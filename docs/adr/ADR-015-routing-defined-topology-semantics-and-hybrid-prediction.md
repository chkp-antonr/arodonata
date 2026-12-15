# ADR-015: Routing-Defined Topology Semantics and Hybrid Static+Live Prediction

**Status:** Accepted · **Date:** 2026-12-15 · **Related:** REQ-TOPO-044, REQ-TOPO-045, REQ-CLIENT-009, INV-TOPO-007

## Context

In `TopologyService`, `_reconcile_routes_against_static()` previously grouped `not defined`, empty `behind_mode`, missing SmartConsole interfaces, and external interfaces together with routing-defined interfaces (`network defined by routing` / `defined by routes`), emitting informational `resolved_by_routing` instead of actionable `missing_in_topology` warnings. Meanwhile, downstream callers running static-filtered gateway prediction (`find_affected_gateways(..., source_types=STATIC_TOPOLOGY_SOURCES)`) needed opt-in access to cached live routes exclusively on non-external routing-defined interfaces without polluting `STATIC_TOPOLOGY_SOURCES` or distorting static scoring and LPM precedence.

## Decision

Unify routing-defined interface detection in pure `_shared.py` helpers, tighten reconciliation classification while preserving Variant A backward compatibility, and introduce opt-in hybrid static+live prediction on `find_affected_gateways()`:

- **Shared Routing-Defined Helpers**: Define `_is_routing_defined_behind_mode(behind_mode)` and `_is_routing_defined_interface(nif)` in `core/services/topology/_shared.py` (keeping `reconciler.py <= 700 LOC`) and adopt `_is_routing_defined_behind_mode` in `diagnostics.py` so `"network defined by routing"`, `"defined by routes"`, and exact `"route"`/`"routes"` are handled identically while `"not defined"`, empty strings, missing interfaces, and `is_external=True` interfaces return `False`.
- **Reconciler Split & Non-Breaking Actionable Helpers (Variant A)**: In `_reconcile_routes_against_static()`, emit `resolved_by_routing` (`severity="info"`) strictly when `_is_routing_defined_interface(nif)` is `True`; emit `missing_in_topology` (`"info"` when suppressed, else `"warning"`) otherwise. Retain `resolved_by_routing` inside `TopologyReconciliationReport.discrepancies` and expose plain Python `@property` accessors (`TopologyDiscrepancy.is_actionable`, `TopologyReconciliationReport.actionable_discrepancies`, `active_discrepancies_count`) without changing Pydantic `model_dump()` or JSON schemas.
- **Hybrid Prediction (`include_routing_defined_live_routes: bool = False`)**: Add keyword-only `include_routing_defined_live_routes: bool = False` (fail-closed `ValidationError` on non-`bool`) to `find_affected_gateways()` across `policy_matcher.py`, `TopologyService`, and `ArodonataClient`. When `True` with explicit `source_types`, expand the cache query to `allowed_source_types | LIVE_ROUTE_SOURCES`, derive `routing_defined_if_keys` strictly from cached policy-enforcing assets keyed by `(mgmt_name, domain_name, gateway_uid, interface_name)` (zero extra MDSM/SSH/CPRID calls), and filter before exclusions and IPv4/IPv6 prefix-length caps.
- **Hybrid Scoring, LPM, External Fallback & Tie-Breaking**: When `is_hybrid_routing_live` is `True` (`include_routing_defined_live_routes=True` and `allowed_source_types` contains no `LIVE_ROUTE_SOURCES`), pass `has_live_routes=False` and `prefer_live_tier=False` to L3 flow matching so sibling static interfaces incur zero false `conflict_missing_in_live_routes` penalties, narrower static prefixes beat broader routing-defined summaries via pure LPM, and static `external_interface` beats routing-defined live default routes (falling back to live default routes when no static external interface exists). Add deterministic live-source tie-breaking (`connected_route` < `gaia_static_route`/`clish_route`/`vs_static_route` < `bgp_route`/`ospf_route`) in `_score_interface_group()`.

## Rejected Alternatives

- **Synthesizing fake static entries from live routes inside `extractor.py`**: Blurs `STATIC_TOPOLOGY_SOURCES` vs `LIVE_ROUTE_SOURCES`, corrupts static-vs-live reconciliation, and hides whether a prefix came from SmartConsole or live OS/Clish routing tables.
- **Variant B breaking removal of `resolved_by_routing` from `TopologyReconciliationReport.discrepancies`**: Breaks existing downstream consumers and tests that inspect `resolved_by_routing` inside `report.discrepancies`; plain `@property` actionable helpers deliver clean filtering without breaking schemas or callers.
- **Leaving global `has_live_routes=True` and live-tier LPM/external precedence active in hybrid mode**: Penalizes healthy static-mode sibling interfaces with false `conflict_missing_in_live_routes` warnings (`-0.20`), allows broad live BGP `/16` summaries on routing-defined interfaces to shadow narrower static `/24` subnets, and lets routing-defined default routes override explicit SmartConsole `external_interface` definitions.

## Consequences

- Gateways with `not defined`, empty, missing, or `is_external=True` interfaces and live routes now surface actionable `missing_in_topology` warnings unless suppressed via `TopologyAnnotation`.
- Downstream consumers (`FPCR_v2`, `MMP_v2`) can opt into `include_routing_defined_live_routes=True` alongside `source_types=STATIC_TOPOLOGY_SOURCES` with zero extra network calls and clean hybrid LPM/scoring behavior.
- Enforced by `TopologyService.yaml` (`INV-TOPO-007`), `REQ-TOPO-044`, `REQ-TOPO-045`, `REQ-CLIENT-009`, and unit tests in `tests/unit/test_topology_routing_defined_semantics.py`.
