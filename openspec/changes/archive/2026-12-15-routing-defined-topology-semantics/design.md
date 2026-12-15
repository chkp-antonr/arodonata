# Design

## Context

`reconciler.py` is currently at 690 LOC with a hard `<= 700 LOC` ceiling enforced by `tests/unit/test_topology_reconcile_perf.py`. Keeping routing-defined mode classification in `_shared.py` avoids LOC growth in `reconciler.py` while unifying `reconciler.py`, `diagnostics.py`, and `policy_matcher.py` around one pure definition.

## Goals / Non-Goals

**Goals:**

- Classify only non-external interfaces with routing-defined `behind_mode` (`"routing"` in mode, `"defined by routes"` in mode, or exact `"route"`/`"routes"`, excluding `"not defined"` and empty) as routing-defined.
- Preserve Variant A backward compatibility by keeping `resolved_by_routing` inside `TopologyReconciliationReport.discrepancies` and exposing plain Python `@property` actionable helpers.
- Support opt-in hybrid static + routing-defined live route prediction via `include_routing_defined_live_routes: bool = False` strictly from cached data without polluting `extractor.py` static sources.

**Non-Goals:**

- Synthesizing fake static topology rows from live routes in `extractor.py`.
- Modifying `pyproject.toml` version or creating a package release.
- Triggering live MDSM API, SSH, or CPRID calls from `include_routing_defined_live_routes=True`.

## Decisions

1. **Shared Pure Helpers in `_shared.py`**: Define `_is_routing_defined_behind_mode` and `_is_routing_defined_interface` in `_shared.py`, using `getattr(nif, "is_external", False)` to stay compatible with lightweight test doubles while enforcing `not nif.is_external` on all `_NormalizedInterface` instances.
2. **Variant A Non-Breaking Actionable Helpers**: Add plain Python `@property` accessors (`is_actionable`, `actionable_discrepancies`, `active_discrepancies_count`) instead of `@computed_field` so `model_dump()` and JSON schemas remain unchanged.
3. **4-Tuple Cache-Only Scoping & Pre-Exclusion Filtering**: When `include_routing_defined_live_routes=True` and `allowed_source_types is not None`, fetch `sorted(allowed_source_types | LIVE_ROUTE_SOURCES)` from cache, compute `routing_defined_if_keys` strictly from cached policy-enforcing `all_assets`, and filter `topo_entries` before cold-cache fallback, network exclusions, and IPv4/IPv6 prefix-length caps.
4. **Hybrid Scoring, LPM, External Fallback & Tie-Breaking**: When `is_hybrid_routing_live` is `True` (`include_routing_defined_live_routes=True`, `allowed_source_types is not None`, and `not (allowed_source_types & LIVE_ROUTE_SOURCES)`), pass `has_live_routes=False` and `prefer_live_tier=False` to `_match_l3_cross_interface_flows` / `_locate_intervals_on_gateway`, preventing false `conflict_missing_in_live_routes` penalties on static sibling interfaces, preventing broad live summaries from shadowing narrower static prefixes, and preferring static `external_interface` over routing-defined live default routes. Add deterministic source precedence (`connected_route` < `gaia_static_route`/`clish_route`/`vs_static_route` < `bgp_route`/`ospf_route`) in `_score_interface_group`.

## External Assumptions

None – this change relies on no new Check Point server behavior; it operates on cached SmartConsole interface topology modes and live routes.

## Red-Zone Threat Model

Not applicable.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `include_routing_defined_live_routes` rejects non-`bool` values (`int`, `str`, `None`) with `ValidationError`; `not defined`, empty, missing, and external interfaces never qualify as routing-defined. |
| Trust / Secret / Auth Boundary | Strictly cache-only reads; zero extra MDSM API, SSH, or CPRID calls; no credential or SID exposure in logs or span attributes. |
| Concurrency / Cleanup / Idempotency | Pure stateless filtering and deterministic tie-breaking; no new locks, mutable shared state, or schema migrations. |
| Real Seam Verification | Verified end-to-end through `ArodonataClient`, `TopologyService`, `SqlCacheAdapter` (in-memory SQLite), and `FileReplayApiMock` without monkeypatching internal matchers. |
| ADR Trigger | ADR-015 |

## Risks / Trade-offs

- Gateways with `not defined` or empty `behind_mode` plus live routes now emit actionable `missing_in_topology` warnings instead of `resolved_by_routing`; this is intentional and can be suppressed via `TopologyAnnotation` (`confirmed`, `standby_dynamic`, `ignore`, or `trust_static_topology=False`).
