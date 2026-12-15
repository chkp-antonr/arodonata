# Tasks

## 1. Core Topology Implementation

- [x] 1.1 Add `_is_routing_defined_behind_mode` and `_is_routing_defined_interface` in `src/arodonata/core/services/topology/_shared.py` and adopt `_is_routing_defined_behind_mode` in `diagnostics.py`
- [x] 1.2 Update `reconciler.py` (`<= 700 LOC`) to use `_is_routing_defined_interface(nif)` and add plain `@property` actionable helpers on `TopologyDiscrepancy` and `TopologyReconciliationReport` in `src/arodonata/core/models/topology.py`
- [x] 1.3 Add `include_routing_defined_live_routes: bool = False`, 4-tuple cache-only scoping, hybrid zero-penalty scoring, `prefer_live_tier`, static-first external fallback, and deterministic live-source tie-breaking across `scoring.py`, `flow_matching.py`, `policy_matcher.py`, `service.py`, and `client/topology.py`

## 2. ADR, Contract, Docs, and Tests

- [x] 2.1 Create `docs/adr/ADR-015-routing-defined-topology-semantics-and-hybrid-prediction.md`, register it in `docs/adr/README.md`, and update `openspec/contracts/TopologyService.yaml` with `ADR-015` and `INV-TOPO-007`
- [x] 2.2 Update `CHANGELOG.md`, `docs/CAPABILITIES.md`, and `docs/architecture/caching-and-sync.md`
- [x] 2.3 Add comprehensive unit tests in `tests/unit/test_topology_routing_defined_semantics.py` covering `SCN-TOPO-044-*`, `SCN-TOPO-045-*`, `SCN-CLIENT-009-3`, and `INV-TOPO-007`

## 3. Archive, Bundles, and Verification

- [x] 3.1 Sync delta specs into main OpenSpec specs, archive `routing-defined-topology-semantics`, and rebuild `docs-notebooklm/` + plugin references
- [x] 3.2 Run all mandatory verification gates (`ruff`, `markdownlint-cli`, `mypy`, `pytest`, branch coverage, `openspec validate`, `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`)
