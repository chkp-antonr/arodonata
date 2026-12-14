# Spec Delta

## ADDED Requirements

### Requirement: Sub-Quadratic Topology Reconciliation Indexing and Non-Blocking CPU Offload

**ID**: REQ-TOPO-041\
**Intent**: Eliminate O(S * R) reconciliation hotspots and prevent large topology or CLI route workloads from blocking single-worker asyncio event loops while preserving exact interval semantics and deterministic ordering.\
**Non-goals**: Changing discrepancy schemas, confidence weights, or public TopologyService method signatures.

Topology reconciliation SHALL use O(N log N) dual-stack merged-interval indexing (`MergedIntervalIndex`) and a static binary interval tree (`ContainingIntervalIndex`) preserving `route_by_if` order, achieving O((S + R) log(S + R) + K log R) in Phases 2–4 while keeping `reconciler.py` and `_interval_index.py` `<= 700 LOC`. Aggregate Phases 1–3 (`>= 256` entries) and CLI parsing (`>= 32,768` chars) SHALL offload to a lazy 2-worker `ThreadPoolExecutor`.

#### Scenario: SCN-TOPO-041-1 — Indexed reconciliation and interval structures match brute-force oracles across IPv4 and IPv6

- **GIVEN** dual-stack IPv4/IPv6 static and live route entries including adjacent CIDRs, `/0`, `/32`, `/128`, duplicates across interfaces, and `vpn-domain`
- **WHEN** `MergedIntervalIndex`, `ContainingIntervalIndex`, and indexed reconciliation run in `tests/property/test_topology_interval_index.py`
- **THEN** `covers`, `overlaps`, containing matches (including `other_if_matches[0]` order), and discrepancies SHALL match linear/brute-force oracles 100%

#### Scenario: SCN-TOPO-041-2 — Large-scale reconciliation scales sub-quadratically and offloads heavy parsing and Phases 1–3 off the event loop

- **GIVEN** a gateway with `2,000` static entries and `5,000` live routes (or many sub-threshold gateways totaling `>= 256` entries), or CLI stdout `>= 32,768` chars
- **WHEN** `reconcile_gateway_topology()` or `collect_gateway_routes()` runs
- **THEN** reconciliation SHALL finish in `< 0.5s` (`< 2.5s` under coverage) with bounded node-visit / `1x`-vs-`4x` scaling, heavy parsing and aggregate Phases 1–3 SHALL execute on the lazy dedicated executor, and `reconciler.py` and `_interval_index.py` SHALL stay `<= 700 LOC`
