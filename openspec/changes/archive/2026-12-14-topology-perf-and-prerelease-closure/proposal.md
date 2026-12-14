# Proposal

## Why

Before the upcoming PyPI release, three readiness gaps remain across performance, hexagonal boundary enforcement, and documentation accuracy:

1. **Quadratic topology reconciliation and event-loop blocking**: `src/arodonata/core/services/topology/reconciler.py` performs `O(S * R)` nested interval scans in Phases 2, 3, and 4 (taking tens of seconds on `2,000` static x `5,000` live routes), and large CLI route parsing (`route_collection.py`) plus large-gateway reconciliation run synchronously on the `asyncio` event loop – stalling `/health` and concurrent requests in single-worker Uvicorn services (`FPCR_v2` / `MMP_v2`).
2. **Pre-release boundary and lock-hygiene closure**: CI lacks a repo-wide zero-baseline AST gate preventing outbound network or subprocess imports/calls outside transport adapters, and `LoginGate.acquire()` in `src/arodonata/adapters/checkpoint/rate_limiter.py` still holds `local_lock` across `await self._sleep(cooldown_wait)`, violating `ADR-001` / `INV-LOGIN-001`.
3. **Documentation and ADR drift**: The `/doc-drift` audit (`docs/_audit_/2612141551-doc-drift.md/.json`) identified 14 confirmed HIGH/MEDIUM findings and 10 confirmed LOW findings (including invalid `SshHostKeyPolicy` names in `docs/user-guide/gateway-execution.md` and stale schema/API docs), requiring remediation and regeneration of `docs-notebooklm/*` and plugin references.

## What Changes

- **Block A – Sub-Quadratic Topology Indexing & Non-Blocking Offload**:
  - Extract private `src/arodonata/core/services/topology/_interval_index.py` with dual-stack `MergedIntervalIndex` (merging overlapping and adjacent intervals `hi + 1 >= next_lo`, `O(log N)` `covers` and `overlaps`) and `ContainingIntervalIndex` (static balanced binary interval tree with `subtree_max_hi` and monotonic `rank` in `route_by_if.items()` traversal order for guaranteed `O(log R + k)` even with `0.0.0.0/0` / `/8` supernets).
  - Replace all 3 quadratic hotspots in `reconciler.py` (Phases 2, 3, and 4) while preserving 100% deterministic discrepancy ordering (`other_if_matches[0].interface_name`, `route_sources`, `same_if_static[:1]`) and `<= 700 LOC` bounds on both `reconciler.py` and `_interval_index.py`.
  - Offload `parse_combined_cli_routes_with_status()` in `route_collection.py` (`len(raw_stdout) >= 32768`) and aggregate gateway Phases 1–3 in `reconciler.py` (`len(topo_entries) >= 256`) via `run_in_topology_executor(...)`.
  - Add Hypothesis equivalence property tests (`tests/property/test_topology_interval_index.py`), a sub-`0.5s` `2,000 x 5,000` deterministic performance test (`tests/unit/test_topology_reconcile_perf.py`), and a targeted `<= 700 LOC` unit assertion.
- **Block B – Outbound-Network AST Gate & `LoginGate` `ADR-001` Alignment**:
  - Add zero-baseline `scripts/check_outbound_boundary.py` wired into `.github/workflows/specs.yml` (`quality` job), failing closed on forbidden outbound-network or subprocess imports/calls outside `src/arodonata/adapters/checkpoint/`, `src/arodonata/adapters/ssh/`, and `src/arodonata/testing/mock_server.py`, plus smoke-drill self-tests (`tests/unit/test_check_outbound_boundary.py`).
  - Update `LoginGate.acquire()` in `src/arodonata/adapters/checkpoint/rate_limiter.py` to release `local_lock` (tracked via explicit `local_held: bool`) before `await self._sleep(cooldown_wait)` in a loop across both local and distributed paths, plus unit tests for concurrent short-timeout fail-fast and cancellation during cooldown sleep.
- **Block C – Doc-Drift Closure & Bundle Sync**:
  - Fix all 14 confirmed HIGH/MEDIUM and 10 confirmed LOW findings from `2612141551-doc-drift.md/.json` (plus 1-sentence clarifications in `ADR-004` and `07-context-and-overlay.md`).
  - Rebuild `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*` via `docs/scripts/build_notebooklm_docs.py`.
  - Execute a final verification `/doc-drift --max-tokens 32768 --no-write` pass before archiving to confirm `truncated_batches == 0`.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `gateway-topology`: Add `REQ-TOPO-041` for `O((S + R) log(S + R))` dual-stack indexed reconciliation (`MergedIntervalIndex`, static binary `ContainingIntervalIndex`), `<= 700 LOC` module bounds on `reconciler.py` and `_interval_index.py`, and lazy dedicated executor (`run_in_topology_executor`) CPU offload for heavy route parsing and aggregate gateway reconciliation.
- `sessions-and-mdm`: Add `REQ-SESS-030` requiring `LoginGate.acquire()` to release `local_lock` (and any distributed lock) before cooldown sleeps using an explicit `local_held` ownership flag for timeout and cancellation safety.
- `integration-testing-and-examples`: Add `REQ-ITEST-050` for zero-baseline outbound-network and subprocess AST boundary enforcement (`scripts/check_outbound_boundary.py` in CI plus smoke-drill verification).

## Impact

- **Code**: `src/arodonata/core/services/topology/_interval_index.py` (new), `src/arodonata/core/services/topology/reconciler.py`, `src/arodonata/core/services/topology/route_collection.py`, `src/arodonata/adapters/checkpoint/rate_limiter.py`, `src/arodonata/adapters/checkpoint/connection_pool.py` (docstring), `src/arodonata/core/errors.py` (docstring), `src/arodonata/client/inventory.py` (docstring).
- **Tooling & CI**: `scripts/check_outbound_boundary.py` (new), `.github/workflows/specs.yml`.
- **Docs & Bundles**: `AGENTS.md`, `docs/adr/ADR-010-*.md`, `docs/adr/ADR-008-*.md`, `docs/adr/ADR-004-*.md`, `docs/architecture/index.md`, `docs/architecture/caching-and-sync.md`, `docs/architecture/database-schema.md`, `docs/configuration/tls-verification.md`, `docs/development/testing.md`, `docs/examples/07-context-and-overlay.md`, `docs/guides/ai-builder-developer-guide.md`, `docs/guides/enterprise-replay-mock-server.md`, `docs/guides/mock-testing-scenarios.md`, `docs/user-guide/change-report.md`, `docs/user-guide/gateway-execution.md`, `docs-notebooklm/*`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Tests**: `tests/property/test_topology_interval_index.py` (new), `tests/unit/test_topology_reconcile_perf.py` (new), `tests/unit/test_check_outbound_boundary.py` (new), `tests/unit/test_rate_limiter.py`.
- **External assumptions**: `EA-002` (policy, `ADR-001`).
