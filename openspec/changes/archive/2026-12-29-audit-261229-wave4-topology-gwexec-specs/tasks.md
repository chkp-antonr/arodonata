# Tasks: Audit Remediation Wave 4 – Dual-Stack Topology Scoring, VSX/SMO Coalescing Isolation & Spec/Contract Governance

## 1. Address-Family-Scoped Live-Route Scoring (`DA-003`)

- [x] 1.1 In `src/arodonata/core/services/topology/scoring.py`, compute `af_has_live_routes` in `_locate_intervals_on_gateway()` from the queried family's `af_entries`, pass it into both `_score_interface_group()` calls, derive `live_afs` per gateway in `export_topology_prefixes()`, and gate `_append_conflict_and_drift_deltas()` on same-family live evidence (including `internal_live_entries`).
- [x] 1.2 Add regression tests in `tests/unit/test_topology_ipv6_hardening.py` under `@pytest.mark.spec("SCN-TOPO-032-4")`: IPv4-only live routes never penalize IPv6 static scoring in `_locate_intervals_on_gateway()` or `export_topology_prefixes()` (and vice versa), same-AF conflicts still penalize, plus a Hypothesis property test pinning IPv6 confidence/delta invariance against arbitrary IPv4-only live-route mixes.

## 2. Zero-Safe IPv6 Prefix Expansion (`DA-028`)

- [x] 2.1 In `src/arodonata/core/services/topology/objects.py::_expand_cp_object()`, resolve the EA-026 IPv6 prefix-length key chain via `normalizer._first_present()` so integer `0` prefix lengths survive.
- [x] 2.2 Add a regression test in `tests/unit/test_topology_ipv6_hardening.py` under `@pytest.mark.spec("SCN-TOPO-032-5")` proving `subnet6="::"` with integer `prefix-length6: 0`, `prefix_length6: 0`, `ipv6-prefix-length: 0`, `ipv6_prefix_length: 0`, and `mask-length6: 0` all expand to `::/0`, non-zero values keep working, and missing/blank prefix lengths still drop the interval.

## 3. Sibling-VS Isolation in VS Slicing (`DA-007`)

- [x] 3.1 In `src/arodonata/core/services/gateway_exec/parser.py::slice_sgms_for_vs()`, replace the `eff_vs.success and sgm.success` conjunction with `eff_vs.success and sgm_own_ok` (SGM error + top-level command health + sibling-failure attribution).
- [x] 3.2 Add regression tests in `tests/unit/test_gateway_exec_parser.py` under `@pytest.mark.spec("SCN-GWEXEC-010-5")` covering healthy-VS slices surviving a broken sibling VS, fail-closed SGM errors / failed top-level commands / missing VSs / manually failed SGMs without sibling failures, and a multi-SGM bundle slice.

## 4. Shared Route CLI Validation Ladder (`DA-008` + `DA-024`)

- [x] 4.1 Extract `_validate_route_cli_output()` in `src/arodonata/core/services/topology/route_executor.py` and route all four transport sites (SSH `str`, SSH `GatewayCliResult`, inline CPRID, repository CPRID) through it, accepting `VSX_BUNDLE_START_MARKER`-framed output with `bundle_stdout` populated before the single-VS `has_vs_err`/`missing_vsid_res`/`missing_route_marker` checks and preserving `vsx_bundle_missing`/`route_output_malformed` fail-closed semantics.
- [x] 4.2 Add regression tests in `tests/unit/test_topology_gateway_exec.py` under `@pytest.mark.spec("SCN-TOPO-022-4")` for the SSH-to-inline-CPRID fallback with a `vsid=None` `vsnext_smo_map`-style VGW target and with a multi-VS bundle containing one broken sibling VS (healthy slice extracts via `extract_vs_slice_from_bundle()`, broken sibling keeps its error), plus a marker-less inline CPRID `route_output_malformed` fail-closed assertion.

## 5. Task-Presence-Gated Legacy Decoding (`DA-020`)

- [x] 5.1 Guard the top-level `responseMessage`/`response-message`/`output` extraction in `src/arodonata/core/services/gateway_exec/_cprid_executor.py::decode_cprid_task_output()` with `if "tasks" not in data:`.
- [x] 5.2 Extend `tests/unit/test_gateway_exec_orchestrator.py::test_decode_cprid_task_output_fails_closed_on_present_invalid_tasks()` with `@pytest.mark.spec("SCN-GWEXEC-012-3")` and the payloads `{"tasks": [{"status": "failed", "task-details": [None]}], "output": "ok"}`, `{"tasks": [{"status": "failed", "task-details": [None]}], "responseMessage": "b2s="}`, and `{"tasks": [{"status": "succeeded", "task-details": []}], "output": "ok"}` returning empty stdout.

## 6. `show-logs` Governance Alignment (`DA-021`)

- [x] 6.1 Remove `show-logs` from `TASK_QUERY_COMMANDS` in `src/arodonata/adapters/checkpoint/pager.py` with a comment pointing at `EA-044`/`EA-045`.
- [x] 6.2 Remove `show-logs` from the `EA-011` statement in `openspec/external-assumptions.yaml` (keeping `show-changes`, `show-gateways-and-servers-task`, `show-unused-objects`, `where-used`) and reword `docs/troubleshooting/checkpoint-api-quirks.md` to document the synchronous `api_call()` + `new-query`/`query-id` cursor pagination model.
- [x] 6.3 Re-point `tests/spec/test_spec_transport_and_tls.py::test_task_based_query_commands_through_api_query_and_fail_on_page_error` from the fabricated task-based `show-logs` mock to `show-changes` and assert `show-logs not in TASK_QUERY_COMMANDS`.

## 7. Script/Gateway Contract Governance (`DA-031`)

- [x] 7.1 Add `EA-035` and `EA-051` to `assumptions` in `openspec/contracts/ScriptRepositoryService.yaml` and record the caller-side non-SIC/foreign-domain filtering precondition and target-404 → `RepositoryScriptError` classification on `run_repository_script`; add `EA-051` to `openspec/contracts/GatewayExecutionService.yaml`. No asset-filtering code or `CachePort` dependency is added to `ScriptRepositoryService`.

## 8. Governance & Quality

- [x] 8.1 Sync `openspec/specs/gateway-topology/spec.md`, `gateway-execution/spec.md`, and `transport-and-tls/spec.md` deltas, run all deterministic rails (ruff, mypy, markdownlint, openspec validate, traceability, contracts, EA, doubles, outbound boundary, NotebookLM determinism), and the pytest + branch-coverage gate.
