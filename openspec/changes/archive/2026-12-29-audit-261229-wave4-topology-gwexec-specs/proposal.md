# Proposal: Audit Remediation Wave 4 – Dual-Stack Topology Scoring, VSX/SMO Coalescing Isolation & Spec/Contract Governance

## Why

Deep audit `2612291520` (Tier 3) confirmed eight remaining defects in the dual-stack topology scoring chain, the coalesced VSX/SMO execution paths, and the `show-logs` / `ScriptRepositoryService` governance surface that Waves 1–3 did not touch:

- **Cross-AF live-route penalties blind dual-stack IPv6 gateways (`DA-003`, HIGH, CHAIN-05)**: `_build_effective_gateway_entries()` and `_evaluate_gateway_candidate()` compute a single gateway-wide `has_live_routes` flag, so on a gateway with IPv4-only collected live routes every static IPv6 prefix is falsely hit with `conflict_missing_in_live_routes` (`-0.35`), dropping valid IPv6 candidates below `min_confidence` and polluting `export_topology_prefixes()` (violates INV-8 IPv4/IPv6 AF isolation).
- **Falsy `or` chain drops `::/0` static IPv6 coverage (`DA-028`, LOW, CHAIN-05)**: `_expand_cp_object()` resolves the EA-026 IPv6 prefix-length keys with `a or b or c`, so a `::/0` network encoded with integer `0` (`prefix-length6: 0` / `ipv6-prefix-length: 0`) evaluates falsy and the interval is silently dropped before persistence.
- **One broken sibling VS poisons every healthy Virtual System (`DA-007`, HIGH, CHAIN-07)**: `slice_sgms_for_vs()` conjoins the matched VS slice with the chassis-wide `sgm.success` (itself the conjunction over ALL `vs_results`), so a single failing VS on a VSX/VSNext chassis fails every healthy targeted VS with `success=False, error_code=None`.
- **SSH-to-inline-CPRID fallback breaks coalesced VSX/SMO targets (`DA-008`, HIGH + `DA-024`, MEDIUM, CHAIN-07)**: `_run_inline_cprid()` omitted `VSX_BUNDLE_START_MARKER` handling (unlike the SSH and repository-CPRID sites) and applied single-VS `has_vs_err`/`missing_vsid_res` checks, flipping valid bundle-framed multi-VS output to fatal `vsx_bundle_run_failed` for the leader and all healthy siblings; the four copy-pasted marker-validation blocks had already diverged.
- **Top-level `responseMessage` synthesis violates SCN-GWEXEC-012-3 (`DA-020`, MEDIUM)**: `decode_cprid_task_output()` fell through to top-level `responseMessage`/`output` extraction whenever `stdout_parts` was empty, even with a present `tasks` key, synthesizing spoofed stdout for payloads like `{"tasks": [{"status": "failed", "task-details": [None]}], "output": "ok"}`.
- **Contradictory `show-logs` execution model (`DA-021`, MEDIUM, ALIGN_BOTH)**: `EA-011`, `checkpoint-api-quirks.md`, `SCN-TRANS-006-3`, and `TASK_QUERY_COMMANDS` treated `show-logs` as a task-poll query, directly contradicting `EA-044`/`EA-045`, the bundled `v1.9`..`v2.2` schema, and `REQ-ITEST-060`, which establish synchronous `ShowLogsReply` with `new-query`/`query-id` cursor pagination rejecting `offset`/`limit`/`details-level` (live servers and contract-checked mocks fail `api_query('show-logs', ...)` with HTTP 400).
- **Script repository contract omits MDSM target-ownership governance (`DA-031`, LOW)**: `ScriptRepositoryService.yaml` listed only `EA-016`/`EA-030` and never recorded the caller-side non-SIC/foreign-domain filtering precondition or the target-404 → `RepositoryScriptError` classification (`EA-035`, `EA-051`), and `GatewayExecutionService.yaml` omitted `EA-051` despite `EA-051.refs`.

## What Changes

1. **Address-Family-Scoped Live-Route Evidence (`DA-003`)**: `_locate_intervals_on_gateway()` derives `af_has_live_routes` from the queried family's entries, `export_topology_prefixes()` computes `live_afs` and passes `has_live_routes=(group[0].ip_version in live_afs)` per exported prefix, and `_append_conflict_and_drift_deltas()` defensively re-gates on same-family live evidence.
2. **Zero-Prefix-Safe IPv6 Expansion (`DA-028`)**: `_expand_cp_object()` resolves the EA-026 prefix-length key chain via `_first_present()` so integer `0` is kept and `::/0` survives ingestion.
3. **Sibling-VS Isolation in VS Slicing (`DA-007`)**: `slice_sgms_for_vs()` computes `sgm_own_ok` (SGM error + top-level command health + sibling-failure attribution) instead of conjoining the chassis-wide `sgm.success`, keeping SGM-level errors, failed top-level commands, and missing VSs fail-closed.
4. **Shared Fail-Closed Route CLI Validation Ladder (`DA-008` + `DA-024`)**: One `_validate_route_cli_output()` ladder now serves all four route-collection transport sites (SSH `str`, SSH `GatewayCliResult`, inline CPRID, repository CPRID); successful bundle-framed output is accepted with `bundle_stdout` populated before the single-VS marker checks, delegating per-VS slicing to `extract_vs_slice_from_bundle()`.
5. **Task-Presence-Gated Legacy Decoding (`DA-020`)**: `decode_cprid_task_output()` runs legacy top-level `responseMessage`/`response-message`/`output` synthesis only when the `tasks` key is entirely absent, matching `_decode_run_script_tasks()`.
6. **`show-logs` Governance Alignment (`DA-021`)**: `show-logs` is removed from `TASK_QUERY_COMMANDS` (pager), `EA-011`, `checkpoint-api-quirks.md`, and `SCN-TRANS-006-3`; the quirks doc documents its synchronous `api_call()` + `new-query`/`query-id` cursor model (`EA-044`/`EA-045`), and the transport spec scenario exercises the four genuine task queries.
7. **Script/Gateway Contract Governance (`DA-031`)**: `ScriptRepositoryService.yaml` gains `EA-035`/`EA-051` assumptions plus the caller-side non-SIC/foreign-domain filtering precondition and target-404 classification on `run_repository_script`; `GatewayExecutionService.yaml` gains `EA-051`. No asset-filtering code or `CachePort` dependency is added to `ScriptRepositoryService`.

## Capabilities

### Modified Capabilities

- `gateway-topology`: Per-address-family live-route conflict scoring and zero-safe IPv6 prefix-length expansion (`REQ-TOPO-032`); SSH-to-inline-CPRID fallback accepts VSX-bundle-framed output through one shared fail-closed validation ladder (`REQ-TOPO-022`).
- `gateway-execution`: Healthy Virtual System slicing survives broken sibling VS results while SGM-level failures stay fail-closed (`REQ-GWEXEC-010`).
- `transport-and-tls`: `SCN-TRANS-006-3` enumerates only genuine task-based query commands; synchronous cursor-paginated `show-logs` is excluded (`REQ-TRANS-006`).

## Impact

- **Files modified**: `src/arodonata/core/services/topology/scoring.py`, `objects.py`, `route_executor.py`, `src/arodonata/core/services/gateway_exec/parser.py`, `_cprid_executor.py`, `src/arodonata/adapters/checkpoint/pager.py`, `openspec/external-assumptions.yaml` (`EA-011`), `docs/troubleshooting/checkpoint-api-quirks.md`, `openspec/contracts/ScriptRepositoryService.yaml`, `openspec/contracts/GatewayExecutionService.yaml`, plus targeted spec/unit tests.
- **Hexagonal boundaries**: Preserved (`ScriptRepositoryService` stays a stateless `ApiPort`-only wrapper; no `CachePort`/asset-filtering dependencies added).
- **API surface**: No public SDK signature changes; `show-logs` leaves `TASK_QUERY_COMMANDS` (it was already unusable through `api_query()` against real servers per `EA-044`/`EA-045`), and route-CLI error text stays byte-identical across transports.
- **Non-Goals**: Wave 1–3 findings, optional Wave 5 (`DA-027`, `DA-032`–`DA-034`), `tests/fixtures/enterprise_raw_dataset/` changes, asset-filtering code in `ScriptRepositoryService`, version bumps, and `CHANGELOG.md` edits.
