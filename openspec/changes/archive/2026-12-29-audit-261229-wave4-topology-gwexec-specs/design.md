# Design: Audit Remediation Wave 4 – Dual-Stack Topology Scoring, VSX/SMO Coalescing Isolation & Spec/Contract Governance

## Context

Waves 1–3 sealed MCP/TLS/sessions, discovery/rulebase/cache, and CPCRUD safety. Wave 4 closes the last eight confirmed findings of audit `2612291520`: the dual-stack scoring chain (`DA-003`, `DA-028`), the coalesced VSX/SMO execution paths (`DA-007`, `DA-008`, `DA-024`), the CPRID task decoder spec drift (`DA-020`), and the `show-logs` / script-repository governance surface (`DA-021`, `DA-031`). The `DA-003`/`DA-028` pair is CHAIN-05 (IPv6 gateway blindness), and `DA-007`/`DA-008` compound the same scoring damage in CHAIN-07, so they land in one wave with cross-AF regression tests.

## Goals / Non-Goals

**Goals**

- Make static/live conflict scoring strictly address-family scoped end to end (`find_affected_gateways()`, `_locate_intervals_on_gateway()`, `export_topology_prefixes()`), with same-AF conflicts still penalizing at full strength.
- Preserve integer-zero IPv6 prefix lengths (`::/0` via `prefix-length6: 0`) through static object expansion.
- Decouple a matched Virtual System's slice health from unrelated sibling VS failures while keeping SGM-level errors, failed top-level commands, and missing VSs fail-closed.
- Collapse the four diverged route/VSX marker-validation blocks into one shared fail-closed ladder that accepts bundle-framed output on the SSH-to-inline-CPRID fallback.
- Gate legacy top-level `responseMessage`/`output` synthesis on the complete absence of the `tasks` key.
- Align `EA-011`, the quirks doc, `SCN-TRANS-006-3`, and `TASK_QUERY_COMMANDS` on the synchronous cursor-paginated `show-logs` model (`EA-044`/`EA-045`).
- Record the `EA-035`/`EA-051` MDSM target-ownership governance in the `ScriptRepositoryService` and `GatewayExecutionService` contracts without adding code dependencies.

**Non-Goals**

- Asset/SIC filtering or `CachePort` access inside `ScriptRepositoryService` (`EA-051` explicitly assigns filtering to direct callers), public SDK signature changes, dataset fixture or version edits, `CHANGELOG.md` updates.

## Decisions

### D1 – Per-family live-route evidence (`DA-003`)

The gateway-wide `has_live_routes` boolean stays as a cheap pre-filter, but every consumption site re-scopes it: `_locate_intervals_on_gateway()` computes `af_has_live_routes = has_live_routes and any(e.source_type in LIVE_ROUTE_SOURCES for e in af_entries)` (the `af_entries` filter already isolated `ip_version`), `export_topology_prefixes()` derives `live_afs = {e.ip_version for e in eff_entries if e.source_type in LIVE_ROUTE_SOURCES}` and passes `group[0].ip_version in live_afs` per prefix group, and `_append_conflict_and_drift_deltas()` defensively re-gates on same-family live evidence (including same-family `internal_live_entries`) so any future caller passing a cross-AF flag stays safe. Alternative considered: making `_build_effective_gateway_entries()` return per-AF flags; rejected because it churns the six-tuple contract used by `policy_matcher.py` and `reconciler.py` for three call sites that already filter `af_entries` themselves. A Hypothesis property test pins the metamorphic invariant: IPv4-only live routes never change IPv6 query confidence/deltas (and vice versa).

### D2 – Zero-safe EA-026 key chain (`DA-028`)

`_expand_cp_object()` reuses the existing `normalizer._first_present()` (first value that is neither `None` nor `""`) for the `mask_length6`/`prefix-length6`/`prefix_length6`/`ipv6-prefix-length`/`ipv6_prefix_length` chain instead of a falsy `or` chain. `mask_to_prefix_len(0, max_prefix_len=128)` yields `0`, so `::/0` is emitted with `ip_version=6` bounds untouched.

### D3 – SGM-health vs sibling-VS decoupling (`DA-007`)

`slice_sgms_for_vs()` sets `"success": eff_vs.success and sgm_own_ok` where `sgm_own_ok = (sgm.error is None) and all(c.success for c in sgm.commands.values()) and (sgm.success or any(v is not matched and not v.success for v in sgm.vs_results.values()))`. The final clause is deliberately redundant-safe: a manually constructed `SgmExecutionResult(success=False)` with no failing sibling VS and no SGM error still fails closed (the `any(...)` term is `False`), so the slice can only be rescued when the SGM failure is provably attributable to a sibling VS. Missing VSs and SGM errors already populate `vs_errors` and return `vs_context_error` regardless.

### D4 – Shared route CLI validation ladder (`DA-008` + `DA-024`)

All four transport sites in `route_executor.py` (SSH `str`, SSH `GatewayCliResult`, inline CPRID, repository CPRID) funnel successful execution output through one `_validate_route_cli_output()` ladder: (1) unsuccessful results pass through with caller-composed transport messages; (2) bundle-framed output is accepted with `bundle_stdout` populated; (3) marker-less output for a VS target that expected a repository bundle script fails closed with `vsx_bundle_missing`; (4) single-VS output fails closed on `===ARODONATA_VS_ERROR`, unresolved `vs_name`-only VSIDs, or missing `===ARODONATA_IP_ROUTE_START===`. Per-VS slicing and broken-sibling error isolation remain delegated to `extract_vs_slice_from_bundle()` and the coalescing leader (`SCN-TOPO-022-1`). Alternative considered: adding the bundle check only to `_run_inline_cprid()` (the minimal `DA-008` patch); rejected because `DA-024` showed the four copies had already drifted exactly once, and one ladder is machine-verifiable by the new tests.

### D5 – Task-presence gate for legacy synthesis (`DA-020`)

`decode_cprid_task_output()` wraps its top-level `responseMessage`/`response-message`/`output` extraction in `if "tasks" not in data:`, matching the proven `_decode_run_script_tasks()` guard in `scripts/execution.py` and honoring `SCN-GWEXEC-012-3`/`INV-SCRIPT-003`. Legacy payloads without any `tasks` key keep decoding byte-identically.

### D6 – `show-logs` synchronous model (`DA-021`)

`show-logs` is removed from `TASK_QUERY_COMMANDS`; the four genuine task queries (`show-changes`, `show-gateways-and-servers-task`, `show-unused-objects`, `where-used`) remain. `EA-011`, the quirks doc, and `SCN-TRANS-006-3` are reworded to enumerate the four survivors and point at `EA-044`/`EA-045` for the synchronous `api_call()` + `new-query`/`query-id` cursor model. The spec test is re-pointed from the fabricated task-based `show-logs` mock to `show-changes`, which the pager already supports via the `changes` collection key. No new cursor helper is added (out of scope; direct `api_call()` usage is already documented in `docs/guides/mock-testing-scenarios.md`).

### D7 – Contract governance (`DA-031`)

`ScriptRepositoryService.yaml` gains `EA-035`/`EA-051` in `assumptions` and encodes on `run_repository_script` the caller-side precondition (stateless `ApiPort`-only service; callers must pre-filter non-SIC/foreign-domain targets because multi-target `run-script` fails all-or-nothing with HTTP 404) and the classification guarantee (target-404 → `RepositoryScriptError`, never `RepositoryScriptNotFoundError`). `GatewayExecutionService.yaml` gains `EA-051`. `check_contracts.py` validates the EA references against the registry; zero code changes accompany this.

## Risks / Trade-offs

- The `af_has_live_routes` re-scope only suppresses penalties when the opposite family genuinely has no live routes; gateways that collect live routes in both families keep full conflict sensitivity. Mitigated by the same-AF positive-control assertions in the regression tests.
- The shared ladder changes which message wins for a task-failed-plus-unresolved-VSID payload (`run-script task did not succeed` now composes at transport level); no caller branches on that text, and error codes stay stable.
- Removing `show-logs` from `TASK_QUERY_COMMANDS` would break any hypothetical caller using `api_query('show-logs')`; per `EA-044`/`EA-045` such calls already fail with HTTP 400 on real servers and contract-checked mocks, so the removal converts a silent-mock-pass into an honest fast failure.
