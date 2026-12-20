# Proposal: Audit Remediation Wave 1 – Topology External Reconciliation, WriteSession Integrity, MCP Quota & Planner Guards

## Why

The deep audit (Wave 1, base `v2.11.0` @ `25d2687`) confirmed a cluster of core-correctness defects that silently weaken verified invariants: the topology reconciler skips ALL `topology_zone="external"` live routes before the `missing_in_topology` emission site (violating `REQ-TOPO-044`, masked by a test fixture that tagged an external-interface route as `internal`); `WriteSession.mark_publish_indeterminate()` contradicts `WriteSession.yaml` (`clears dirty flag`); a 50 ms cancel-drain window in `_await_shielded_step()` silently absorbs outer `CancelledError`; pre-send rollback rules diverge between `AMgmtClient.api_call()` and `ClientLifecycleMixin.api_call()`; `open_api_write_session()` sessions never learn their `session_uid` so in-block manual self-discard is never checkpointed; and smaller integrity gaps in topology scoring, MCP cross-scope quota charging, CPCRUD `res_map` empty-key pollution, pager positional identity, and SID-redaction completeness.

## What Changes

- **Topology reconciler external reconciliation (`DA-001`, MEDIUM, `REQ-TOPO-044`)**: Phase 3 of `_reconcile_gateway_topology` skips only full-span default routes (`prefix_len == 0`, `0.0.0.0/0` / `::/0`, already handled by Phase 1) on `topology_zone="external"` entries; non-default live routes on external interfaces now proceed through `same_if_static_idx.covers(...)` and emit `missing_in_topology` (honoring annotation suppression and `trust_static_topology=False`). The `SCN-TOPO-044-1` test fixture is de-masked so the external-interface route genuinely carries `topology_zone="external"`, plus a new default-route skip regression.
- **Topology scoring `has_live_routes` consistency (`DA-010`, LOW, `REQ-TOPO-013`)**: `_build_effective_gateway_entries()` computes `has_live_routes` from annotation-`ignore`-filtered entries so the default and `source_types` paths agree; unit coverage added.
- **`WriteSession` & `context.py` integrity (`DA-014` MEDIUM; `DA-009`, `DA-011`, `DA-022`, `DA-023` LOW; `REQ-SESS-028`)**:
  - `mark_publish_indeterminate()` clears `has_uncommitted_writes` (matching `WriteSession.yaml` line 53) while preserving the `PUBLISH_INDETERMINATE` no-discard invariant.
  - `_await_shielded_step()` captures outer cancellation arriving during the 50 ms drain window into `pending_cancel` instead of `suppress(asyncio.CancelledError)`.
  - `begin_mutation()` snapshots `_last_checkpoint`; `finish_mutation(presend_failed=True)` rollback restores it so a rolled-back pre-send failure cannot erase a valid in-block checkpoint.
  - Unified pre-send rollback predicate (`TransportError` with `request_sent=False`; `RateLimitTimeoutError` qualifies as a provably pre-send `TransportError`; `ServerIdentityError` stays confirmed-dirty per ADR-011 "restore only on pre-send TransportError(request_sent=False)" and "never suppress ServerIdentityError") shared by `adapters/checkpoint/client.py` and `client/lifecycle.py`; dead `restore_clean_after_presend_failure()` removed.
  - `open_api_write_session()` accepts optional `session_uid` and, when absent, resolves it via a bare `show-session` self-query on the dedicated SID **inside the lifecycle-protected region** (fail-safe: stays `None` when unsupported; cancellation still triggers shielded logout), so in-block manual self-discard with explicit `uid` is checkpointed (including `scripts/service.py`). `ApiPort.create_dedicated_session()` keeps its 2-tuple return signature.
- **Session guard self-exclusion (`DA-003`, LOW, `REQ-ITEST-027`)**: `examples/_session_guard.py` `_discard_open_sessions()` resolves the guard session's own `uid` via `show-session` and excludes by `uid` instead of the dead `uid == sid` comparison; unit test added.
- **CPCRUD planner empty-key `res_map` pollution (`DA-005`, LOW, `REQ-CPCRUD-022`)**: guard `res_map[req_name]` writes at `_planner_entity_steps.py` (object + service auto-name reuse branches) and the `_planner_diff.py` reuse branch so an empty `req_name` never registers a `""` key (consistent with `_planner_object_matching.py`); regression test added.
- **MCP live-quota cross-scope upgrade (`DA-007`, LOW, `REQ-MCP-019`)**: `search_objects` / `query_objects` compute the final effective `eff_mode` across all requested scopes first, then charge every scope against that `eff_mode` so a stale scope upgraded to live sync is never under-charged; regression test added.
- **Pager positional fallback & defensive SID redaction (`DA-012`, `DA-020`, `DA-021`, LOW)**:
  - `adapters/checkpoint/pager.py` uses positional identity (`__idx_{offset+idx}`) for task-query collections lacking stable `uid`/`id` so duplicate `(type, name)` entries cannot false-positive `paging_inconsistent`.
  - `core/services/topology/route_collection.py` `_make_leader_error()` calls `redact_sid(raw_leader_err, known_sids=known_sids)` unconditionally (defensive header redaction even with an empty `known_sids` list).
  - `reports/models.py` `RenderOptions` header sanitization: simplify the no-op ternary to `str(v)` (implementation-only cleanup, no behavior change, no spec delta).

## Capabilities

### New Capabilities

None – this is a correctness remediation within existing capabilities.

### Modified Capabilities

- `gateway-topology`: `REQ-TOPO-044` (Phase 3 external-interface reconciliation narrowed to default routes only), `REQ-TOPO-013` (`has_live_routes` derived from annotation-filtered entries), `REQ-TOPO-028` (coalescing-leader `error_message` redaction unconditional).
- `sessions-and-mdm`: `REQ-SESS-028` (`mark_publish_indeterminate` clears dirty flag; cancel capture during drain window; pre-send checkpoint restoration; unified pre-send rollback rule; `open_api_write_session` `session_uid` resolution).
- `cpcrud`: `REQ-CPCRUD-022` (empty `req_name` never pollutes `name_resolutions`/`res_map`).
- `mcp-server`: `REQ-MCP-019` (`search_objects`/`query_objects` charge every scope against the final effective `eff_mode`).
- `transport-and-tls`: `REQ-TRANS-006` (task-query collections without stable `uid` use positional identity; no false-positive `paging_inconsistent` on duplicate `(type, name)`).
- `integration-testing-and-examples`: `REQ-ITEST-027` (session guard self-exclusion by resolved `uid`).

## Impact

- **Source files**: `core/services/topology/reconciler.py`, `core/services/topology/scoring.py`, `core/services/topology/route_collection.py`, `core/context.py`, `adapters/checkpoint/client.py`, `adapters/checkpoint/pager.py`, `client/lifecycle.py`, `cpcrud/_planner_entity_steps.py`, `cpcrud/_planner_diff.py`, `mcp/tools/objects.py`, `reports/models.py`, `examples/_session_guard.py`
- **Contracts**: `openspec/contracts/WriteSession.yaml` already specifies the `mark_publish_indeterminate` dirty-flag clear – code aligns to contract; dead `restore_clean_after_presend_failure()` removed from the public surface.
- **Tests**: `tests/unit/test_topology_routing_defined_semantics.py` (de-masked `SCN-TOPO-044-1` + new skip regression), `tests/unit/test_context_and_models.py` (WriteSession integrity), `tests/unit/test_examples_and_guard.py` (guard uid exclusion), CPCRUD planner + MCP quota + pager regression tests.
- **Public API**: No signature breaks. `ApiPort.create_dedicated_session()` 2-tuple return unchanged. `open_api_write_session()` gains an optional keyword `session_uid`.
- **External assumptions**: EA-050 (new, unverified) – a no-uid `show-session` returns the caller's own session and its response `uid` (when present) identifies it; consumers treat resolution as a best-effort hint and fail safe. All other fixes operate on already-consumed Check Point response fields and the existing error taxonomy.
- **Documentation**: `docs-notebooklm/*` and plugin references rebuilt if public SDK surface text changes (`open_api_write_session` signature).
