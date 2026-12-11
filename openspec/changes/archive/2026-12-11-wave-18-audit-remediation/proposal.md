# Proposal

## Why

A `standard`-mode `neon` deep audit (`2612111855`) on `master_v2` (`779780f`, `v2.9.0`) (`docs/_audit_/2612111855-deep-audit.md`, `79.5%` file coverage) confirmed **49 findings** (`9` high, `25` medium, `15` low) and **7 cross-module compound chains** (`CHAIN-01`..`CHAIN-07`) concentrated across the newly introduced `v2.9.0` subsystems (`gateway_exec`, `asyncssh_adapter`, `reports/_renderer_pdf.py`, dual-stack topology coalescing) alongside latent CPCRUD, MCP quota, and TLS/session edge cases. Remediating all 49 findings in Wave 18 resolves every confirmed security, concurrency, fail-open, cross-domain leakage, CPCRUD safety, PDF layout, MCP quota, spec-drift, and refactoring issue in one traceable OpenSpec change while strengthening pure branch coverage headroom above the `85.00%` gate (currently `85.21%`).

## What Changes

1. **Gateway Execution & AsyncSSH Hardening (`DA-001`, `DA-002`, `DA-014`, `DA-022`, `DA-029`, `DA-034`)**:
   - Eliminate OS command injection (`CWE-78`) in `_emit_explicit_vs_list_block()` by quoting `$_target_vs` instead of raw `{clean_name}` interpolation and validating `vs_name`/`vs_scope` in `compile_adhoc_vs_wrapped_script()` and `run_gateway_script()` (`DA-001`).
   - Stop `GatewayExecutionService` from failing open (`success=True, exit_code=0`) on failed `gexec`, malformed/empty bundle output, VS-wrapped ad-hoc script failures, or single-VS slicing omissions (`DA-002`, `DA-009`).
   - Catch non-identity exceptions from custom `GatewayTransportPort.execute()` implementations inside `_execute_over_chain()` so transport fallback and fleet `TaskGroup` fault isolation hold (`DA-014`).
   - Fix `AsyncSshGatewayCliAdapter` close/connect pool races, evict failed retry connections, wrap key-extraction errors into `TrustStoreError`, translate `asyncssh.HostKeyNotVerifiable` into `ServerIdentityError` fail-closed (`DA-022`), and enforce POSIX symlink, ownership, and `0o600`/`0o700` permission checks on SSH `known_hosts` and TOFU lock files (`DA-029`).

2. **Gateway Topology Coalescing, Fail-Closed Route Guards & IPv6 Normalization (`DA-009`, `DA-023`, `DA-024`, `DA-034`)**:
   - Isolate cross-domain SSH coalescing from domain-scoped CPRID fallback so leader SSH failures never leak Domain A CPRID results or failures into Domain B followers (`DA-009`).
   - Fail closed on empty `{}` repository `run-script` payloads and empty/marker-less VSX route outputs instead of wiping cached live routes (`DA-023`).
   - Parse `ipv6-nexthop`/`ipv6_nexthop` in VSX static route normalization and hydrate inline IPv6 fields in `_unpack_topology_raw_object()` (`DA-024`).
   - Consolidate duplicated Gaia bash snippet builders, CPRID execution, and SSH/CPRID `VsxNodeCoalescer` primitives between `gateway_exec` and `topology` (`DA-034`).

3. **Transport, TrustStore Concurrency, TaskWaiter, 3xx Handling & Hot-Path Validation (`DA-008`, `DA-018`, `DA-020`, `DA-026`, `DA-033`, `DA-036`, `DA-042`)**:
   - Serialize `TrustStore` reads, iterations, stat-gated reloads, and writes with a `threading.RLock` across `asyncio.to_thread` workers (`DA-008`), and move `format_host_port(raw_key)` inside the `ConfigurationError -> TrustStoreError` guard (`DA-036`).
   - Exclude `show-tasks` alongside `show-task` in `AMgmtClient._poll_task_if_needed()` and `_unpack_task_details_page()` (`DA-018`).
   - Guarantee at least one `show-task` poll for any positive `task_timeout` in `TaskWaiter.wait_for_tasks()` (`DA-020`).
   - Reject HTTP `3xx` redirects immediately in `ApiTransport._execute_with_aiohttp()` before reading response bodies (`DA-026`).
   - Retain resolved `PinnedTarget` metadata on internal sessions so `AMgmtClient.api_call()` avoids tautological full-table `get_domains` + `list_sids` AES-GCM decryption and `getaddrinfo()` calls on every page (`DA-033`).
   - Align `SCN-TRANS-010-2` with `ApiQueryResult(code="paging_limit_exceeded")` (`DA-042`).

4. **Sessions, `persist_sid_cache=False` Consistency, SessionCleaner & Cleanup Redaction (`DA-019`, `DA-025`, `DA-027`, `DA-040`)**:
   - Route `handle_invalid_credentials`, `fetch_domain_topology_from_mds`, `collect_trusted_hosts`, and `collect_known_sids()` through `persist_sid_cache`-aware helpers so `persist_sid_cache=False` retains full eviction, trusted-host resolution, and active SID redaction (`DA-019`).
   - Separate read-only `show-sessions` pagination from live `discard` mutations in `SessionCleaner.cleanup_server_sessions()` to prevent mid-pagination offset skipping (`DA-025`).
   - Pass explicit `known_sids` and descriptive `label`s across `run_write_session_lifecycle()` and all 13 `shielded_best_effort()` cleanup sites, inspecting `discard` `ApiCallResult.success` and logging SID-redacted warnings on failure (`DA-027`, `DA-040`).

5. **Cache & Sync Discovery Failures, SQL Pushdown, Overlay Limits, Mapper Fidelity & SQLite Listeners (`DA-007`, `DA-013`, `DA-021`, `DA-037`)**:
   - Surface `show-domains` discovery failures in `collect_discovery_failures()` even when cached or partial domains exist for a server (`DA-007`).
   - Detach the SQLite `connect` busy-timeout event listener in `DatabaseManager.close()` to stop leaking listeners on shared external `AsyncEngine` instances (`DA-013`).
   - Push `roles`, `platforms`, and `exclude_global` filters into SQL before `LIMIT` and defer `limit` truncation until after `WriteSession` overlay merging (`DA-021`).
   - Preserve `application-site*`, `description`, and `groups` fields in `_cp_object_to_row()` when `CPObject` instances are constructed or copied directly without `raw_data` (`DA-037`).

6. **Client Facade Redaction & Governance/Docs Alignment (`DA-030`, `DA-041`, `DA-044`, `DA-045`)**:
   - Scrub bare SIDs across `ApiTransport._parse_cp_json_response()`, `DomainService` / `discover_mds_domains()`, and `CacheWarmupCoordinator` / `WarmupStatusEntry` (`DA-030`).
   - Update `AGENTS.md`, `openspec/config.yaml`, `client-and-facade/spec.md`, `ports/__init__.py`, `README.md`, and `docs/getting-started/index.md` for `14` OpenSpec capabilities, `GatewayTransportPort` / `SshHostKeyVerifier`, and `arodonata[crypto]` / `arodonata[ssh]` extras (`DA-041`, `DA-044`, `DA-045`).

7. **CPCRUD Rule/Entity Identity Safety, Where-Used Classification, Discard Reporting & Validator Consolidation (`DA-003`, `DA-006`, `DA-031`, `DA-032`, `DA-035`, `DA-048`)**:
   - Enforce `strict_name` on named `set`/`delete` rule steps, compute `has_traffic_fields` via `extract_explicit_rule_action()` and NAT equivalents, and guard unnamed cleanup rules against accidental tuple deletion (`DA-003`).
   - Make explicit `uid` authoritative without falling back to `name` in `plan_object_step`, `plan_service_step`, and `plan_group_step` (`DA-006`), and enforce `entity_type` parity on `_HybridStateReaderBase._get_entity_by_uid()` (`DA-035`).
   - Classify `https-rules` and `threat-prevention-rules` accurately in `_find_active_where_used_refs()` (`DA-031`).
   - Track `discard_attempted` separately from `ws.discarded`, eliminate duplicate `except` + `finally` discards, and emit visible warning events/report entries on discard failure (`DA-032`).
   - Decompose `validator.py` semantic checks, share bucket exclusivity with `planner.py`, and deduplicate `RuleListCell` + `GroupOperation` attributes in `checkpoint_ops_schema.json` (`DA-048`).

8. **Rulebase Placeholder Expansion, Non-NAT Layer Validation & NAT UID Filtering (`DA-016`, `DA-028`, `DA-039`)**:
   - Respect `expand_placeholders=False` in `number_layer_rulebase()` even when a Global `place-holder` rule carries `inline_layer_uid` (`DA-016`).
   - Fail closed with `ValidationError` in `rule_to_cpcrud_operation()` when non-NAT rules lack non-empty layer metadata instead of defaulting to `"Network"` (`DA-028`).
   - Extract `original-*` and `translated-*` NAT references in `_rule_ref_values()` for UID-based filtering (`DA-039`).

9. **Change Reports PDF Resilience, Early-Stop Pagination, WarningCode Parity & Renderer Consolidation (`DA-005`, `DA-011`, `DA-038`, `DA-043`, `DA-049`)**:
   - Remove unsafe `NOSPLIT` pairing on `splitInRow=1` rule tables (`DA-005`) and render PDF warning entries as individually splittable rows (`DA-011`) to prevent infinite loops and `LayoutError` crashes.
   - Require `len(dts) >= 2 and dts[0] > dts[-1]` before triggering `RangeScope` early-stop pagination (`DA-038`).
   - Add `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'` to `WarningCode` (`DA-043`) and consolidate duplicated header/row rendering across HTML, Markdown, and PDF renderers (`DA-049`).

10. **MCP Quota/Object Lookup & Replay Harness/Docs Alignment (`DA-004`, `DA-010`, `DA-012`, `DA-015`, `DA-017`, `DA-046`, `DA-047`)**:
    - Validate `types` caps and charge `type_count` proportional live quota in MCP `cache_control(action="refresh")` (`DA-004`).
    - Preserve live/general quota in MCP `show_rulebase` when `live_domain_refresh` or DB queries execute (`DA-010`).
    - Route non-UUID `generic-object` lookups in `live_show_object()` through `show-generic-objects(name=...)` (`DA-015`).
    - Fix `m_vsid` `UnboundLocalError` in `_replay_run_script.py` on inline execution bundles (`DA-012`), include `_bundle_overrides` and `_sgm_command_overrides` in `FileReplayApiMock` snapshot/restore/reset (`DA-017`), enforce domain binding on `handle_show_changes()` range queries (`DA-047`), and document Bucket 8 / `int-8` / `int-inventory` / `int-ro` / `int-smoke-rw` consistently (`DA-046`).

## Capabilities

### Modified Capabilities

- `gateway-execution`: Add `REQ-GWEXEC-008` (`SCN-GWEXEC-008-1`..`4`) covering shell-injection-safe VS scope compilation, fail-closed `gexec`/bundle/adhoc outcomes and single-VS slicing, custom transport exception isolation, SSH close/retry pool safety, fail-closed `HostKeyNotVerifiable`, and POSIX `known_hosts`/TOFU lock hardening.
- `gateway-topology`: Add `REQ-TOPO-035` (`SCN-TOPO-035-1`..`3`) covering domain-isolated CPRID fallback under cross-domain SSH coalescing, fail-closed empty `{}`/marker-less route outputs, and VSX IPv6 static-route/inline-object normalization.
- `transport-and-tls`: Modify `REQ-TRANS-010` (`SCN-TRANS-010-2` to assert `ApiQueryResult(code="paging_limit_exceeded")`); add `REQ-TRANS-015` (`SCN-TRANS-015-1`..`3`) covering thread-safe `TrustStore` locking and key normalization, `show-tasks` / `TaskWaiter` short-timeout polling, pre-body `3xx` rejection, and fast-path internal `PinnedTarget` reuse.
- `sessions-and-mdm`: Add `REQ-SESS-024` (`SCN-SESS-024-1`..`3`) covering `persist_sid_cache=False` in-memory SID parity across eviction/trust/redaction, two-phase `SessionCleaner` pagination, and uniform `known_sids` / `discard` failure handling in write-session cleanup.
- `cache-and-sync`: Add `REQ-CACHE-030` (`SCN-CACHE-030-1`..`3`) covering `collect_discovery_failures()` partial-cache preservation, SQL-pushed filters with post-overlay `limit`, SQLite `connect` listener detachment on `close()`, and lossless `CPObject` mapper round-trips.
- `client-and-facade`: Add `REQ-CLIENT-025` (`SCN-CLIENT-025-1`..`2`) covering `known_sids` redaction across domain discovery and `CacheWarmupCoordinator`/`WarmupStatusEntry`, plus `GatewayTransportPort`/`SshHostKeyVerifier` governance port-list parity.
- `cpcrud`: Add `REQ-CPCRUD-031` (`SCN-CPCRUD-031-1`..`4`) covering `strict_name`/explicit-traffic-tuple rule safety, authoritative entity UID lookups and type-checked virtual overlays, `https`/`threat` `where-used` classification, single-attempt discard warnings, and schema/validator consolidation.
- `rulebase-and-numbering`: Add `REQ-RULE-017` (`SCN-RULE-017-1`..`3`) covering `expand_placeholders=False` with Global `inline_layer_uid`, fail-closed non-NAT missing layer validation, and NAT `original-*`/`translated-*` UID filtering.
- `change-reports`: Add `REQ-REPORT-014` (`SCN-REPORT-014-1`..`3`) covering large-rule and multi-warning PDF rendering resilience, strictly-descending `RangeScope` early-stop pagination, `WarningCode` completeness, and shared renderer helpers.
- `mcp-server`: Add `REQ-MCP-024` (`SCN-MCP-024-1`..`3`) covering `cache_control(action="refresh")` `types` caps and `type_count` quota, `show_rulebase` quota retention on live/DB work, and non-UUID `generic-object` routing.
- `integration-testing-and-examples`: Add `REQ-ITEST-035` (`SCN-ITEST-035-1`..`2`) covering inline bundle `run-script` replay, `FileReplayApiMock` override snapshot/restore/reset, `show-changes` range domain-binding parity, and Bucket 8 documentation alignment.

## Impact

- **Codebase**: `src/arodonata/{adapters/checkpoint,adapters/ssh,adapters/storage,client,core/services,core/ports,cpcrud,mcp,reports,rulebase,testing}/`, `AGENTS.md`, `README.md`, `openspec/config.yaml`, `docs/getting-started/index.md`, `docs/development/testing.md`, `docs-notebooklm/*`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` for all `33` new scenarios (`SCN-GWEXEC-008-1`..`SCN-ITEST-035-2`) plus updated `SCN-TRANS-010-2` and marker-bearing legacy VSX test fixtures.
