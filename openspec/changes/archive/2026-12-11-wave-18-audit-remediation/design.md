# Design

## Context

`arodonata_v2` (`v2.9.0`, `master_v2 @ 779780f`) passes `openspec validate --strict` across all 14 capabilities and maintains hexagonal separation in `core/`. However, the `2612111855` deep audit (`docs/_audit_/2612111855-deep-audit.md`) uncovered **49 findings** and **7 cross-module chains** (`CHAIN-01`..`CHAIN-07`) across the new `v2.9.0` subsystems (`gateway_exec`, `asyncssh_adapter`, `reports/_renderer_pdf.py`, dual-stack topology coalescing) and latent edges in CPCRUD, MCP, TLS, sessions, and cache sync. See `proposal.md` for motivation and scope.

## Goals / Non-Goals

**Goals:**

- Break all 7 compound failure/attack chains (`CHAIN-01`..`CHAIN-07`) at their root architectural boundaries.
- Remediate all 49 confirmed findings (`DA-001`..`DA-049`) without breaking existing `GatewayCliPort` DI, `arodonata-collect-routes-v1` repository scripts, or non-PDF `ChangeReport` formats.
- Consolidate high-duplication hotspots (`gateway_exec` vs. `topology`, `AMgmtClient` internal-IP resolution, `validator.py` + `checkpoint_ops_schema.json`, and HTML/Markdown/PDF report rendering) while adding targeted unit/spec tests to raise pure branch coverage headroom above `85.00%`.

**Non-Goals:**

- Changing `GatewayCommandBundle` public defaults, disabling read-only cross-domain SSH coalescing when SSH succeeds, or altering `cache_control(action="refresh", types=None)` implicit `type_count=1` batching semantics.
- Modifying Check Point `arodonata-collect-routes-v1` external protocol compatibility or altering `int-full` (`b1..b7`) bucket execution behavior.

## Decisions

### D1. Gateway Execution & Topology Shared Primitives (`DA-001`, `DA-002`, `DA-009`, `DA-014`, `DA-023`, `DA-024`, `DA-034`)

- **Shared `core/services/gateway_exec/` Helpers (`DA-034`)**: Extract three internal primitives inside `core/services/gateway_exec/` reused by both `GatewayExecutionService` and `TopologyService` (preserving `core/` hexagonal purity and `GatewayCliPort` DI):
  1. **Gaia Bash Snippet Builders**: Shared `profile_source`, `vsenv_restore_trap`, `vsx_l3_enum_awk`, and `vs_ctx_verify` helpers used by `compiler.py` and `topology/route_scripts.py`.
  2. **`CpridExecutor`**: Unified CPRID inline/repository/`auto` runner with `SessionStateError` dedicated-session retry, `used_sids` bare-SID scrubbing, and cancellation-safe multi-session logout, shared by `CpridGatewayTransport` and `topology/route_executor.py`.
  3. **`VsxNodeCoalescer`**: Separates cross-domain SSH flights (`(mgmt_name, node_key)`) from domain-scoped CPRID fallback flights (`(mgmt_name, domain_name, node_key)`), ensuring a Domain A SSH failure that falls back to CPRID never leaks Domain A's CPRID result or error into Domain B followers (`DA-009`, breaking `CHAIN-01`).
- **Shell Safety & Fail-Closed Outcomes (`DA-001`, `DA-002`, `DA-023`)**:
  - Replace raw `{clean_name}` interpolation in `_emit_explicit_vs_list_block()` (`compiler.py:168-169`) with quoted `$_target_vs`, and validate `vs_name` and `vs_scope` in `compile_adhoc_vs_wrapped_script()` and `run_gateway_script()` via `_validate_vs_scope` / `_UNSAFE_VS_TOKEN_RE` + control/NUL byte rejection (`DA-001`).
  - Capture `_gexec_rc` in `compiler.py:324,328` (preserving partial SGM visibility under `gexec -a` while surfacing error markers when no SGMs succeed), fail closed in `_build_node_result()` (`error_code="bundle_output_malformed"`, enabling fallback) when `cli_res.success` has empty/marker-less `sgms`, fix `orchestrator.py:1039` to `0 if eff_ok else (cli_res.exit_code or 1)`, capture ad-hoc VS wrapper exit codes (`exit "$_adhoc_rc"`), and fold `all(s.success for s in sgms.values())` into `run_gateway_script()` (`DA-002`, breaking `CHAIN-04`).
  - Trigger `slice_sgms_for_vs()` in `orchestrator.py:983,1004` whenever `is_vs_target` holds on a multi-VS bundle (`not strictly vs0-only`), independent of `targets_per_node > 1` (`DA-009`).
  - Catch non-`ServerIdentityError` exceptions in `_execute_over_chain()` across `ssh`, `cprid`, and custom `GatewayTransportPort` branches, converting them into failed `GatewayCliResult` entries so fallback and `TaskGroup` isolation hold (`DA-014`).
  - Fail closed on empty `{}` repository `run-script` payloads (`scripts/execution.py:278` -> `cprid_empty_payload`) and empty/marker-less VSX outputs (`route_executor.py`, `route_collection.py` -> `route_output_malformed`), updating legacy marker-less synthetic fixtures in `tests/unit/test_topology_service.py` (`DA-023`, breaking `CHAIN-05`).
  - Parse `ipv6-nexthop`/`ipv6_nexthop` in `normalizer.py:581` and hydrate inline IPv6 fields (`ipv6_address`, `subnet6`, `mask-length6`, `ipv6-address-first/last`) in `_unpack_topology_raw_object()` (`DA-024`).

### D2. AsyncSSH Adapter Pool & Trust-Store Hygiene (`DA-022`, `DA-029`)

- Add `_closed` flag and synchronize `AsyncSshGatewayCliAdapter.close()` against `_connect_locks` (`asyncssh_adapter.py:622`) so connections completing concurrently with `close()` are immediately closed; initialize `fresh_entry = None` and evict `fresh_entry` on retry `ServerIdentityError` or stale-connection errors; wrap `_extract_key_material()` errors in `TrustStoreError` and translate `asyncssh.HostKeyNotVerifiable` to `ServerIdentityError` fail-closed (`DA-022`, breaking `CHAIN-01`).
- Mirror `adapters/checkpoint/tls.py` POSIX checks for SSH `known_hosts` and TOFU lock paths: nearest-ancestor checks before `0o700` dir creation, `os.lstat` symlink rejection, `{euid, 0}` ownership and no `S_IWGRP | S_IWOTH` (preserving read-only `uid=0` `0444`/`0644` mounts), and `os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW` `0o600` lock files (`DA-029`).

### D3. Transport, TrustStore Locking, TaskWaiter, 3xx Rejection & Internal-IP Fast Path (`DA-008`, `DA-018`, `DA-020`, `DA-026`, `DA-033`, `DA-036`, `DA-042`)

- Add a `threading.RLock` to `TrustStore` guarding `load()`, `entries`, `get()`, `has_fingerprint_anywhere()`, `_refresh_from_disk_if_changed()`, and `record_many()` / `_save_atomic()` (`DA-008`, breaking `CHAIN-03`); move `format_host_port(raw_key)` inside `_read_entries_from_disk()`'s `try` block so invalid keys raise `TrustStoreError` preserving `"No request was sent."` (`DA-036`).
- Exclude `"show-tasks"` alongside `"show-task"` in `AMgmtClient._poll_task_if_needed()` and skip `_unpack_task_details_page()` in `pager.py:234,320` for `"show-tasks"` (`DA-018`).
- Ensure `TaskWaiter.wait_for_tasks()` executes at least one `show-task` poll whenever `task_timeout > 0` instead of sleeping past `deadline` before the first poll (`DA-020`, breaking `CHAIN-07`).
- Check `300 <= status_code < 400` inside `ApiTransport._execute_with_aiohttp()` immediately after reading status headers—closing response/socket and raising `TransportError(phase="post-send", retryable_readonly_read=False)` before reading body bytes (`DA-026`).
- Retain resolved `PinnedTarget` metadata on internal read-only/dedicated sessions so `AMgmtClient.api_call()` (`server_ip is None`) resolves `mds_ip` via `cache.get_domain()` without calling `validate_explicit_server_ip()` / `collect_trusted_hosts()` (`list_sids()` AES-GCM decrypt + `getaddrinfo()`), and skip redundant re-validation on explicit `server_ip` already validated by `get_readonly_session()` (`DA-033`).
- Update `SCN-TRANS-010-2` in `openspec/specs/transport-and-tls/spec.md:268` from `error_code=` to `code="paging_limit_exceeded"` (`DA-042`).

### D4. Sessions, `persist_sid_cache=False`, SessionCleaner & Cleanup Redaction (`DA-019`, `DA-025`, `DA-027`, `DA-040`)

- Route `handle_invalid_credentials`, `fetch_domain_topology_from_mds`, and `collect_trusted_hosts` through `LoginCoordinator.evict_cached_sid` / `list_cached_sids`, and expose an in-memory-aware SID accessor on `AMgmtClient`/`ArodonataClient` so `collect_known_sids()` includes active in-memory read-only SIDs when `persist_sid_cache=False` while keeping zero rows in `arodonata_sid_cache` (`DA-019`, breaking `CHAIN-02`).
- Split `SessionCleaner.cleanup_server_sessions()` into two phases: paginate all `show-sessions` pages with `seen_uids` deduplication first, then run `_discard_and_evict()` over collected targets (`DA-025`, breaking `CHAIN-06`).
- Pass explicit `known_sids` and `label` to all `shielded_best_effort()` calls in `run_write_session_lifecycle()` (`core/context.py:624`) and all 13 cleanup sites (`cpcrud/` + `core/`), setting `ws.discarded = True` only when `discard` returns `success=True` and logging a SID-redacted `WARNING` on failure (`DA-027`, `DA-040`).

### D5. Cache & Sync Discovery, SQL Pushdown, SQLite Listener & Mapper Fidelity (`DA-007`, `DA-013`, `DA-021`, `DA-037`)

- Remove `if m_name in mgmts_with_domains: continue` in `collect_discovery_failures()` (`probe.py:489`), suppressing the System Data failure only when explicit domain names were requested and `explicit_dom_names.issubset(matched_dom_names)` (`DA-007`).
- Store and detach `self._sqlite_connect_listener` in `DatabaseManager.close()` (`event.contains(..., self._sqlite_connect_listener)` -> `event.remove`) so shared external SQLite `AsyncEngine` instances do not accumulate listeners (`DA-013`).
- Push `roles`, `platforms`, and `exclude_global: bool = False` into SQL queries (`get_assets`, `get_objects`, `get_services`) before `LIMIT`, and defer `limit` truncation in `ObjectService` / `ServiceCacheService` until after `WriteSession` overlay merging (`DA-021`).
- Copy `obj.raw_data` in `_cp_object_to_row()` and write `primary_category`, `additional_categories`, `url_list`, `urls_defined_as_regular_expression`, `description`, and `groups` to canonical Check Point keys (`DA-037`).

### D6. Client Redaction & Governance/Docs Alignment (`DA-030`, `DA-041`, `DA-044`, `DA-045`, `DA-046`)

- Pass `known_sids` into `ApiTransport._parse_cp_json_response()`, `DomainService` / `discover_mds_domains()` (including `sys_sid` from `target_resolver.py:211`), and `CacheWarmupCoordinator`, and scrub `error`/`failed_domains` inside `WarmupStatusEntry.model_post_init()` (`DA-030`).
- Sync `AGENTS.md`, `openspec/config.yaml`, `openspec/specs/client-and-facade/spec.md` (`## Purpose`), `src/arodonata/core/ports/__init__.py` (`GatewayTransportPort`, `SshHostKeyVerifier`), `README.md` (`14` specs, `crypto`/`ssh` extras, Bucket 8), `docs/getting-started/index.md`, `docs/development/testing.md`, and `openspec/specs/integration-testing-and-examples/spec.md` (`## Purpose`: `tests/integration/b1..b8`) (`DA-041`, `DA-044`, `DA-045`, `DA-046`).

### D7. CPCRUD Identity Safety, Where-Used Classification, Discard Reporting & Consolidation (`DA-003`, `DA-006`, `DA-031`, `DA-032`, `DA-035`, `DA-048`)

- Pass `strict_name=(verb in ("set", "delete"))` in `_planner_rule_steps.py:614`, compute `has_traffic_fields` via `extract_explicit_rule_action(spec) is not None` + `has_nat_traffic_fields`, and block traffic-tuple fallback matching against unnamed `Any/Any/Any` cleanup rules unless explicit matching traffic fields are present (`DA-003`).
- Enforce authoritative `uid` lookup (`if req_uid: get_*_by_uid(...) elif req_name: get_*_by_name(...)`) across `plan_object_step`, `plan_service_step`, and `plan_group_step` (`DA-006`), and enforce `virt.type == entity_type` in `_HybridStateReaderBase._get_entity_by_uid()` (`DA-035`).
- Derive `rb_type_raw` in `_find_active_where_used_refs()` (`_planner_entity_steps.py:149`) from explicit `rulebase-type`, `rule_obj["type"]`, `layer_val["type"]`, and `where-used` bucket `category` (`https-rules` -> `https`, `threat-prevention-rules` -> `threat`) before name heuristics (`DA-031`).
- Track `discard_attempted` separately from `ws.discarded` in `_execute_domain_batch`, remove the duplicate `_shielded_discard` in `except BaseException` when `finally` already executes, and return redacted failure strings from `_shielded_discard` to emit warning `CPCRUDEvent` and `ApplyReport` warnings (`DA-032`).
- Decompose `validator.py` semantic validation helpers, run shared `_validate_bucket_exclusivity` before `planner._expand_targets`, deduplicate `#/definitions/RuleListCell` in `checkpoint_ops_schema.json`, and add `ignore_warnings`/`set_if_exists` aliases to `GroupOperation` (`DA-048`).

### D8. Rulebase Placeholder, Layer Validation & NAT Filtering (`DA-016`, `DA-028`, `DA-039`)

- Gate `inline_layer_uid` recursion in `number_layer_rulebase()` (`numbering.py:568`) on `expand_placeholders` so `expand_placeholders=False` leaves Global `place-holder` rules unexpanded (`DA-016`).
- Raise `ValidationError` in `rule_to_cpcrud_operation()` (`filter.py:674`) whenever a non-NAT rule lacks non-empty layer metadata instead of guessing `"Network"` (`DA-028`).
- Inspect `original-{field}` and `translated-{field}` in `_rule_ref_values()` (`filter.py:375`) for `source`, `destination`, and `service` (`DA-039`).

### D9. Change Reports PDF Resilience, Early-Stop, WarningCode & Shared Helpers (`DA-005`, `DA-011`, `DA-038`, `DA-043`, `DA-049`)

- Remove `("NOSPLIT", (0, sec_idx), (9, sec_idx + 1))` from `splitInRow=1` PDF rule tables (`DA-005`) and render `warn_tbl` as individual splittable rows with `splitByRow=1, splitInRow=1` on `warn_tbl`, `meta_tbl`, and `banner_tbl` (`DA-011`).
- Require `len(dts) >= 2 and dts[0] > dts[-1]` in `collector.py:81` before `RangeScope` early-stop triggers (`DA-038`).
- Add `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'` to `WarningCode` (`DA-043`), extract shared `_prepare_report_header` and `_render_rule_row_cells` into `_renderer_formatting.py` computing `changed_f` per rule iteration, and add `('\u2022', '-')` to `_ASCII_TRANSLITERATIONS` (`DA-049`).

### D10. MCP Quota/Object Lookup & Replay Harness (`DA-004`, `DA-010`, `DA-012`, `DA-015`, `DA-017`, `DA-047`)

- Normalize/deduplicate explicit `types` in `cache_control(action="refresh")`, enforce `_validate_explicit_fanout_caps`, and pass `type_count=len(normalized_types)` to `_charge_force_fanout_quota()` (`DA-004`, breaking `CHAIN-03`).
- Guard `show_rulebase` exit paths (`rulebase.py:333,340`) with `if not live_domain_refresh: rollback_active_quota_if_needed(live_only=True)` (`DA-010`).
- Route non-UUID `clean_obj_type == "generic-object"` in `live_show_object()` through `show-generic-objects(name=...)` (`DA-015`).
- Indent `m_vsid` parsing inside the `else:` block of `handle_run_script()` in `_replay_run_script.py:131` (`DA-012`); snapshot/restore/reset `_bundle_overrides` and `_sgm_command_overrides` in `_replay_state.py:92` (`DA-017`); and enforce `binding.domain not in ("System Data", dom_name)` on the `handle_show_changes()` range branch (`DA-047`).

## Risks / Trade-offs

- **[Risk] Legacy synthetic VSX unit tests without `===ARODONATA_IP_ROUTE_START===` markers fail under `DA-023` fail-closed parser guards** → Mitigation: Audit and update marker-less synthetic VSX CLI fixtures in `tests/unit/test_topology_service.py` while keeping real Gaia/VSX scripts unchanged (all production scripts already emit the markers).
- **[Risk] `DA-034` shared `CpridExecutor` / `VsxNodeCoalescer` refactor touches both `gateway_exec` and `topology` concurrency paths** → Mitigation: Preserve `arodonata-collect-routes-v1` output shape and `GatewayCliPort` DI signatures, and verify with both `test_topology_*` and `test_gateway_exec_*` suites.
- **[Risk] `DA-003` strict named-delete and `DA-006` authoritative UID lookups break implicit fallback assumptions in permissive tests** → Mitigation: Preserve unnamed traffic-tuple delete when explicit tuple fields are present, and update only tests relying on unsafe missing-name-to-tuple or missing-UID-to-name fallback.
- **[Risk] `DA-033` internal-session `PinnedTarget` fast-path misses an edge case where explicit `server_ip` needs validation** → Mitigation: Bypass `collect_trusted_hosts()` strictly when `server_ip is None` (internal resolved session IP) and keep full `REQ-SESS-008` validation whenever a caller supplies `explicit_server_ip`.
