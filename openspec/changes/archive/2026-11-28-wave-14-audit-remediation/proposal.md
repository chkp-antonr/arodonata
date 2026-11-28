# Proposal

## Why

The `2611281902` full-repository deep audit (`docs/_audit_/2611281902-deep-audit.md`) of `arodonata_v2` (`master_v2` @ `5a241c3`, `79.5%` file coverage, `0` security blind spots) confirmed **35 findings** (`11` high, `19` medium, `5` low; `28` bug/security + `2` OpenSpec drift + `5` refactorings) and **9 compound cross-module chains** (`CHAIN-01`–`CHAIN-09`) spanning TLS pinning, session lifecycle, pagination bounds, database lock error handling, domain sync cooldowns, gateway topology, rulebase matching, change reports, CPCRUD staging/planning, MCP quota enforcement, skill CLI installation, and replay testing. Remediating all 35 findings in Wave 14 eliminates every confirmed security, concurrency, spec-drift, and high-ROI refactoring issue in one traceable OpenSpec change.

## What Changes

1. **Transport, TLS Pinning, Pagination Bounds, Session Lifecycle & Telemetry Scrubbing (`DA-001`, `DA-005`, `DA-008`, `DA-012`, `DA-016`, `DA-027`, `DA-028`, `DA-030`, `DA-031`)**:
   - Forward `settings.mgmt_port` as `default_port` to `TrustPolicy` (`DA-008`), preserve `raw_target_ip` / `tls_identity_host` on explicit-SID `api_call(..., server_ip=None)` (`DA-005`), route `LoginCoordinator` HTTP-response failover and cold-cache hostname detection through `resolve_target_ips()` + `resolve_tls_identity_host()` (`DA-001`), key `fetch_domain_topology_from_mds()` rate-limiter slots on resolved `sys_ip` (`DA-027`), and consolidate target-IP/TLS-identity resolution behind a unified `PinnedTarget` helper (`DA-028`).
   - Enforce `max_pages` and `max_objects` inside `paginate_objects()` boundary-swap recovery (`DA-012`), wrap `AMgmtClient.close()` and `ClientLifecycleMixin.close()` teardown in `try/finally` with per-server error isolation in `logout_all()` (`DA-016`), return `False` with a scrubbed warning when `show-sessions` returns `success=False` (`DA-030`), and recurse into `BaseExceptionGroup.exceptions` in `_sanitize_exception_chain()` while expanding `is_sensitive_key()` and `_SID_JSON_RE` (`DA-031`).
2. **Storage Lock Fail-Fast, Discovery Cooldown, Bounded `show-changes`, Multi-Domain `query_objects` & `scripts/` Decomposition (`DA-011`, `DA-017`, `DA-020`, `DA-023`, `DA-035`)**:
   - Re-raise non-transient `(OperationalError, DBAPIError)` failures immediately in `SqlLockAdapter` (`DA-011`), evaluate the 5-second `_last_failed_at` cooldown ahead of `_invalidated_servers` in `DomainListRefreshTracker.needs_refresh()` (`DA-020`), enforce an explicit `MAX_SHOW_CHANGES_PAGES` cap in `try_incremental_sync()` (`DA-023`), forward `domains=[...]` into `describe_objects_impl()` and derive `cache_domain_filter` in `query_objects_impl()` (`DA-017`), and decompose 1,128-LOC `script_service.py` into `core/services/scripts/` behind a re-export shim (`DA-035`).
3. **Gateway Topology SID Scrubbing, Gateway-Wide Annotations, VSX Failure Classification & Orchestration Refactoring (`DA-009`, `DA-024`, `DA-029`, `DA-032`)**:
   - Centralize server-scoped `known_sids` collection (cached RO SIDs + `get_write_session(mgmt_name=mgmt_name)`) across `sync/probe.py`, `sync/coordinator.py`, and all topology handlers with early `used_sids` capture (`DA-009`), index and look up `('*', '*')` `TopologyAnnotation` disposition and IPAM fields (`DA-024`), return `'vsx_bundle_run_failed'` instead of `'vs_context_error'` on failed `error_code=None` bundle tasks while removing dead code (`DA-032`), and refactor high-branching topology orchestration hotspots (`DA-029`).
4. **Rulebase UID-Strict Layer Lookup, Explicit Global Metadata & Report Fallback Consolidation (`DA-004`, `DA-019`, `DA-034`)**:
   - Enforce UID-first precedence in `_find_layer_dict_in_package_raw()` (`DA-004`), honor explicit `is-global` and non-Global `domain` metadata before `startswith('global')` in `_is_global_layer()` (`DA-019`), and consolidate three `OwnedSession`-to-readonly fallback loops onto `_OwnedSessionContext.call_with_readonly_fallback()` (`DA-034`).
5. **CPCRUD Staged Isolation, Pre-Takeover Staleness, Namespace Separation, Section-Aware Virtual Rules, Parent Groups & Exact ICMP (`DA-002`, `DA-003`, `DA-006`, `DA-014`, `DA-021`, `DA-022`, `DA-025`, `DA-033`)**:
   - Compare `staged_entry.owner_key != caller_owner_key` unconditionally and validate creator identity in `_verify_direct_sid()` (`DA-002`), evaluate `allow_stale=False` baseline presence and domain-head staleness after provenance verification and before `take-over-session` / `force_disconnect` (`DA-022`), exclude rule actions from `res_map`/`failed_refs`/`runtime_failed_names` (`DA-006`), scope virtual rule UIDs and rule `DELETE` dependency keys by `target_key` (`DA-014`), populate `(section_name, section_uid)` on virtual rules and support `'top'` section anchors in `_apply_virtual_rules()` (`DA-003`), resolve and track parent `groups` on CREATE (`DA-021`), enforce exact `(icmp_type, icmp_code)` matching in `find_icmp_service()` (`DA-025`), and decompose `_diff_policy_rule()` with stripped verb extraction and clean `HttpsRuleEntry` rollback state (`DA-033`).
6. **MCP Quota Ordering, Global Smart Quota, Dynamic `show_rulebase` & Paginated Live Collections (`DA-007`, `DA-010`, `DA-018`, `DA-026`)**:
   - Validate type caps and fan-out live quota before `validate_domain_or_fail()` in `list_objects` / `list_services` and deduplicate/roll back quota on `>50` domains in `cache_control` (`DA-010`), forward `include_global` into `_enforce_live_quota_if_sync_required()` (`DA-026`), remove `'default'` hardcoding in `show_rulebase` (`DA-007`), and paginate `_fetch_live_collection()` via `api_query()` for identity filters and multi-type queries (`DA-018`).
7. **Bundled Skill Symlink `--force` Fix & Replay Emulator `base_snapshot` Diffing (`DA-013`, `DA-015`)**:
   - Check overlap against `dest.parent.resolve()` when `dest` is a symlink in `install_skill()` (`DA-013`), and diff staged `show-changes` against `WorkSession.base_snapshot` in `handle_show_changes()` (`DA-015`).

## Capabilities

### Modified Capabilities

- `transport-and-tls`: Add `REQ-TRANS-010` (`SCN-TRANS-010-1`, `SCN-TRANS-010-2`).
- `sessions-and-mdm`: Add `REQ-SESS-018` (`SCN-SESS-018-1`, `SCN-SESS-018-2`).
- `client-and-facade`: Add `REQ-CLIENT-022` (`SCN-CLIENT-022-1`, `SCN-CLIENT-022-2`).
- `cache-and-sync`: Add `REQ-CACHE-023` (`SCN-CACHE-023-1`, `SCN-CACHE-023-2`, `SCN-CACHE-023-3`).
- `gateway-topology`: Add `REQ-TOPO-026` (`SCN-TOPO-026-1`, `SCN-TOPO-026-2`).
- `rulebase-and-numbering`: Add `REQ-RULE-012` (`SCN-RULE-012-1`, `SCN-RULE-012-2`).
- `cpcrud`: Add `REQ-CPCRUD-021` (`SCN-CPCRUD-021-1`, `SCN-CPCRUD-021-2`) and `REQ-CPCRUD-022` (`SCN-CPCRUD-022-1`, `SCN-CPCRUD-022-2`, `SCN-CPCRUD-022-3`).
- `mcp-server`: Add `REQ-MCP-020` (`SCN-MCP-020-1`, `SCN-MCP-020-2`).
- `ai-builder`: Add `REQ-AIBUILD-009` (`SCN-AIBUILD-009-1`).
- `integration-testing-and-examples`: Add `REQ-ITEST-024` (`SCN-ITEST-024-1`).

## Impact

- **Codebase**: `src/arodonata/{adapters,client,core,rulebase,reports,cpcrud,mcp,testing}/`, `src/arodonata/skill_cli.py`, `docs-notebooklm/*`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` across all 22 new scenarios (`SCN-TRANS-010-1` through `SCN-ITEST-024-1`).
