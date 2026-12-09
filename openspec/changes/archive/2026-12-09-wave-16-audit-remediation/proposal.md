# Proposal

## Why

Two full-repository deep audits on `chore/arlogi-logging-path-position` (`ff01fc1`, immediately pre-PR `#134`) – `2612082253` (`docs/_audit_/2612082253-deep-audit.md`, `79.7%` file coverage, `34` confirmed findings: `5` high, `21` medium, `8` low, `4` cross-module chains) and `2612082121` (`docs/_audit_/2612082121-deep-audit.md`, `84.9%` file coverage, `13` confirmed findings: `4` medium, `9` low, `3` chains, of which `10` are unique after deduplicating `DA-001`, `DA-002`, and `DA-004`) – identified **44 deduplicated findings** (`5` high, `22` medium, `17` low) that remain live on `master_v2` prior to releasing `v2.8.0`. Remediating all 44 findings in Wave 16 resolves every confirmed security, concurrency, multi-MDS, spec-drift, documentation, and high-ROI refactoring gap in one traceable OpenSpec change.

## What Changes

1. **Transport, TLS Pinning, Directory Hardening & Retry Parity (`DA-003`, `DA-015`, `DA-022`, `2121-DA-013`)**:
   - Validate unpinned counterpart conflicts and symmetrically bind missing host/IP counterpart keys in `TrustStore` on explicit `ARODONATA_TLS_FINGERPRINTS` matches in `tofu` and `lab-memory` modes while keeping `pinned` read-only (`DA-003`).
   - Walk missing parent directories using `os.path.lexists` and validate the nearest existing ancestor before `mkdir` in both `TrustStore._save_atomic()` and `_prepare_and_harden_sqlite_path()` (`DA-022`).
   - Preserve `_execute_with_readonly_retry()` protection across `_retry_domain_failover()` and `_retry_expired_readonly_session()` (`DA-015`), and remove the unreachable unbounded `response.read()` fallback in `_execute_with_aiohttp()` while consolidating oversize error handling (`2121-DA-013`).

2. **Sessions, Multi-Page Domain Discovery & Session Cleanup (`DA-005`, `DA-012`, `DA-027`, `DA-031`, `2121-DA-009`)**:
   - Fail closed in `LoginCoordinator._perform_gated_login_with_tls()` without CMA failover or credential re-transmission on post-send `TransportError(request_sent=True)` or `ApiTimeoutError(phase="read")` (`DA-005`).
   - Propagate explicit partial-completion metadata (`is_partial`, `partial_error`) from `discover_mds_domains()` so incomplete `show-domains` pagination records `failed` state rather than suppressing smart discovery for `domain_list_ttl` (`DA-012`).
   - Decompose `discover_mds_domains()` into cohesive helpers with single-pass parsing, share `is_ip_literal()` from `core/primitives.py`, and align `collect_trusted_hosts()` IP keys with `DomainInfo` (`DA-031`).
   - Fix `keepalive_sid()` so explicit customer-domain SIDs resolve `active_ip`/`active_mds_ip` via `resolve_pinned_target()` (`DA-027`), and paginate `SessionCleaner.cleanup_server_sessions()` past 100 sessions with bounded offset loops (`2121-DA-009`).

3. **Sync Probing, Bounded Local Search & Legacy Asset Migration (`DA-006`, `DA-016`, `DA-017`/`2121-DA-001`, `DA-021`, `DA-025`)**:
   - Fix `resolve_target_domains()` to check `not name_set.issubset({d.name for d in matched})` so multi-MDS shared domain names never mask missing target domains (`DA-006`).
   - Add conditional `touch_sync_state_verified()` on `SyncStatePort`/`SqlCacheAdapter` so unlocked fresh-slice probe refreshes cannot regress a newer concurrent worker's sync state (`DA-021`).
   - Backfill NULL asset classification columns during in-place `DatabaseManager` schema migration (`DA-016`), push filters down to SQL and enforce `max_cache_scan_rows` across `search_objects`, `finder`, `resolver`, and `load_show_object_candidates()` with a lightweight distinct-domain probe (`DA-017`, `2121-DA-001`), and decompose `DomainSyncCoordinator._sync_single_domain()` (`DA-025`).

4. **Gateway Topology Exclusions, Fallback Precedence & CLI Redaction (`DA-001`, `DA-018`, `DA-019`, `DA-023`/`2121-DA-004`, `DA-028`, `DA-034`)**:
   - Prevent filter-based `delete_topology_network_exclusions()` with gateway filters and `scope=None` from wiping global (`192.0.2.0/24`) or `mgmt_name="*"` wildcard exclusions (`DA-001`), and re-seed default exclusions in the incompatible-table recreate branch (`DA-028`).
   - Align `_evaluate_gateway_candidate()` with `SCN-TOPO-026-2` so gateway-wide `('*', '*')` `ignore` suppresses `policy_inferred` while honoring more-specific `confirmed`/`manual`/`standby_dynamic` annotations (`DA-023`, `2121-DA-004`).
   - Scrub active write and cached SIDs uniformly across SSH and `cprid` paths in `execute_gateway_cli()` via a shared `_finalize_cli_result()` helper (`DA-018`, `DA-034`), and ensure failed VSX bundles resolve `error_code` to `base_result.error_code or "vsx_bundle_run_failed"` (`DA-019`).

5. **Rulebase Numbering Multi-Layer Parity & Pager SID Redaction (`DA-011`, `DA-014`, `DA-020`, `DA-033`)**:
   - Index multi-valued `layers_by_name_all` on `_SnapshotNumberingIndex` so `locate_rules_in_snapshot(layer_uids=...)` preserves all same-named distinct-UID layers, only suppress synthetic registration by name when UID is empty, and extract `_UidOrNameBucket` / helper functions (`DA-014`, `DA-020`, `DA-033`).
   - Apply `redact_sid(..., known_sids=...)` to API error strings before raising `RuntimeError` in `fetch_paged_rulebase()` and `list_collection_with_fallback()` (`DA-011`).

6. **CPCRUD Global Conflict Parity, Rule Anchors, Staged Safety & Service Expressions (`DA-004`, `DA-007`, `DA-009`, `DA-013`, `DA-030`, `DA-032`)**:
   - Include inherited Global cache rows and Global virtual overlays in `HybridStateReader` value-conflict lookups when both local and Global slices are fresh (falling back to live queries when Global is absent/stale) and check Global virtual overlays on cold single lookups (`DA-004`).
   - Support 1-based integer `RulePosition` anchors in `HybridStateReader._apply_virtual_rules()` and virtual rule construction (`DA-007`).
   - Replace `suppress(BaseException)` in `_shielded_discard()` with `shielded_best_effort()` (`DA-009`), guard `show-session {}` in `_inspect_and_verify_provenance()` with `ServerIdentityError` propagation and SID redaction (`DA-013`), consolidate domain-stamp probing into one shared helper with `redact_sid` (`DA-032`), and guard prefixed service token checks (`TCP_`, `UDP_`, `ICMP_`, `ICMP6_`, etc.) with `":" not in clean[len(prefix):]` (`DA-030`).

7. **MCP Force-Mode Fan-Out Quotas, Warm-Cache Isolation, Staged Cancellation & Quota Eviction (`DA-002`, `DA-010`, `DA-024`, `DA-026`, `2121-DA-005`, `2121-DA-006`, `2121-DA-007`, `2121-DA-012`)**:
   - Charge proportional multi-server/multi-domain/multi-type/multi-scope live quota and enforce `domains <= 50` / `types <= 20` caps whenever effective mode is `"force"` (or `"live"` mapped to force-refresh) via a shared `_cache.py` helper, and extract `_filter_assets_locally()` and module-level tool helpers (`DA-002`, `DA-026`).
   - Filter out untouched stale `"Global"` sync states from quota and `cache_age_seconds` calculations when `include_global=False` (`DA-010`), and check `staged_session_store` / `in_flight_staged_keys` ownership before any live domain pre-validation in `cpcrud_staged_session` (`DA-024`).
   - Discard `in_flight_staged_keys` synchronously before awaiting locks on cancellation (`2121-DA-007`), stop sending object names as `uid` to `show-object` before quota charging (`2121-DA-005`), make `MCPToolQuotaManager` eviction quota-preserving (`2121-DA-006`), and replace stale `MCPClientIdContextMiddleware` docstring references with `MCPBearerAuthMiddleware` (`2121-DA-012`).

8. **Replay Emulator Application-Site Parity & Docs/Governance Alignment (`DA-008`, `DA-029`/`2121-DA-002`, `2121-DA-003`, `2121-DA-008`, `2121-DA-010`, `2121-DA-011`)**:
   - Add `application-site-category` and `application-site-group` to `NETWORK_NAMESPACE_TYPES`, `GROUP_PLURAL_SHOW_CMDS`, and parent-group resolution in `FileReplayApiMock` (`DA-008`).
   - Synchronize table counts (`18` tables including `arodonata_topology_network_exclusions`), `docs/CAPABILITIES.md` (current version, `18` tables, `20` MCP tools = `15` core + `5` CPCRUD), `AGENTS.md` §2/§4 (CI gate parity, local-only workflow note, `testing/*` coverage rationale matching `pyproject.toml`), `docs/architecture/database-schema.md`, `README.md`, `mkdocs.yml`, and `docs-notebooklm/*` (`DA-029`, `2121-DA-002`, `2121-DA-003`, `2121-DA-008`, `2121-DA-010`, `2121-DA-011`).

## Capabilities

### Modified Capabilities

- `transport-and-tls`: Add `REQ-TRANS-013` (`SCN-TRANS-013-1`, `SCN-TRANS-013-2`, `SCN-TRANS-013-3`).
- `sessions-and-mdm`: Add `REQ-SESS-021` (`SCN-SESS-021-1`, `SCN-SESS-021-2`, `SCN-SESS-021-3`).
- `cache-and-sync`: Add `REQ-CACHE-027` (`SCN-CACHE-027-1`, `SCN-CACHE-027-2`, `SCN-CACHE-027-3`).
- `gateway-topology`: Add `REQ-TOPO-028` (`SCN-TOPO-028-1`, `SCN-TOPO-028-2`, `SCN-TOPO-028-3`).
- `rulebase-and-numbering`: Add `REQ-RULE-015` (`SCN-RULE-015-1`, `SCN-RULE-015-2`).
- `cpcrud`: Add `REQ-CPCRUD-029` (`SCN-CPCRUD-029-1`, `SCN-CPCRUD-029-2`, `SCN-CPCRUD-029-3`).
- `mcp-server`: Add `REQ-MCP-022` (`SCN-MCP-022-1`, `SCN-MCP-022-2`, `SCN-MCP-022-3`).
- `integration-testing-and-examples`: Add `REQ-ITEST-026` (`SCN-ITEST-026-1`, `SCN-ITEST-026-2`).

## Impact

- **Codebase**: `src/arodonata/{adapters/checkpoint,adapters/storage,core/ports,core/primitives.py,core/services/domain_service.py,core/services/_domain_discovery.py,core/services/sync,core/services/search,core/services/topology,rulebase,cpcrud,mcp,testing}/`, `AGENTS.md`, `README.md`, `mkdocs.yml`, `pyproject.toml`, `docs/`, `docs-notebooklm/`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` covering all 22 new scenarios (`SCN-TRANS-013-1` through `SCN-ITEST-026-2`) plus doc-vs-code count assertions.
