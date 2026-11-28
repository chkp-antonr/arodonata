# Proposal

## Why

The `2611281349` full-repository deep audit (`docs/_audit_/2611281349-deep-audit.md`) of `arodonata_v2` (`master_v2` @ `3e59e0a`, `83.6%` file coverage, `0` security blind spots) confirmed **38 findings** (`13` high, `21` medium, `4` low; `30` bugs/security + `8` refactorings) and **8 compound cross-module chains** (`CHAIN-01`–`CHAIN-08`) spanning packaging, MCP configuration/quota/concurrency, TLS pinning, session cleanup, SQLite hardening, incremental sync, gateway topology, rulebase numbering/filtering, change reports, CPCRUD, API reference validation, and replay testing. Remediating all 38 findings in Wave 13 resolves every confirmed security, concurrency, runtime-packaging, and high-ROI refactoring issue in one traceable OpenSpec change.

## What Changes

1. **Packaging Hygiene, MCP Config Isolation, TLS Pinning, Timeouts & Session Recovery (`DA-001`, `DA-002`, `DA-003`, `DA-004`, `DA-009`, `DA-022`, `DA-027`, `DA-030`)**:
   - Replace eager top-level `arodonata.mcp` imports in `src/arodonata/__init__.py` with PEP 562 lazy `__getattr__` exports (`DA-001`) and guard `platformdirs` in `src/arodonata/testing/_dataset_common.py` with a stdlib cache-directory fallback so base and `[testing]` wheel installs do not crash (`DA-003`).
   - Enforce prefixed-only `ARODONATA_MCP_*` environment variable resolution on `ArodonataMCPSettings` so ambient `PATH`, `HOST`, `PORT`, `AUTH_MODE`, `ALLOW_WRITE_API`, and `CPCRUD` variables never override MCP settings (`DA-002`).
   - Extract a single `canonicalize_host()` primitive in `src/arodonata/core/primitives.py` (`DA-030`), lowercase non-IP DNS hostnames in TLS pin/store keys (`DA-009`), enforce DNS-pinned IP + `tls_identity_host` across default `login`, `logout`, `SessionCleaner`, and domain failover (`DA-004`), add a cumulative `read_timeout` deadline on aiohttp response header/body reading (`DA-027`), and handle transient `show-sessions`/`discard` transport errors resiliently in `SessionCleaner` (`DA-022`).
2. **SQLite Hardening, Incremental Sync Pagination, Cooldown Tracking & Sync Decomposition (`DA-010`, `DA-011`, `DA-031`, `DA-037`)**:
   - Resolve SQLite `file:` URI paths and enforce pre-connect `0o700` parent directory, `0o600` atomic file creation, and symlink rejection for externally injected `AsyncEngine` instances (`DA-010`).
   - Paginate `show-changes` or detect `from`/`to`/`total` truncation in `smart-fast` sync (`DA-011`), track domain-discovery failure timestamps in memory on `DomainListRefreshTracker` for the 5-second cooldown while removing the dead `self._now()` statement (`DA-037`), and decompose 1,305-LOC `sync_coordinator.py` into a cohesive `src/arodonata/core/services/sync/` subpackage with a backward-compatible re-export shim (`DA-031`).
3. **Gateway Topology Isolation, Gaia Route Parsing, Reconciliation & ECMP Scoring (`DA-005`, `DA-016`, `DA-020`, `DA-023`, `DA-029`)**:
   - Exclude domains with an active `WriteSession` (including `'Global'`) from live object lookups/merges on `apply_overlay=False` shared SQL topology refreshes and broaden SID redaction across targeted refresh errors (`DA-005`).
   - Make Gaia `clish` route prefix matching case-sensitive and support multi-token OSPF (`O IA`, `O E`, `O E1`, `O E2`, `O N`, `O N1`, `O N2`) and BGP default (`B D`) codes while rejecting lowercase inactive `'i'` routes (`DA-020`).
   - Honor interface-wide wildcard (`"*"`) annotations across reconciliation Phases 1–3 and `trust_static_topology=False` in Phase 3 (`DA-016`), return all tied equal-cost multipath (ECMP) live-route interfaces in `_locate_intervals_on_gateway()` without false same-prefix self-matches (`DA-023`), and lazily memoize `dst_matches` per gateway in `_match_l3_cross_interface_flows()` (`DA-029`).
4. **Rulebase Numbering, Pagination Telemetry, IP Filtering & Change Reports (`DA-013`, `DA-015`, `DA-025`, `DA-026`, `DA-033`, `DA-034`)**:
   - Guard layer and package name-fallback matching in `rulebase/numbering.py` against empty names and conflicting non-empty UIDs (`DA-013`), unify exact-first/case-insensitive package resolution across `numbering.py`, `source.py`, and `refresh.py` (`DA-033`), restore `@traced` from `_build_rulebase_page_payload` onto `fetch_paged_rulebase` (`DA-015`), and delegate `_object_matches_ip_or_subnet()` to `object_ipv4_bounds()` for `subnet_mask` and reversed range bounds (`DA-026`).
   - Sanitize `RenderOptions.title` and `RenderOptions.header_fields` in `reports/models.py` and HTML/Markdown renderers (`DA-025`), and decompose `_parse_rule_and_object_changes()` and `apply_session_rule_placement()` (`DA-034`).
5. **CPCRUD Staged-Session Ownership, Virtual Rule Overlays & Client Facade Parity (`DA-006`, `DA-007`, `DA-008`, `DA-017`, `DA-019`, `DA-028`, `DA-032`)**:
   - Enforce `owner_key` (`AuthContext` + `UserContext`) matching on `Executor` staged-session adoption, publish, and discard so foreign callers cannot reuse live SIDs or bypass `allow_foreign=False` provenance checks (`DA-006`).
   - Strip `'Any'` on `protected-scope`, `site-category`, and `install-on` in `_apply_list_cell_patch()` (`DA-007`), prevent synthetic `planned:` placeholder UID wire leaks in `resolve_rule_position()` with `depends_on` anchor edges (`DA-008`), set `resolved_name` and preserve planned `target_uid` on rule renames (`DA-017`), and decompose `plan_rule_step`, `Planner.decide`, and `_execute_domain_batch` (`DA-032`).
   - Forward active `WriteSession` `sid`/`server_ip` in `ScriptRepositoryService` CRUD/list/get calls (`DA-019`), and unify staged-session options forwarding `baseline_readable`, `baseline_session_uid`, and `baseline_published_at` across `Executor`, `CPCRUDService`, and `ClientLifecycleMixin` (`DA-028`).
6. **MCP Quota Accounting, Live Filtering, Probe Tracking & Staged-Store Serialization (`DA-012`, `DA-014`, `DA-018`, `DA-021`, `DA-024`)**:
   - Deduplicate `change_report` targets by `(mgmt_name, domain, session_uid)`, enforce `len(scopes) <= 20` before charging fan-out quota, and roll back pre-charged slots on upfront cap rejections (`DA-012`); deduplicate/cap `types` and charge proportional live quota in `list_objects` and `list_services` (`DA-014`).
   - Mark `probed_servers` only when live `show-domains` refresh is attempted on cache miss (`DA-018`), query `details_level="full"` in live `list_assets` and apply `names`/`uids` filters in live `list_objects`/`list_services` (`DA-021`), and serialize `staged_session_store` eviction/reservation under an `asyncio.Lock` with `in_flight_staged_keys` while persisting `plan_store` only after staging succeeds (`DA-024`).
7. **API Reference Validation, Replay Emulator Changes & Example Guard (`DA-035`, `DA-036`, `DA-038`)**:
   - Reject non-dict payloads with `invalid_type` and pass `resolve_nested=False` in `ApiReferenceEngine.validate_payload()` (`DA-036`).
   - Replace `result.code` with `result.error_code` in `examples/_session_guard.py` (`DA-035`) and reuse `_emulator_projection.py` constants/helpers (including `'inline-layer'` and `EXTRA_OBJECT_BUCKETS`) in `_emulator_changes.py` (`DA-038`).

## Capabilities

### Modified Capabilities

- `configuration`: Add `REQ-CONFIG-011` (`SCN-CONFIG-011-1`).
- `transport-and-tls`: Add `REQ-TRANS-009` (`SCN-TRANS-009-1`, `SCN-TRANS-009-2`).
- `sessions-and-mdm`: Add `REQ-SESS-017` (`SCN-SESS-017-1`, `SCN-SESS-017-2`).
- `cache-and-sync`: Add `REQ-CACHE-022` (`SCN-CACHE-022-1`, `SCN-CACHE-022-2`).
- `client-and-facade`: Add `REQ-CLIENT-021` (`SCN-CLIENT-021-1`, `SCN-CLIENT-021-2`).
- `gateway-topology`: Add `REQ-TOPO-025` (`SCN-TOPO-025-1`, `SCN-TOPO-025-2`, `SCN-TOPO-025-3`).
- `rulebase-and-numbering`: Add `REQ-RULE-011` (`SCN-RULE-011-1`, `SCN-RULE-011-2`).
- `change-reports`: Add `REQ-REPORT-011` (`SCN-REPORT-011-1`).
- `cpcrud`: Add `REQ-CPCRUD-020` (`SCN-CPCRUD-020-1`, `SCN-CPCRUD-020-2`).
- `mcp-server`: Add `REQ-MCP-019` (`SCN-MCP-019-1`, `SCN-MCP-019-2`, `SCN-MCP-019-3`).
- `api-reference`: Add `REQ-APIREF-005` (`SCN-APIREF-005-1`).
- `integration-testing-and-examples`: Add `REQ-ITEST-023` (`SCN-ITEST-023-1`, `SCN-ITEST-023-2`).

## Impact

- **Codebase**: `src/arodonata/__init__.py`, `src/arodonata/{adapters,client,core,rulebase,reports,cpcrud,mcp,api_reference,testing}/`, `examples/_session_guard.py`, `docs-notebooklm/*`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` across all 23 new scenarios (`SCN-CONFIG-011-1` through `SCN-ITEST-023-2`).
