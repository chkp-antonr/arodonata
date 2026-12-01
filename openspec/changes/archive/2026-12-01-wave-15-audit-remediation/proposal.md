# Proposal

## Why

The `2611302116` full-repository deep audit (`docs/_audit_/2611302116-deep-audit.md`) of `arodonata_v2` (`master_v2` @ `d20d191`, `60.6%` file coverage, `3` manually spot-checked security blind-spot files clean) confirmed **26 findings** (`1` high, `7` medium, `18` low; zero critical) and **9 compound cross-module chains** (`CHAIN-01`–`CHAIN-09`) spanning CI quality gates, `LoginGate` distributed lock sizing, legacy `evict_sid` wildcard eviction, bare TLS fingerprint documentation, distributed sync lock-loss handling, unbounded local cache scans, `AssetCachePort` hexagonal boundaries, rulebase pager truncation and numbering complexity, CPCRUD staged-session fail-closed recovery and traffic-tuple rule isolation, and MCP `auth_mode="host"` session-identity binding and deployment scope. Remediating all 26 findings in Wave 15 closes every confirmed correctness, security, performance, spec-drift, and high-ROI refactoring gap in one traceable OpenSpec change.

## What Changes

1. **CI Quality & Doc-Sync Gates, Governance Documentation & Lab Guard Hardening (`DA-001`, `DA-009`, `DA-014`, `DA-016`, `DA-022`)**:
   - Add a `quality` CI job to `.github/workflows/specs.yml` on `push`/`pull_request` to `master_v2` executing `uv sync --all-extras --dev`, `ruff check`, `ruff format --check`, `mypy src`, `./pytest.sh`, `./pytest.sh cov` (enforcing the 90% combined and 85% pure-branch floors), and a doc-sync determinism check (`build_notebooklm_docs.py` + `git diff --exit-code`) (`DA-001`).
   - Persist self-describing scope metadata (`mgmt_name`, sorted `domains`, `baseline`) in `examples/_session_guard.py` and reject mismatched or legacy untagged recovery state files before restoring (`DA-009`).
   - Deduplicate `pytest.sh` bucket dispatch by declaring `local has_path=0` inside `run_bucket()` and delegating `int-1..int-7` directly to `run_bucket` (`DA-022`).
   - Update `AGENTS.md` section 2 and `README.md` to reflect all tracked `docs/` directories, `mkdocs.yml`, `_tmp/` runtime-state contracts, and the out-of-gate manual status of portable HTML bundling (`DA-014`, `DA-016`).
2. **Transport, TLS Pinning, LoginGate TTL & Session Cache Eviction (`DA-002`, `DA-012`, `DA-020`, `DA-026`)**:
   - Size `LoginGate`'s distributed `gate_lock_ttl` to cover `login_throttle_window` (separate from `RateLimiter.slot_lock_ttl`) and release-then-reacquire around post-acquire cooldown waits in `LoginGate.acquire()` so the distributed gate lock cannot expire mid-cooldown (`DA-002`).
   - Remove the implicit `auth_identity=None` cross-identity wildcard delete from `SidCachePort.evict_sid()` / `SqlCacheAdapter.evict_sid()` so `auth_identity=None` deletes only legacy `auth_identity IS NULL` rows (with `row_id` primary-key eviction used by `LoginCoordinator` across `logout_sid`, keepalive, and cleanup eviction paths), and update test callers to pass explicit identities or `list_sids()` + `evict_sid()` (`DA-012`).
   - Document host-less/bare TLS fingerprints (`*:<idx>` global anchors trusted across all hosts in every mode, cross-referencing `SCN-TRANS-002-2`) in `openspec/specs/transport-and-tls/spec.md` and `docs/guides/ai-builder-developer-guide.md` (`DA-020`).
   - Consolidate duplicated `(target_ip, mds_ip)` host-resolution blocks in `src/arodonata/adapters/checkpoint/target_resolver.py` behind one fail-closed helper (`DA-026`).
3. **Distributed Sync Lock-Loss Abort, Bounded Cache Queries & Formal `AssetCachePort` Boundaries (`DA-003`, `DA-006`, `DA-023`)**:
   - Inspect `LockPort.renew()` return values and non-transient exceptions inside `DomainSyncCoordinator._run_locked_domain_sync()`, cancelling the in-flight sync handler immediately on lock loss or non-transient database error and surfacing `DomainSyncFailedEvent` instead of continuing unlocked writes (`DA-006`).
   - Push SQL-expressible filters (`domains`, `types`, and asset `roles`/`platforms`/`is_policy_target`/`is_execution_target`) down into `SqlCacheAdapter` and `search/query.py`, replace the full-table cold-cache probe with a lightweight `EXISTS` check (`has_cached_objects`), and enforce a configurable local scan safety cap with a clear filter hint (`DA-003`).
   - Declare `update_assets_vsx_links` on `AssetCachePort`, inject or expose `LockPort` explicitly on `AssetService`/`DomainSyncCoordinator` (removing private `_lock_port` and `hasattr(cache, "lock")` duck-typing), and fail closed (skip conditional VSX update with a warning) instead of falling back to full-row `upsert_assets()` (`DA-023`).
4. **Indexed Rulebase Numbering, Total-Less Paging, Missing-Package Refresh & Change-Report Spec Parity (`DA-007`, `DA-010`, `DA-013`, `DA-018`)**:
   - Add a single-pass per-call snapshot index in `src/arodonata/rulebase/numbering.py` so `locate_rules_in_snapshot()` and `number_package_rulebase()` avoid `O(P x L x R)` nested full-snapshot rescans while preserving SmartConsole numbering parity (`DA-007`).
   - Stop stamping `status="ok"` rows keyed by raw user input strings in `arodonata_domain_sync_state` when `refresh_package_rulebase()` cannot resolve `matched_pkg` (`DA-010`).
   - Continue paging in `fetch_paged_rulebase()` across zero-rule advancing pages (`to > offset`) even when `total_reported is None`, bounded by `MAX_CONSECUTIVE_EMPTY_RULE_PAGES` and `MAX_RULEBASE_PAGES` (`DA-018`).
   - Align stale actor/function names in `openspec/specs/change-reports/spec.md` (`REQ-REPORT-006`, `REQ-REPORT-007`) to the real public API (`collect_change_report()`, `build_change_report_from_plan()`, `render_change_report()`, `build_change_report()`) while preserving all `REQ-*`/`SCN-*` IDs (`DA-013`).
5. **CPCRUD Staged Lifecycle, Traffic-Tuple Rule Isolation & Multi-Domain Resolution Parity (`DA-004`, `DA-005`, `DA-011`, `DA-021`)**:
   - Fail closed in `_register_staged_session()` by shielded-discarding the session and raising an error if `session_uid` cannot be recovered after `show-session` retry, and emit `StagedSessionEvent` before re-raising on mid-batch `BaseException` when a staged session was already registered (`DA-004`).
   - Extend the different-name traffic-tuple isolation guard in `match_rule()` (both NAT and Access/HTTPS/Threat) from `planned:` virtual rules to all real rules carrying a different non-empty name so named `present` specs never hijack and rename unrelated published rules (`DA-005`).
   - Preserve per-domain `domain_name_resolutions` on `Plan` (retaining backward-compatible `name_resolutions`) so `plan_report.py` renders each domain's own resolutions without last-writer-wins cross-domain clobbering, and align planner domain-key normalization with `normalize_domain_key()` (`DA-011`, `DA-021`).
6. **MCP Host Identity Binding, Rulebase Catalog/Quota Parity, Logout Cleanup & Deployment Contract (`DA-008`, `DA-015`, `DA-017`, `DA-019`, `DA-024`, `DA-025`)**:
   - Default `stateless_http=True` in `create_asgi_app()` when `auth_mode="host"` and fail closed on explicit `stateless_http=False` in `host` mode unless explicitly opted in (`allow_stateful_host_auth=True`), eliminating initialize-time principal pinning across multi-tenant callers (`DA-008`).
   - In `show_rulebase` discovery catalog mode, emit an explicit `hint_message` when live-only parameters are ignored and roll back unused live-quota charges when the catalog is served purely from warm cache (`DA-015`); enforce `consume_live_quota_if_needed()` directly inside `get_known_domain_names(refresh_if_empty=True)` (`DA-017`).
   - Always run shielded `logout_sid()` in `mcp/tools/admin.py` when mutating `api_call("logout")` returns `res.success == False` or raises an exception (`DA-024`).
   - Document the single-process scope of `MCPToolQuotaManager`, CPCRUD `plan_hmac_key`, and staged registries in `openspec/specs/mcp-server/spec.md`, `README.md`, `docs/mcp/index.md`, and clarify cross-worker/restart rejection wording in `_resolve_verified_plan()` (`DA-019`, `DA-025`).

## Capabilities

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-025` (`SCN-ITEST-025-1`, `SCN-ITEST-025-2`).
- `sessions-and-mdm`: Add `REQ-SESS-019` (`SCN-SESS-019-1`, `SCN-SESS-019-2`).
- `transport-and-tls`: Add `REQ-TRANS-011` (`SCN-TRANS-011-1`).
- `cache-and-sync`: Add `REQ-CACHE-024` (`SCN-CACHE-024-1`, `SCN-CACHE-024-2`, `SCN-CACHE-024-3`).
- `rulebase-and-numbering`: Add `REQ-RULE-013` (`SCN-RULE-013-1`, `SCN-RULE-013-2`, `SCN-RULE-013-3`).
- `change-reports`: Modify `REQ-REPORT-006` and `REQ-REPORT-007` (updating stale actor names while preserving all existing `REQ-*`/`SCN-*` IDs).
- `cpcrud`: Add `REQ-CPCRUD-023` (`SCN-CPCRUD-023-1`, `SCN-CPCRUD-023-2`, `SCN-CPCRUD-023-3`).
- `mcp-server`: Add `REQ-MCP-021` (`SCN-MCP-021-1`, `SCN-MCP-021-2`, `SCN-MCP-021-3`).

## Impact

- **Codebase**: `.github/workflows/specs.yml`, `pytest.sh`, `AGENTS.md`, `README.md`, `examples/_session_guard.py`, `src/arodonata/{adapters/checkpoint,adapters/storage/cache,core/ports,core/services/sync,core/services/search,core/services/asset_service.py,rulebase,reports,cpcrud,mcp}/`, `docs/guides/ai-builder-developer-guide.md`, `docs/mcp/index.md`, `docs-notebooklm/*`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/*`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` covering all 17 new scenarios (`SCN-ITEST-025-1` through `SCN-MCP-021-3`) plus existing `SCN-REPORT-006-*` / `SCN-REPORT-007-*` traceability preserved.
