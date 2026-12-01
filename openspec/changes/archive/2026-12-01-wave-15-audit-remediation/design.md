# Design

## Context

See `proposal.md` — Why. Wave 15 remediates all 26 confirmed findings (`DA-001`–`DA-026`) and mitigates all 9 compound cross-module chains (`CHAIN-01`–`CHAIN-09`) from the `2611302116` deep audit against `master_v2` (`d20d191`).

Key architectural invariants preserved throughout this design:

- **Hexagonal purity**: `core` services depend strictly on pure port protocols in `src/arodonata/core/ports/__init__.py` (never directly on SQLAlchemy/SQLModel or aiohttp).
- **Zero database schema migration**: All storage enhancements (SQL predicate pushdown, `EXISTS` cold-cache probe, `row_id` SID eviction) operate on existing columns and tables without changing `arodonata_schema_version`.
- **Strict SID redaction**: New error paths, warnings, and staged-session failure logs must scrub session identifiers via `redact_sid(..., known_sids=...)`.
- **Public SDK stability without test-only shims**: Additive optional parameters and fields preserve real public SDK callers unless an unsafe behavior must fail closed (`auth_mode="host"` stateful transport, implicit `evict_sid(auth_identity=None)` cross-identity wildcard delete, missing `session_uid` on staged sessions, missing `update_assets_vsx_links` fallback). Internal test doubles and unit/integration tests are updated directly to match the hardened contracts.

## Goals / Non-Goals

### Goals

- Close the CI integration gap so every PR and push to `master_v2` executes all mandatory quality, coverage, and doc-sync determinism gates (`DA-001`).
- Eliminate lock-expiry, lock-loss, session-leak, and wildcard-eviction concurrency hazards across `LoginGate`, `LoginCoordinator`, `DomainSyncCoordinator`, `CPCRUDExecutor`, and MCP `api_call("logout")` (`DA-002`, `DA-004`, `DA-006`, `DA-012`, `DA-024`).
- Bound worst-case CPU/memory costs on local cache queries (`search/query.py`) and rulebase numbering (`rulebase/numbering.py`) (`DA-003`, `DA-007`).
- Enforce fail-closed identity boundaries in CPCRUD traffic-tuple rule matching, MCP `auth_mode="host"` ASGI apps, and `examples/_session_guard.py` crash recovery (`DA-005`, `DA-008`, `DA-009`).
- Eliminate remaining OpenSpec drift, naming drift, and governance doc gaps across `change-reports`, `transport-and-tls`, `rulebase-and-numbering`, `cpcrud`, `mcp-server`, `AGENTS.md`, `README.md`, and `pytest.sh` (`DA-010`, `DA-011`, `DA-013`–`DA-023`, `DA-025`, `DA-026`).

### Non-Goals

- Replacing process-local MCP `MCPToolQuotaManager` or CPCRUD staged/plan stores with distributed Redis/SQL backends in Wave 15 (Wave 15 enforces and documents the single-process contract and fixes cross-worker error attribution; distributed MCP state can be proposed separately if multi-worker MCP becomes a requirement).
- Altering bare TLS fingerprint runtime acceptance in `TrustPolicy` (MDS cluster global anchor behavior is intentional; Wave 15 codifies and documents it in `REQ-TRANS-011` and the developer guide).
- Vendoring the external Node.js portable HTML bundler (`~/.claude/docs-build/build-docs.js`); MkDocs via `.github/workflows/docs.yml` remains the hermetic documentation build.

## Decisions

### 1. CI Quality Gates, `pytest.sh` Deduplication & Lab Guard Scope Envelope (`DA-001`, `DA-009`, `DA-014`, `DA-016`, `DA-022`)

- **CI `quality` job (`.github/workflows/specs.yml`)**: Add a parallel `quality` job alongside `validate-specs` on the same `push` / `pull_request` (`branches: [master_v2]`) triggers. Steps: checkout, `astral-sh/setup-uv@v8.1.0` with Python `3.13`, `uv sync --all-extras --dev`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh`, `./pytest.sh cov` (which invokes both `pyproject.toml` `fail_under=90` combined coverage and `scripts/check_branch_coverage.py` 85% pure-branch floor), and doc-sync determinism (`uv run python docs/scripts/build_notebooklm_docs.py && git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`).
  - *Alternative considered*: Separate workflow file `ci.yml`. Keeping both jobs in `specs.yml` (or renaming display name to `CI & OpenSpec Validation`) keeps branch protection configuration simple while preserving existing `validate-specs` check name.
- **`pytest.sh` bucket dispatch**: Declare `local has_path=0` inside `run_bucket()` and have `int-1|...|int-7)` extract `n="${target#int-}"` and invoke `run_bucket "$n" "$@"` (keeping `run_bucket` return code propagation rather than duplicating the loop and pytest invocation).
- **Lab guard recovery (`examples/_session_guard.py`)**: Change `STATE_FILE` payload from bare `{domain: info}` to `{"version": 1, "mgmt_name": mgmt_name, "domains": sorted(domains), "baseline": baseline}`. On entry in both `guarded_session()` and `_main()`, if `STATE_FILE` exists, validate that `mgmt_name` and `sorted(domains)` match the stored scope (and reject untagged legacy payloads) with a `RuntimeError` naming the recorded scope and file path. When scope matches, restore the recorded baseline and then snapshot fresh baselines for the requested `domains` so `finally` always protects the caller's requested domains.

### 2. LoginGate Cooldown-Aware Lock Sizing, Row-Scoped SID Eviction & Target Resolver Consolidation (`DA-002`, `DA-012`, `DA-020`, `DA-026`)

- **Separate `gate_lock_ttl` + release-around-cooldown (`client.py`, `rate_limiter.py`)**:
  - In `AMgmtClient.__init__`, keep `slot_lock_ttl = max(180.0, connect_timeout + max(api_timeout, login_timeout) + 60.0)` for `RateLimiter`, and compute `gate_lock_ttl = max(180.0, connect_timeout + max(api_timeout, login_timeout) + login_throttle_window + 60.0)` for `LoginGate`.
  - In `LoginGate.acquire()`, replace the post-acquire in-lock `await self._sleep(cooldown_wait)` with a bounded loop while holding `local_lock`: after acquiring `lock_cm`, if `cooldown_wait > 0`, release `lock_cm.__aexit__(None, None, None)` immediately, check deadline, sleep `cooldown_wait`, and re-acquire `lock_cm` within the remaining `deadline`. This guarantees the distributed lock is never held idle across a throttle window AND is still sized generously for worst-case login + window margins.
  - *Alternative considered*: Spawning a heartbeat `renew()` task inside `LoginGate.acquire()`. Releasing the distributed lock during the cooldown sleep is simpler, avoids background task churn, and avoids blocking cross-process observability while still serializing local waiters via `local_lock`.
- **Row-scoped SID eviction — remove wildcard footgun (`core/ports/__init__.py`, `adapters/storage/cache/control.py`, `adapters/checkpoint/sessions.py`)**:
  - Remove the implicit two-column wildcard delete from `SqlCacheAdapter.evict_sid()` completely so cross-identity purging cannot happen accidentally:
    - When `row_id is not None`: execute `DELETE FROM arodonata_sid_cache WHERE id = :row_id`.
    - When `auth_identity is not None`: execute `DELETE FROM arodonata_sid_cache WHERE id = f"{mgmt_name}:{domain_name}:{auth_identity}"`.
    - When both `row_id` and `auth_identity` are `None`: execute `DELETE FROM arodonata_sid_cache WHERE mgmt_name = :mgmt_name AND domain_name = :domain_name AND auth_identity IS NULL` (deleting ONLY legacy NULL-identity residue, never other principals' identity-scoped rows).
  - Update `LoginCoordinator` (`sessions.py` lines 823, 828, 892, 962) to pass `row_id=cached.id` (falling back to `auth_identity=cached.auth_identity` only when `cached.id` is empty).
  - Update existing test callers that relied on the old wildcard behavior (`tests/unit/test_storage.py`, `tests/integration/b3/test_throttling.py`, `tests/integration/cp_revision.py`) to pass explicit `auth_identity` or iterate `list_sids()` + `evict_sid(..., row_id=entry.id)`.
- **Unified target pair helper (`target_resolver.py`)**: Extract `_resolve_target_pair(raw_target, raw_mds, endpoint, endpoint_resolved)` enforcing one fail-closed IP resolution contract for both `target_ip` and `mds_ip` (raising `ValidationError` on unresolvable hostnames instead of silently leaking non-IP hostnames into `RateLimiter`/`LoginGate` keys) and call it from both `validate_explicit_server_ip()` and `resolve_default_target_ips()`.

### 3. Sync Heartbeat Lock-Loss Abort, Bounded Cache Pushdown & Formal `AssetCachePort` (`DA-003`, `DA-006`, `DA-023`)

- **Heartbeat lock-loss cancellation (`core/services/sync/coordinator.py`)**:
  - In `_run_locked_domain_sync()`, run `verify_session_clean` + `handler(probe, emit)` inside a dedicated `handler_task = asyncio.create_task(...)` and race/coordinate with `_heartbeat_loop()`.
  - When `await self._lock_port.renew(lock_key, ttl_seconds=lock_ttl_seconds, owner_id=owner_id)` returns `False`, capture a `LockAcquisitionError(f"Lost distributed sync lock {lock_key!r} mid-flight")` and cancel `handler_task`. When `renew()` raises any non-`CancelledError` exception (such as a non-transient `OperationalError`/`DBAPIError` re-raised by `SqlLockAdapter`), capture that exception and cancel `handler_task`.
  - After awaiting `handler_task` cleanup, re-raise the captured lock-loss/DB exception so the outer coordinator catches it via `_record_domain_failure()` and emits `DomainSyncFailedEvent` without ever stamping `status="ok"`.
- **SQL pushdown, `EXISTS` probe & scan cap (`core/ports/__init__.py`, `adapters/storage/cache/inventory.py`, `core/services/search/query.py`, `core/config.py`)**:
  - Add optional backward-compatible keyword arguments:
    - `domains: Sequence[str] | None = None` and `limit: int | None = None` on `get_objects`, `get_services`, `get_assets`.
    - `roles: Sequence[str] | None = None`, `platforms: Sequence[str] | None = None`, `is_policy_target: bool | None = None`, `is_execution_target: bool | None = None` on `get_assets` (matching existing `AssetRecord` columns).
    - `has_cached_objects(mgmt_name: str | None = None, domain_name: str | None = None) -> bool` on `ObjectCachePort` / `SqlCacheAdapter` using `SELECT 1 FROM arodonata_objects ... LIMIT 1` (updating any `ObjectCachePort` test doubles in `tests/` directly rather than adding duck-typing fallbacks in production code).
  - Add `max_cache_scan_rows: int = Field(default=100_000, ge=100)` to `ArodonataSettings`. In `query_objects_impl()` and `describe_objects_impl()`, pass `domains`, `types`, asset column predicates, and `limit=max_cache_scan_rows + 1`; if any slice hits `max_cache_scan_rows + 1`, raise `ValidationError` instructing the caller to narrow `mgmt_name`, `domain`/`domains`, `types`, or asset filters. Replace `bool(await svc._cache.get_objects(mgmt_name, None))` cold probes at `query.py:468/473` with `has_cached_objects(mgmt_name)`.
  - *Alternative considered*: Pushing every predicate (including `ip_subnet` CIDR containment and `tags` JSON array queries) into dialect-specific SQL. Keeping CIDR/regex/tag/group-expansion filters in Python after SQL domain/type/asset-column pushdown + `max_cache_scan_rows` cap preserves identical SQLite/PostgreSQL behavior while bounding memory/CPU.
- **Formal `AssetCachePort` & explicit `LockPort` (`core/ports/__init__.py`, `core/services/asset_service.py`, `core/services/sync/coordinator.py`)**:
  - Add `async def update_assets_vsx_links(self, patches: Sequence[tuple[str, datetime, Mapping[str, Any]]]) -> int: ...` to `AssetCachePort`.
  - Expose a public read-only `@property def lock_port(self) -> LockPort | None` on `DomainSyncCoordinator` and accept optional `lock_port: LockPort | None = None` on `AssetService.__init__` (resolving `self._lock_port or getattr(coordinator, "lock_port", None)` without reading `_lock_port` or probing `hasattr(cache, "lock")`).
  - If an injected test double does not implement `update_assets_vsx_links`, log a `WARNING` and skip conditional VSX link writes (fail closed) instead of calling full-row `upsert_assets(modified)`.

### 4. Rulebase Numbering Index, Total-Less Paging, Missing-Package Refresh & Change-Report Spec Parity (`DA-007`, `DA-010`, `DA-013`, `DA-018`)

- **Single-pass `_SnapshotNumberingIndex` (`rulebase/numbering.py`)**:
  - Introduce a frozen dataclass `_SnapshotNumberingIndex` constructed once per `locate_rules_in_snapshot()` (and reused by `number_package_rulebase()` when provided) in a single `O(R + L)` pass over `snapshot.layers`, `snapshot.package_layers`, and `snapshot.{access,https,threat,nat}_rules`:
    - `layers_by_uid`, `layers_by_name_lower`
    - `access_by_layer_uid`, `https_by_layer_uid`, `threat_by_layer_uid`, `nat_by_package_uid`
    - `package_layers_by_pkg_uid`
    - `placeholder_targets_by_pkg_uid` (replacing the `O(P x L x R)` nested loop at lines 496–501)
    - `layer_uids_with_targets` / `package_uids_with_targets` so `locate_rules_in_snapshot()` numbers only packages/layers reachable to the requested target UIDs (including parent packages whose inline/placeholder layers hold target rules).
- **Total-less advancing zero-rule pages (`rulebase/pager.py`)**:
  - At lines 929–931 (`total_reported is None`), check advancement before breaking on short pages: if `rules_seen_in_page == 0 and isinstance(to_index, int) and to_index > offset` (zero-rule advancing page), advance `offset = next_offset` and continue (still bounded by `MAX_CONSECUTIVE_EMPTY_RULE_PAGES` at line 896 and `MAX_RULEBASE_PAGES`). Keep `if rules_seen_in_page < page_limit: break` for genuinely short trailing pages where `rules_seen_in_page > 0` or `to` did not advance.
- **Missing package refresh (`rulebase/refresh.py`)**:
  - When `matched_pkg is None` after `refresh_policy_packages()`, return early with `SyncOutcome` marking the domain in `failed_domains` (e.g., `f"Policy package {clean_pkg!r} not found in domain {clean_dom!r}"`) without calling `self._coordinator.ensure(...)` and without upserting a `status="ok"` row keyed by raw user input into `arodonata_domain_sync_state`. Update the branch-coverage test at `tests/unit/test_branch_cov_sync_rulebase_topology.py:146-159` to assert the fail-closed outcome and zero `status="ok"` upsert.
- **Change-reports spec naming (`openspec/specs/change-reports/spec.md`)**: Update `REQ-REPORT-006` and `REQ-REPORT-007` via `MODIFIED Requirements` to reference `collect_change_report()`, `build_change_report_from_plan()`, `render_change_report()`, and `build_change_report()` with all `REQ-*`/`SCN-*` IDs preserved verbatim.

### 5. CPCRUD Staged UID Recovery, Real-Rule Traffic-Tuple Isolation & Multi-Domain Plan Resolutions (`DA-004`, `DA-005`, `DA-011`, `DA-021`)

- **Fail-closed staged UID recovery & mid-batch `StagedSessionEvent` (`cpcrud/_executor_pass.py`)**:
  - In `_register_staged_session()`, if `ws.session_uid` is absent, attempt `show-session` (retrying once on non-identity transient error). If `session_uid` is still `None`, set `ws.discarded = True`, run `await _discard_and_logout_staged_info(api, staged_info)` (shielded discard + logout), and raise `SessionStateError` (scrubbed via `redact_sid`) so an untrackable `session_uid=None` session is never left open or appended to `staged_sessions`.
  - In `_execute_domain_pass()` unwind (`except BaseException:` at line 581), when `no_publish and keep_session and registration_ok and staged_session_uid`, emit `StagedSessionEvent` into `events` (and yield/deliver it to streaming callers or attach it on the registered `StagedSessionInfo` via callback before re-raising) so callers and the MCP staged store always receive the `session_uid` needed to discard or adopt the partial session.
- **Traffic-tuple real-rule name isolation (`cpcrud/rule_identity.py`)**:
  - Change lines 377 (NAT) and 405 (Access/HTTPS/Threat) from `if req_name and r.name and str(r.uid).startswith("planned:") and r.name != req_name: continue` to `if req_name and r.name.strip() and r.name != req_name: continue`.
  - Unnamed real rules (`not r.name.strip()`) continue to match by traffic tuple (`SCN-CPCRUD-003-1`), explicitly matching names still match at line 355 before tuple fallback, and explicit renames via `set` + `new_name` or `uid`/`rule_number` remain completely unaffected.
- **Per-domain `Plan.domain_name_resolutions` & canonical domain keys (`cpcrud/models.py`, `cpcrud/planner.py`, `reports/plan_report.py`)**:
  - Add `domain_name_resolutions: dict[str, dict[str, str]] = Field(default_factory=dict)` to `Plan` keyed by `f"{mgmt_name}:{domain_key}"` alongside backward-compatible `name_resolutions`.
  - In `build_change_report_from_plan()` (`plan_report.py:356`), resolve each section's `resolved_names` from `plan.domain_name_resolutions.get(section_key, plan.name_resolutions)`.
  - Route `Planner._resolve_domain_name()` through `normalize_domain_key()` so blank/`None` domains consistently canonicalize to `SYSTEM_DOMAIN_KEY` across planner buckets, `domain_stamps`, executor registry keys, and MCP stores without aliasing `"Top"` to `""`.

### 6. MCP Host Principal Binding, Catalog Quota Parity, Logout Cleanup & Deployment Contract (`DA-008`, `DA-015`, `DA-017`, `DA-019`, `DA-024`, `DA-025`)

- **`auth_mode="host"` default `stateless_http=True` (`mcp/config.py`, `mcp/server.py`)**:
  - Add `allow_stateful_host_auth: bool = Field(default=False)` to `ArodonataMCPSettings` (env `ARODONATA_MCP_ALLOW_STATEFUL_HOST_AUTH`).
  - When `auth_mode == "host"`:
    - If `stateless_http` was not explicitly passed as `False` (and `mcp_settings` did not explicitly set `stateless_http=False` via `model_fields_set`), resolve `eff_mcp.stateless_http = True`.
    - In `validate_security_policy()`, if `auth_mode == "host"` and `stateless_http is False` and not `allow_stateful_host_auth`, raise `ConfigurationError` explaining that stateful Streamable-HTTP sessions pin initialize-time `UserContext` and require `stateless_http=True` (or explicit `allow_stateful_host_auth=True` for single-tenant deployments).
  - Add an end-to-end ASGI test (`httpx.ASGITransport` / Starlette `TestClient`) driving two distinct host-authenticated principals through `create_asgi_app(auth_mode="host")` verifying independent quota buckets and CPCRUD ownership isolation.
- **`show_rulebase` catalog hint + warm-cache quota rollback (`mcp/tools/rulebase.py`)**:
  - In the catalog branch (`not eff_package and not eff_layer`), capture whether a live refresh actually occurred (e.g., checking `_enforce_live_quota_if_sync_required` / snapshot refresh flag). When `is_live_mode or has_live_only_params`:
    - Include `"hint_message": "Live-only parameters were ignored because neither`package` nor `layer`was specified; returned the cached rulebase catalog instead."` in the payload.
    - If the catalog was served from a warm snapshot without triggering a live API sync, call `rollback_active_quota_if_needed()` so only the general quota slot is retained.
- **`get_known_domain_names()` internal live quota charge (`mcp/errors.py`)**:
  - Before `client.get_domains(mgmt_name=mgmt_name, include_global=True, cache_mode="force")` in `get_known_domain_names()` (`errors.py:271`), call `consume_live_quota_if_needed(client, 1)`. Per-invocation delta accounting in `consume_live_quota_if_needed()` keeps the existing `_common.py` pre-charge idempotent (zero double-charging).
- **Failed `api_call("logout")` cleanup (`mcp/tools/admin.py`)**:
  - Track `logout_succeeded = False`; set `logout_succeeded = bool(res.success)` after `client.api_call(...)`. In `finally:`, run shielded `logout_sid()` whenever `not (clean_cmd == "logout" and logout_succeeded)`.
- **Single-process deployment contract (`mcp/tools/cpcrud.py`, `docs/mcp/index.md`, `README.md`)**:
  - Clarify `_resolve_verified_plan()` rejection message (`"Untrusted, tampered, or cross-worker/post-restart CPCRUD plan (plan HMAC keys are process-local)..."`) and document explicitly in `docs/mcp/index.md` and `README.md` that `MCPToolQuotaManager`, CPCRUD `plan_hmac_key`, and staged registries are per-process (single-worker deployment contract) and that `auth_mode="host"` defaults to `stateless_http=True`.

## Risks / Trade-offs

- **`auth_mode="host"` defaulting to `stateless_http=True`** → An embedder relying on stateful MCP server-initiated notifications in single-tenant `host` mode will need to pass `stateless_http=False, allow_stateful_host_auth=True` explicitly. Mitigation: clear `ConfigurationError` message naming the opt-in flag and documented in `docs/mcp/index.md` + `README.md`.
- **`max_cache_scan_rows` default (`100_000`)** → Very large MDS deployments issuing completely unfiltered wildcard `query_objects()` calls will now receive `ValidationError` instead of hydrating 500k+ rows. Mitigation: SQL pushdown of `domains`, `types`, and asset columns runs first so filtered queries rarely approach the cap, and operators can raise `ARODONATA_MAX_CACHE_SCAN_ROWS` if intentionally needed.
- **Named `present` rule traffic-tuple guard (`DA-005`)** → A caller who previously relied on renaming a published rule by keeping its exact traffic tuple and changing `name` under `present` will now plan a new rule instead of silently renaming. Mitigation: explicit `set` with `new_name` or `uid`/`rule_number` remains the documented rename mechanism (`SCN-CPCRUD-008-*`), and preventing silent cross-rule hijacking is strictly safer.
- **`refresh_package_rulebase` missing-package fail-closed (`DA-010`)** → Existing branch-coverage test `tests/unit/test_branch_cov_sync_rulebase_topology.py:146-159` asserts the old empty `status="ok"` upsert. Mitigation: update that test in the same task to assert the new fail-closed behavior and add `@pytest.mark.spec("SCN-RULE-013-3")`.
- **Canonicalizing `Planner._resolve_domain_name` (`DA-021`)** → Any internal caller assuming blank domain keys stayed `""` in `Plan.domain_stamps` instead of `SYSTEM_DOMAIN_KEY` must align with `normalize_domain_key()`. Mitigation: audit all `domain_stamps` lookup sites (`planner.py:422`, `_executor_pass.py:670`) together and cover both blank and named domains in unit tests.

## Migration Plan

1. Zero database schema changes; existing SQLite and PostgreSQL cache tables remain untouched.
2. All new `ArodonataSettings` (`max_cache_scan_rows`) and `ArodonataMCPSettings` (`allow_stateful_host_auth`) fields have safe defaults.
3. Rebuild NotebookLM bundles and synced plugin references (`uv run python docs/scripts/build_notebooklm_docs.py`) once code, specs, and docs are updated.
4. Rollback is a standard single-commit revert of the Wave 15 squash merge PR.
