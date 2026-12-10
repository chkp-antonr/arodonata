# Proposal

## Why

A `thorough`-mode read-only Claude deep audit (`2612092059`) on `master_v2` (`984d847`) (`docs/_audit_/2612092059-claude-deep-audit.md`, `60.6%` file coverage) confirmed **48 findings** (`11` medium, `35` low, `2` info) and **8 cross-module attack chains** (`CHAIN-01`..`CHAIN-08`). Remediating all 48 findings in Wave 17 eliminates every confirmed security, concurrency, silent-partial-state, CPCRUD, topology, MCP, spec-drift, CI, and high-ROI refactoring gap in one traceable OpenSpec change.

## What Changes

1. **Transport, TLS Pinning, DNS Selection & Task Polling (`DA-010`, `DA-022`, `DA-029`, `DA-035`, `DA-036`, `DA-040`, `DA-047`)**:
   - Stop reusing `api_call()`'s per-HTTP-call `timeout` as the `show-task` polling budget; poll under `settings.task_timeout` (with optional explicit `task_timeout` override) (`DA-010`).
   - Preserve `getaddrinfo()` candidate ordering in `target_resolver.py` instead of lexicographical `sorted(set)[0]` string selection that can pin dual-stack hosts to unreachable IPv6 (`DA-022`).
   - Offload blocking `TrustStore` file I/O (`flock` with `LOCK_NB` + bounded retry, `fsync`, and mtime/size-gated miss re-reads) off the asyncio event loop via `asyncio.to_thread` in `FingerprintTCPConnector` (`DA-029`).
   - Align `REQ-TRANS-001` with single `/web_api/`/`web_api/` prefix normalization (`DA-035`) and align `REQ-TRANS-011` with `SCN-TRANS-002-2` known-identity anchor semantics and `"lab-memory"` naming (`DA-036`).
   - Extract shared `_map_transport_exception()` across `aiohttp` and custom-sender paths (`DA-040`) and `TrustPolicy.from_settings()` (`DA-047`).

2. **Sessions, Auth Identity Hardening, SID Cache At-Rest Controls, Domain Pruning & Cleanup (`DA-004`, `DA-006`, `DA-011`, `DA-018`, `DA-024`, `DA-038`, `DA-041`)**:
   - Harden `AuthContext.identity_key` (`core/context.py`) for username/password credentials with a memoized slow KDF (`hashlib.pbkdf2_hmac` with optional installation key `ARODONATA_SID_CACHE_KEY`), stop interpolating `identity_key` into `InvalidCredentialsError` messages (`session_credentials.py`), and correct architecture docs (`DA-004`).
   - Add optional `sid_cache_encryption_key` (AES-256-GCM via optional `arodonata[crypto]` extra, failing closed on missing `cryptography` or decrypt errors) and `persist_sid_cache: bool = True` (in-memory-only SID mode when `False`) on `ArodonataSettings`, plus document PostgreSQL dedicated schema/role isolation (`DA-011`).
   - Add atomic `DomainCachePort.replace_domains()` for complete domain discovery so deleted/renamed MDS domains are pruned (`DA-006`).
   - Prevent `keepalive_sid()` from evicting healthy cached SIDs on local `RateLimitTimeoutError` or `TransportError(request_sent=False)` (`DA-018`).
   - Emit SID-redacted `WARNING` logs on failure paths in `shielded_best_effort()`, `logout_sid()`, and `SessionCleaner` `discard` (skipping eviction on failed discard) (`DA-024`).
   - Clarify process-local `LoginGate` cooldown/min-login spacing scope in `REQ-SESS-006` / `REQ-SESS-019` (`DA-038`) and decompose `cleanup_server_sessions()` with safe `int` coercion for `changes`/`locks` (`DA-041`).

3. **Cache Integrity, VSX Enrichment, Fail-Closed Session Probe & Snapshot Isolation (`DA-001`, `DA-009`, `DA-031`, `DA-033`)**:
   - Restrict `_fetch_vsx_generic_objects()` to ignore only explicit unsupported-class codes, propagating transport/auth/5xx failures so incomplete VSX enrichment never stamps `status="ok"` (`DA-001`).
   - Remove the `is_unsupported_mock` text bypass in `verify_session_clean()` (`probe.py`) so every `show-session` failure raises `DirtySessionError` fail-closed (`DA-009`).
   - Wrap multi-table reads in `get_domain_rulebase()` and `get_domain_rulebase_packages()` in consistent read transactions (`REPEATABLE READ` on PostgreSQL / explicit `BEGIN` on SQLite) (`DA-031`).
   - Persist a per-management `vsx_reconcile_pending` marker when cross-domain VSX reconciliation hits `LockAcquisitionError`, retrying even when `wrote_any` is `False` (`DA-033`).

4. **Client Facade, Lifecycle Disposal, Warm-Up, Redaction & SSE (`DA-013`, `DA-019`, `DA-020`, `DA-023`)**:
   - Expand `redact_sid()` regexes (suffix-based `=`/unquoted `:`, `Authorization: Basic`, bare `Bearer`, `X-API-Key`, empty-user URLs) and scrub sensitive query params in `mask_database_url()` (`DA-013`).
   - Mark pre-step cancelled warm-up tasks `"cancelled"` in `_on_warmup_done()` (`DA-019`).
   - Nest `try/finally` in `ArodonataClient.close()` so `_api.close()` and `_db.close()` always run even if cancelled during `_warmup.cancel_all()` (`DA-020`).
   - Prevent `SSEEvent.encode()` from splitting JSON on `U+2028`/`U+2029`/`U+0085` and redact non-JSON values inside `default=` and `sanitize_mapping()` (`DA-023`).

5. **CPCRUD Planner Exclusivity, Where-Used Isolation, Retries, Discards, Diffs & Anchors (`DA-002`, `DA-003`, `DA-007`, `DA-016`, `DA-026`, `DA-048`)**:
   - Fix `match_deleted_entity_overlay()` / `is_entity_virtually_deleted()` so known UIDs never fall through to cross-layer rule-name matching, scope rule-name fallback to the referencing rule's `(rulebase_type, layer)` bucket, and skip rule-name checks for typed non-rule entities (`DA-002`).
   - **BREAKING**: Reject mixed CPCRUD template buckets (`operations` alongside typed buckets, root buckets alongside `targets`/`domains`, or both `targets` and `domains`) in schema, validator, and planner, and emit only `operations` in `build_inverse_template()` instead of duplicate typed buckets (`DA-003`).
   - Reject `retry_remaining > 0` combined with `no_publish=True` in `Executor.stream_apply()` and MCP `cpcrud_apply` (`DA-007`).
   - Inspect `ApiCallResult.success` in `_shielded_discard()` and `_discard_and_logout_staged_info()`, setting `ws.discarded = True` only on confirmed success and recording SID-redacted warnings on failure (`DA-016`).
   - Fix `compute_rule_diff()` reverse-rename oscillation when `new_name == existing.name` (`DA-026`).
   - Extract `_resolve_virtual_insert_index()` in `state_reader.py` using `sections` metadata to match `resolve_rule_position()` on empty sections (`DA-048`).

6. **Rulebase Paging, CPCRUD Export, RBAC Visibility & Numbering Decomposition (`DA-032`, `DA-034`, `DA-039`, `DA-046`)**:
   - Remove the unpaginated, total-unchecked `api_call` fallback in `list_collection_with_fallback()` (`DA-032`).
   - Stop defaulting unknown NAT packages to `"Standard"` and explicitly skip/reject `place-holder` rules in `rule_to_cpcrud_operation()` (`DA-034`).
   - Clarify authoritative empty RBAC snapshots in `REQ-RULE-009` and record RBAC-denied listing commands in sync-state metadata (`DA-039`).
   - Extract `_resolve_placeholder_domain_layer()` and a parameterized inline-layer recursion helper in `numbering.py` and retire test-only wrappers (`DA-046`).

7. **Gateway Topology Route Failure Reporting, Parser Hardening, Delete Guard & Defaults (`DA-014`, `DA-015`, `DA-025`, `DA-044`)**:
   - Surface `failed_gateways > 0` in `_stream_targeted_gateway_refresh()` as domain failures with SID-redacted logging (`DA-014`).
   - Fail closed on empty/marker-less non-VSX CLI output (`route_output_malformed`) and empty `decode_cprid_task_output()` payloads without wiping cached live routes (`DA-015`).
   - Require explicit `all=True` or `scope="global"` (else `ValidationError`) on unfiltered `delete_topology_network_exclusions()` / `delete_topology_annotations()` (`DA-025`).
   - Align `collect_gateway_routes()` defaults between client facade and `TopologyService`, and pass `include_global=(domain == "Global")` explicitly in `reconcile_gateway_topology()` (`DA-044`).

8. **MCP Server Staged Cancellation Safety, Host-Mode Principal Enforcement, Read-Only Gate & Registry Extraction (`DA-008`, `DA-027`, `DA-037`, `DA-045`)**:
   - Shield post-apply staged registration and popped eviction/cap-error discard loops against `CancelledError` and `ServerIdentityError` in `mcp/tools/cpcrud.py` (`DA-008`).
   - **BREAKING**: Add a fail-closed ASGI principal guard in `create_asgi_app(auth_mode="host")` returning HTTP `401` when `UserContext` has neither `client_id` nor `user_id` (while preserving direct in-process `create_mcp_server` `"anonymous"` fallback) (`DA-027`).
   - Align `REQ-MCP-010` with the `show-*` + `{where-used, keepalive}` read-only gate and remove `verify-policy` from `docs/mcp/index.md` and synced bundles (`DA-037`).
   - Extract `PlanStore`/`StagedSessionRegistry` into `src/arodonata/mcp/tools/_cpcrud_registry.py` and `_collect_known_sids_safe()` in `mcp/errors.py` (`DA-045`).

9. **Change Reports Fallback, Embedded Example, Lab Guard, Replay Harness & CI Hardening (`DA-005`, `DA-012`, `DA-017`, `DA-021`, `DA-028`, `DA-030`, `DA-042`, `DA-043`)**:
   - Set `warmed_via_coordinator = True` only after `refresh_rulebase_fn` succeeds in `reports/placement.py` and emit SID-redacted `ReportWarning`s on refresh/fallback failures (`DA-028`).
   - Harden `examples/12_mcp_embedded.py` (no default bearer token, `hmac.compare_digest`, credential-derived principal, `cpcrud=False` default) (`DA-005`).
   - Harden `examples/_session_guard.py` (`0700` dir, `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` atomic writes, advisory run lock/PID guard, fail-closed `JSONDecodeError`) (`DA-021`).
   - Harden `.github/workflows/docs.yml` (job-scoped `pages: write` / `id-token: write`) and both workflows (commit-SHA pinned actions, `uv sync --locked`) (`DA-012`).
   - Enforce domain binding in replay emulator `resolve_session_by_uid()` / `handle_show_changes()` (`DA-017`), enforce `--test-control-token` without SID fallback when configured in `mock_server.py` (`DA-030`), decompose `dispatch_api_call()` (`DA-042`), and unify SID rotation helpers (`DA-043`).

## Capabilities

### Modified Capabilities

- `transport-and-tls`: Align `REQ-TRANS-001` (prefix normalization) and `REQ-TRANS-011` (known-identity anchors & `"lab-memory"`); add `REQ-TRANS-014` (`SCN-TRANS-014-1`..`3`).
- `sessions-and-mdm`: Align `REQ-SESS-006` and `REQ-SESS-019` (process-local cooldown scope); add `REQ-SESS-022` (`SCN-SESS-022-1`..`3`).
- `configuration`: Add `REQ-CONFIG-014` (`SCN-CONFIG-014-1`, `SCN-CONFIG-014-2`).
- `cache-and-sync`: Add `REQ-CACHE-028` (`SCN-CACHE-028-1`..`3`).
- `client-and-facade`: Add `REQ-CLIENT-023` (`SCN-CLIENT-023-1`..`3`).
- `cpcrud`: Add `REQ-CPCRUD-030` (`SCN-CPCRUD-030-1`..`3`).
- `rulebase-and-numbering`: Align `REQ-RULE-009` (authoritative empty RBAC sync visibility); add `REQ-RULE-016` (`SCN-RULE-016-1`, `SCN-RULE-016-2`).
- `gateway-topology`: Add `REQ-TOPO-029` (`SCN-TOPO-029-1`..`3`).
- `mcp-server`: Align `REQ-MCP-010` (`show-*` allowlist) and `REQ-MCP-021` (host-mode HTTP `401` on unbound `UserContext`); add `REQ-MCP-023` (`SCN-MCP-023-1`, `SCN-MCP-023-2`).
- `change-reports`: Add `REQ-REPORT-012` (`SCN-REPORT-012-1`).
- `integration-testing-and-examples`: Add `REQ-ITEST-027` (`SCN-ITEST-027-1`..`3`).

## Impact

- **Codebase**: `src/arodonata/{adapters/checkpoint,adapters/sse,adapters/storage,client,core,cpcrud,mcp,reports,rulebase,testing}/`, `examples/{12_mcp_embedded.py,_session_guard.py}`, `.github/workflows/{docs.yml,specs.yml}`, `pyproject.toml`, `docs/`, `docs-notebooklm/`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **Tests & Traceability**: Unit and spec tests carrying `@pytest.mark.spec("SCN-...")` covering all `27` new scenarios (`SCN-TRANS-014-1` through `SCN-ITEST-027-3`), plus updates to existing tests that previously asserted duplicate inverse buckets or mocked `show-session` unsupported text.
