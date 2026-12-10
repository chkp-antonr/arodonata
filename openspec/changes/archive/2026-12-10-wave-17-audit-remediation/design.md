# Design

## Context

See [proposal.md](proposal.md) for the audit provenance (`2612092059` on `master_v2` `984d847`, `48` confirmed findings across `11` medium, `35` low, `2` info, and `8` cross-module attack chains `CHAIN-01`..`CHAIN-08`) and the `11` modified capabilities (`transport-and-tls`, `sessions-and-mdm`, `configuration`, `cache-and-sync`, `client-and-facade`, `cpcrud`, `rulebase-and-numbering`, `gateway-topology`, `mcp-server`, `change-reports`, `integration-testing-and-examples`). All changes preserve Arodonata's hexagonal boundary (`core/` never imports `adapters/`, `client/`, `mcp/`, `aiohttp`, `sqlalchemy`, or `aiosqlite`), naive UTC timestamps (`DateTime(timezone=False)`), and zero-SID/secret leakage invariants (`INV-1`..`INV-12`).

## Goals / Non-Goals

**Goals:**

- Remediate all 48 confirmed findings (`DA-001`..`DA-048`) and break all 8 multi-step chains (`CHAIN-01`..`CHAIN-08`) in one cohesive, traceable OpenSpec wave.
- Eliminate silent partial-state commits (`status="ok"` on incomplete VSX/topology/session probes), harden credential/SID handling at rest and in logs, enforce strict CPCRUD bucket exclusivity and layer isolation, and make MCP staged-session cleanup and host-mode ASGI auth fail closed.
- Consolidate duplicated helpers (`_map_transport_exception`, `TrustPolicy.from_settings`, `_cpcrud_registry`, `_collect_known_sids_safe`, `_resolve_placeholder_domain_layer`, `_system_data_session`, `_rotate_bindings_for_session`) without unnecessary churn.

**Non-Goals:**

- Distributed cross-process MCP quota or staged-session registries (single-process MCP contract under `REQ-MCP-021` remains intact; `LoginGate` cooldown remains documented as process-local alongside distributed `LockPort` login serialization).
- Requiring `cryptography` in the base `arodonata` package (AES-256-GCM SID column encryption is opt-in via `arodonata[crypto]` and `sid_cache_encryption_key`).

## Decisions

### D1. Transport, TLS Pinning, DNS Selection & Task Polling (`DA-010`, `DA-022`, `DA-029`, `DA-035`, `DA-036`, `DA-040`, `DA-047`)

- **Separate task polling budget (`src/arodonata/adapters/checkpoint/client.py`, `src/arodonata/core/ports/__init__.py`)**:
  - In `AMgmtClient._poll_task_if_needed()` (`client.py:587`) and `api_call()` (`client.py:706`), stop forwarding HTTP `timeout` into `wait_for_tasks(timeout=...)`. Add optional keyword `task_timeout: float | None = None` on `ApiPort.api_call()` / `AMgmtClient.api_call()` defaulting to `self._settings.task_timeout`.
  - *Rationale*: `api_call(..., timeout=5)` bounds only individual HTTP requests while `show-task` polling uses `task_timeout` (900s default), matching `REQ-TRANS-005`.
- **Order-preserving DNS selection (`src/arodonata/adapters/checkpoint/target_resolver.py`)**:
  - Change `_resolve_hostname_ips()` (`target_resolver.py:69`) to return an ordered deduplicated `list[str]` preserving `socket.getaddrinfo()` candidate order (`dict.fromkeys(...)`), and update the four pinning call sites (`lines 272, 281, 286, 332`) to pick the first candidate matching the trusted set rather than lexicographical `sorted(...)[0]` (which prefers `"2001:db8::5"` over `"203.0.113.5"`).
- **Non-blocking off-loop TrustStore I/O (`src/arodonata/adapters/checkpoint/tls.py`, `connector.py`)**:
  - Add `async def verify_der_async(...)` and `async def verify_fingerprint_async(...)` delegating disk-touching `TrustStore` reads/writes via `asyncio.to_thread(...)` called by `FingerprintTCPConnector` (`connector.py:138,177`) and `ApiTransport` (`transport.py:299,334`).
  - Inside `TrustStore._save_atomic()` (`tls.py:477`), replace unbounded blocking `fcntl.flock(lock_fd, LOCK_EX)` with bounded `LOCK_NB` retry loop (deadline raising `TrustStoreError`). Gate `TrustStore.get()`/`has_fingerprint_anywhere()` miss re-reads on `os.stat()` `(st_mtime_ns, st_size)` plus a short negative-miss guard so `pinned` mode does not re-parse JSON on every pooled request.
- **Spec alignment & helper extraction (`tls.py`, `primitives.py`, `transport.py`, `client/_base.py`)**:
  - Align `REQ-TRANS-001` with single-prefix `/web_api/`/`web_api/` normalization (`primitives.py:69`) and `REQ-TRANS-011` with `SCN-TRANS-002-2` known-identity anchors and `"lab-memory"`.
  - Extract `_map_transport_exception(...)` in `transport.py` shared by `_execute_with_custom_sender` and `_execute_with_aiohttp` (aligning `ClientOSError(ECONNRESET)` retry flags and 3xx handling), and add `TrustPolicy.from_settings(settings, *, environ=None)` used by `ClientBase`, `AMgmtClient`, `ApiTransport`, and `build_validated_trust_policy()`.

### D2. Sessions, Auth Identity Hardening, SID Cache At-Rest Controls, Domain Pruning & Cleanup (`DA-004`, `DA-006`, `DA-011`, `DA-018`, `DA-024`, `DA-038`, `DA-041`)

- **Hardened `AuthContext.identity_key` (`src/arodonata/core/context.py`, `adapters/checkpoint/session_credentials.py`)**:
  - For `credential` mode (`username:password`), derive the digest using `hashlib.pbkdf2_hmac("sha256", msg, salt, 200_000)[:12].hex()`, where `salt` combines a domain separator and optional installation key (`os.environ.get("ARODONATA_SID_CACHE_KEY")` or configured `sid_cache_encryption_key` passed explicitly; keeping API-key mode fast HMAC/PBKDF2 since API keys are high-entropy). Memoize `(mode, user_id, username, secret_hash, salt_hash)` in a bounded LRU (`functools.lru_cache(maxsize=1024)`) so repeated lookups across requests pay the KDF cost once per credential.
  - Stop interpolating `identity_key` into `InvalidCredentialsError` messages at `session_credentials.py:60,68,77`; log/display only `principal` (`user_id or username or "api_key"`) and `mgmt_name`. Update `docs/architecture/sessions-and-mdm.md` and `docs/architecture/database-schema.md` to drop the `"non-secret"` claim for password-derived keys.
- **Optional SID encryption & non-persistent SID mode (`src/arodonata/core/config.py`, `adapters/storage/cache/control.py`, `adapters/checkpoint/sessions.py`, `pyproject.toml`)**:
  - Add `sid_cache_encryption_key: SecretStr | None = None` (masked in `repr()`/`field_serializer`) and `persist_sid_cache: bool = True` to `ArodonataSettings`, plus optional `[project.optional-dependencies] crypto = ["cryptography>=44.0.0"]`.
  - When `sid_cache_encryption_key` is set, encrypt `SIDCacheEntry.sid` using AES-256-GCM (`v1:<nonce_b64>:<ct_b64>`) with key derived via HKDF/SHA-256 and AAD `f"{mgmt_name}:{domain_name}:{auth_identity}"`. Raise `ConfigurationError` at startup if `cryptography` is absent, and fail closed (`CacheError` / evict+raise without returning raw ciphertext) on decrypt failure.
  - When `persist_sid_cache=False`, `LoginCoordinator` caches read-only SIDs in an instance-scoped in-memory dict (supporting `get_sid`, `evict_sid`, `logout_all`) without writing `arodonata_sid_cache` rows. Document PostgreSQL dedicated schema/role grants in `REQ-CACHE-001` / `REQ-SESS-003`.
- **Atomic domain pruning, safe keepalive, visible cleanup & cleaner refactor (`domain_service.py`, `core/ports/__init__.py`, `control.py`, `sessions.py`, `session_cleaner.py`, `context.py`)**:
  - Add `DomainCachePort.replace_domains(mgmt_name: str, domains: Sequence[DomainInfo]) -> None` deleting stale `DomainRecord` rows for `mgmt_name` absent from `domains` in the same transaction; invoke it at `domain_service.py:483` only on complete (`not discovery.is_partial`) discovery.
  - In `LoginCoordinator.keepalive_sid()` (`sessions.py:836`), catch `(RateLimitTimeoutError, TransportError)` separately: never evict when `isinstance(exc, RateLimitTimeoutError)` or `(isinstance(exc, TransportError) and not exc.request_sent)`.
  - Emit SID-redacted `WARNING` logs in `shielded_best_effort()` (`context.py:557`), `logout_sid()` (`sessions.py:944`), and `SessionCleaner` `discard` (`session_cleaner.py:270`, skipping eviction if `not res.success`).
  - Extract `_is_discardable()` (with safe `_safe_int()` returning `None` so malformed `changes`/`locks` rows are skipped rather than raising `ValueError`), `_fetch_sessions_page()`, and `_discard_and_evict()` from `cleanup_server_sessions()`. Clarify process-local cooldown scope in `REQ-SESS-006` / `REQ-SESS-019`.

### D3. Cache Integrity, VSX Enrichment, Fail-Closed Session Probe & Snapshot Isolation (`DA-001`, `DA-009`, `DA-031`, `DA-033`)

- **Fail-closed VSX enrichment & pending reconcile marker (`core/services/_asset_linking.py`, `asset_service.py`, `adapters/storage/cache/control.py`)**:
  - In `_fetch_vsx_generic_objects()` (`_asset_linking.py:908-932`), ignore only explicit unsupported-class error codes (`generic_err_object_not_found`, `generic_err_command_not_found`, or `"class" in msg and "not found"`). Raise on all other `not q_res.success` responses and transport/auth/5xx exceptions so `DomainSyncCoordinator` marks `"assets"` `status="failed"` instead of `"ok"`.
  - When `_reconcile_cross_domain_vsx_for_mgmt()` (`asset_service.py:166`) catches `LockAcquisitionError`, persist a `(mgmt_name, "__global__", "assets", "vsx_reconcile_pending")` sync-state marker (or in-flight pending flag in DB) and clear it only after a successful locked reconcile; run reconcile whenever the marker is set even when `wrote_any` is `False`.
- **Fail-closed `verify_session_clean()` (`core/services/sync/probe.py`)**:
  - Delete lines `226-232` (`is_unsupported_mock` string matching) in `probe.py` so every `show-session` failure raises `DirtySessionError` with SIDs redacted. Update any unit/spec test doubles (`test_sync_coordinator.py`, `test_spec_cache_and_sync.py`) to return clean `show-session` payloads when testing happy paths.
- **Snapshot-isolated rulebase reads (`adapters/storage/cache/rulebase.py`)**:
  - In `get_domain_rulebase()` (`rulebase.py:368`) and `get_domain_rulebase_packages()`, set `isolation_level="REPEATABLE READ"` + `READ ONLY` on PostgreSQL connections via `await session.connection(execution_options=...)` (or execute `BEGIN` before first `SELECT` on SQLite) so multi-table `SELECT`s share one snapshot.

### D4. Client Facade, Lifecycle Disposal, Warm-Up, Redaction & SSE (`DA-013`, `DA-019`, `DA-020`, `DA-023`)

- **Expanded secret redaction (`core/errors.py`, `core/config.py`)**:
  - Generalize `_KV_EQUALS_QUOTED_RE` / `_KV_EQUALS_UNQUOTED_RE` / `_SID_JSON_RE` to match any `[A-Za-z0-9_.-]*(?:sid|session[-_]id|api[-_]keys?|passwords?|passwd|secret|tokens?)` across `=` and quoted/unquoted `:`, add `Authorization: Basic ...` and bare `Bearer ...` plus `X-API-Key` header patterns, and allow empty username in `_URL_PASSWORD_RE` (`://:pw@host`).
  - In `mask_database_url()` (`config.py:31-47`), parse `parsed.query` with `urllib.parse.parse_qsl(..., keep_blank_values=True)` and redact values whose keys satisfy `is_sensitive_key(k)`.
- **Lifecycle disposal & warm-up cancellation (`client/lifecycle.py`, `client/warmup.py`)**:
  - In `ArodonataClient.close()` (`lifecycle.py:57`), nest cleanup: `try: await self._warmup.cancel_all()` -> `finally: try: await self._api.close(logout=should_logout)` -> `finally: await self._db.close()`.
  - In `_on_warmup_done()` (`warmup.py:205`), check `if done_task.cancelled() and status_entry.status == "running":` and set `status_entry.status = "cancelled"` and `status_entry.completed_at = self._now()`.
- **Safe SSE JSON encoding (`adapters/sse/__init__.py`, `core/errors.py`)**:
  - Use `json.dumps(safe_payload, default=lambda obj: redact_sid(str(obj)), ensure_ascii=True)` in `SSEEvent.encode()` (`sse/__init__.py:43`) and emit one `data:` line per actual JSON line (`\n`/`\r`), eliminating `U+2028`/`U+2029`/`U+0085` splitting; coerce unknown scalar values in `sanitize_mapping()` (`errors.py:116`) via `redact_sid(str(val))` (preserving primitives `int`/`float`/`bool`/`None`).

### D5. CPCRUD Planner Exclusivity, Where-Used Isolation, Retries, Discards, Diffs & Anchors (`DA-002`, `DA-003`, `DA-007`, `DA-016`, `DA-026`, `DA-048`)

- **Layer/UID-isolated `check_where_used` (`cpcrud/_state_reader_constants.py`, `_state_reader_common.py`, `_planner_entity_steps.py`)**:
  - In `match_deleted_entity_overlay()` (`_state_reader_constants.py:101-116`): when `uid` is truthy and not found in `del_*` or `virt_*` sets, return `False` immediately (do not fall through to name matching). When `entity_type` is present for non-rule objects/services, return `typed_key in del_objects or typed_key in del_services` without checking `rule_buckets`. Pass optional `rulebase_key=(rulebase_type, target_key)` from `_find_active_where_used_refs()` (`_planner_entity_steps.py:134`) into `is_entity_virtually_deleted()` so rule-name fallback only checks that layer's bucket.
- **Exclusive template buckets & `operations`-only `inverse()` (`cpcrud/checkpoint_ops_schema.json`, `validator.py`, `planner.py`, `inverse.py`)**:
  - Update `checkpoint_ops_schema.json` root and `TargetSpec` schemas plus `validator.py` and `Planner._expand_targets()` / `_collect_ordered_steps()` to reject (`ValidationError`) templates that combine `operations` with any of `{objects, services, groups, rules}`, combine root item buckets with `targets`/`domains`, or specify both `targets` and `domains`.
  - Update `build_inverse_template()` (`inverse.py:383-409`) to emit only `operations` (without redundant `objects`/`services`/`groups`/`rules` copies) and update the three test assertions in `tests/unit/test_cpcrud_inverse.py` and `test_cpcrud_state_reader.py` that read `inv["objects"]` instead of `inv["operations"]`.
- **`no_publish` retry rejection, visible discard & idempotent rule renames (`executor.py`, `_executor_pass.py`, `_executor_helpers.py`, `differ.py`, `state_reader.py`, `mcp/tools/cpcrud.py`)**:
  - Raise `ValidationError` in `Executor.stream_apply()` (`executor.py:173`) and `ToolFailure` in `cpcrud_apply()` (`mcp/tools/cpcrud.py:354`) when `retry_remaining > 0 and no_publish`.
  - Change `_shielded_discard()` (`_executor_pass.py:63`) and `_discard_and_logout_staged_info()` (`_executor_helpers.py:249`) to inspect `res = await shielded_best_effort(...)`, set `ws.discarded = bool(res is not None and res.success)`, and append a SID-redacted warning/event when discard fails or returns `None`.
  - Fix `compute_rule_diff()` (`differ.py:1098-1106`): guard the fallback branch with `elif new_name is None and "name" in desired:` so already-applied `{uid, name: "Old", new_name: "New"}` specs do not revert to `"Old"`.
  - Extract `_resolve_virtual_insert_index()` in `state_reader.py` accepting `sections` metadata (`SectionSummary` / `sections` list) so `{"bottom": sec}` / `{"top": sec}` resolve empty sections consistently with `resolve_rule_position()` (`position_helper.py:111`).

### D6. Rulebase Paging, CPCRUD Export, RBAC Visibility & Numbering Decomposition (`DA-032`, `DA-034`, `DA-039`, `DA-046`)

- **Strict paginated collection (`rulebase/pager.py`, `rulebase/collector.py`, `rulebase/refresh.py`)**:
  - Remove the unpaginated single `api_call` fallback in `list_collection_with_fallback()` (`pager.py:1016-1030`) so `REQ-RULE-009`'s prohibition on 50-item unpaginated fallbacks holds strictly.
  - Propagate a list of RBAC-denied listing commands (`rbac_denied_commands`) from `collect_domain_rulebase_snapshot()` to `_sync_domain_rulebase()` (`refresh.py:93-105`), recording a non-fatal notice in `DomainSyncState.last_error` (e.g. `"rbac_partial: show-https-layers"`) while preserving `status="ok"` for the read identity.
- **Strict CPCRUD export & numbering helpers (`rulebase/filter.py`, `rulebase/numbering.py`, `rulebase/source.py`)**:
  - In `rule_to_cpcrud_operation()` (`filter.py:605,632`), omit `"package"` or raise `ValidationError` when NAT package metadata is empty instead of defaulting to `"Standard"`, and raise `ValidationError` (or skip explicitly when `skip_placeholders=True`) for `place-holder` rules instead of collapsing them to `"access-rule"`.
  - Extract `_resolve_placeholder_domain_layer(raw_ph_uid, fallback_uid, allowed_uids)` and parameterized `_expand_inline_layer_entries(...)` in `numbering.py`; remove test-only `_find_layer_entry` (`numbering.py:397`) and `_ensure_and_load_snapshot` (`source.py:242`) after pointing tests at public APIs.

### D7. Gateway Topology Route Failure Reporting, Parser Hardening, Delete Guard & Defaults (`DA-014`, `DA-015`, `DA-025`, `DA-044`)

- **Targeted refresh failure reporting & marker-checked CLI parsing (`core/services/topology/refresh.py`, `route_collection.py`, `route_parsers.py`, `route_executor.py`)**:
  - In `_stream_targeted_gateway_refresh()` (`refresh.py:314-335`), inspect `route_outcome.failed_gateways`: when `> 0`, log a SID-redacted `WARNING`, append `dom_name` to `failed_domains` (emitting `DomainSyncFailedEvent`), and omit from `refreshed_domains`.
  - In `decode_cprid_task_output()` (`route_parsers.py:296-342`), return `(False, "", "cprid_empty_payload")` when neither `tasks`, `task-details`, `status`, nor message fields are present. For non-VSX CLI output (`route_collection.py:632`, `route_parsers.py:577`), require `===ARODONATA_IP_ROUTE_START===` (else fail with `error_code="route_output_malformed"`) and on SSH fail if `stdout == ""` without marker so `replace_domain_topology` is never called with `[]` on malformed output.
- **Safe unfiltered delete guard & default parity (`diagnostics.py`, `client/topology.py`, `service.py`, `reconciler.py`)**:
  - Add keyword `all: bool = False` to `delete_topology_network_exclusions()` and `delete_topology_annotations()` (`diagnostics.py:520,610`). When `ids is None`, `scope is None`, and all filters (`mgmt_name`, `domain`, `gateway_uid`) are `None`, raise `ValidationError` unless `all=True`.
  - In `reconcile_gateway_topology()` (`reconciler.py:513`), explicitly pass `include_global=(domain == "Global")` to `collect_routes_fn`; align `ClientTopologyMixin.collect_gateway_routes()` defaults with `TopologyService.collect_gateway_routes()` (`include_global=False`, `timeout=45.0`).

### D8. MCP Server Staged Cancellation Safety, Host-Mode Principal Enforcement, Read-Only Gate & Registry Extraction (`DA-008`, `DA-027`, `DA-037`, `DA-045`)

- **Cancellation-safe staged batch registration & registry extraction (`src/arodonata/mcp/tools/cpcrud.py`, `_cpcrud_registry.py`, `mcp/errors.py`)**:
  - Extract `PlanStore` and `StagedSessionRegistry` classes into `src/arodonata/mcp/tools/_cpcrud_registry.py` and `_collect_known_sids_safe(client_getter, mgmt_name)` in `mcp/errors.py` (deduplicating the four copies at `errors.py:498,542,586,605`).
  - Wrap `_store_staged_session_batch()` (`cpcrud.py:175-248, 370`) so: (1) any `BaseException` (including `CancelledError` or `ServerIdentityError`) raised while acquiring `staged_store_lock` or before commit runs a single shielded discard of `staged_items`; (2) all popped `evicted_items` (and `cap_error` discards) iterate inside a single shielded `try/finally` task so cancellation mid-loop never skips remaining popped entries.
- **Fail-closed host-mode ASGI principal check & read-only docs alignment (`mcp/server.py`, `docs/mcp/index.md`)**:
  - In `create_asgi_app(auth_mode="host")` (`mcp/server.py`), wrap the mounted Starlette/MCP ASGI handler so requests reaching the MCP endpoint with `get_user_context()` having both `client_id is None` and `user_id is None` immediately return HTTP `401` (`{"detail": "Unauthorized: host middleware must bind UserContext"}`) before invoking tools. Direct in-process `create_mcp_server` / `mcp_tool_guard` callers (used in unit tests and stdio) continue falling back to `"anonymous"` via `resolve_mcp_caller_id()`.
  - Update `REQ-MCP-010` wording to match `show-*` + `{where-used, keepalive}` and remove `verify-policy` from `docs/mcp/index.md` (`lines 36, 127`) and synced bundles.

### D9. Change Reports Fallback, Embedded Example, Lab Guard, Replay Harness & CI Hardening (`DA-005`, `DA-012`, `DA-017`, `DA-021`, `DA-028`, `DA-030`, `DA-042`, `DA-043`)

- **Change report placement fallback & warnings (`src/arodonata/reports/placement.py`, `client/rulebase_reports.py`)**:
  - Move `warmed_via_coordinator = True` (`placement.py:390`) *after* `await refresh_rulebase_fn(...)` succeeds, pass `warnings` into `_apply_cached_or_live_fallback_placement()`, and append SID-redacted `ReportWarning` items when coordinator refresh or live fallback fails.
- **Example 12 & lab session guard (`examples/12_mcp_embedded.py`, `examples/_session_guard.py`)**:
  - In `12_mcp_embedded.py`: remove the hardcoded default bearer token (`os.environ["ACME_HOST_API_KEY"]` required at startup or fail-fast exit), validate with `hmac.compare_digest`, map validated tokens to principals server-side (`TOKEN_PRINCIPALS` or fixed host principal rather than raw `X-Client-ID`), and default `cpcrud=False`.
  - In `_session_guard.py`: harden `_tmp` directory to `0700` (refusing symlinks), write state via `tempfile` + `O_CREAT|O_EXCL|O_NOFOLLOW` (`0600`) + `fsync` + `os.replace`, acquire a non-blocking `fcntl.flock` lock file (recording PID) so concurrent guarded runs fail cleanly instead of reverting an active session, and handle `JSONDecodeError` fail-closed.
- **Replay harness & CI (`testing/_replay_sessions.py`, `_replay_dispatch.py`, `mock_server.py`, `.github/workflows/{docs.yml,specs.yml}`)**:
  - Apply `binding is None or binding.domain in ("System Data", ws.domain)` in `resolve_session_by_uid()` and `handle_show_changes()` (`_replay_sessions.py:354,387`).
  - Extract `_system_data_session()`, `_check_write_guards()`, and `_run_mutation_pipeline()` in `_replay_dispatch.py`; unify `_rotate_other_active_bindings` and `rotate_sid_bindings_for_session` into `_rotate_bindings_for_session(...)`.
  - In `mock_server.py`, reject `X-chkp-sid` fallback in `_authorize_testing_request()` whenever `--test-control-token` is explicitly set, and print a startup warning if `--enable-test-control` binds non-loopback.
  - In `.github/workflows/docs.yml`, move `pages: write` / `id-token: write` strictly onto the `deploy` job (`contents: read` at workflow level); in both `docs.yml` and `specs.yml`, pin every `uses:` action to full commit SHAs with version comments and run `uv sync --locked`.

## Risks / Trade-offs

- **[Breaking] `build_inverse_template()` `operations`-only output & mixed-bucket rejection (`DA-003`)**: Downstream callers or tests inspecting `inv["objects"]` instead of `inv["operations"]` or passing mixed `{operations, rules}` templates will receive `operations`-only output or `ValidationError` -> Mitigated by documenting `**BREAKING**` in `proposal.md` and `CHANGELOG.md` and updating the 3 unit test assertions in `test_cpcrud_inverse.py` / `test_cpcrud_state_reader.py`.
- **[Breaking] Host-mode ASGI HTTP `401` on unbound `UserContext` (`DA-027`)**: Misconfigured ASGI mounts without middleware binding `user_context(...)` will now fail with `401` instead of silently merging callers into `"anonymous"` -> Mitigated by preserving `"anonymous"` for direct in-process `create_mcp_server` / `mcp_tool_guard` callers and updating `examples/12_mcp_embedded.py` + `docs/mcp/`.
- **PBKDF2 latency on `AuthContext.identity_key` (`DA-004`)**: 200k-iteration PBKDF2-HMAC-SHA256 takes ~20–40ms on first evaluation per distinct `(username, password)` -> Mitigated by bounded LRU memoization keyed on SHA-256 of secret + salt so runtime loops hit O(1) cache.
- **Optional `cryptography` dependency for SID encryption (`DA-011`)**: Kept optional under `arodonata[crypto]` so base installs remain dependency-light; `sid_cache_encryption_key` fails closed if `cryptography` is absent.

## Migration Plan

- Existing `arodonata_sid_cache` rows created under pre-Wave-17 `identity_key` hashes simply miss once on lookup and re-populate automatically with the new PBKDF2-derived `auth_identity` key (no destructive DB schema change required).
- Enabling `sid_cache_encryption_key` on an existing cache DB requires flushing or letting prior plaintext SID rows fail closed (or clearing `arodonata_sid_cache` on rollout).
