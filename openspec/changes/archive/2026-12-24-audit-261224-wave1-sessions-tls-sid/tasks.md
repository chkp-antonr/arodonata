# Tasks

## 1. WriteSession Indeterminate Publish & Unified Command Tracker (`DA-001`, `DA-029`)

- [x] 1.1 Extract `WriteSessionCommandTracker` in `src/arodonata/core/context.py` (resolving `eff_domain` once in `__init__`) owning `begin_mutation`/`finish_mutation`, `update_overlay_from_command`, `record_checkpoint_publish`/`record_checkpoint_discard`, `mark_publish_indeterminate()` on active `WriteSession` indeterminate/partial publish outcomes, and domain invalidation callback invocation; update `openspec/contracts/WriteSession.yaml` (`INV-WS-002`) to document in-block manual publish tracking.
- [x] 1.2 Delegate `AMgmtClient.api_call` (`src/arodonata/adapters/checkpoint/client.py`) and `ClientLifecycleMixin.api_call` (`src/arodonata/client/lifecycle.py`) to `WriteSessionCommandTracker`, preserving `ServerIdentityError`, `RateLimitTimeoutError`, read-only failover retry, and `_amgmt` / `_amgmt_invalidation_wired` semantics.
- [x] 1.3 Add `@pytest.mark.spec("SCN-SESS-028-2")` regression tests covering in-block manual `publish` exceptions (`ApiTimeoutError`, `CancelledError`, post-send `TransportError`) and indeterminate `ApiCallResult` (HTTP 503, `task_partially_succeeded`) under both `publish_on_exit=False` and `publish_on_exit=True` for both `AMgmtClient` and custom `ApiPort`.

## 2. Trailing FQDN Dot TLS Pinning Consistency (`DA-002`)

- [x] 2.1 Update `canonicalize_host()` in `src/arodonata/core/primitives.py` to strip trailing dots for non-IP hostnames (`cleaned.rstrip(".").lower()`).
- [x] 2.2 Verify callers (`tls.py`, `target_resolver.py`, `connection_pool.py`, `transport.py`, `rate_limiter.py`, `peer_policy.py`) agree on canonical host keys without trailing-dot divergence, and fail closed with `TrustStoreError` if legacy dotted and canonical keys collide with conflicting fingerprints on load.
- [x] 2.3 Add `@pytest.mark.spec("SCN-TRANS-009-1")` regression tests in `tests/unit/test_tls_trust.py` for trailing-dot FQDNs in both `tofu` and `pinned` modes.

## 3. End-to-End SID & Secret Redaction Hygiene (`DA-008`, `DA-022`, `DA-010`, `DA-020`)

- [x] 3.1 Pass `mgmt_name=None` to `collect_known_sids` / `_collect_known_sids_safe` in `_change_report_impl` (`src/arodonata/mcp/tools/admin.py`) and all four exception handlers in `mcp_tool_guard` (`src/arodonata/mcp/errors.py`), keeping `eff_mgmt` only for log metadata and known-domain hints (`DA-008`).
- [x] 3.2 Add `@pytest.mark.spec("SCN-MCP-010-2")` unit tests in `tests/unit/test_mcp_tools.py` proving bare opaque SIDs from `mds2` are redacted in multi-server `change_report` and `mcp_tool_guard` error paths (`DA-008`).
- [x] 3.3 Pass an async `get_known_sids` callback from `DomainService._discover_server_domains()` into `discover_mds_domains()` (`_domain_discovery.py`), refresh `post_known` on `discovery.is_partial`, and forward `api=` to `collect_known_sids()` in `probe.py` (`verify_session_clean`, `collect_discovery_failures`) and sibling `topology/` and `gateway_exec/` call sites (`DA-022`).
- [x] 3.4 Add `@pytest.mark.spec("SCN-CLIENT-025-1")` and `@pytest.mark.spec("SCN-SESS-024-1")` regression tests covering partial discovery bare SID redaction and `persist_sid_cache=False` sync probe bare SID redaction (`DA-022`).
- [x] 3.5 Update `_SID_JSON_RE` and `_KV_EQUALS_QUOTED_RE` in `src/arodonata/core/errors.py` to linear-time delimiter-matched escaped-string branches, and update `sanitize_mapping()` to check `is_sensitive_key()` on raw keys while redacting output dictionary keys with deterministic collision handling (`DA-010`, `DA-020`).
- [x] 3.6 Add unit tests in `tests/unit/test_errors_and_telemetry.py` (opposite quotes, escaped quotes, ReDoS-safe unclosed quotes, mapping key redaction & collisions) and extend `tests/property/test_reports_renderer_invariants.py` (`SCN-REPORT-016-4`) to inject bare `known_sids` and `sid=...` into mapping keys (`DA-010`, `DA-020`).

## 4. Programmatic `AuthContext` Pepper Precedence (`DA-027`)

- [x] 4.1 Add `AuthContext.identity_key_for(pepper=...)` in `src/arodonata/core/context.py` (preserving zero-arg `identity_key` backward compatibility via sentinel `_UNSET`) and route `settings.sid_cache_encryption_key` through `LoginCoordinator`, `AMgmtClient`, `session_credentials`, `SessionCleaner`, and CPCRUD `_resolve_executor_owner_key` (`_executor_helpers.py`).
- [x] 4.2 Add `@pytest.mark.spec("SCN-CONFIG-014-2")` unit tests proving constructor-supplied `sid_cache_encryption_key` peppers `auth_identity` even when `ARODONATA_SID_CACHE_KEY` is unset or holds a different value, plus an AST/grep test asserting zero bare `.identity_key` references under `src/arodonata/adapters/` and `src/arodonata/cpcrud/`.

## 5. SessionCleaner 200-Page Ceiling, LoginCoordinator Memory Hygiene & MCP `domain`+`domains` Cap (`DA-017`, `DA-032`, `DA-034`)

- [x] 5.1 Mark 200-page ceiling exhaustion as truncated before the discard gate in `SessionCleaner.cleanup_server_sessions()` (`src/arodonata/adapters/checkpoint/session_cleaner.py`) and gate `_discard_and_evict()` strictly on `completed_pages`; add `@pytest.mark.spec("SCN-SESS-024-4")` regression test (`DA-017`).
- [x] 5.2 Add `LoginCoordinator._forget_sid_metadata(mgmt_name, sid)` in `src/arodonata/adapters/checkpoint/sessions.py` pruning `_pinned_targets_by_sid`, `_readonly_tls_identity_hosts`, and `_prevalidated_ro_targets` on eviction, rotation/replacement, and logout while deferring pruning if `logout_sid()` is concurrently in-flight for that SID; add unit tests verifying zero accumulation and concurrent rotation + in-flight logout pinning safety (`DA-032`).
- [x] 5.3 Merge, strip, and deduplicate singular `domain` and plural `domains` upfront in `_cache_control_impl` (`scope="domains"`, `src/arodonata/mcp/tools/admin.py`) before explicit fan-out cap validation, live quota charging, and scope resolution; add `@pytest.mark.spec("SCN-MCP-005-2")` regression tests in `tests/unit/test_mcp_security.py` covering `C > L` rejection and `MAX_MCP_EXPLICIT_DOMAINS=50` (`DA-034`).

## 6. Verification & Governance

- [x] 6.1 Run all 12 deterministic quality rails (`build_notebooklm_docs.py` idempotency, `ruff check`, `ruff format --check`, `markdownlint-cli`, `mypy src`, `pytest --cov`, `check_branch_coverage.py` >= 90% combined / >= 85% branch, `openspec schema validate arodonata`, `openspec validate --all --strict`, `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_api_contract_doubles.py`, `check_outbound_boundary.py`).
