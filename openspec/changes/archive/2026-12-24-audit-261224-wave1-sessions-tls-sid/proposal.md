# Proposal

## Why

The 2026-12-24 deep repository audit (`docs/_audit_/2612241938-deep-audit.md`) identified 11 confirmed defects across Wave 1's security-critical session, TLS, and SID-redaction subsystems – including `CHAIN-04` (end-to-end secondary-MDS bare SID leakage across core discovery/sync persistence and MCP egress), an ADR-001 violation on indeterminate manual in-block `WriteSession` publishes, a trailing-dot FQDN TLS fingerprint pin bypass, a `SessionCleaner` 200-page ceiling discard bug, unredacted dictionary keys and quote-containing secrets, programmatic `sid_cache_encryption_key` pepper precedence drift, unbounded SID metadata retention in `LoginCoordinator`, and an MCP `domain`+`domains` fan-out cap off-by-one. Fixing these 11 findings together in one cohesive wave closes all confirmed session, TLS, and SID-hygiene gaps without touching Waves 2–4.

## What Changes

- **WriteSession Indeterminate Manual Publish & Unified Command Tracker (`DA-001`, `DA-029`):** Extract a single shared helper in `src/arodonata/core/context.py` (`WriteSessionCommandTracker` / `track_write_session_command`) owning `begin_mutation`/`finish_mutation`, `update_overlay_from_command`, `record_checkpoint_publish`/`record_checkpoint_discard`, `mark_publish_indeterminate()` on `PublishOutcomeKind.INDETERMINATE` / `PARTIAL_FAILURE` when `target_ws` is `ACTIVE`, and domain invalidation callback invocation. Delegate to this helper from both `AMgmtClient.api_call` and `ClientLifecycleMixin.api_call`, preserving transport retry/failover and invalidation-wiring semantics.
- **Trailing FQDN Dot TLS Pinning Consistency (`DA-002`):** Strip trailing dots for non-IP hostnames in `canonicalize_host()` (`src/arodonata/core/primitives.py`) so `TrustPolicy`, `TrustStore`, `target_resolver`, `ApiTransport`, `VerifiedConnectionPool`, `RateLimiter`, `LoginGate`, `LoginCoordinator`, and `PeerAddressPolicy` enforce one canonical host key.
- **End-to-End SID & Secret Redaction Hygiene (`DA-008`, `DA-022`, `DA-010`, `DA-020` – closes `CHAIN-04`):**
  - Scope `collect_known_sids` / `_collect_known_sids_safe` to all configured management servers (`mgmt_name=None`) in `_change_report_impl` and all four exception handlers of `mcp_tool_guard`.
  - Pass an async `get_known_sids` callback from `DomainService._discover_server_domains()` into `discover_mds_domains()`, refresh `post_known` on `discovery.is_partial`, and forward `api=` to `collect_known_sids()` in `verify_session_clean()`, `collect_discovery_failures()`, and sibling `topology/` and `gateway_exec/` hydration/collection call sites.
  - Upgrade `_SID_JSON_RE` and `_KV_EQUALS_QUOTED_RE` in `src/arodonata/core/errors.py` to linear-time delimiter-matched escaped-string branches so secrets containing opposite or escaped quotes are fully redacted without ReDoS risk.
  - Redact dictionary keys in `sanitize_mapping()` (`src/arodonata/core/errors.py`) while checking `is_sensitive_key()` against the raw key and resolving key collisions deterministically.
- **Programmatic `AuthContext` Pepper Precedence (`DA-027`):** Add `AuthContext.identity_key_for(pepper=...)` (preserving zero-arg `AuthContext.identity_key` compatibility via `ARODONATA_SID_CACHE_KEY` when pepper is omitted) and route `settings.sid_cache_encryption_key` through `LoginCoordinator`, `AMgmtClient`, `session_credentials`, `SessionCleaner`, and CPCRUD executor owner-key derivation.
- **SessionCleaner 200-Page Ceiling, LoginCoordinator Memory Hygiene, and MCP `domain`+`domains` Cap (`DA-017`, `DA-032`, `DA-034`):**
  - Gate `SessionCleaner._discard_and_evict()` strictly on `completed_pages` (marking 200-page ceiling exhaustion as truncated before the discard gate) so zero live `discard` calls execute when pagination hits the 200-page ceiling.
  - Add `LoginCoordinator._forget_sid_metadata(mgmt_name, sid)` to prune `_pinned_targets_by_sid`, `_readonly_tls_identity_hosts`, and `_prevalidated_ro_targets` on eviction, rotation/replacement, and logout.
  - Merge, strip, and deduplicate singular `domain` and plural `domains` upfront in `_cache_control_impl` (`scope="domains"`) before explicit fan-out cap validation, live quota charging, and scope resolution.

## Capabilities

### New Capabilities

### Modified Capabilities

- `sessions-and-mdm`: Extend `REQ-SESS-028` (`SCN-SESS-028-2`) to cover in-block manual `publish` indeterminate/partial outcomes via a unified command tracker; clarify `REQ-SESS-024` (`SCN-SESS-024-4`) for 200-page ceiling discard suppression and `LoginCoordinator` SID metadata cleanup on eviction/rotation/logout (`DA-001`, `DA-017`, `DA-029`, `DA-032`).
- `transport-and-tls`: Extend `REQ-TRANS-009` (`SCN-TRANS-009-1`) so canonical host keys strip trailing FQDN dots for non-IP hostnames across TLS pinning, TOFU, SNI, connection pooling, and rate limiting (`DA-002`).
- `mcp-server`: Extend `REQ-MCP-010` (`SCN-MCP-010-2`) to require all-server SID collection (`mgmt_name=None`) in multi-server `change_report` and `mcp_tool_guard` error paths, and reinforce `REQ-MCP-005` (`SCN-MCP-005-2`) for combined singular `domain` + plural `domains` cap and quota enforcement (`DA-008`, `DA-034`).
- `client-and-facade`: Extend `REQ-CLIENT-025` (`SCN-CLIENT-025-1`) to require post-login/partial-discovery `known_sids` refresh, `api=` forwarding in sync probes under `persist_sid_cache=False`, and linear-time quoted-secret plus dictionary-key redaction in `redact_sid()`/`sanitize_mapping()` (`DA-010`, `DA-020`, `DA-022`).
- `change-reports`: Clarify `REQ-REPORT-016` (`SCN-REPORT-016-4`) so `known_sids` and pattern-matched SID tokens embedded in dictionary keys are redacted across `ChangeReport` models and JSON output (`DA-020`).
- `configuration`: Clarify `REQ-CONFIG-014` (`SCN-CONFIG-014-2`) so programmatic `ArodonataSettings(sid_cache_encryption_key=...)` takes precedence over ambient `ARODONATA_SID_CACHE_KEY` when deriving `auth_identity` (`DA-027`).

## Impact

- **Affected source modules:** `src/arodonata/core/context.py`, `src/arodonata/core/primitives.py`, `src/arodonata/core/errors.py`, `src/arodonata/adapters/checkpoint/client.py`, `src/arodonata/client/lifecycle.py`, `src/arodonata/adapters/checkpoint/sessions.py`, `src/arodonata/adapters/checkpoint/session_credentials.py`, `src/arodonata/adapters/checkpoint/session_cleaner.py`, `src/arodonata/cpcrud/_executor_helpers.py`, `src/arodonata/core/services/domain_service.py`, `src/arodonata/core/services/_domain_discovery.py`, `src/arodonata/core/services/sync/probe.py`, `src/arodonata/core/services/topology/route_collection.py`, `src/arodonata/core/services/topology/policy_rules.py`, `src/arodonata/core/services/gateway_exec/_hydration.py`, `src/arodonata/core/services/gateway_exec/_parent_hydration.py`, `src/arodonata/mcp/tools/admin.py`, `src/arodonata/mcp/errors.py`.
- **Affected tests:** `tests/unit/test_sessions.py`, `tests/unit/test_tls_trust.py`, `tests/unit/test_mcp_tools.py`, `tests/unit/test_mcp_security.py`, `tests/unit/test_errors_and_telemetry.py`, `tests/property/test_reports_renderer_invariants.py`, plus targeted sync/discovery and config pepper tests.
- **External assumptions**: None newly introduced (relies on existing unverified `EA-003` already registered in `openspec/external-assumptions.yaml` and internal hexagonal invariants).
