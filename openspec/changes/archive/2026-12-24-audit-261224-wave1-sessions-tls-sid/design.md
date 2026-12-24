# Design

## Context

This change implements Audit Remediation Wave 1 (`docs/_audit_/2612241938-deep-audit.md`) across 11 confirmed findings in session lifecycle, TLS host canonicalization, SID/secret redaction, credential identity peppering, session cleanup pagination, memory hygiene, and MCP domain-scope fan-out validation. See `proposal.md` for motivation and scope boundaries.

All modifications must preserve hexagonal boundaries (`core/` never imports `adapters/`), module LOC caps, and existing Check Point session/transport invariants (`ADR-001`, `ADR-011`, `WriteSession.yaml`).

## Goals / Non-Goals

**Goals:**

- Consolidate duplicated `WriteSession` command-tracking logic (`AMgmtClient.api_call` and `ClientLifecycleMixin.api_call`) into a single core helper that enforces `mark_publish_indeterminate()` on indeterminate/partial manual `publish` outcomes (`DA-001`, `DA-029`).
- Canonicalize trailing FQDN dots uniformly in `canonicalize_host()` so TLS pinning, TOFU, SNI, connection pooling, rate limiting, and `PeerAddressPolicy` agree on one host key (`DA-002`).
- Close `CHAIN-04` and all sibling SID/secret redaction gaps across MCP multi-server tools/guards (`DA-008`), core domain discovery and `persist_sid_cache=False` sync probes (`DA-022`), quoted secrets with opposite/escaped quotes (`DA-010`), and dictionary keys in `sanitize_mapping()` (`DA-020`).
- Respect programmatic `ArodonataSettings.sid_cache_encryption_key` precedence over ambient `os.environ["ARODONATA_SID_CACHE_KEY"]` across session, cleaner, and CPCRUD identity-key derivations (`DA-027`).
- Suppress all live `discard` calls when `SessionCleaner` exhausts its 200-page ceiling (`DA-017`), prune `LoginCoordinator` per-SID metadata on eviction/rotation/logout (`DA-032`), and merge/deduplicate `domain` + `domains` upfront in MCP `cache_control(scope="domains")` (`DA-034`).

**Non-Goals:**

- Modifying Waves 2–4 subsystems (`cpcrud/rule_identity.py`, `checkpoint_ops_schema.json`, `_planner_entity_steps.py`, `_executor_lifecycle.py`, `reports/placement.py`, `rulebase/collector.py`, `pager.py`, `lock_adapter.py`, `search/`, `topology/diagnostics.py`, `gateway_exec/orchestrator.py`, `scripts/check_contracts.py`, `testing/_replay_log_filter.py`) outside the explicitly scoped `DA-022` `api=` forwarding and `DA-027` `_executor_helpers.py` call site.
- Changing package versions, `CHANGELOG.md`, or Check Point wire-protocol contracts.

## Decisions

### A. Unified `WriteSessionCommandTracker` in `src/arodonata/core/context.py` (`DA-001`, `DA-029`)

- Introduce a lightweight helper class `WriteSessionCommandTracker` (exposed alongside a convenience factory or context-oriented API in `core/context.py`) constructed with `(target_ws, active_ws, clean_cmd, payload, mgmt_name, domain, *, track_mutation: bool, update_overlay: bool, invalidate_domain_fn: Callable[[str, str | None], None] | None)`.
- Lifecycle methods:
  - `__init__(...)`: resolves `eff_domain = domain or (active_ws.domain_name if active_ws is not None else None)` once and stores it for reuse in both `on_exception()` and `on_result()`.
  - `begin()`: if `track_mutation` and `target_ws is not None` and `is_write_session_mutating_command(clean_cmd)`, calls `target_ws.begin_mutation()` and arms tracking.
  - `on_exception(exc: BaseException, *, allow_presend_rollback: bool = False)`: if mutation tracking is armed, calls `target_ws.finish_mutation(presend_failed=(allow_presend_rollback and is_presend_failure(exc)))` and disarms tracking; if `clean_cmd == "publish"` and `classify_publish_outcome(exc) in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)`:
    1. If `target_ws is not None and target_ws.state == WriteSessionState.ACTIVE`: calls `target_ws.mark_publish_indeterminate()`.
    2. If `invalidate_domain_fn is not None`: calls `invalidate_domain_fn(mgmt_name, self._eff_domain)`.
  - `on_result(res: ApiCallResult)`:
    1. If mutation tracking is armed, calls `target_ws.finish_mutation(presend_failed=False)` and disarms tracking.
    2. If `update_overlay` and `target_ws is not None`: runs `update_overlay_from_command(target_ws.overlay, clean_cmd, payload, res)`; if `clean_cmd == "publish" and res.success`, calls `target_ws.record_checkpoint_publish()`; elif `clean_cmd == "discard" and res.success and is_self_discard_payload(target_ws, payload)`, calls `target_ws.record_checkpoint_discard()`.
    3. If `clean_cmd == "publish"`: classifies `outcome = classify_publish_outcome(res)`. If `outcome in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)`: transitions `target_ws.mark_publish_indeterminate()` when `target_ws is not None and target_ws.state == WriteSessionState.ACTIVE`. If `outcome in (PublishOutcomeKind.PUBLISHED, PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)` and `invalidate_domain_fn is not None`: calls `invalidate_domain_fn(mgmt_name, self._eff_domain)`.
- Update `openspec/contracts/WriteSession.yaml` (`INV-WS-002`) to document in-block manual `publish` indeterminate handling via the unified tracker alongside exit-time handling.
- In `AMgmtClient.api_call`, `ServerIdentityError` passes `allow_presend_rollback=False`; `RateLimitTimeoutError` and `(ApiTimeoutError, TransportError)` pass `allow_presend_rollback=True` (before read-only failover check); generic `BaseException` and `_poll_task_if_needed` exceptions pass `allow_presend_rollback=False`.
- In `ClientLifecycleMixin.api_call`, `track_mutation=(self._amgmt is None)`, `update_overlay=(self._amgmt is None)`, `invalidate_domain_fn=(self.invalidate_domain if (self._amgmt is None or not self._amgmt_invalidation_wired) else None)`, and exceptions pass `allow_presend_rollback=True` (since `is_presend_failure(exc)` already returns `False` for `ServerIdentityError` and post-send failures). Note: even when `self._amgmt is not None`, `AMgmtClient` already transitions `target_ws.mark_publish_indeterminate()` inside its own tracker, and `mark_publish_indeterminate()` is idempotent.

### B. Trailing FQDN Dot Normalization in `canonicalize_host()` (`DA-002`)

- Update `canonicalize_host(host: str) -> str` in `src/arodonata/core/primitives.py` so non-IP hostnames return `cleaned.rstrip(".").lower()`.
- IP literals (IPv4 and bracketed/unbracketed IPv6) continue returning `ipaddress.ip_address(cleaned).compressed`.
- In `TrustStore._read_entries_from_disk()` (`tls.py`), `format_host_port(raw_key)` already canonicalizes legacy dotted keys (`"host.:443"` -> `"host:443"`); add a fail-closed conflict check raising `TrustStoreError` if two legacy/canonical keys normalize to the same canonical host:port with different fingerprints.
- Audit all callers (`tls.py`, `target_resolver.py`, `connection_pool.py`, `transport.py`, `rate_limiter.py`, `peer_policy.py`) to confirm they already route through `canonicalize_host()` (or `_normalize_host_key()` which already strips trailing dots) and agree on the identical canonical host key.

### C. End-to-End SID & Secret Redaction Hygiene (`DA-008`, `DA-022`, `DA-010`, `DA-020`)

- **MCP multi-server SID redaction (`DA-008`):** Pass `mgmt_name=None` to `collect_known_sids(client, None)` in `_change_report_impl` (`src/arodonata/mcp/tools/admin.py`) and to `_collect_known_sids_safe(client_getter, None, ...)` in all four exception handlers of `mcp_tool_guard` (`src/arodonata/mcp/errors.py`), keeping `eff_mgmt` strictly for log metadata and known-domain hints.
- **Core discovery & `persist_sid_cache=False` probes (`DA-022`):**
  - Add an optional `get_known_sids: Callable[[], Awaitable[Sequence[str] | None]] | None = None` parameter to `discover_mds_domains()`, `_fetch_initial_domains_page()`, and `_paginate_remaining_domains()` in `src/arodonata/core/services/_domain_discovery.py`. Whenever a page failure or exception needs redaction, invoke `await get_known_sids()` (falling back to `known_sids` on error/None) so SIDs issued during login/re-login are always scrubbed.
  - In `DomainService._discover_server_domains()` (`src/arodonata/core/services/domain_service.py`), pass `get_known_sids` and refresh `post_known = await collect_known_sids(self._cache, mgmt_name, api=self._api) or known_sids` on the `discovery.is_partial` branch before calling `redact_sid(..., known_sids=post_known)`.
  - Forward `api=` to `collect_known_sids()` in `probe.py:verify_session_clean()`, `probe.py:collect_discovery_failures()` (`api=domain_service._api`), `topology/route_collection.py`, `topology/policy_rules.py`, `gateway_exec/_hydration.py`, and `gateway_exec/_parent_hydration.py`.
- **Linear-time quoted secret redaction (`DA-010`):**
  - In `src/arodonata/core/errors.py`, replace the `[^'"]+` / `[^'"]*` value groups in `_SID_JSON_RE` and `_KV_EQUALS_QUOTED_RE` with explicit linear-time delimiter-matched escaped-string branches that also handle truncated/unclosed quoted values: `(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$))` (preserving opening/closing quotes cleanly via a replacement helper so closed quotes remain balanced and truncated quotes redact through end-of-string in O(N) time with zero backtracking).
- **Dictionary key redaction in `sanitize_mapping()` (`DA-020`):**
  - Evaluate `is_sensitive_key(key_str)` against the raw `key_str` before redacting the key.
  - Compute `safe_key = redact_sid(key_str, known_sids=known_sids)`.
  - Resolve collisions deterministically: whenever `safe_key` is already in `result` (regardless of whether `safe_key != key_str`), suffix with `f"{safe_key}#{n}"` (`n = 2, 3, ...`) until unique, so neither redacted nor literal keys silently overwrite an earlier redacted entry.

### D. Programmatic `AuthContext` Pepper Precedence (`DA-027`)

- Add `_UNSET: Final = object()` sentinel and `AuthContext.identity_key_for(self, pepper: SecretStr | str | None = _UNSET) -> str` in `src/arodonata/core/context.py`:
  - When `pepper is _UNSET`, read `os.environ.get("ARODONATA_SID_CACHE_KEY", "")` (preserving exact backward compatibility for zero-arg `auth.identity_key`).
  - When `pepper` is explicitly passed (`SecretStr`, `str`, or `None`), extract `pepper.get_secret_value()` for `SecretStr`, `pepper` for `str`, or `""` for `None` – never falling back to `os.environ`.
- Route `settings.sid_cache_encryption_key` exhaustively across every adapter and CPCRUD call site:
  - `LoginCoordinator` (`sessions.py:246, 603, 873, 875, 1012, 1048`) via a single `_identity_key(self, auth: AuthContext) -> str` helper calling `auth.identity_key_for(self._settings.sid_cache_encryption_key)`.
  - `AMgmtClient` (`client.py:433`) via `self._login_coordinator._identity_key(...)` (or `auth.identity_key_for(self._settings.sid_cache_encryption_key)`).
  - `session_credentials.py` (`resolve_auth_credentials:72,80,89`, `is_sid_entry_usable:136`, `handle_invalid_credentials:153,155`) accepting `sid_cache_encryption_key` / deriving via `auth.identity_key_for(settings.sid_cache_encryption_key)` (or `pepper=` parameter).
  - `SessionCleaner` (`session_cleaner.py:317`) via `resolved_auth.identity_key_for(self._settings.sid_cache_encryption_key)`.
  - CPCRUD `_resolve_executor_owner_key` (`_executor_helpers.py:49`) accepting `sid_cache_encryption_key` from `Executor` / `CPCRUDService` settings.
  - Add a unit test asserting zero bare `.identity_key` references remain under `src/arodonata/adapters/` and `src/arodonata/cpcrud/`.

### E. `SessionCleaner` 200-Page Ceiling, `LoginCoordinator` Metadata Hygiene, and MCP `domain`+`domains` Cap (`DA-017`, `DA-032`, `DA-034`)

- **`DA-017` (`session_cleaner.py`):** Immediately after the `for _page_idx in range(max_cleanup_pages):` loop, detect ceiling exhaustion before the discard gate: if `not completed_pages and not truncated`, log the 200-page ceiling warning and set `truncated = True`. Gate `_discard_and_evict()` strictly on `if completed_pages:`.
- **`DA-032` (`sessions.py`):** Add `_forget_sid_metadata(self, mgmt_name: str, sid: str) -> None` removing `(mgmt_name, sid)` from `_pinned_targets_by_sid` and `_readonly_tls_identity_hosts` plus any `(m, s, ip)` key with `m == mgmt_name and s == sid` from `_prevalidated_ro_targets`. Track active `logout_sid()` calls in `_in_flight_logout_sids: set[tuple[str, str]]` (populated around `logout_sid()` execution and cleared in `finally`) and guard `_forget_sid_metadata` during `evict_cached_sid()` / `upsert_cached_sid()` so metadata for a SID currently being logged out (or active in `_active_dedicated_sids`) is deferred until `logout_sid()`'s `finally` completes (when it is pruned cleanly if evicted/logged out). This prevents any concurrent rotation or eviction from unpinning an in-flight `logout_sid()` target while eliminating unbounded metadata accumulation.
- **`DA-034` (`mcp/tools/admin.py`):** In `_cache_control_impl` for `target_scope == "domains"`, merge, strip, and deduplicate singular `domain` and plural `domains` into a single `merged_domains: list[str] | None` upfront and pass `domain=None, domains=merged_domains` into `_validate_explicit_fanout_caps`, `_charge_force_fanout_quota`, and `resolve_and_validate_scope`.

## External Assumptions

None newly introduced – this change relies on no new Check Point server behavior. Existing `EA-003` (`status: unverified` in `openspec/external-assumptions.yaml`, documenting that Check Point `logout` on a session with uncommitted changes preserves object locks) continues to govern `WriteSession` cleanup.

## Red-Zone Threat Model

- **Assets:** Check Point Management API session IDs (`sid`), API keys/passwords/passphrases, TLS certificate fingerprint pins and TOFU trust records, write-session lock/commit state, and MCP live-quota budgets.
- **Trust Boundaries:** Check Point Management server responses and error payloads -> Core SDK / DB sync state -> MCP JSON-RPC egress; caller-supplied FQDNs -> DNS/PeerAddressPolicy -> TLS fingerprint verification; ambient `os.environ` vs programmatic `ArodonataSettings`.
- **Top 2 Abuse Cases:**
  1. **Multi-MDS Bare SID Exfiltration (`CHAIN-04`):** A secondary MDS (`mds2`) echoes a live bare SID in a partial `show-domains` error or `show-session` failure under `persist_sid_cache=False`, and an MCP caller triggers `change_report` or a tool error scoped to `mds1`. Mitigated fail-closed at both ends: core discovery/probes refresh and forward `api.list_known_sids()`, `sanitize_mapping()` redacts keys and values, and MCP `change_report` + `mcp_tool_guard` always collect SIDs with `mgmt_name=None`.
  2. **Trailing-Dot FQDN TLS Pin Bypass (`DA-002`):** A deployment pins `mgmt.example.com:443` while a caller/config supplies `mgmt.example.com.`. Previously `TrustPolicy` missed the pin and accepted a MITM certificate in `tofu` mode or a cross-host cert in `pinned` mode. Mitigated fail-closed by stripping trailing dots in `canonicalize_host()` so all TLS/SNI/pool/rate-limit layers enforce one canonical key.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Indeterminate manual `publish` transitions active `WriteSession` to `publish_indeterminate` (blocking exit discard/duplicate publish); 200-page `SessionCleaner` ceiling sets `truncated=True` and executes zero discards; trailing-dot FQDNs match canonical pins and raise `CertificateMismatchError` on mismatch; empty/None programmatic pepper never leaks stale `os.environ` pepper; unclosed quotes in `redact_sid()` run in linear time. |
| Trust / Secret / Auth Boundary | Bare SIDs scrubbed across all configured servers (`mgmt_name=None`) in MCP `change_report`/`mcp_tool_guard`, post-login/partial domain discovery, `persist_sid_cache=False` probes, quoted secrets with opposite/escaped quotes, and `sanitize_mapping()` dictionary keys; evicted/rotated SIDs pruned from `LoginCoordinator` in-memory metadata dicts. |
| Concurrency / Cleanup / Idempotency | `WriteSession.mark_publish_indeterminate()` is idempotent so both `AMgmtClient` and `run_write_session_lifecycle()` exit remain safe under `CancelledError`; `WriteSessionCommandTracker` disarms mutation tracking once per call; `_forget_sid_metadata` uses `.pop(..., None)` and safe key snapshots. |
| Real Seam Verification | Verified directly against `AMgmtClient.api_call`, `ClientLifecycleMixin.api_call`, `TrustPolicy.verify_fingerprint`, `SessionCleaner.cleanup_server_sessions`, `LoginCoordinator`, `DomainService._discover_server_domains`, `verify_session_clean`, `collect_discovery_failures`, `sanitize_mapping`, `redact_sid`, `ArodonataMCPServer` tools/guards, and Hypothesis renderer invariants (`test_reports_renderer_invariants.py`). |
| ADR Trigger | Not required – all fixes enforce existing Accepted ADRs (`ADR-001`, `ADR-011`) and existing public contracts without altering isolation boundaries. |

## Risks / Trade-offs

- **Risk:** `sanitize_mapping()` key collision suffixing (`***REDACTED***#2`) could surprise callers if two distinct keys both contain only a secret and nothing else. **Mitigation:** Suffixing is deterministic, preserves both redacted values without silent data loss, and only triggers when `safe_key` already exists in the output dict.
- **Risk:** `evict_cached_sid()` in DB-backed mode needs the evicted SID value to prune `_pinned_targets_by_sid` / `_readonly_tls_identity_hosts` / `_prevalidated_ro_targets`. **Mitigation:** Query `get_sid()` / `list_sids()` (already cheap local cache lookup) before `evict_sid()` so matching SIDs are pruned cleanly without changing `SidCachePort`.
- **Risk:** `canonicalize_host()` stripping trailing dots changes `"example.com."` -> `"example.com"` everywhere. **Mitigation:** RFC 6066 forbids trailing dots in TLS SNI, and `PeerAddressPolicy` already strips trailing dots; unifying `canonicalize_host()` eliminates the split-brain mismatch.
