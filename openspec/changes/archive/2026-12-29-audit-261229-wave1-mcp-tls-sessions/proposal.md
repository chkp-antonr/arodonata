## Why

Deep audit `2612291520-deep-audit.md` confirmed 9 high- and medium-severity findings in Wave 1 spanning MCP multi-tenant JWT identity binding, proportional force-mode quota and multi-MDS shared-domain scope enforcement, cancel-resilient staged-session and dedicated-session cleanup, `WriteSession` exit-time indeterminate publish invalidation, direct-hostname IP-pin and dual-key TOFU TLS verification, `authorization` redaction in `redact_sid()`, and `NoDecode` env-var parsing in `ArodonataSettings`.

## What Changes

- **DA-005 (MCP JWT identity & expiry)**: In `MCPBearerAuthMiddleware.__call__`, reject expired `AccessToken` instances (`expires_at < int(time.time())`) fail-closed with HTTP 401 and derive `user_id` from `existing_user.user_id` or `access_token.subject` (disambiguated with issuer `claims["iss"]` when present) before falling back to `access_token.client_id`.
- **DA-006 / DA-017 / DA-025 (MCP scope/quota helper & fan-out)**: Introduce `prepare_mcp_scope_and_quota(...)` in `src/arodonata/mcp/tools/_cache.py` to normalize and deduplicate `domain` + `domains`, enforce 50-domain and 20-type caps, charge proportional force-mode fan-out quota (including `show_rulebase(..., domain=None, cache_mode="force")` and `locate_rules`), check every configured server owning a shared target domain when `mgmt_name is None`, and avoid `domain_name=domain` filtering when explicit `domains` is active.
- **DA-014 (Cancel-resilient MCP cleanup)**: Replace bare `asyncio.shield(...)` in `StagedSessionRegistry._discard_entries_shielded` and `_api_call_impl` with `shielded_best_effort(...)`, removing the redundant outer wrapper and letting `ServerIdentityError` propagate fail-closed.
- **DA-001 (`WriteSession` indeterminate invalidation)**: In `ClientLifecycleMixin.write_session()`, track `ws_ref` and invalidate the domain in a `finally:` block whenever `not self._amgmt_invalidation_wired` and `ws_ref.state in (PUBLISHED, PUBLISH_INDETERMINATE)`.
- **DA-011 (Direct-hostname TLS pin & dual-key TOFU)**: In `FingerprintTCPConnector._create_direct_connection()`, `FingerprintTCPConnector.connect()`, and `ApiTransport._execute_with_custom_sender()`, normalize non-IP hostname peer IPs and pass `host=canon_peer_ip` with `identity_host=(identity_host or host)` to trust verification.
- **DA-016 (`authorization` redaction)**: Add `authorization` to `_KEY_EXPR` in `src/arodonata/core/errors.py` while keeping `_BEARER_RE` ahead of `_SID_COLON_UNQUOTED_RE` so JSON/dict/kv `Authorization` credentials are redacted.
- **DA-013 (`NoDecode` settings)**: Annotate `vsnext_smo_map`, `cpcrud_naming_prefixes`, and `topology_confidence_weights` with `NoDecode` in `ArodonataSettings` and treat blank env strings as empty overrides/defaults.

## Capabilities

### Modified Capabilities

- `mcp-server`: JWT subject/expiry binding, unified scope/quota pre-flight helper, force-mode fan-out quota, multi-MDS shared-domain freshness, and cancel-resilient staged/dedicated session cleanup.
- `sessions-and-mdm`: `WriteSession` exit-time `PUBLISH_INDETERMINATE` invalidation for injected `AMgmtClient`.
- `transport-and-tls`: Direct-hostname IP-pin and dual-key TOFU verification in connector and custom sender.
- `client-and-facade`: JSON/dict/kv `authorization` credential redaction in `redact_sid()`.
- `configuration`: `NoDecode` CSV and blank-env handling for `vsnext_smo_map`, `cpcrud_naming_prefixes`, and `topology_confidence_weights`.

## Impact

- Code: `src/arodonata/mcp/security.py`, `src/arodonata/mcp/tools/_cache.py`, `src/arodonata/mcp/tools/_cpcrud_registry.py`, `src/arodonata/mcp/tools/admin.py`, `src/arodonata/mcp/tools/rulebase.py`, `src/arodonata/mcp/tools/objects.py`, `src/arodonata/mcp/tools/topology.py`, `src/arodonata/mcp/tools/lookup.py`, `src/arodonata/client/lifecycle.py`, `src/arodonata/adapters/checkpoint/connector.py`, `src/arodonata/adapters/checkpoint/transport.py`, `src/arodonata/core/errors.py`, `src/arodonata/core/config.py`.
- Tests: unit and regression tests in `tests/unit/test_mcp_security.py`, `tests/unit/test_mcp_tools.py`, `tests/unit/test_domain_service.py`, `tests/unit/test_peer_address_policy.py`, `tests/unit/test_errors.py` (or existing redaction tests), and `tests/unit/test_config.py`.
- Out of scope: Wave 2–4 audit findings, dataset fixtures, version bump, `CHANGELOG.md`.
