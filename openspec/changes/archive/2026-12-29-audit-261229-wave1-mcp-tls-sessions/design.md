## Context

Wave 1 remediation addresses 9 confirmed findings from `docs/_audit_/2612291520-deep-audit.md` (`DA-001`, `DA-005`, `DA-006`, `DA-011`, `DA-013`, `DA-014`, `DA-016`, `DA-017`, `DA-025`) with minimal, targeted changes in an isolated worktree branched from `master_v2 @ 1cdd93f`.

## Goals / Non-Goals

- **Goals**: Close all 9 confirmed security, quota, TLS pinning, cancellation-safety, invalidation, redaction, and settings-decoding defects with focused regression tests and full deterministic quality-rail compliance.
- **Non-Goals**: Do not modify Wave 2–4 findings, `tests/fixtures/enterprise_raw_dataset/`, package version, or `CHANGELOG.md`.

## Decisions

1. **JWT Principal Binding (`DA-005`)**: Validate `access_token.expires_at is not None and access_token.expires_at < int(time.time())` before binding `UserContext`. Compute principal ID from `access_token.subject` (stripped), prefixing with `f"{iss}|"` when `(access_token.claims or {}).get("iss")` is a non-blank string, matching `mcp.server.auth.provider.principal_components` semantics while falling back to `access_token.client_id` when `subject` is absent/blank.
2. **Canonical MCP Pre-Flight Helper (`DA-006`, `DA-017`, `DA-025`)**: Add `prepare_mcp_scope_and_quota(...)` in `src/arodonata/mcp/tools/_cache.py` returning a normalized scope/mode result. Merge and deduplicate `domain` and `domains` once (preserving `domains` precedence when both are supplied, or merging for fan-out cap checks so `domain + 50 domains` cannot bypass the 50-domain cap). For `mgmt_name is None` with non-empty `target_doms`, query `client.cache.get_domains(mgmt_name=None, include_global=True)` and verify every owning `(mgmt, dom_name)` pair is fresh (falling back to `client.settings.mgmt_names` when a server has no cached domains).
3. **Cancel-Resilient Cleanup (`DA-014`)**: Use `shielded_best_effort(...)` in both `StagedSessionRegistry._discard_entries_shielded` and `_api_call_impl` so cancellation awaits bounded completion and `ServerIdentityError` propagates fail-closed.
4. **Indeterminate Publish Invalidation (`DA-001`)**: Use `try ... finally:` around `async with self._amgmt.write_session(...) as ws:` with `ws_ref` in `ClientLifecycleMixin.write_session()`.
5. **Direct-Hostname TLS Pin & TOFU (`DA-011`)**: Use `normalize_peer_ip()` on connected/pooled `peername[0]` (and single-IP `PeerAddressPolicy` pins in `_execute_with_custom_sender()`) to pass `host=canon_peer_ip` and `identity_host=(identity_host or host)`.
6. **Authorization Redaction (`DA-016`)**: Add `authorization` to `_KEY_EXPR` while keeping `_BEARER_RE` before `_SID_COLON_UNQUOTED_RE` and guarding `_SID_COLON_UNQUOTED_RE` against overwriting the masked scheme word.
7. **NoDecode Env Vars (`DA-013`)**: Annotate `vsnext_smo_map`, `cpcrud_naming_prefixes`, and `topology_confidence_weights` with `NoDecode` and add blank-string handling in `_resolve_cpcrud_naming_prefixes` and a `mode="before"` validator on `topology_confidence_weights`.

## Risks / Trade-offs

- **Risk**: Existing callers or tests passing `domain` + `domains` together may expect `domains` precedence.
  - **Mitigation**: Keep `domains` precedence when both are provided, while ensuring cap checks and cache helpers never filter by `domain_name=domain` when explicit `domains` is active.
- **Risk**: Over-charging `show_rulebase(..., domain=None, cache_mode="force")` when `kind="layer"`.
  - **Mitigation**: Charge `scope_count=2` only for `kind="layer"` when `eff_domain is None and mode == "force"`, matching the two sweeps (`refresh_policy_packages` + `refresh_rulebases`).

## External Assumptions

None

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Verified expired `AccessToken` rejection (HTTP 401), `ServerIdentityError` propagation in `shielded_best_effort(...)`, `PUBLISH_INDETERMINATE` invalidation inside `finally:`, and malformed JSON env-var rejection via `ConfigurationError`. |
| Trust / Secret / Auth Boundary | Verified JWT `subject` + issuer binding before `client_id` fallback, `authorization` redaction in `redact_sid()` with `_BEARER_RE` precedence, and direct-hostname IP-pin + dual-key TOFU verification. |
| Concurrency / Cleanup / Idempotency | Verified `StagedSessionRegistry._discard_entries_shielded` and `_api_call_impl` await bounded cleanup via `shielded_best_effort(...)` under cancellation, and multi-MDS shared-domain freshness checks all owning servers. |
| Real Seam Verification | Verified via unit/ASGI tests on `MCPBearerAuthMiddleware`, `ApiTransport`/`FingerprintTCPConnector`, `ArodonataClient.write_session()`, `redact_sid()`, and `ArodonataSettings`. |
| ADR Trigger | Not required |
