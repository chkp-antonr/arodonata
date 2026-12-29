# Proposal: Audit Remediation Wave 2 – Discovery Fail-Closed, Rulebase Slice & Cache Filters

## Why

Deep audit `2612291520` (Tier 3) confirmed eight defects in the domain-discovery fail-closed chain and the rulebase package/slice pipeline that Wave 1 did not touch:

- **Discovery failures silently disappear (`DA-002`, `DA-010`, `DA-018`)**: `DomainService._discover_server_domains()` evaluates the `is_partial` short-circuit AFTER synthesizing standalone `SMC User` and fallback `Global` rows, so a contradictory empty first `show-domains` page persists fake `smc:`/`global:` rows on an MDS; `stream_refresh_policy_packages()` full-fresh fast paths return without calling `collect_discovery_failures()`, dropping recorded System Data failures from the event stream; and `resolve_target_domains()` fabricates placeholder `DomainInfo` rows in every mode while `collect_discovery_failures()` counts those synthesized rows as cleanly resolved explicit domains, masking failed discovery from live-sync callers.
- **Stale/failed rulebase state served silently (`DA-019`)**: domainless `get_policy_packages()` trusts only its own `RefreshOutcome` (a concurrent lock-holder's failed refresh surfaces as `skipped_domains`), and `_ensure_and_load_package_snapshot()` ranks a newer warm `item_type="*"` row above a `failed` targeted `package:<type>:<uid>` slice on `force`/cold reads.
- **Slice-path layer misclassification and parenting corruption (`DA-012`, `DA-030`)**: `collect_package_rulebase_slice()` never enriches compact EA-052 `show-packages` stubs with `show-<type>-layers` metadata (unlike the full snapshot path fixed by Wave 3), misclassifying hidden Global layers and corrupting the place-holder fallback; `_traverse_rulebase_layers()` also enqueues self-referencing inline references (`inline_layer_uid == eff_uid`) and unconditionally re-stamps `parent_layer_uid`/`parent_rule_uid` on already-materialized layers, clobbering the first-parent attribution and self-parenting layers.
- **Cluster IP and asset-filter blind spots (`DA-023`, `DA-015`)**: `extract_mds_cluster_ips()` reads only `multi-domain-server.ipv4-address`, dropping R80.40+ `ip-address`/`ipv6-address`/flat/name-reference MDS IPs from HA cluster grouping; `get_assets()` SQL role/policy filters exclude pre-upgrade L2 Virtual Switch rows persisted as `asset_role='virtual_system'`, so `roles=["virtual_switch"]` / `is_policy_target=False` queries silently miss them.

## What Changes

1. **Domain Discovery Fail-Closed (`DA-002`, `DA-023`)**:
   - Move the `discovery.is_partial` short-circuit in `DomainService._discover_server_domains()` ahead of the standalone `SMC User` and fallback `Global` synthesis blocks so partial discovery never persists synthetic rows or queries `show-global-domain`.
   - Reuse `_extract_server_mds_ip()` (with a case-insensitive `mds_ip_by_name` lookup) inside `extract_mds_cluster_ips()` so every R80.40–R82 MDS IP key variant and name/UID reference populates the canonicalized cluster IP set.
2. **Discovery Failure Visibility in Sync Streams (`DA-018`, `DA-010`)**:
   - Restrict placeholder synthesis in `resolve_target_domains()` to `mode == "cache"` and exclude synthesized `domain:{mgmt}:{name}` rows from the all-explicit-resolved early return in `collect_discovery_failures()`.
   - Add a thin `collect_discovery_failures()` delegation method to `DomainSyncCoordinator` and call it in both full-fresh fast-path branches of `stream_refresh_policy_packages()`, yielding the failure events and merging them into `details["failed_domains"]`; emit the missing outer `SyncStartedEvent` in the mixed branch.
3. **Rulebase Source Fail-Closed Policy (`DA-019`)**:
   - In domainless `get_policy_packages()`, inspect post-refresh `item_type="packages"` sync states for every resolved target domain on `force`/cold reads and pass the failure into `_handle_refresh_failure()`.
   - In `_ensure_and_load_package_snapshot()`, rank a `failed` targeted slice above a newer `item_type="*"` row when `cache_mode == "force"` or the read was cold.
4. **Slice Enrichment & Parenting Guards (`DA-012`, `DA-030`)**:
   - Fetch `show-<rulebase_type>-layers` once (non-strict fallback) in `collect_package_rulebase_slice()`, index by UID, and merge into each stub via `_merge_layer_meta()` before `_is_global_layer()` and `pkg_domain_layers` construction.
   - Guard inline-layer enqueue with `ar.inline_layer_uid != eff_uid` and delete both unconditional parent-mutation blocks in `_traverse_rulebase_layers()`, keeping attribution exclusively in the guarded `_enqueue_layer()`.
5. **Asset SQL Filter Self-Heal Admission (`DA-015`)**:
   - OR-in a `_vs_child_candidate_pred()` (VS child record types + stored `virtual_system` role) into the `roles=["virtual_switch"]` and `is_policy_target=False` SQL predicates of `get_assets()`, relying on `_matches_hydrated()` for authoritative post-hydration filtering.

## Capabilities

### Modified Capabilities

- `sessions-and-mdm`: Short-circuit partial discovery before `SMC User`/`Global` synthesis (`REQ-SESS-021`) and resolve every MDS IP variant in `extract_mds_cluster_ips()` (`REQ-SESS-020`).
- `cache-and-sync`: Restrict placeholder synthesis to cache mode and never let synthesized rows mask System Data failures (`REQ-CACHE-030`); admit self-healing pre-upgrade Virtual Switch rows through SQL asset filters (`REQ-CACHE-029`).
- `rulebase-and-numbering`: Bracket and surface System Data failures in policy-package fast paths (`REQ-RULE-002`), enrich slice stubs before Global classification and keep first-parent inline attribution (`REQ-RULE-012`), and fail closed on persisted failed `packages`/slice states behind skip-only outcomes or warm full snapshots (`REQ-RULE-020`).

## Impact

- **Files modified**: `src/arodonata/core/services/domain_service.py`, `src/arodonata/core/services/_domain_discovery.py`, `src/arodonata/core/services/sync/probe.py`, `src/arodonata/core/services/sync/coordinator.py`, `src/arodonata/rulebase/refresh.py`, `src/arodonata/rulebase/source.py`, `src/arodonata/rulebase/collector.py`, `src/arodonata/adapters/storage/cache/inventory.py`, plus targeted unit tests.
- **Hexagonal boundaries**: Preserved (`core/` keeps depending only on port protocols; the new coordinator delegation stays in `core/services/sync`).
- **API surface**: No public SDK signature changes; `DomainSyncCoordinator.collect_discovery_failures()` is an additive internal delegation.
- **Module bounds**: `collector.py` remains `<= 700 LOC` (Wave-5 gate); `refresh.py` stays below the same bound.
- **Non-Goals**: Wave 3–4 findings (`DA-003`, `DA-004`, `DA-007`, `DA-008`, `DA-009`, `DA-020`–`DA-022`, `DA-024`, `DA-026`–`DA-029`, `DA-031`–`DA-034`), `tests/fixtures/enterprise_raw_dataset/` or dataset v1.5.6 changes, version bumps, and `CHANGELOG.md` edits.
