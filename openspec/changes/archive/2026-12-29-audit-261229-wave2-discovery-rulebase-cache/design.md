# Design: Audit Remediation Wave 2 – Discovery Fail-Closed, Rulebase Slice & Cache Filters

## Context

This change remediates eight confirmed findings from deep audit `2612291520` (`DA-002`, `DA-010`, `DA-012`, `DA-015`, `DA-018`, `DA-019`, `DA-023`, `DA-030`). They form one fail-closed visibility chain across domain discovery and sync streams (`DA-002`, `DA-010`, `DA-018`, `DA-019`) and one rulebase slice/asset-filter group (`DA-012`, `DA-015`, `DA-023`, `DA-030`). All edits are scoped to the eight affected modules; Wave 3/4 subsystems, the replay dataset, and public SDK signatures stay untouched.

## Goals / Non-Goals

- **Goals**:
  1. Never persist synthesized `SMC User`/`Global` rows when `show-domains` pagination is partial or contradictory (`DA-002`).
  2. Populate HA cluster MDS IP sets from every R80.40–R82 `servers[]` shape (`DA-023`).
  3. Ensure live-sync modes neither fabricate placeholder domains nor let synthesized rows silence a failed System Data discovery (`DA-018`).
  4. Keep the policy-package full-fresh fast paths event-bracketed and merge recorded discovery failures into their streams (`DA-010`).
  5. Fail closed on persisted `failed` `packages`/slice sync states even when the caller's own `RefreshOutcome` reports only skips or a newer warm `*` row exists (`DA-019`).
  6. Enrich compact slice-layer stubs with full `show-<type>-layers` metadata before Global classification and placeholder fallback (`DA-012`).
  7. Skip self-referencing inline cycles and preserve first-parent attribution on shared inline layers (`DA-030`).
  8. Admit pre-upgrade L2 Virtual Switch rows through the SQL `roles`/`is_policy_target` filters so read hydration can self-heal them (`DA-015`).
- **Non-Goals**:
  - Wave 3–4 remediation items, `tests/fixtures/enterprise_raw_dataset/` or dataset v1.5.6 changes, version bumps, and `CHANGELOG.md` edits.
  - Changing public SDK method signatures, database schema DDL, or `CachePort` protocols.

## Decisions

### 1. Partial-Discovery Short-Circuit Before Synthesis in `domain_service.py` (`DA-002`)

- In `_discover_server_domains()`, the `if discovery.is_partial:` block (SID-redacted warning, upsert-only persistence of genuinely discovered rows, tracker `mark_failed`, preserved-timestamp `failed` System Data sync state, and early return) is relocated to run immediately after pagination completes and BEFORE the `is_synthesized_smc` standalone branch and the fallback `Global` synthesis branch.
- Consequence: for the contradictory `{"total": 5, "objects": []}` first page, `discovered` is empty, so nothing is upserted, no `smc:`/`global:` rows are written, and `show-global-domain` is never issued; `get_domains()` returns only the preserved cached rows.

### 2. Unified MDS IP Extraction in `extract_mds_cluster_ips()` (`DA-023`)

- Build `mds_lookup` from `mds_ip_by_name` with both the raw and lowercased name keys (mirroring `_lookup_mds_ip` case-insensitive matching) and canonicalize every value into the returned IP set.
- For each cached `DomainInfo.servers` mapping, call `_extract_server_mds_ip(dict(srv), mds_lookup)` from `arodonata.core.models.domains` instead of reading only `multi-domain-server.ipv4-address`, so `ip-address`, `ipv6-address`, flat `multi-domain-server-ip`/`mds-ip`/`multi-domain-server-ipv4-address`, and name/UID reference variants all contribute; results pass through `canonicalize_host()`.
- First-match precedence per server entry matches domain parsing (`_extract_server_mds_ip` returns as soon as one variant resolves); the set semantics across servers preserve every distinct member IP.

### 3. Placeholder Synthesis and Failure Masking in `probe.py` (`DA-018`)

- `resolve_target_domains()`: gate the lightweight placeholder synthesis block with `mode == "cache"`, so `smart`, `smart-fast`, and `force` resolve zero domains after a cold discovery failure instead of fabricating `uid="domain:{mgmt}:{name}"` rows.
- `collect_discovery_failures()`: compute `matched_dom_names` excluding rows whose `uid == f"domain:{d.mgmt_name}:{d.name}"`, so synthesized placeholders never satisfy the all-explicit-resolved early return; the System Data `failed` state therefore surfaces as `f"{mgmt}:{SYSTEM_DOMAIN_KEY}"` with a `DomainSyncFailedEvent`.

### 4. Fast-Path Failure Surfacing in `refresh.py` (`DA-010`)

- `DomainSyncCoordinator.collect_discovery_failures()` is a thin delegation to `sync.probe.collect_discovery_failures()` with the coordinator's own `cache`/`domain_service`, mirroring the existing `resolve_target_domains()` delegation.
- In `stream_refresh_policy_packages()`:
  - All-fresh branch: after the `DomainSyncSkippedEvent` loop, call the delegation with the original `(mgmt_name, domains, target_domains, mode)` arguments, yield each failure event, and merge the returned map into `SyncCompletedEvent.details["failed_domains"]`.
  - Mixed branch: emit one outer `SyncStartedEvent` before the skip loop (inner `stream_ensure()` `SyncStartedEvent`s stay stripped), then call the delegation against the full `target_domains`, update `agg_failed`, and yield the events before iterating `by_mgmt`.
- No duplicate events: inner `stream_ensure()` calls pass explicit resolved domain names, so their own `collect_discovery_failures()` evaluations hit the all-explicit-resolved early return.

### 5. Persisted-Failure Fail-Closed Reads in `source.py` (`DA-019`)

- Domainless `get_policy_packages()`: after `refresh_policy_packages()` and the empty-target domain recompute, when `cache_mode == "force"` or the read was cold (`not was_warm`), inspect `get_sync_state(mgmt_name, dom, "rulebase", "packages")` for every resolved target domain; the first `failed` row's `last_error` is passed as `post_failed_error` into `_handle_refresh_failure()`, which raises the SID-redacted `RuntimeError`.
- `_ensure_and_load_package_snapshot()`: when `cache_mode != "cache"` and (`force` or cold) and the targeted `package:<type>:<uid>` slice state is `failed`, select `st_slice` over a newer `st_full` so `post_failed_error` is derived from the slice; warm smart skips keep the previous time-based ranking (older failed slices stay masked behind a fresh warm `*`).

### 6. Slice Stub Enrichment in `collector.py` (`DA-012`)

- In `collect_package_rulebase_slice()` (non-NAT branch), fetch `f"show-{rulebase_type}-layers"` once through `list_collection_with_fallback(..., strict=False)`, index the raw dicts by `uid` into `layer_meta_by_uid`, and `_merge_layer_meta(l_meta, full_layer_meta)` for each ordered link before `_is_global_layer()` decides `pkg_domain_layers` membership and before `_QueuedLayer` seeds are built.
- The RBAC-denied or empty listing degrades to the previous stub-only behavior (`strict=False` fallback), and the one extra listing call per slice is the only added API traffic (verified against the package-fresh targeted refresh assertions).

### 7. Inline Parenting Guards in `_traverse_rulebase_layers()` (`DA-030`)

- Extend the inline enqueue guard to `if ar.inline_layer_uid and ar.inline_layer_uid != eff_uid and ar.rule_type != "place-holder":` so self-referencing cycles are never enqueued or attributed.
- Delete both unconditional post-enqueue mutation blocks (`existing_dom_layer.parent_layer_uid = eff_uid` and `existing_inline.parent_layer_uid = eff_uid` with their `parent_rule_uid` twins): `_enqueue_layer()` already performs guarded attribution (first parent wins, never `item.parent_layer_uid == key_id`/existing entry UID self-parenting), including merges into already-materialized `layers_by_key` entries.

### 8. Self-Heal Candidate Admission in `inventory.py` (`DA-015`)

- Module-level `_VS_CHILD_RECORD_TYPES_LOWER` (sorted lowercase `tuple` derived from `mappers._VS_CHILD_RECORD_TYPES`) and `_vs_child_candidate_pred()` returning `and_(func.lower(col(AssetRecord.type)).in_(...), func.lower(col(AssetRecord.asset_role)) == "virtual_system")`.
- `get_assets()`: OR the candidate predicate into the role predicate when `"virtual_switch" in norm_roles_set` and into the policy predicate when `is_policy_target is False`; `_matches_hydrated()` remains the authoritative filter, so self-healed Virtual Switch rows drop out of `roles=["virtual_system"]` / `is_policy_target=True` results and genuine Virtual Systems never leak into Virtual Switch queries.

## External Assumptions

| EA ID | Status | Summary |
| --- | --- | --- |
| `EA-052` | `unverified` | Check Point `show-packages` embeds compact layer stubs (`uid`, `name`, `type`, `position`) omitting `domain`/`is-global`/`shared`/`implicit-cleanup-action`, whereas `show-*-layers` returns full layer metadata keyed by the same `uid`. |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | Partial `show-domains` pagination short-circuits before any `SMC User`/`Global` synthesis and records a `failed` System Data state; live-sync modes resolve zero fabricated placeholders after a cold discovery failure; persisted `failed` `packages`/`package:<type>:<uid>` sync states raise SID-redacted `RuntimeError` on `force`/cold reads instead of serving stale catalogs; `collect_package_rulebase_slice()` keeps the non-strict `strict=False` listing fallback so RBAC-denied layer listings degrade as before. |
| Trust / Secret / Auth Boundary | New failure paths reuse `redact_sid()` with cache-collected `known_sids` (`collect_discovery_failures`, `_handle_refresh_failure`); no new credentials, endpoints, or auth surfaces are introduced and no SID reaches logs or exception strings. |
| Concurrency / Cleanup / Idempotency | `stream_refresh_policy_packages()` fast-path failure collection runs against the already-resolved target set (no locks, no API side effects) and inner `stream_ensure()` evaluations hit the all-explicit-resolved early return, so failure events are emitted exactly once; `_enqueue_layer()` guarded first-parent attribution replaces last-writer-wins parent mutation, making BFS attribution order-stable. |
| Real Seam Verification | Tests run real `SqlCacheAdapter`/`DomainService`/`DomainSyncCoordinator`/`RulebaseRefreshService`/`CachedRulebaseSource` seams: contradictory empty `show-domains` pages, cold smart/cache placeholder semantics, fast-path event streams, contract-checked slice collection over compact `EA-052` stubs and self/shared inline graphs, skip-only `RefreshOutcome` behind persisted failed states with SID redaction, and the four-filter `get_assets()` matrix over pre-upgrade rows. |
| ADR Trigger | Not required – this change remediates internal bug/drift defects within existing public contracts (`DomainService`, `DomainSyncCoordinator`, `RulebaseRefreshService`, `CachedRulebaseSource`, `SqlCacheAdapter.get_assets`), adds only an internal coordinator delegation, and does not alter isolation boundaries or reverse any prior ADR. |

## Risks / Trade-offs

- **Extra `show-<type>-layers` listing per targeted slice refresh** (`DA-012`): one bounded collection query in exchange for correct Global/Local classification parity with the full snapshot path; RBAC-denied listings degrade identically to the snapshot path.
- **Stricter fail-closed reads** (`DA-019`): callers whose `cache_mode="force"`/cold reads raced a failed worker now raise instead of receiving stale data; warm smart fallback semantics are unchanged.
- **SQL candidate widening in `get_assets()`** (`DA-015`): admits only rows with VS child record types plus the legacy stored role; post-hydration filtering keeps results exact, and the extra candidate volume is bounded to pre-upgrade VS rows.
- **LOC bounds**: `collector.py` stays at 699 lines (Wave-5 `<= 700` gate) after moving both enrichment and deletion changes in.

## Migration Plan

No schema, settings, or API migrations. Behavior changes are fail-closed tightenings; cached rows self-heal on next read (`DA-015`) or sync (`DA-002`/`DA-018`).

## Open Questions

None.
