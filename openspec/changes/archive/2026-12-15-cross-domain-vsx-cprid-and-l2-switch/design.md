# Design

## Context

See `proposal.md` for motivation and scope. Arodonata's core services adhere strictly to hexagonal architecture (`ApiPort`, `CachePort`, `GatewayCliPort`, `GatewayTransportPort`), keeping transport/DB imports out of `arodonata.core` while keeping every module under `arodonata.core.services.gateway_exec` at `<= 700` LOC (`REQ-GWEXEC-014`). On MDSM (`EA-016`, `EA-029`, `EA-035`), Virtual Systems can reside in a tenant CMA (`Dom-App`) while their parent VSX chassis and physical cluster members reside in an infrastructure CMA (`Dom-Core`). Previously, `GatewayCliTarget` carried only a single `domain_name` (set to `Dom-App`), causing CPRID `run-script` calls, dedicated session creation, and `AutoScriptModeResolver` caching to hit `Dom-App` where the physical member UID does not exist. Meanwhile, CPMI `show-generic-objects` payloads for L2 Virtual Switches (`EA-036`) omit `network-security-blades` and expose `isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, and `ipaddr=""`, falling through `_is_l2_virtual_switch()` into `virtual_system`.

## Goals / Non-Goals

**Goals:**

- Separate logical Virtual System identity (`domain_name`) from physical CPRID execution ownership (`node_domain_name`) across `GatewayCliTarget`, `NodeExecutionResult`, `CpridExecutor`, `cprid_session_getter`, `AutoScriptModeResolver`, and `VsxNodeCoalescer`.
- Hydrate uncached cross-domain VSX parent domains (`mode="smart"`) on demand when `domains=[...]` is passed without scanning unrelated MDS domains (`EA-024`), validating parent domain names against MDS domain inventory and failing closed on hydration errors.
- Expose `extract_cprid_execution_domains` and `resolve_cprid_execution_domains` as the single authoritative downstream seam for `FPCR_v2` and `MMP_v2` without emitting unresolved VS domains.
- Classify CPMI `show-generic-objects` L2 Virtual Switches accurately while failing closed on unrecognized `firewall` values and healing pre-upgrade cached VS rows on read.
- Lock both bug classes behind automated `FileReplayApiMock`, fixture/classification barriers, and B1 probe stubs (`EA-035`, `EA-036`).

**Non-Goals:**

- Modifying `arodonata-collect-routes-v1` bash markers or route text parsers (`REQ-TOPO-030`, `REQ-TOPO-031`).
- Implicitly writing or publishing repository scripts inside `collect_gateway_routes()` or `collect_gateway_commands()` (`REQ-GWEXEC-006`).
- Changing SQLite/PostgreSQL table schemas or altering `arodonata_assets` DDL.
- Triggering whole-MDS domain scans when `domains=[...]` is passed (`EA-024`).

## Decisions

### D1: Split `domain_name` vs `node_domain_name` Across Models, CPRID Execution, and Coalescing

- **Model contract (`topology.py`, `gateway_exec.py`)**: Add `node_domain_name: str = ""` to `GatewayCliTarget` and `NodeExecutionResult` (normalized in `model_post_init`: when `not self.node_domain_name.strip()`, default to `self.domain_name`), plus `node_domain_unresolved: bool = False` on `GatewayCliTarget` (set `True` when `is_vs=True` and `_find_vsx_parent()` returns `None` so no physical VSX parent/member was resolved). Every `GatewayCliTarget(...)` construction site in `resolver.py` and `NodeExecutionResult(...)` site in `_hydration.py` passes `node_domain_name` explicitly so Pydantic `model_copy(update=...)` (which skips `model_post_init`) never leaves a blank or stale execution domain.
- **Shared execution-domain helpers (`_coalescer.py`)**: Define `target_execution_domain(target)` (`(target.node_domain_name or "").strip() or target.domain_name`) and `exec_domain_key(target)` (`normalize_domain_key(target_execution_domain(target))`).
- **Execution routing**: Route all CPRID operations via `exec_domain = target_execution_domain(target)`:
  - `CpridExecutor.run_inline` and `CpridExecutor.run_repository` (`_cprid_executor.py`) pass `domain=exec_domain` to `api_call`, `create_dedicated_session`, `session_getter`, and `run_repository_script`.
  - `route_collection.py`'s `_get_cprid_session` normalizes keys with `(m_name, normalize_domain_key(d_name))` matching `orchestrator.py` and `logout_cprid_sessions`, preventing duplicate dedicated sessions for mixed-case domains.
  - `AutoScriptModeResolver` callers in `route_collection.py`, `route_executor.py`, and `CpridGatewayTransport` (`_transports.py`) pass `exec_domain` (and `AutoScriptModeResolver` normalizes via `normalize_domain_key(exec_domain)`), while `route_executor.py`'s `domain_fallback_inline` dict also keys by `(target.mgmt_name, normalize_domain_key(exec_domain))`.
  - `VsxNodeCoalescer` (`_coalescer.py`) uses `exec_domain_key(target)` uniformly across all four coalescing points (`_domain_counts`, `domain_target_count`, `run_ssh_flight`'s `dom_key` / `payload.leader_domain_key != dom_key` check, and `run_domain_cprid_flight`) as well as `leader_domain_key` assignments in `orchestrator.py` and `route_collection.py`. Targets with distinct execution domains (`DomA` vs `DomB`) stay isolated on CPRID fallback, while cross-domain VSs (`Dom-App`, `Dom-Web`) hosted on the same physical chassis in `Dom-Core` coalesce onto one `(mgmt_name, "dom-core", node_key)` CPRID flight and slice per-VS results for persistence under each VS's own `domain_name`.
- **Persistence & status invariance**: `replace_domain_topology()`, `_resolve_gateway_policy_metadata()`, `DomainSyncState`, `GatewayRouteCollectionStatus.domain_name`, and `NodeExecutionResult.domain_name` remain keyed strictly by `gw_asset.domain_name` / `target.domain_name`.
- **Alternative rejected**: Overwriting `GatewayCliTarget.domain_name` with `node.domain_name`, which would attribute `Dom-App` routes and sync states to `Dom-Core`.

### D2: Fail-Closed Targeted Cross-Domain Parent Hydration & Domain Allow-Listing (`EA-024` Safe)

- Add a shared async helper called from `_hydration.py` (`resolve_orchestrator_targets`) and `route_collection.py` (`_collect_gateway_routes_impl`) once after initial requested `domains` hydration when `domain_set is not None`:
  1. Inspect `matched_assets` / `target_gateways` for Virtual Systems whose parent domain is absent from `cached_doms_by_mgmt[m_name]` via `parse_composite_id(parent_id / parent_asset_id, expected_parts=3)`, `raw_data` parent/VSX mappings (`vsx-gateway`, `vsx-cluster`, `contained-in`, `parent`, `vsx`, `vsxGateway`) containing a `domain` field, or cached `vs_slot_obj` stubs matching the VS.
  2. Ignore synthetic `"__raw__"` or unknown management names not in `settings.servers`. Reject candidate domain names containing control or NUL characters. When `cache` exposes `get_domains(mgmt_name=m_name)` and returns cached MDS domains, validate candidate parent domains case-insensitively against that inventory and adopt the canonical `DomainInfo.name` (skipping unknown domains with a structured warning). Cap distinct parent domains hydrated per call at `<= 32` (logging a warning if truncated).
  3. Call `asset_service.refresh_assets(mgmt_name=m_name, domains=sorted(missing_doms), include_global=("Global" in missing_doms), mode="smart")`, which reconciles cross-domain VSX links (`parent_uid`, `parent_id`, `parent_asset_id`) upon reload.
  4. Inspect the returned `RefreshOutcome.failed_domains`: when `fail_on_parent_hydration_error=True` (used by `resolve_cprid_execution_domains`), raise `CacheError` (with SIDs scrubbed via `redact_sid`) if any requested or required parent domain appears in `failed_domains`. Propagate `asyncio.CancelledError` and `ServerIdentityError` unmodified.
- **Alternative rejected**: Scanning `domains=None` whenever `domains=[...]` includes a VS, which violates `EA-024` and triggers MDS login rate limits (`EA-001`).

### D3: Public Downstream Seam for Script-Provisioning Domains

- Add `extract_cprid_execution_domains(targets: Sequence[GatewayCliTarget]) -> dict[str, list[str]]` in `src/arodonata/core/services/gateway_exec/resolver.py` (re-exported from `gateway_exec/__init__.py`, `core/services/__init__.py`, and top-level `arodonata/__init__.py`):
  - Excludes non-SIC targets (`is_non_sic_target(t)`) AND unresolved VS targets (`t.node_domain_unresolved`), skips blank `mgmt_name`/`exec_domain` or `"__raw__"`, preserves first-seen casing per casefolded `(mgmt_name, exec_domain)` key, and returns `{mgmt_name: sorted_domains}` sorted deterministically by `mgmt_name` and domain name.
- Add `async def resolve_cprid_execution_domains(self, *, mgmt_name=None, domain=None, domains=None, gateways=None, include_global=False) -> dict[str, list[str]]`:
  - Implemented on `GatewayExecutionService` (`orchestrator.py`, respecting `_ensure_open()`, delegating to `resolve_orchestrator_targets(..., raw_targets=None, include_non_sic=False, fail_on_parent_hydration_error=True)`, logging a structured `WARNING` for any `node_domain_unresolved=True` VS target, and returning `extract_cprid_execution_domains(targets)`), exposed on `TopologyService` (reusing the same target hydration/resolution helper), and exposed on `ArodonataClient` (`ClientGatewayExecMixin` calling `await self._ensure_initialized()`).
- **Alternative rejected**: Replicating VSX lookup logic in `FPCR_v2` / `MMP_v2` or falling back to `Dom-App` when a VS's physical parent failed to resolve.

### D4: Fail-Closed CPMI L2 Virtual Switch Classification & Cache Self-Healing

- Update `_is_l2_virtual_switch(asset, raw, net_blades)` in `src/arodonata/core/models/assets.py`:
  1. Keep explicit `"switch"` hint (`class-name`, `vs-type`, `vs_type`) returning `True`.
  2. Check all IP fields (`ipv4-address`, `ipv4_address`, `ipaddr`, `ipv6-address`, `ipv6_address`, `ipaddr6`): any non-empty stripped IP string returns `False` (`virtual_system`).
  3. Any truthy value in `net_blades.values()` returns `False`.
  4. Inspect `fw_val = raw.get("firewall")`: if `fw_val is True` -> return `False`. If `isinstance(fw_val, str)` and `fw_val.strip()`: return `True` ONLY when `fw_val.strip().upper() in {"NOT_MINUS_INSTALLED", "NOT_INSTALLED", "NOT-INSTALLED"}`; for ANY other non-empty string (`"INSTALLED"`, `"ENABLED"`, or any unrecognized value), fail closed and return `False` (`virtual_system`). Note that `_fetch_vsx_generic_objects()` always queries `details-level="full"`, where real Bridge-mode L2 Firewall VSs carry `firewall="INSTALLED"`.
  5. When `firewall` is absent or empty (`None`/`""`), return `True` if `isBridge` (`isBridge` / `is_bridge` / `is-bridge`) is `True` (or `"true"` case-insensitive), or retain the existing `"network-security-blades" in raw` / `"network_security_blades" in raw` and `Asset` field-set fallback so minimal L3 VS stubs (lacking IP, `isBridge`, `firewall`, and `network-security-blades`) continue returning `False` (`virtual_system`).
- Reclassification paths:
  - In `VSXRelationshipManager._merge_generic_vsx_objects()` (`_asset_linking.py`), re-run `classify_asset(updated)` when generic-object fields merge onto an existing VSX child asset (`virtual-system`, `vs-netobj`, `CpmiVsNetobj`, `CpmiVsClusterNetobj`, `virtual_switch`).
  - In `SqlCacheAdapter` `_record_to_asset()` (`src/arodonata/adapters/storage/cache/mappers.py`), re-run `classify_asset(asset)` on read for VS child types when `asset.asset_role == "virtual_system"` so pre-upgrade persisted `vsw207` rows heal immediately on cache read (and SQL `roles=` queries already post-filter via `inventory.py:1023`), without DDL changes or schema-hash resets.

### D5: Post-Incident Loop – External Assumptions, Exact Contracts, B1 Probes & Replay Barriers

- Register `EA-035` and `EA-036` in `openspec/external-assumptions.yaml` (`status: unverified`), document both in `docs/troubleshooting/checkpoint-api-quirks.md` and `docs/troubleshooting/checkpoint-ops-quirks.md`, and add read-only B1 probe tests (`test_ea_035_run_script_foreign_domain_404` and `test_ea_036_vsw_generic_object_shape`) in `tests/integration/b1/test_external_assumptions_probe.py` (skipping cleanly on non-VSX labs like `test_ea_p1_live_vs_names_match_allowlist_regex`).
- **Replay Barrier 1 (`_replay_run_script.py`)**: Build a per-domain gateway/server/member target index across `mock._domain_data` (`show-gateways-and-servers` `uid`/`name` plus nested `cluster-member-names` / `cluster-members` `uid`/`name`). When `target_ref` is absent from `dom_name`'s index AND present in another domain's index, return HTTP `404` `cp_error("generic_err_object_not_found", f"Requested object [{target_ref}] not found", status_code=404)`. Targets absent from all domains remain allowed.
- **Replay Barrier 2 (`_dataset_heterogeneous.py` / `enterprise_raw_dataset`)**: Update `dc-pod-vsw207` to the realistic CPMI `show-generic-objects` shape (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, no `network-security-blades`) and register its `show-generic-objects` entry in `DC_Pod` while preserving all manifest counts (`346` assets, `317` policy gateways, `327` CLI targets), bumping `DATASET_VERSION` to `"1.3.1"`.
- **Contracts & ADR-014**:
  - `openspec/contracts/GatewayExecutionService.yaml`: add `ADR-014` to `adr`, add `EA-024`, `EA-035`, `EA-036` to `assumptions`, update `concurrency.model` to `execution-domain-scoped CPRID fallback`, and add `resolve_cprid_execution_domains` under `public_contracts` (`forbids: [add-repository-script, publish, whole-MDS scan, executing after close()]`, `guarantees: [validated parent-domain hydration, non-SIC and unresolved-VS exclusion, sorted unique execution domains]`, `enforces: [INV-GWEXEC-005]`, `fail_mode: raise`).
  - `openspec/contracts/TopologyService.yaml`: add `ADR-014` to `adr`, add `EA-024`, `EA-029`, `EA-035`, `EA-036` to `assumptions`, and add `resolve_cprid_execution_domains` under `public_contracts` (`forbids: [add-repository-script, publish, whole-MDS scan]`, `guarantees: [validated parent-domain hydration, non-SIC and unresolved-VS exclusion, sorted unique execution domains]`, `enforces: [INV-TOPO-005, INV-TOPO-006]`, `fail_mode: raise`).
  - Promote `ADR-014` to `Accepted` in both ADR file and `docs/adr/README.md`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-016 | Gateway `/32` interfaces and VSX `CpmiVsxSlotObj`/`CpmiVsSlotObj` bindings require querying `show-generic-objects` | live-verified | `test_ea_016_show_generic_objects_gateways_and_vsx` |
| EA-024 | Unqualified `domain=None` lookups on MDS stay local-cache-only to avoid whole-MDS login storms | policy | `REQ-CLIENT-006`, `REQ-CACHE-014` |
| EA-029 | VSX/VSNext `sshd` runs on SMO `VS 0` and L2 Virtual Switches can carry any VSID | unverified | Live lab observation (`10.192.11.74`..`.78`) |
| EA-030 | `run-script` encodes outputs in Base64, omits `args` for zero-arg RO execution, and checks outer + detail statuses | live-verified | `test_repository_script_lifecycle_and_revert_to_baseline` |
| EA-035 | MDSM `run-script` requires the physical node's owning CMA domain; foreign domains return HTTP 404 `generic_err_object_not_found` | unverified | Observed on `rocky_fpcr`; B1 probe `test_ea_035_run_script_foreign_domain_404` + `_replay_run_script.py` barrier |
| EA-036 | CPMI `show-generic-objects` L2 Virtual Switches expose `isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, empty `ipaddr`, and omit `network-security-blades`, whereas Bridge-mode L2 Firewall VSs carry `firewall="INSTALLED"` | unverified | Observed on `rocky_fpcr`; B1 probe `test_ea_036_vsw_generic_object_shape` + `enterprise_raw_dataset` fixture |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Unrecognized non-empty `firewall` values fail closed to `virtual_system`; parent hydration failures raise `CacheError` (`CancelledError`/`ServerIdentityError` propagate); `node_domain_unresolved=True` VS targets are excluded from `extract_cprid_execution_domains` instead of emitting `Dom-App`; closed `GatewayExecutionService` raises `RuntimeError`. |
| Trust / Secret / Auth Boundary | Dedicated CPRID sessions bind strictly to `exec_domain` (`normalize_domain_key`) and log out via `shielded_best_effort`; hydrated parent domains are validated against cached MDS domain inventory (`<= 32` cap) with control/NUL rejection; `redact_sid()` scrubs SIDs/secrets across all outcomes/logs; `resolve_cprid_execution_domains` performs zero repo/policy writes. |
| Concurrency / Cleanup / Idempotency | `VsxNodeCoalescer` uses `exec_domain_key(target)` across all 4 keying/comparison points; `AutoScriptModeResolver`, `domain_fallback_inline`, and `cprid_session_getter` normalize `exec_domain` keys; parent-domain hydration executes at most one `mode="smart"` pass per call. |
| Real Seam Verification | Hardened `FileReplayApiMock` (`_replay_run_script.py` HTTP 404 domain-ownership gate) proves cross-domain VSX CPRID across `repository`, `inline`, and `auto` modes on `enterprise_raw_dataset` (`DB_Seg` on `DC_Spine`), paired with CPMI `vsw207` fixture, cache-read healing, and classification matrix/property tests. |
| ADR Trigger | `ADR-014` (`docs/adr/ADR-014-cross-domain-vsx-execution-domain-and-l2-switch-boundary.md`, `Proposed` -> `Accepted` on apply). |

## Red-Zone Threat Model

- **Assets:** MDSM/CMA read-only and read-write session identifiers (`sid`), gateway CLI execution access (`run-script`, SSH), cached gateway topology tables (`arodonata_gateway_topology`), and policy-target inventory (`arodonata_assets`).
- **Trust Boundaries:** Downstream callers (`FPCR_v2`, `MMP_v2`) -> `ArodonataClient` / `GatewayExecutionService` / `TopologyService` -> `VsxNodeCoalescer` & `AutoScriptModeResolver` -> `ApiPort` (`run-script` / `show-generic-objects`) & `CachePort`.
- **Top 2 Abuse Cases:**
  1. *Cross-domain CPRID session/flight bleed or unauthorized parent-domain scope expansion*: A coalesced or mixed-domain batch shares a dedicated CPRID session, `AutoScriptModeResolver` probe, or coalesced result across distinct execution domains, or malformed server metadata triggers arbitrary domain refreshes. *Mitigation:* Key all CPRID flights, session caches, `domain_fallback_inline`, and auto-mode probes by `normalize_domain_key(exec_domain)`; validate parent domains against `DomainCachePort` (`<= 32` cap); fail closed with `CacheError` on hydration failure and exclude `node_domain_unresolved=True` VSs from `extract_cprid_execution_domains`.
  2. *Silent security-gateway drop via `virtual_switch` false positive*: A Bridge-mode L2 Firewall Virtual System (`isBridge=True`, `firewall="INSTALLED"`, or unrecognized `firewall`) or minimal L3 VS stub is misclassified as `virtual_switch` (`is_policy_target=False`) and silently excluded from policy/topology analysis. *Mitigation:* Reject L2-switch classification whenever any IP (`ipv4-address`/`ipv6-address`/`ipaddr`/`ipaddr6`), active `network-security-blades`, `firewall=True`, or any unrecognized non-empty `firewall` string is present; always query `details-level="full"` on `show-generic-objects`.

## Risks / Trade-offs

- **Unlinked cross-domain VS lacking parent domain metadata in the VS's own asset** -> If a cross-domain VS was synced only from `Dom-App` with `parent_id=None` and `raw_data` carries no parent domain hint, targeted parent hydration cannot infer `Dom-Core` from `Dom-App` alone; mitigated by marking `node_domain_unresolved=True` and excluding it from `extract_cprid_execution_domains` (with a `WARNING`) rather than silently emitting `Dom-App`.
- **SQL `roles=` filter vs read-time reclassification for legacy cached `vsw207` rows** -> Reclassifying VS child types on read in `_record_to_asset()` heals hydrated models immediately without DDL changes; `SqlCacheAdapter.get_assets(roles=...)` already post-filters `asset.asset_role` in Python (`inventory.py:1023`), while SQL `WHERE` clauses (`inventory.py:979`) are refreshed after the next forced asset sync (documented in `ADR-014`).
- **`gateway_exec/orchestrator.py` 700 LOC ceiling (`REQ-GWEXEC-014`)** -> `orchestrator.py` is currently `644` LOC; keeping `resolve_cprid_execution_domains` concise (~25 LOC) keeps it safely under `700` LOC.
