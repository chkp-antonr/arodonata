# ADR-014: Cross-Domain VSX CPRID Execution Domain Boundary and L2 Switch Classification

**Status:** Accepted · **Date:** 2026-12-15 · **Related:** REQ-TOPO-033, REQ-TOPO-035, REQ-GWEXEC-004, REQ-GWEXEC-015, REQ-CACHE-029, REQ-ITEST-051, EA-016, EA-024, EA-029, EA-030, EA-035, EA-036

## Context

Live MDSM testing on `rocky_fpcr` revealed two cross-domain VSX failures: (1) MDSM `run-script` rejects physical VSX chassis/member UIDs when invoked against the Virtual System's domain (`Dom-App`) instead of the physical member's owning CMA domain (`Dom-Core`), returning HTTP `404 generic_err_object_not_found`, and (2) `show-generic-objects` payloads for L2 Virtual Switches (`vsw207`) expose `isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, empty `ipaddr`, and omit `network-security-blades`, causing them to be misclassified as policy-enforcing `virtual_system` assets. Downstream applications (`FPCR_v2`, `MMP_v2`) also need a single authoritative SDK seam to discover which physical CMA domains require repository script provisioning without duplicating VSX parent-resolution logic.

## Decision

Separate Virtual System logical identity (`domain_name`) from physical CPRID execution ownership (`node_domain_name`) across models, execution, coalescing, and downstream discovery, while tightening CPMI L2 Virtual Switch detection with explicit Bridge-Firewall guards:

- **Execution Domain Field (`node_domain_name`)**: Add `node_domain_name: str = ""` to `GatewayCliTarget` and `NodeExecutionResult` (auto-defaulted to `self.domain_name` in `model_post_init`). `resolve_gateway_cli_targets()` preserves `node.domain_name` (e.g., `Dom-Core`) on `node_domain_name` while keeping `domain_name` set to `gateway_asset.domain_name` (`Dom-App`).
- **CPRID Execution & Persistence Split**: `CpridExecutor` (`run_inline`, `run_repository`), `cprid_session_getter` (keyed via `normalize_domain_key`), `AutoScriptModeResolver` callers, and `VsxNodeCoalescer` CPRID flight keying (`(mgmt_name, normalize_domain_key(node_domain_name), node_key)`) route strictly via `exec_domain = target.node_domain_name or target.domain_name`. Route persistence (`replace_domain_topology`), policy metadata resolution, `DomainSyncState`, `GatewayRouteCollectionStatus.domain_name`, and `NodeExecutionResult.domain_name` remain strictly keyed by the VS's `domain_name`.
- **Targeted Cross-Domain Parent Hydration**: When `domains=[...]` is passed and a matched VS references an uncached cross-domain parent (`parent_id` / `parent_asset_id` or `raw_data` domain ref), hydrate only those missing parent domains (`mode="smart"`) without triggering a whole-MDS scan (`EA-024`). Parent domain names are validated against cached MDS domain inventory (`DomainCachePort`, capped at `32` per call), and parent hydration/CPRID execution in `Dom-Core` is an intentional, MDSM-required scope expansion (`EA-035`) that fails closed with `CacheError` on hydration failure.
- **Public Script-Domain Seam**: Expose `extract_cprid_execution_domains(targets)` and `resolve_cprid_execution_domains(...)` on `ArodonataClient`, `GatewayExecutionService`, and `TopologyService`, reusing the exact target hydration/resolution pipeline and excluding non-SIC, `virtual_switch`, and `node_domain_unresolved=True` VS targets.
- **CPMI L2 Virtual Switch Classification & Replay Barriers**: Update `_is_l2_virtual_switch()` to check `ipaddr`/`ipaddr6` alongside `ipv4-address`/`ipv6-address`, require empty IP and zero active `network-security-blades`, fail closed to `virtual_system` on `firewall="INSTALLED"`, `True`, or any unrecognized non-empty `firewall` value (`_fetch_vsx_generic_objects()` always uses `details-level="full"`), classify `isBridge=True` (when `firewall` is absent/empty) or `firewall="NOT_MINUS_INSTALLED"` as `virtual_switch`, and re-run `classify_asset()` on both generic-object merge and cache read (`_record_to_asset()`). Harden `FileReplayApiMock` (`_replay_run_script.py`) to return HTTP `404` on cross-domain `run-script` targets and update `enterprise_raw_dataset` with the CPMI `vsw207` shape.

## Rejected Alternatives

- **Overwriting `GatewayCliTarget.domain_name` with the parent chassis domain**: Corrupts `replace_domain_topology()`, `_resolve_gateway_policy_metadata()`, `DomainSyncState`, and `GatewayRouteCollectionStatus` by attributing `Dom-App` VS routes and sync status to `Dom-Core`.
- **Scanning all MDS domains (`domains=None`) whenever a subset `domains=["Dom-App"]` contains a VS**: Violates `EA-024` and triggers MDS login rate-limit storms (`EA-001`) on large multi-domain servers.
- **Classifying every `isBridge=True` Virtual System as `virtual_switch` without checking `firewall="INSTALLED"`**: Misclassifies Bridge-mode L2 Firewall Virtual Systems as non-policy switches and silently drops them from firewall topology and policy analysis.
- **Having `FPCR_v2` / `MMP_v2` manually inspect `Asset.parent_id` to find script domains**: Violates "Delegate, Never Duplicate", duplicates VSX/VSNext SMO resolution, and risks diverging on `virtual_switch` and `non_sic` exclusions.

## Consequences

- Cross-domain VSX CPRID execution (`repository`, `inline`, `auto`) succeeds against the physical node's owning CMA domain while keeping all VS topology/route state cleanly isolated in the VS's own CMA domain.
- Pre-upgrade cached `vsw207` rows heal immediately on cache read via `classify_asset()` in `_record_to_asset()`, while a one-time forced asset refresh updates persisted SQL `asset_role` columns for SQL-level `roles=` indexing.
- Downstream consumers call `client.resolve_cprid_execution_domains(...)` once before provisioning repository scripts, eliminating duplicated VSX lookup code.
- Enforced by `GatewayExecutionService.yaml`, `TopologyService.yaml`, `EA-035`, `EA-036`, `FileReplayApiMock` cross-domain HTTP 404 ownership checks, and `@pytest.mark.spec` / `@pytest.mark.invariant` tests.
