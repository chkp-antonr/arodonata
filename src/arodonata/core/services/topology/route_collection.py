"""Multi-gateway live IPv4 route collection orchestration and sync-state persistence."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Callable, Collection, Sequence
from datetime import datetime
from typing import Any

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import get_write_session
from arodonata.core.errors import ServerIdentityError, redact_sid
from arodonata.core.models.assets import Asset
from arodonata.core.models.domains import DomainSyncState
from arodonata.core.models.rulebase import DomainRulebaseSnapshot
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import (
    LIVE_ROUTE_SOURCES,
    GatewayCliResult,
    GatewayCliTarget,
    GatewayRouteCollectionStatus,
    RouteCollectionOutcome,
)
from arodonata.core.ports import ApiPort, GatewayCliCallable, GatewayCliPort, RulebaseRefreshPort
from arodonata.core.primitives import normalize_str_sequence
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.gateway_exec._coalescer import (
    CoalescedFlightPayload,
    VsxNodeCoalescer,
    exec_domain_key,
    target_execution_domain,
    target_node_key,
)
from arodonata.core.services.gateway_exec._cprid_executor import (
    extract_prioritized_exception,
    logout_cprid_sessions,
    make_cprid_session_getter,
    scrub_exception_preserving_type,
    validate_positive_int,
)
from arodonata.core.services.gateway_exec._parent_hydration import hydrate_domains_and_vsx_parents
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.sync.probe import collect_known_sids
from arodonata.core.services.topology._shared import (
    RepositoryScriptArgsCallable,
    _matches_gateway_filter,
    _normalize_gateway_filter_tokens,
    _run_single_flight,
    _TopologyServiceCachePort,
    is_policy_enforcing_gateway,
    run_in_topology_executor,
)
from arodonata.core.services.topology.normalizer import _normalize_gateway_interfaces
from arodonata.core.services.topology.policy_rules import (
    _load_domain_package_snapshot,
    _resolve_gateway_policy_metadata,
)
from arodonata.core.services.topology.route_executor import execute_gateway_cli
from arodonata.core.services.topology.route_parsers import (
    extract_vs_slice_from_bundle,
    parse_combined_cli_routes_with_status,
    routes_to_topology_entries,
)
from arodonata.core.services.topology.route_scripts import (
    CLISH_SKIPPED_LARGE_TABLE_MARKER,
    DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME,
    VSX_BUNDLE_START_MARKER,
    AutoScriptModeResolver,
    ParsedCliRoute,
    _is_unlinked_vgw_candidate,
    build_route_collection_repository_script,
    build_route_collection_script,
    resolve_gateway_cli_targets,
)
from arodonata.core.telemetry import span_attrs

_PARSE_ROUTES_THREAD_THRESHOLD = 32768


async def _execute_coalesced_target(
    target: GatewayCliTarget,
    *,
    api: ApiPort,
    eff_cli: GatewayCliPort | GatewayCliCallable | None,
    fallback_to_cprid: bool,
    timeout: float,
    eff_cprid_concurrency: int,
    cprid_ceiling: int,
    call_cprid_sems: dict[str, asyncio.Semaphore],
    eff_script_mode: CpridScriptMode,
    eff_script_name: str,
    repository_script_args_fn: RepositoryScriptArgsCallable | None,
    max_routes: int,
    script_service: ScriptRepositoryService,
    cprid_session_getter: Callable[[str, str], Any],
    auto_mode_resolver: AutoScriptModeResolver,
    coalescer: VsxNodeCoalescer[GatewayCliResult],
    get_node_lock: Callable[[str, str], Any],
    get_semaphore: Callable[[str], Any],
    get_ssh_semaphore: Callable[[], asyncio.Semaphore],
    known_sids: Sequence[str] | None = None,
) -> tuple[GatewayCliTarget, GatewayCliResult]:
    """Execute or coalesce a single target's CLI route collection across concurrent VSX/SMO targets."""
    node_key = target_node_key(target)

    async def _run_single_node(
        *,
        cli_override: GatewayCliPort | GatewayCliCallable | None,
        use_bundle_script: bool,
        preclaimed: bool,
    ) -> GatewayCliResult:
        node_lock = get_node_lock(target.mgmt_name, node_key)
        mgmt_sem = get_semaphore(target.mgmt_name)
        narrow_sem = (
            call_cprid_sems.setdefault(target.mgmt_name, asyncio.Semaphore(eff_cprid_concurrency))
            if eff_cprid_concurrency < cprid_ceiling
            else None
        )
        ssh_sem = get_ssh_semaphore()
        # Acquire per-node lock BEFORE transport semaphores so multiple VSX Virtual Systems
        # hosted on the same physical VSX chassis serialize cleanly without starving other gateways.
        async with node_lock:
            script = (
                build_route_collection_repository_script(default_max_routes=max_routes)
                if use_bundle_script
                else build_route_collection_script(
                    vsid=target.vsid,
                    vs_name=target.vs_name,
                    max_routes=max_routes,
                )
            )
            return await execute_gateway_cli(
                target,
                script,
                api=api,
                gateway_cli=cli_override,
                fallback_to_cprid=fallback_to_cprid,
                timeout=timeout,
                cprid_session_getter=cprid_session_getter,
                cprid_script_mode=eff_script_mode,
                repository_script_name=eff_script_name,
                repository_script_args_fn=repository_script_args_fn,
                max_routes=max_routes,
                script_service=script_service,
                auto_mode_resolver=auto_mode_resolver,
                preclaimed_auto_probe=preclaimed,
                known_sids=known_sids,
                ssh_semaphore=ssh_sem,
                cprid_semaphore=mgmt_sem,
                cprid_narrowing_semaphore=narrow_sem,
            )

    def _make_leader_error(exc: BaseException) -> GatewayCliResult:
        if isinstance(exc, asyncio.CancelledError):
            return GatewayCliResult(
                success=False,
                error_code="leader_cancelled",
                error_message="Coalescing leader flight was cancelled",
                executor="cprid",
            )
        raw_leader_err = f"Coalescing leader flight failed: {exc}"
        # Unconditional redaction: header-shaped SID material is scrubbed even when the known-SID
        # list is empty (REQ-TOPO-028 / SCN-TOPO-028-3 – strictly more redaction, never less).
        return GatewayCliResult(
            success=False,
            error_code="coalesce_leader_failed",
            error_message=redact_sid(raw_leader_err, known_sids=known_sids),
            executor="cprid",
        )

    def _bundle_payload_for_followers(res: GatewayCliResult, raw_bundle: str | None) -> GatewayCliResult:
        if raw_bundle and (res.error_code in ("vs_context_error", "vs_not_found_in_bundle") or res.success):
            return res.model_copy(
                update={
                    "success": True,
                    "error_code": None,
                    "error_message": None,
                    "exit_code": 0,
                    "bundle_stdout": raw_bundle,
                }
            )
        return res.model_copy(update={"bundle_stdout": raw_bundle})

    async def _run_domain_cprid_or_direct(
        *, cli_override: GatewayCliPort | GatewayCliCallable | None
    ) -> GatewayCliResult:
        exec_domain = target_execution_domain(target)
        exec_dom_key = exec_domain_key(target)
        preclaimed = False
        if eff_script_mode == "auto" and cli_override is None:
            preclaimed = await auto_mode_resolver.acquire_probe_turn(target.mgmt_name, exec_domain)

        should_cprid_coalesce = (
            cli_override is None
            and repository_script_args_fn is None
            and (
                eff_script_mode == "repository"
                or (
                    eff_script_mode == "auto"
                    and (preclaimed or auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain) == "repository")
                )
            )
        )
        probe_exc: BaseException | None = None
        try:
            if should_cprid_coalesce:
                leader_result: list[GatewayCliResult] = []

                async def _cprid_leader() -> CoalescedFlightPayload[GatewayCliResult]:
                    res = await _run_single_node(cli_override=None, use_bundle_script=False, preclaimed=preclaimed)
                    leader_result.append(res)
                    return CoalescedFlightPayload(
                        value=_bundle_payload_for_followers(res, res.bundle_stdout),
                        leader_domain_key=exec_dom_key,
                        used_cprid=True,
                    )

                async def _cprid_follower(payload: CoalescedFlightPayload[GatewayCliResult]) -> GatewayCliResult:
                    bundle_res = payload.value
                    raw_bundle = bundle_res.bundle_stdout or ""
                    if not raw_bundle:
                        if not bundle_res.success:
                            return bundle_res
                        return await _run_single_node(
                            cli_override=None,
                            use_bundle_script=False,
                            preclaimed=False,
                        )
                    return extract_vs_slice_from_bundle(
                        raw_bundle,
                        vsid=target.vsid,
                        vs_name=target.vs_name,
                        executor=bundle_res.executor,
                        base_result=bundle_res,
                    )

                res = await coalescer.run_domain_cprid_flight(
                    target,
                    leader_fn=_cprid_leader,
                    follower_fn=_cprid_follower,
                    on_leader_error=_make_leader_error,
                    reclaim_on_failed_future=preclaimed,
                )
                return leader_result[0] if leader_result else res

            return await _run_single_node(cli_override=cli_override, use_bundle_script=False, preclaimed=preclaimed)
        except BaseException as exc:
            probe_exc = exc
            raise
        finally:
            if preclaimed:
                auto_mode_resolver.abort_probe_if_unresolved(
                    target.mgmt_name,
                    exec_domain,
                    exc=probe_exc,
                )

    if coalescer.should_coalesce_ssh(target):
        ssh_leader_result: list[GatewayCliResult] = []

        async def _ssh_leader() -> CoalescedFlightPayload[GatewayCliResult]:
            res = await _run_single_node(cli_override=eff_cli, use_bundle_script=True, preclaimed=False)
            raw_bundle = res.bundle_stdout or res.stdout
            used_cprid = res.executor == "cprid"
            leader_dom_key = exec_domain_key(target)
            if VSX_BUNDLE_START_MARKER in raw_bundle:
                sliced_res = extract_vs_slice_from_bundle(
                    raw_bundle,
                    vsid=target.vsid,
                    vs_name=target.vs_name,
                    executor=res.executor,
                    base_result=res,
                ).model_copy(update={"bundle_stdout": raw_bundle})
                ssh_leader_result.append(sliced_res)
                return CoalescedFlightPayload(
                    value=_bundle_payload_for_followers(res, raw_bundle),
                    leader_domain_key=leader_dom_key,
                    used_cprid=used_cprid,
                )
            return CoalescedFlightPayload(
                value=res.model_copy(update={"bundle_stdout": None}),
                leader_domain_key=leader_dom_key,
                used_cprid=used_cprid,
            )

        async def _ssh_follower(payload: CoalescedFlightPayload[GatewayCliResult]) -> GatewayCliResult:
            bundle_res = payload.value
            if not bundle_res.bundle_stdout:
                if bundle_res.success:
                    # Legacy SSH test double or inline CPRID fallback returned single-VS output
                    # without VSX bundle markers: fall through to per-VS execution serialized under `node_lock`.
                    return await _run_single_node(cli_override=eff_cli, use_bundle_script=False, preclaimed=False)
                return bundle_res
            raw_bundle = bundle_res.bundle_stdout or bundle_res.stdout
            return extract_vs_slice_from_bundle(
                raw_bundle,
                vsid=target.vsid,
                vs_name=target.vs_name,
                executor=bundle_res.executor,
                base_result=bundle_res,
            )

        ssh_res = await coalescer.run_ssh_flight(
            target,
            leader_fn=_ssh_leader,
            follower_fn=_ssh_follower,
            cprid_fallback_fn=lambda: _run_domain_cprid_or_direct(cli_override=None),
            on_leader_error=_make_leader_error,
        )
        return target, (ssh_leader_result[0] if ssh_leader_result else ssh_res)

    return target, await _run_domain_cprid_or_direct(cli_override=eff_cli)


async def _persist_gateway_routes(
    gw_asset: Asset,
    parsed_by_node: dict[str, list[ParsedCliRoute]],
    *,
    cache: _TopologyServiceCachePort,
    rulebase_refresh: RulebaseRefreshPort | None,
    dom_assets: list[Asset],
    dom_pkg_snapshot: DomainRulebaseSnapshot,
    now: datetime,
    executors_used: list[str],
    truncation_warnings: list[str],
    node_errors: list[str],
) -> tuple[GatewayRouteCollectionStatus, int]:
    """Normalize routes for one gateway, persist them in cache, and build its status summary."""
    if_meta: dict[str, tuple[str | None, int | None, bool, str, bool, str | None, int | None]] = {
        norm.interface_name: (
            norm.ipv4_address,
            norm.mask_length,
            norm.leads_to_dmz,
            norm.anti_spoofing_mode,
            norm.is_external,
            norm.ipv6_address,
            norm.ipv6_mask_length,
        )
        for norm in _normalize_gateway_interfaces(gw_asset)
    }

    inst_pol, pkg_names, _ = await _resolve_gateway_policy_metadata(
        cache,
        rulebase_refresh,
        gw_asset.mgmt_name,
        gw_asset.domain_name,
        gw_asset,
        gw_asset.uid,
        gw_asset.name,
        all_assets=dom_assets,
        snapshot=dom_pkg_snapshot,
    )

    route_entries, drift_detected, drift_map = routes_to_topology_entries(
        gateway_asset=gw_asset,
        parsed_routes_by_node=parsed_by_node,
        interface_meta=if_meta,
        installed_access_policy=inst_pol,
        policy_packages=pkg_names,
        now=now,
    )
    parsed_by_node.clear()
    entry_count = len(route_entries)

    await cache.replace_domain_topology(
        gw_asset.mgmt_name,
        gw_asset.domain_name,
        route_entries,
        gateway_uids=[gw_asset.uid],
        source_types=list(LIVE_ROUTE_SOURCES),
        sync_states=None,
    )
    route_entries.clear()

    gw_warnings: list[str] = []
    if drift_detected:
        for (d_if, d_cidr), present_nodes in sorted(drift_map.items()):
            gw_warnings.append(
                f"Cluster member route drift on {gw_asset.name} :: {d_if} ({d_cidr}): "
                f"present only on {', '.join(present_nodes)}"
            )
    if truncation_warnings:
        gw_warnings.extend(truncation_warnings)
    if node_errors:
        gw_warnings.extend(node_errors)

    return (
        GatewayRouteCollectionStatus(
            mgmt_name=gw_asset.mgmt_name,
            domain_name=gw_asset.domain_name,
            gateway_id=gw_asset.id,
            gateway_asset_id=gw_asset.asset_id,
            gateway_uid=gw_asset.uid,
            gateway_name=gw_asset.name,
            gateway_type=gw_asset.type,
            success=True,
            executor=",".join(executors_used) if executors_used else "ssh",
            routes_collected=entry_count,
            member_drift_detected=drift_detected,
            warnings=gw_warnings,
            error=None,
        ),
        entry_count,
    )


async def _finalize_domain_route_sync_states(
    results: list[tuple[GatewayRouteCollectionStatus, int]],
    *,
    cache: _TopologyServiceCachePort,
    gw_tokens: Collection[str],
    total_gateways: int,
    now: datetime,
) -> RouteCollectionOutcome:
    """Persist domain-level `routes` sync states after TaskGroup completion and return the outcome."""
    statuses = [st for st, _ in results]
    succeeded_count = sum(1 for st in statuses if st.success)
    failed_count = len(statuses) - succeeded_count
    total_routes_count = sum(cnt for _, cnt in results)

    # If any gateway in a domain failed route collection, downgrade the domain-level `routes` sync state
    # so subsequent `smart` refreshes retry route collection for that domain.
    failed_by_dom: dict[tuple[str, str], list[str]] = defaultdict(list)
    routes_count_by_dom: dict[tuple[str, str], int] = defaultdict(int)
    for st, cnt in results:
        routes_count_by_dom[(st.mgmt_name, st.domain_name)] += cnt
        if not st.success:
            failed_by_dom[(st.mgmt_name, st.domain_name)].append(f"{st.gateway_name}: {st.error or 'failed'}")

    if not gw_tokens:
        for (m_name, d_name), total_cnt in routes_count_by_dom.items():
            errs = failed_by_dom.get((m_name, d_name), [])
            prev_state = await cache.get_sync_state(m_name, d_name, "topology", "routes") if errs else None
            await cache.upsert_sync_state(
                DomainSyncState(
                    mgmt_name=m_name,
                    domain_name=d_name,
                    scope="topology",
                    item_type="routes",
                    last_published_at=prev_state.last_published_at if (errs and prev_state) else None,
                    last_session_uid=prev_state.last_session_uid if (errs and prev_state) else None,
                    synced_at=(prev_state.synced_at if prev_state else None) if errs else now,
                    status="failed" if errs else "ok",
                    object_count=total_cnt,
                    last_error="; ".join(errs) if errs else None,
                )
            )

    return RouteCollectionOutcome(
        total_gateways=total_gateways,
        succeeded_gateways=succeeded_count,
        failed_gateways=failed_count,
        total_routes=total_routes_count,
        gateways=statuses,
    )


async def collect_gateway_routes(
    *,
    settings: ArodonataSettings,
    api: ApiPort,
    cache: _TopologyServiceCachePort,
    asset_service: AssetRefreshService,
    rulebase_refresh: RulebaseRefreshPort | None,
    script_service: ScriptRepositoryService,
    default_gateway_cli: GatewayCliPort | GatewayCliCallable | None,
    now_fn: Callable[[], datetime],
    route_collect_flights: dict[tuple[Any, ...], asyncio.Future[RouteCollectionOutcome]],
    get_node_lock: Callable[[str, str], asyncio.Lock],
    get_semaphore: Callable[[str], asyncio.Semaphore],
    get_ssh_semaphore: Callable[[], asyncio.Semaphore] | None = None,
    mgmt_name: str | None = None,
    domain: str | None = None,
    domains: Sequence[str] | str | None = None,
    gateways: Sequence[str] | str | None = None,
    include_global: bool = True,
    gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
    fallback_to_cprid: bool = True,
    timeout: float = 30.0,
    concurrency: int | None = None,
    cprid_script_mode: CpridScriptMode | None = None,
    repository_script_name: str | None = None,
    repository_script_args_fn: RepositoryScriptArgsCallable | None = None,
) -> RouteCollectionOutcome:
    """Collect live IPv4 routing tables (`ip -4 route show` and `clish -c "show route"`) from gateways via SSH DI or `cprid` `run-script`."""
    cprid_ceiling = max(1, int(settings.effective_gateway_cprid_concurrency))
    eff_cprid_concurrency = (
        validate_positive_int(concurrency, label="concurrency") if concurrency is not None else cprid_ceiling
    )
    eff_ssh_concurrency = max(1, int(settings.gateway_ssh_concurrency))
    eff_get_ssh_semaphore: Callable[[], asyncio.Semaphore]
    if get_ssh_semaphore is None:
        local_ssh_sem = asyncio.Semaphore(eff_ssh_concurrency)

        def _local_get_ssh_semaphore() -> asyncio.Semaphore:
            return local_ssh_sem

        eff_get_ssh_semaphore = _local_get_ssh_semaphore
    else:
        eff_get_ssh_semaphore = get_ssh_semaphore
    eff_script_mode: CpridScriptMode = (
        cprid_script_mode if cprid_script_mode is not None else settings.cprid_script_mode
    )
    eff_script_name = (
        repository_script_name or settings.cprid_repository_script_name
    ).strip() or DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME
    span_attrs(
        mgmt_name=mgmt_name,
        domain=domain,
        fallback_to_cprid=fallback_to_cprid,
        concurrency=eff_cprid_concurrency,
        ssh_concurrency=eff_ssh_concurrency,
        cprid_script_mode=eff_script_mode,
    )

    domain_set: set[str] | None = None
    if domains is not None:
        domain_set = set(normalize_str_sequence(domains))
    elif domain is not None and domain.strip():
        domain_set = {domain.strip()}

    gw_tokens = set(_normalize_gateway_filter_tokens(gateways))
    eff_cli = gateway_cli if gateway_cli is not None else default_gateway_cli
    can_coalesce = get_write_session() is None
    flight_key = (
        mgmt_name or "",
        tuple(sorted(domain_set)) if domain_set is not None else None,
        tuple(sorted(gw_tokens)),
        bool(include_global),
        bool(fallback_to_cprid),
        id(eff_cli) if eff_cli is not None else None,
        eff_script_mode,
        eff_script_name,
        id(repository_script_args_fn) if repository_script_args_fn is not None else None,
    )

    return await _run_single_flight(
        route_collect_flights,
        flight_key,
        can_coalesce=can_coalesce,
        is_reusable=lambda out: out.failed_gateways == 0,
        clone_result=lambda out: out.model_copy(deep=True),
        work=lambda: _collect_gateway_routes_impl(
            settings=settings,
            api=api,
            cache=cache,
            asset_service=asset_service,
            rulebase_refresh=rulebase_refresh,
            script_service=script_service,
            default_gateway_cli=default_gateway_cli,
            now_fn=now_fn,
            get_node_lock=get_node_lock,
            get_semaphore=get_semaphore,
            get_ssh_semaphore=eff_get_ssh_semaphore,
            mgmt_name=mgmt_name,
            domain_set=domain_set,
            gw_tokens=gw_tokens,
            include_global=include_global,
            gateway_cli=gateway_cli,
            fallback_to_cprid=fallback_to_cprid,
            timeout=timeout,
            eff_cprid_concurrency=eff_cprid_concurrency,
            cprid_ceiling=cprid_ceiling,
            eff_script_mode=eff_script_mode,
            eff_script_name=eff_script_name,
            repository_script_args_fn=repository_script_args_fn,
        ),
    )


async def _collect_gateway_routes_impl(
    *,
    settings: ArodonataSettings,
    api: ApiPort,
    cache: _TopologyServiceCachePort,
    asset_service: AssetRefreshService,
    rulebase_refresh: RulebaseRefreshPort | None,
    script_service: ScriptRepositoryService,
    default_gateway_cli: GatewayCliPort | GatewayCliCallable | None,
    now_fn: Callable[[], datetime],
    get_node_lock: Callable[[str, str], asyncio.Lock],
    get_semaphore: Callable[[str], asyncio.Semaphore],
    get_ssh_semaphore: Callable[[], asyncio.Semaphore],
    mgmt_name: str | None,
    domain_set: set[str] | None,
    gw_tokens: set[str],
    include_global: bool,
    gateway_cli: GatewayCliPort | GatewayCliCallable | None,
    fallback_to_cprid: bool,
    timeout: float,
    eff_cprid_concurrency: int,
    cprid_ceiling: int,
    eff_script_mode: CpridScriptMode,
    eff_script_name: str,
    repository_script_args_fn: RepositoryScriptArgsCallable | None,
) -> RouteCollectionOutcome:
    """Execute per-gateway live route collection and update cached `routes` sync states."""
    eff_cli = gateway_cli if gateway_cli is not None else default_gateway_cli
    max_routes = int(settings.max_routes_per_gateway)

    # Load all assets across the management server so VSX parents in other domains and cluster members are visible.
    # Hydrate any uncached requested domains, uncached cross-domain VSX parents, or uncached servers.
    all_mgmt_assets = await hydrate_domains_and_vsx_parents(
        settings=settings,
        cache=cache,
        asset_service=asset_service,
        mgmt_name=mgmt_name,
        domain_set=domain_set,
        gw_tokens=gw_tokens,
        include_global=include_global,
        fail_on_parent_hydration_error=False,
        require_servers_for_full_refresh=False,
    )

    target_gateways = [
        a
        for a in all_mgmt_assets
        if is_policy_enforcing_gateway(a)
        and (domain_set is None or a.domain_name in domain_set)
        and (include_global or domain_set is not None or a.domain_name != "Global")
        and _matches_gateway_filter(a, gw_tokens)
    ]

    now = now_fn()
    sorted_gateways = sorted(target_gateways, key=lambda a: (a.mgmt_name, a.domain_name, a.name))

    dom_assets_by_key: dict[tuple[str, str], list[Asset]] = defaultdict(list)
    for a in all_mgmt_assets:
        dom_assets_by_key[(a.mgmt_name, a.domain_name)].append(a)

    pkg_snapshots_by_dom: dict[tuple[str, str], DomainRulebaseSnapshot] = {}
    pkg_snapshot_locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)

    async def _get_pkg_snapshot(m_name: str, d_name: str) -> DomainRulebaseSnapshot:
        key = (m_name, d_name)
        if key in pkg_snapshots_by_dom:
            return pkg_snapshots_by_dom[key]
        async with pkg_snapshot_locks[key]:
            if key not in pkg_snapshots_by_dom:
                pkg_snapshots_by_dom[key] = await _load_domain_package_snapshot(
                    cache,
                    rulebase_refresh,
                    m_name,
                    d_name,
                )
            return pkg_snapshots_by_dom[key]

    cprid_sessions: dict[tuple[str, str], tuple[str, str]] = {}
    _get_cprid_session = make_cprid_session_getter(
        api,
        cprid_sessions,
        session_name="arodonata-route-collect",
    )
    call_cprid_sems: dict[str, asyncio.Semaphore] = {}

    auto_mode_resolver = AutoScriptModeResolver()
    gw_targets_map: dict[str, list[GatewayCliTarget]] = {
        gw.uid: resolve_gateway_cli_targets(gw, all_mgmt_assets, smo_mapping=settings.vsnext_smo_map or None)
        for gw in sorted_gateways
    }
    use_cross_domain_ssh_coalesce = eff_cli is not None and repository_script_args_fn is None
    coalescer = VsxNodeCoalescer[GatewayCliResult](
        [t for ts in gw_targets_map.values() for t in ts],
        cross_domain_ssh=use_cross_domain_ssh_coalesce,
    )

    async def _run_target(
        target: GatewayCliTarget,
        *,
        known_sids: Sequence[str] | None = None,
    ) -> tuple[GatewayCliTarget, GatewayCliResult]:
        return await _execute_coalesced_target(
            target,
            api=api,
            eff_cli=eff_cli,
            fallback_to_cprid=fallback_to_cprid,
            timeout=timeout,
            eff_cprid_concurrency=eff_cprid_concurrency,
            cprid_ceiling=cprid_ceiling,
            call_cprid_sems=call_cprid_sems,
            eff_script_mode=eff_script_mode,
            eff_script_name=eff_script_name,
            repository_script_args_fn=repository_script_args_fn,
            max_routes=max_routes,
            script_service=script_service,
            cprid_session_getter=_get_cprid_session,
            auto_mode_resolver=auto_mode_resolver,
            coalescer=coalescer,
            get_node_lock=get_node_lock,
            get_semaphore=get_semaphore,
            get_ssh_semaphore=get_ssh_semaphore,
            known_sids=known_sids,
        )

    async def _collect_for_gateway(gw_asset: Asset) -> tuple[GatewayRouteCollectionStatus, int]:
        cli_targets = gw_targets_map.get(gw_asset.uid, [])
        if not cli_targets:
            return (
                GatewayRouteCollectionStatus(
                    mgmt_name=gw_asset.mgmt_name,
                    domain_name=gw_asset.domain_name,
                    gateway_id=gw_asset.id,
                    gateway_asset_id=gw_asset.asset_id,
                    gateway_uid=gw_asset.uid,
                    gateway_name=gw_asset.name,
                    gateway_type=gw_asset.type,
                    success=False,
                    error="No CLI execution targets resolved for gateway asset",
                ),
                0,
            )
        pre_known_sids = (
            await collect_known_sids(
                cache,
                gw_asset.mgmt_name,
                api=api,
                extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
            )
            or None
        )
        try:
            async with asyncio.TaskGroup() as tg:
                target_tasks = [tg.create_task(_run_target(t, known_sids=pre_known_sids)) for t in cli_targets]
            target_results = [t.result() for t in target_tasks]
        except BaseExceptionGroup as eg:
            extracted = extract_prioritized_exception(eg)
            if isinstance(extracted, ServerIdentityError):
                raise extracted from None
            if isinstance(extracted, Exception):
                fallback_sids = list(pre_known_sids or []) + [sid for sid, _ in cprid_sessions.values() if sid]
                try:
                    err_sids = (
                        await collect_known_sids(
                            cache,
                            gw_asset.mgmt_name,
                            api=api,
                            extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
                        )
                        or fallback_sids
                        or None
                    )
                except Exception:
                    err_sids = fallback_sids or None
                raise scrub_exception_preserving_type(extracted, err_sids) from None
            raise
        known_sids = (
            await collect_known_sids(
                cache,
                gw_asset.mgmt_name,
                api=api,
                extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
            )
            or None
        )

        parsed_by_node: dict[str, list[ParsedCliRoute]] = {}
        node_errors: list[str] = []
        node_error_codes: list[str] = []
        truncation_warnings: list[str] = []
        executors_used: list[str] = []

        for target, cli_res in target_results:
            if cli_res.executor and cli_res.executor not in executors_used:
                executors_used.append(cli_res.executor)
            if not cli_res.success:
                if cli_res.error_code:
                    node_error_codes.append(cli_res.error_code)
                raw_node_err = f"{target.node_name}: {cli_res.error_message or cli_res.stderr or 'CLI command failed'}"
                err_low = raw_node_err.lower()
                if target.vs_name is not None and not target.node_uid and target.node_ipv4 is None:
                    raw_node_err += (
                        f" (uncached vsnext_smo_map target {target.node_name!r} was not found in cached "
                        "inventory and is not an IPv4 address)"
                    )
                elif (
                    target.vs_name is None
                    and _is_unlinked_vgw_candidate(gw_asset)
                    and any(tok in err_low for tok in ("refused", "port 22", "ssh", "timed out"))
                ):
                    raw_node_err += (
                        " (VSNext Virtual Gateway requires execution via its parent ElasticXL SMO chassis "
                        "VS 0 because sshd does not run on VGW port 22; configure vsnext_smo_map / "
                        "ARODONATA_VSNEXT_SMO_MAP or enable cprid run-script fallback)"
                    )
                node_errors.append(redact_sid(raw_node_err, known_sids=known_sids))
                continue
            raw_stdout = cli_res.stdout
            if not raw_stdout.strip() or "===ARODONATA_IP_ROUTE_START===" not in raw_stdout:
                node_error_codes.append("route_output_malformed")
                node_errors.append(
                    f"{target.node_name}: route_output_malformed (missing ===ARODONATA_IP_ROUTE_START=== marker)"
                )
                continue
            if len(raw_stdout) >= _PARSE_ROUTES_THREAD_THRESHOLD:
                parsed_routes, was_truncated = await run_in_topology_executor(
                    parse_combined_cli_routes_with_status,
                    raw_stdout,
                    max_routes=max_routes,
                    require_markers=True,
                )
            else:
                parsed_routes, was_truncated = parse_combined_cli_routes_with_status(
                    raw_stdout,
                    max_routes=max_routes,
                    require_markers=True,
                )
            if was_truncated:
                truncation_warnings.append(
                    f"Route table on {target.node_name} reached max_routes_per_gateway={max_routes} limit and was truncated"
                )
            if CLISH_SKIPPED_LARGE_TABLE_MARKER in raw_stdout:
                truncation_warnings.append(
                    f"Large routing table on {target.node_name}: skipped clish 'show route' enrichment and used kernel routes"
                )
            parsed_by_node[target.node_name] = parsed_routes
        target_results.clear()

        if not parsed_by_node:
            err_summary = "; ".join(node_errors) if node_errors else "No routes returned"
            return (
                GatewayRouteCollectionStatus(
                    mgmt_name=gw_asset.mgmt_name,
                    domain_name=gw_asset.domain_name,
                    gateway_id=gw_asset.id,
                    gateway_asset_id=gw_asset.asset_id,
                    gateway_uid=gw_asset.uid,
                    gateway_name=gw_asset.name,
                    gateway_type=gw_asset.type,
                    success=False,
                    executor=",".join(executors_used) if executors_used else "cprid",
                    routes_collected=0,
                    error_code=node_error_codes[0] if node_error_codes else None,
                    error=err_summary,
                ),
                0,
            )

        dom_assets = dom_assets_by_key.get((gw_asset.mgmt_name, gw_asset.domain_name), [])
        dom_pkg_snapshot = await _get_pkg_snapshot(gw_asset.mgmt_name, gw_asset.domain_name)
        return await _persist_gateway_routes(
            gw_asset,
            parsed_by_node,
            cache=cache,
            rulebase_refresh=rulebase_refresh,
            dom_assets=dom_assets,
            dom_pkg_snapshot=dom_pkg_snapshot,
            now=now,
            executors_used=executors_used,
            truncation_warnings=truncation_warnings,
            node_errors=node_errors,
        )

    pending_exc: BaseException | None = None
    try:
        try:
            async with asyncio.TaskGroup() as tg:
                gw_tasks = [tg.create_task(_collect_for_gateway(gw)) for gw in sorted_gateways]
            results = [t.result() for t in gw_tasks]
        except BaseExceptionGroup as eg:
            extracted = extract_prioritized_exception(eg)
            if isinstance(extracted, (ServerIdentityError, Exception)):
                pending_exc = extracted
            else:
                raise
    finally:
        await logout_cprid_sessions(api, cprid_sessions)

    if pending_exc is not None:
        if isinstance(pending_exc, ServerIdentityError):
            raise pending_exc from None
        extra_sids = [sid for sid, _ in cprid_sessions.values() if sid]
        err_sids: list[str] = []
        seen_err_sids: set[str] = set()
        for m_name in sorted({gw.mgmt_name for gw in sorted_gateways}):
            try:
                sids_for_mgmt = await collect_known_sids(cache, m_name, api=api, extra_sids=extra_sids)
            except Exception:
                sids_for_mgmt = extra_sids
            for sid in sids_for_mgmt:
                if sid and sid not in seen_err_sids:
                    seen_err_sids.add(sid)
                    err_sids.append(sid)
        raise scrub_exception_preserving_type(pending_exc, err_sids or extra_sids or None) from None

    return await _finalize_domain_route_sync_states(
        results,
        cache=cache,
        gw_tokens=gw_tokens,
        total_gateways=len(target_gateways),
        now=now,
    )


__all__ = [
    "collect_gateway_routes",
]
