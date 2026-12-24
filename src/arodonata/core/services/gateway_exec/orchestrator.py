"""Pluggable gateway execution orchestrator with split SSH/CPRID concurrency and VSX/SMO coalescing."""

from __future__ import annotations

import asyncio
import inspect
from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from weakref import WeakKeyDictionary

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import normalize_domain_key, shielded_best_effort
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.common import to_naive_utc, utc_now
from arodonata.core.models.gateway_exec import (
    GatewayCommandBundle,
    GatewayExecutionOutcome,
    NodeExecutionResult,
    RawSshTarget,
    SgmExecutionResult,
    VsScope,
    _validate_vs_scope,
)
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import ApiPort, GatewayCliCallable, GatewayCliPort, GatewayTransportPort
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.gateway_exec._coalescer import (
    CoalescedFlightPayload,
    VsxNodeCoalescer,
    exec_domain_key,
    is_vs_target,
    target_node_key,
)
from arodonata.core.services.gateway_exec._cprid_executor import logout_cprid_sessions
from arodonata.core.services.gateway_exec._gaia_snippets import validate_vs_token
from arodonata.core.services.gateway_exec._hydration import (
    ExecCachePort,
    build_adhoc_node_result,
    build_bundle_node_result,
    bundle_is_global_only,
    bundle_is_vs0_only,
    collect_known_secrets,
    resolve_orchestrator_targets,
    scrub_exception_preserving_type,
    validate_optional_repo_script_name,
    validate_positive_int,
    validate_positive_timeout,
    warn_unresolved_vs_targets,
)
from arodonata.core.services.gateway_exec._transports import (
    CliPortGatewayTransport,
    CpridGatewayTransport,
    build_transport_registry,
    execute_over_chain,
)
from arodonata.core.services.gateway_exec.compiler import (
    compile_adhoc_vs_wrapped_script,
    compile_gateway_command_bundle,
)
from arodonata.core.services.gateway_exec.parser import parse_bundle_stdout, scrub_node_result
from arodonata.core.services.gateway_exec.resolver import extract_cprid_execution_domains
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.topology.route_scripts import AutoScriptModeResolver
from arodonata.core.telemetry import span_attrs, traced


@dataclass(slots=True)
class _LoopExecState:
    ssh_sem: asyncio.Semaphore | None = None
    cprid_sems: dict[str, asyncio.Semaphore] = field(default_factory=dict)
    node_locks: dict[tuple[str, str], asyncio.Lock] = field(default_factory=dict)


class GatewayExecutionService:
    """Unified gateway execution orchestrator supporting declarative bundles, multi-SGM, SSH->CPRID, and VSX coalescing."""

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        api: ApiPort,
        cache: ExecCachePort,
        asset_service: AssetRefreshService,
        script_service: ScriptRepositoryService | None = None,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        transports: Sequence[GatewayTransportPort] | Mapping[str, GatewayTransportPort] | None = None,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._api = api
        self._cache = cache
        self._asset_service = asset_service
        self._script_service = script_service or ScriptRepositoryService(api=api, settings=settings)
        self._gateway_cli = gateway_cli
        self._transports: dict[str, GatewayTransportPort] = {}
        if transports is not None:
            if isinstance(transports, Mapping):
                for key, tr in transports.items():
                    self._transports[key] = tr
            else:
                for tr in transports:
                    self._transports[tr.name] = tr
        self._now: Callable[[], datetime] = lambda: to_naive_utc(now_fn())
        self._loop_states: WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopExecState] = WeakKeyDictionary()
        self._fallback_states: dict[int, _LoopExecState] = {}
        self._closed = False

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("GatewayExecutionService is closed.")

    def _state(self) -> _LoopExecState:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:  # pragma: no cover
            return self._fallback_states.setdefault(0, _LoopExecState())
        st = self._loop_states.get(loop)
        if st is None:
            st = _LoopExecState()
            self._loop_states[loop] = st
        return st

    def _get_shared_ssh_semaphore(self) -> asyncio.Semaphore:
        st = self._state()
        if st.ssh_sem is None:
            st.ssh_sem = asyncio.Semaphore(max(1, int(self._settings.gateway_ssh_concurrency)))
        return st.ssh_sem

    def _get_shared_cprid_semaphore(self, mgmt_name: str) -> asyncio.Semaphore:
        st = self._state()
        sem = st.cprid_sems.get(mgmt_name)
        if sem is None:
            sem = asyncio.Semaphore(max(1, int(self._settings.effective_gateway_cprid_concurrency)))
            st.cprid_sems[mgmt_name] = sem
        return sem

    def _get_node_lock(self, mgmt_name: str, node_key: str) -> asyncio.Lock:
        key = (mgmt_name, node_key)
        st = self._state()
        lock = st.node_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            st.node_locks[key] = lock
        return lock

    @property
    def gateway_cli(self) -> GatewayCliPort | GatewayCliCallable | None:
        return self._gateway_cli

    def set_gateway_cli(self, gateway_cli: GatewayCliPort | GatewayCliCallable | None) -> None:
        """Register or replace the default SSH/CLI `GatewayCliPort` or callable."""
        self._ensure_open()
        self._gateway_cli = gateway_cli

    def set_gateway_transport(
        self,
        name_or_transport: str | GatewayTransportPort,
        transport: GatewayTransportPort | None = None,
    ) -> None:
        """Register, replace, or remove (`transport=None`) a pluggable `GatewayTransportPort`."""
        self._ensure_open()
        if isinstance(name_or_transport, GatewayTransportPort):
            self._transports[name_or_transport.name] = name_or_transport
            return
        name = str(name_or_transport).strip()
        if not name:
            raise ValidationError("Transport name must not be blank.")
        if transport is None:
            self._transports.pop(name, None)
        else:
            self._transports[name] = transport

    async def close(self) -> None:
        """Close all registered transports and CLI pools deterministically across cancellation."""
        self._closed = True
        pending_cancel: asyncio.CancelledError | None = None
        seen: set[int] = set()
        for tr in list(self._transports.values()):
            if id(tr) not in seen:
                seen.add(id(tr))
                try:
                    await shielded_best_effort(tr.close(), label="gateway_exec.close_transport")
                except asyncio.CancelledError as exc:
                    if pending_cancel is None:
                        pending_cancel = exc
        if self._gateway_cli is not None and id(self._gateway_cli) not in seen:
            close_fn = getattr(self._gateway_cli, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    try:
                        await shielded_best_effort(res, label="gateway_exec.close_gateway_cli")
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
        if pending_cancel is not None:
            raise pending_cancel

    @traced
    async def collect_gateway_commands(
        self,
        bundle: GatewayCommandBundle,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None = None,
        include_global: bool = False,
        include_non_sic: bool = False,
        transports: Sequence[str | GatewayTransportPort] | None = None,
        fallback: bool = True,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        cprid_script_mode: CpridScriptMode | None = None,
        repository_script_name: str | None = None,
        timeout: float = 45.0,
        gexec_timeout: int | None = None,
        ssh_concurrency: int | None = None,
        cprid_concurrency: int | None = None,
        dedupe_sgms: bool = False,
        normalize_dedupe_headers: bool = True,
    ) -> GatewayExecutionOutcome:
        """Compile `bundle` into a zero-arg script and execute concurrently across resolved targets."""
        self._ensure_open()
        eff_timeout = validate_positive_timeout(timeout, label="collect_gateway_commands.timeout")
        eff_gexec_tmo = (
            validate_positive_int(gexec_timeout, label="gexec_timeout", minimum=5, maximum=600)
            if gexec_timeout is not None
            else int(self._settings.gateway_gexec_timeout)
        )
        ssh_ceiling = max(1, int(self._settings.gateway_ssh_concurrency))
        cprid_ceiling = max(1, int(self._settings.effective_gateway_cprid_concurrency))
        eff_ssh_conc = (
            validate_positive_int(ssh_concurrency, label="ssh_concurrency")
            if ssh_concurrency is not None
            else ssh_ceiling
        )
        eff_cprid_conc = (
            validate_positive_int(cprid_concurrency, label="cprid_concurrency")
            if cprid_concurrency is not None
            else cprid_ceiling
        )
        clean_repo_override = validate_optional_repo_script_name(repository_script_name)
        compiled_script = compile_gateway_command_bundle(bundle, gexec_timeout=eff_gexec_tmo)
        skip_vs_slice = bundle_is_vs0_only(bundle) or bundle_is_global_only(bundle)
        eff_cprid_mode: CpridScriptMode = (
            cprid_script_mode if cprid_script_mode is not None else self._settings.cprid_script_mode
        )
        eff_repo_name = clean_repo_override or bundle.name
        eff_cli = gateway_cli if gateway_cli is not None else self._gateway_cli

        span_attrs(
            bundle_name=bundle.name,
            mgmt_name=mgmt_name,
            domain=domain,
            ssh_concurrency=eff_ssh_conc,
            cprid_concurrency=eff_cprid_conc,
            dedupe_sgms=dedupe_sgms,
        )

        targets = await resolve_orchestrator_targets(
            settings=self._settings,
            cache=self._cache,
            asset_service=self._asset_service,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            raw_targets=raw_targets,
            include_global=include_global,
            include_non_sic=include_non_sic,
        )
        if not targets:
            return GatewayExecutionOutcome(
                bundle_name=bundle.name,
                total_targets=0,
                succeeded_targets=0,
                failed_targets=0,
                deduped_sgms=dedupe_sgms,
                nodes=[],
            )

        call_ssh_sem = asyncio.Semaphore(eff_ssh_conc) if eff_ssh_conc < ssh_ceiling else None
        call_cprid_sems: dict[str, asyncio.Semaphore] = {}
        cprid_sessions: dict[tuple[str, str], tuple[str, str]] = {}
        cprid_session_locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)

        async def _get_cprid_session(m_name: str, d_name: str) -> tuple[str, str]:
            key = (m_name, normalize_domain_key(d_name))
            async with cprid_session_locks[key]:
                if key not in cprid_sessions:
                    cprid_sessions[key] = await self._api.create_dedicated_session(
                        m_name,
                        domain=d_name,
                        session_name="arodonata-gateway-exec",
                    )
                return cprid_sessions[key]

        transport_order, registry = build_transport_registry(
            self._transports,
            registered_cli=self._gateway_cli,
            eff_cli=eff_cli,
            api=self._api,
            script_service=self._script_service,
            eff_cprid_mode=eff_cprid_mode,
            eff_repo_name=eff_repo_name,
            cprid_session_getter=_get_cprid_session,
            auto_mode_resolver=AutoScriptModeResolver(),
            transports_arg=transports,
        )

        use_cross_domain_coalesce = bool(transport_order) and transport_order[0] != "cprid"
        coalescer = VsxNodeCoalescer[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]](
            targets,
            cross_domain_ssh=use_cross_domain_coalesce,
        )

        async def _execute_node(
            target: GatewayCliTarget,
            *,
            skip_transports: Collection[str] | None = None,
        ) -> tuple[GatewayCliResult, dict[str, SgmExecutionResult]]:
            node_lock = self._get_node_lock(target.mgmt_name, target_node_key(target))
            async with node_lock:
                cli_res = await execute_over_chain(
                    target,
                    compiled_script,
                    transport_order=transport_order,
                    registry=registry,
                    fallback=fallback,
                    timeout=eff_timeout,
                    bundle=bundle,
                    repository_script_name=eff_repo_name,
                    shared_ssh_sem=self._get_shared_ssh_semaphore(),
                    call_ssh_sem=call_ssh_sem,
                    shared_cprid_sem_fn=self._get_shared_cprid_semaphore,
                    call_cprid_sems=call_cprid_sems,
                    cprid_concurrency=eff_cprid_conc,
                    cprid_ceiling=cprid_ceiling,
                    skip_transports=skip_transports,
                )
                full_sgms = parse_bundle_stdout(cli_res.stdout, dedupe_sgms=False) if cli_res.stdout else {}
            return cli_res, full_sgms

        async def _run_domain_cprid_raw(
            target: GatewayCliTarget,
            *,
            skip_ssh: bool,
        ) -> tuple[GatewayCliResult, dict[str, SgmExecutionResult]]:
            skip_set = {"ssh"} if skip_ssh else None
            if is_vs_target(target) and coalescer.domain_target_count(target) > 1:

                async def _leader() -> CoalescedFlightPayload[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]]:
                    cli_res, full_sgms = await _execute_node(target, skip_transports=skip_set)
                    return CoalescedFlightPayload(
                        value=(cli_res, full_sgms),
                        leader_domain_key=exec_domain_key(target),
                        used_cprid=(cli_res.executor == "cprid"),
                    )

                async def _follower(
                    payload: CoalescedFlightPayload[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]],
                ) -> tuple[GatewayCliResult, dict[str, SgmExecutionResult]]:
                    return payload.value

                return await coalescer.run_domain_cprid_flight(
                    target,
                    leader_fn=_leader,
                    follower_fn=_follower,
                    on_leader_error=lambda exc: (
                        GatewayCliResult(
                            success=False,
                            exit_code=1,
                            executor="cprid",
                            error_code="leader_cancelled"
                            if isinstance(exc, asyncio.CancelledError)
                            else "coalesce_leader_failed",
                            error_message=f"Coalescing leader flight failed: {exc}",
                        ),
                        {},
                    ),
                )
            return await _execute_node(target, skip_transports=skip_set)

        async def _run_target(target: GatewayCliTarget) -> NodeExecutionResult:
            slice_vs = (not skip_vs_slice) and is_vs_target(target)
            if coalescer.should_coalesce_ssh(target):

                async def _ssh_leader() -> CoalescedFlightPayload[
                    tuple[GatewayCliResult, dict[str, SgmExecutionResult]]
                ]:
                    cli_res, full_sgms = await _execute_node(target)
                    return CoalescedFlightPayload(
                        value=(cli_res, full_sgms),
                        leader_domain_key=exec_domain_key(target),
                        used_cprid=(cli_res.executor == "cprid"),
                    )

                async def _ssh_follower(
                    payload: CoalescedFlightPayload[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]],
                ) -> tuple[GatewayCliResult, dict[str, SgmExecutionResult]]:
                    return payload.value

                res_pair = await coalescer.run_ssh_flight(
                    target,
                    leader_fn=_ssh_leader,
                    follower_fn=_ssh_follower,
                    cprid_fallback_fn=lambda: _run_domain_cprid_raw(target, skip_ssh=True),
                    on_leader_error=lambda exc: (
                        GatewayCliResult(
                            success=False,
                            exit_code=1,
                            executor="cprid",
                            error_code="leader_cancelled"
                            if isinstance(exc, asyncio.CancelledError)
                            else "coalesce_leader_failed",
                            error_message=f"Coalescing leader flight failed: {exc}",
                        ),
                        {},
                    ),
                )
                return build_bundle_node_result(
                    target,
                    res_pair[0],
                    res_pair[1],
                    slice_vs=slice_vs,
                    dedupe_sgms=dedupe_sgms,
                    normalize_dedupe_headers=normalize_dedupe_headers,
                )

            res_pair = await _run_domain_cprid_raw(target, skip_ssh=False)
            return build_bundle_node_result(
                target,
                res_pair[0],
                res_pair[1],
                slice_vs=slice_vs,
                dedupe_sgms=dedupe_sgms,
                normalize_dedupe_headers=normalize_dedupe_headers,
            )

        secret_sources = [eff_cli, *registry.values(), *self._transports.values()]
        pending_exc: BaseException | None = None
        nodes: list[NodeExecutionResult] = []
        try:
            try:
                async with asyncio.TaskGroup() as tg:
                    tasks = [tg.create_task(_run_target(t)) for t in targets]
                nodes = [t.result() for t in tasks]
            except* ServerIdentityError as eg:
                pending_exc = eg.exceptions[0]
            except* Exception as eg:
                pending_exc = eg.exceptions[0]
        finally:
            await logout_cprid_sessions(self._api, cprid_sessions)

        known_secrets = await collect_known_secrets(
            settings=self._settings,
            cache=self._cache,
            mgmt_names=[t.mgmt_name for t in targets],
            api=self._api,
            extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
            secret_sources=secret_sources,
        )
        if pending_exc is not None:
            raise scrub_exception_preserving_type(pending_exc, known_secrets) from None

        scrubbed_nodes = [scrub_node_result(n, known_secrets) for n in nodes]
        succeeded = sum(1 for n in scrubbed_nodes if n.success)
        return GatewayExecutionOutcome(
            bundle_name=bundle.name,
            total_targets=len(scrubbed_nodes),
            succeeded_targets=succeeded,
            failed_targets=len(scrubbed_nodes) - succeeded,
            deduped_sgms=dedupe_sgms,
            nodes=scrubbed_nodes,
        )

    @traced
    async def run_gateway_script(
        self,
        script: str,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None = None,
        include_global: bool = False,
        include_non_sic: bool = False,
        wrap_vs_context: bool = False,
        vs_scope: VsScope | list[int | str] = "auto",
        transports: Sequence[str | GatewayTransportPort] | None = None,
        fallback: bool = True,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        timeout: float = 45.0,
        ssh_concurrency: int | None = None,
        cprid_concurrency: int | None = None,
    ) -> GatewayExecutionOutcome:
        """Execute an ad-hoc one-time bash script across targets without writing to Check Point Script Repository."""
        self._ensure_open()
        if not isinstance(script, str) or not script or not script.strip():
            raise ValidationError("script must not be blank.")
        if "\x00" in script:
            raise ValidationError("script must not contain NUL bytes.")
        eff_timeout = validate_positive_timeout(timeout, label="run_gateway_script.timeout")
        if wrap_vs_context:
            _validate_vs_scope(vs_scope, label="vs_scope")

        ssh_ceiling = max(1, int(self._settings.gateway_ssh_concurrency))
        cprid_ceiling = max(1, int(self._settings.effective_gateway_cprid_concurrency))
        eff_ssh_conc = (
            validate_positive_int(ssh_concurrency, label="ssh_concurrency")
            if ssh_concurrency is not None
            else ssh_ceiling
        )
        eff_cprid_conc = (
            validate_positive_int(cprid_concurrency, label="cprid_concurrency")
            if cprid_concurrency is not None
            else cprid_ceiling
        )
        eff_cli = gateway_cli if gateway_cli is not None else self._gateway_cli

        targets = await resolve_orchestrator_targets(
            settings=self._settings,
            cache=self._cache,
            asset_service=self._asset_service,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            raw_targets=raw_targets,
            include_global=include_global,
            include_non_sic=include_non_sic,
        )
        if not targets:
            return GatewayExecutionOutcome(
                bundle_name="__adhoc__",
                total_targets=0,
                succeeded_targets=0,
                failed_targets=0,
                nodes=[],
            )
        if wrap_vs_context:
            for t in targets:
                if t.vs_name is not None:
                    validate_vs_token(t.vs_name, label="vs_name")

        call_ssh_sem = asyncio.Semaphore(eff_ssh_conc) if eff_ssh_conc < ssh_ceiling else None
        call_cprid_sems: dict[str, asyncio.Semaphore] = {}
        cprid_sessions: dict[tuple[str, str], tuple[str, str]] = {}
        cprid_session_locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)

        async def _get_cprid_session(m_name: str, d_name: str) -> tuple[str, str]:
            key = (m_name, normalize_domain_key(d_name))
            async with cprid_session_locks[key]:
                if key not in cprid_sessions:
                    cprid_sessions[key] = await self._api.create_dedicated_session(
                        m_name,
                        domain=d_name,
                        session_name="arodonata-gateway-adhoc",
                    )
                return cprid_sessions[key]

        transport_order, registry = build_transport_registry(
            self._transports,
            registered_cli=self._gateway_cli,
            eff_cli=eff_cli,
            api=self._api,
            script_service=self._script_service,
            eff_cprid_mode="inline",
            eff_repo_name=None,
            cprid_session_getter=_get_cprid_session,
            auto_mode_resolver=AutoScriptModeResolver(),
            transports_arg=transports,
        )

        async def _run_target(target: GatewayCliTarget) -> NodeExecutionResult:
            eff_script = (
                compile_adhoc_vs_wrapped_script(script, vs_scope=vs_scope, vsid=target.vsid, vs_name=target.vs_name)
                if wrap_vs_context
                else script
            )
            node_lock = self._get_node_lock(target.mgmt_name, target_node_key(target))
            async with node_lock:
                cli_res = await execute_over_chain(
                    target,
                    eff_script,
                    transport_order=transport_order,
                    registry=registry,
                    fallback=fallback,
                    timeout=eff_timeout,
                    bundle=None,
                    repository_script_name=None,
                    shared_ssh_sem=self._get_shared_ssh_semaphore(),
                    call_ssh_sem=call_ssh_sem,
                    shared_cprid_sem_fn=self._get_shared_cprid_semaphore,
                    call_cprid_sems=call_cprid_sems,
                    cprid_concurrency=eff_cprid_conc,
                    cprid_ceiling=cprid_ceiling,
                    allow_stale_retry=False,
                    vs_wrapped=wrap_vs_context,
                )
            return build_adhoc_node_result(target, cli_res, wrap_vs_context=wrap_vs_context)

        secret_sources = [eff_cli, *registry.values(), *self._transports.values()]
        pending_exc: BaseException | None = None
        nodes: list[NodeExecutionResult] = []
        try:
            try:
                async with asyncio.TaskGroup() as tg:
                    tasks = [tg.create_task(_run_target(t)) for t in targets]
                nodes = [t.result() for t in tasks]
            except* ServerIdentityError as eg:
                pending_exc = eg.exceptions[0]
            except* Exception as eg:
                pending_exc = eg.exceptions[0]
        finally:
            await logout_cprid_sessions(self._api, cprid_sessions)

        known_secrets = await collect_known_secrets(
            settings=self._settings,
            cache=self._cache,
            mgmt_names=[t.mgmt_name for t in targets],
            api=self._api,
            extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
            secret_sources=secret_sources,
        )
        if pending_exc is not None:
            raise scrub_exception_preserving_type(pending_exc, known_secrets) from None

        scrubbed_nodes = [scrub_node_result(n, known_secrets) for n in nodes]
        succeeded = sum(1 for n in scrubbed_nodes if n.success)
        return GatewayExecutionOutcome(
            bundle_name="__adhoc__",
            total_targets=len(scrubbed_nodes),
            succeeded_targets=succeeded,
            failed_targets=len(scrubbed_nodes) - succeeded,
            nodes=scrubbed_nodes,
        )

    @traced
    async def resolve_cprid_execution_domains(
        self,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        include_global: bool = False,
    ) -> dict[str, list[str]]:
        """Resolve sorted unique physical CPRID execution domains per `mgmt_name` without repo writes."""
        self._ensure_open()
        span_attrs(mgmt_name=mgmt_name, domain=domain, include_global=include_global)
        targets = await resolve_orchestrator_targets(
            settings=self._settings,
            cache=self._cache,
            asset_service=self._asset_service,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            raw_targets=None,
            include_global=include_global,
            include_non_sic=False,
            fail_on_parent_hydration_error=True,
        )
        warn_unresolved_vs_targets(targets)
        return extract_cprid_execution_domains(targets)


__all__ = [
    "CliPortGatewayTransport",
    "CpridGatewayTransport",
    "GatewayExecutionService",
]
