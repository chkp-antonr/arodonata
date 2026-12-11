"""Pluggable gateway execution orchestrator with split SSH/CPRID concurrency and VSX/SMO coalescing."""

from __future__ import annotations

import asyncio
import inspect
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol
from weakref import WeakKeyDictionary

from arodonata.core.config import ArodonataSettings
from arodonata.core.context import normalize_domain_key, shielded_best_effort
from arodonata.core.errors import (
    AuthenticationError,
    RepositoryScriptError,
    RepositoryScriptNotFoundError,
    RepositoryScriptPermissionError,
    RepositoryScriptUnsupportedError,
    ServerIdentityError,
    SessionError,
    SessionStateError,
    ValidationError,
    is_script_permission_error,
    is_unsupported_script_command_error,
)
from arodonata.core.models.assets import Asset
from arodonata.core.models.common import to_naive_utc, utc_now
from arodonata.core.models.gateway_exec import (
    GatewayCommandBundle,
    GatewayExecutionOutcome,
    NodeExecutionResult,
    RawSshTarget,
    SgmExecutionResult,
    VsScope,
)
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import (
    ApiPort,
    AssetCachePort,
    GatewayCliCallable,
    GatewayCliPort,
    GatewayTransportPort,
    SidCachePort,
)
from arodonata.core.primitives import normalize_str_sequence
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.gateway_exec.compiler import (
    compile_adhoc_vs_wrapped_script,
    compile_gateway_command_bundle,
)
from arodonata.core.services.gateway_exec.parser import (
    dedupe_sgm_results,
    parse_bundle_stdout,
    scrub_node_result,
    slice_sgms_for_vs,
)
from arodonata.core.services.gateway_exec.resolver import (
    NON_SIC_ROLES,
    classify_execution_role,
    is_non_sic_target,
    resolve_execution_targets,
)
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.sync.probe import collect_active_write_sids, collect_known_sids
from arodonata.core.services.topology._shared import (
    _matches_gateway_filter,
    _normalize_gateway_filter_tokens,
    is_policy_enforcing_gateway,
)
from arodonata.core.services.topology.route_parsers import decode_cprid_task_output
from arodonata.core.services.topology.route_scripts import AutoScriptModeResolver
from arodonata.core.telemetry import span_attrs, traced


class _ExecCachePort(AssetCachePort, SidCachePort, Protocol):
    """Combined cache capabilities needed for target resolution and SID redaction."""


class CliPortGatewayTransport:
    """`GatewayTransportPort` adapter wrapping a `GatewayCliPort` or `GatewayCliCallable`."""

    def __init__(self, cli: GatewayCliPort | GatewayCliCallable, *, name: str = "ssh") -> None:
        self._cli = cli
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    def supports_target(self, target: GatewayCliTarget) -> bool:
        _ = target
        return True

    async def execute(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float = 30.0,
        bundle: GatewayCommandBundle | None = None,
        repository_script_name: str | None = None,
    ) -> GatewayCliResult:
        _ = (bundle, repository_script_name)
        try:
            if isinstance(self._cli, GatewayCliPort):
                raw = await self._cli.execute_command(target, script, timeout=timeout)
            else:
                raw = await self._cli(target, script)
        except ServerIdentityError:
            raise
        except Exception as exc:
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr=str(exc),
                exit_code=1,
                executor=self._name,
                error_message=str(exc),
            )

        if isinstance(raw, str):
            return GatewayCliResult(
                success=True,
                stdout=raw,
                stderr="",
                exit_code=0,
                executor=self._name,
            )
        return raw.model_copy(update={"executor": raw.executor or self._name})

    async def close(self) -> None:
        close_fn = getattr(self._cli, "close", None)
        if callable(close_fn):
            res = close_fn()
            if inspect.isawaitable(res):
                await res


class CpridGatewayTransport:
    """`GatewayTransportPort` adapter executing via Check Point `run-script` (`inline`/`repository`/`auto`)."""

    def __init__(
        self,
        *,
        api: ApiPort,
        script_service: ScriptRepositoryService,
        cprid_script_mode: CpridScriptMode = "inline",
        repository_script_name: str | None = None,
        session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None = None,
        auto_mode_resolver: AutoScriptModeResolver | None = None,
    ) -> None:
        self._api = api
        self._script_service = script_service
        self._cprid_script_mode = cprid_script_mode
        self._repository_script_name = repository_script_name
        self._session_getter = session_getter
        self._auto_mode_resolver = auto_mode_resolver or AutoScriptModeResolver()

    @property
    def name(self) -> str:
        return "cprid"

    def supports_target(self, target: GatewayCliTarget) -> bool:
        return not is_non_sic_target(target)

    async def _run_inline(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float,
        script_label: str,
    ) -> GatewayCliResult:
        payload = {
            "script-name": script_label,
            "script": script,
            "targets": [target.node_uid or target.node_name],
        }
        try:
            try:
                res = await self._api.api_call(
                    target.mgmt_name,
                    "run-script",
                    payload,
                    domain=target.domain_name,
                    wait_for_task=True,
                    timeout=timeout,
                )
            except SessionStateError:
                if self._session_getter is not None:
                    ded_sid, ded_ip = await self._session_getter(target.mgmt_name, target.domain_name)
                    res = await self._api.api_call(
                        target.mgmt_name,
                        "run-script",
                        payload,
                        domain=target.domain_name,
                        sid=ded_sid,
                        server_ip=ded_ip,
                        wait_for_task=True,
                        timeout=timeout,
                    )
                else:
                    ded_sid, ded_ip = await self._api.create_dedicated_session(
                        target.mgmt_name,
                        domain=target.domain_name,
                        session_name="arodonata-gateway-exec",
                    )
                    try:
                        res = await self._api.api_call(
                            target.mgmt_name,
                            "run-script",
                            payload,
                            domain=target.domain_name,
                            sid=ded_sid,
                            server_ip=ded_ip,
                            wait_for_task=True,
                            timeout=timeout,
                        )
                    finally:
                        await shielded_best_effort(self._api.logout_sid(target.mgmt_name, ded_sid, server_ip=ded_ip))
        except ServerIdentityError:
            raise
        except (SessionError, AuthenticationError) as exc:
            err_code = "repository_script_permission_denied" if is_script_permission_error(None, str(exc)) else None
            return GatewayCliResult(
                success=False,
                stderr=str(exc),
                exit_code=1,
                executor="cprid",
                error_code=err_code,
                error_message=f"run-script failed: {exc}",
            )
        except Exception as exc:
            return GatewayCliResult(
                success=False,
                stderr=str(exc),
                exit_code=1,
                executor="cprid",
                error_message=f"run-script failed: {exc}",
            )

        ok_decode, stdout_str, stderr_str = decode_cprid_task_output(res.data)
        overall_ok = res.success and ok_decode
        res_err_code: str | None = None
        err_msg: str | None = None
        if not overall_ok:
            if not res.success and is_script_permission_error(res.error_code, res.error_message):
                res_err_code = "repository_script_permission_denied"
            err_msg = stderr_str or res.error_message or "run-script task did not succeed"
        return GatewayCliResult(
            success=overall_ok,
            stdout=stdout_str,
            stderr=stderr_str,
            exit_code=0 if overall_ok else 1,
            executor="cprid",
            error_code=res_err_code,
            error_message=err_msg,
        )

    async def _run_repository(
        self,
        target: GatewayCliTarget,
        *,
        script_name: str,
        timeout: float,
    ) -> GatewayCliResult:
        wrapped_getter: Callable[[str, str | None], Awaitable[tuple[str, str]]] | None = None
        if self._session_getter is not None:
            getter = self._session_getter

            async def _wrapped(m_name: str, d_name: str | None) -> tuple[str, str]:
                return await getter(m_name, d_name or target.domain_name)

            wrapped_getter = _wrapped

        try:
            outcome = await self._script_service.run_repository_script(
                target.mgmt_name,
                script_name,
                [target.node_uid or target.node_name],
                domain=target.domain_name,
                args=None,
                timeout=timeout,
                session_getter=wrapped_getter,
            )
        except ServerIdentityError:
            raise
        except RepositoryScriptNotFoundError as exc:
            return GatewayCliResult(
                success=False,
                stderr=exc.message,
                exit_code=1,
                executor="cprid",
                error_code="repository_script_not_found",
                error_message=exc.message,
            )
        except RepositoryScriptPermissionError as exc:
            return GatewayCliResult(
                success=False,
                stderr=exc.message,
                exit_code=1,
                executor="cprid",
                error_code="repository_script_permission_denied",
                error_message=exc.message,
            )
        except RepositoryScriptUnsupportedError as exc:
            return GatewayCliResult(
                success=False,
                stderr=exc.message,
                exit_code=1,
                executor="cprid",
                error_code="repository_script_unsupported",
                error_message=exc.message,
            )
        except RepositoryScriptError as exc:
            err_code = (
                "repository_script_unsupported" if is_unsupported_script_command_error(None, exc.message) else None
            )
            return GatewayCliResult(
                success=False,
                stderr=exc.message,
                exit_code=1,
                executor="cprid",
                error_code=err_code,
                error_message=exc.message,
            )
        except Exception as exc:
            return GatewayCliResult(
                success=False,
                stderr=str(exc),
                exit_code=1,
                executor="cprid",
                error_message=f"run-script failed: {exc}",
            )

        err_msg: str | None = None
        if not outcome.success:
            err_msg = outcome.stderr or outcome.error_message or "run-script task did not succeed"
        return GatewayCliResult(
            success=outcome.success,
            stdout=outcome.stdout,
            stderr=outcome.stderr,
            exit_code=0 if outcome.success else 1,
            executor="cprid",
            error_code=None if outcome.success else outcome.error_code,
            error_message=err_msg,
        )

    async def execute(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        timeout: float = 30.0,
        bundle: GatewayCommandBundle | None = None,
        repository_script_name: str | None = None,
    ) -> GatewayCliResult:
        if not self.supports_target(target):
            return GatewayCliResult(
                success=False,
                exit_code=1,
                executor="cprid",
                error_code="non_sic_requires_ssh",
                error_message=f"Target {target.node_name!r} is non-SIC managed and requires SSH transport.",
            )

        if bundle is None:
            return await self._run_inline(
                target,
                script,
                timeout=timeout,
                script_label=f"arodonata-adhoc-{target.gateway_name}",
            )

        eff_repo_name = (repository_script_name or self._repository_script_name or bundle.name).strip()
        if self._cprid_script_mode == "repository":
            return await self._run_repository(target, script_name=eff_repo_name, timeout=timeout)

        if self._cprid_script_mode == "auto":
            resolved = self._auto_mode_resolver.get_resolved(target.mgmt_name, target.domain_name)
            if resolved == "inline":
                return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)
            if resolved == "repository":
                return await self._run_repository(target, script_name=eff_repo_name, timeout=timeout)

            is_prober = await self._auto_mode_resolver.acquire_probe_turn(target.mgmt_name, target.domain_name)
            if not is_prober:
                resolved = self._auto_mode_resolver.get_resolved(target.mgmt_name, target.domain_name)
                if resolved == "inline":
                    return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)
                return await self._run_repository(target, script_name=eff_repo_name, timeout=timeout)

            probe_exc: BaseException | None = None
            try:
                repo_res = await self._run_repository(target, script_name=eff_repo_name, timeout=timeout)
                should_fallback = repo_res.error_code in (
                    "repository_script_not_found",
                    "repository_script_unsupported",
                )
                self._auto_mode_resolver.resolve_probe(
                    target.mgmt_name,
                    target.domain_name,
                    "inline" if should_fallback else "repository",
                )
                if should_fallback:
                    return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)
                return repo_res
            except BaseException as exc:
                probe_exc = exc
                raise
            finally:
                self._auto_mode_resolver.abort_probe_if_unresolved(
                    target.mgmt_name,
                    target.domain_name,
                    exc=probe_exc,
                )

        return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)

    async def close(self) -> None:
        return None


@dataclass(slots=True)
class _LoopExecState:
    ssh_sems: dict[int, asyncio.Semaphore] = field(default_factory=dict)
    cprid_sems: dict[tuple[str, int], asyncio.Semaphore] = field(default_factory=dict)
    node_locks: dict[tuple[str, str], asyncio.Lock] = field(default_factory=dict)


class GatewayExecutionService:
    """Unified gateway execution orchestrator supporting declarative bundles, multi-SGM, SSH->CPRID, and VSX coalescing."""

    def __init__(
        self,
        *,
        settings: ArodonataSettings,
        api: ApiPort,
        cache: _ExecCachePort,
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

    def _get_ssh_semaphore(self, limit: int) -> asyncio.Semaphore:
        eff = max(1, int(limit))
        st = self._state()
        sem = st.ssh_sems.get(eff)
        if sem is None:
            sem = asyncio.Semaphore(eff)
            st.ssh_sems[eff] = sem
        return sem

    def _get_cprid_semaphore(self, mgmt_name: str, limit: int) -> asyncio.Semaphore:
        eff = max(1, int(limit))
        key = (mgmt_name, eff)
        st = self._state()
        sem = st.cprid_sems.get(key)
        if sem is None:
            sem = asyncio.Semaphore(eff)
            st.cprid_sems[key] = sem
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
        self._gateway_cli = gateway_cli

    def set_gateway_transport(
        self,
        name_or_transport: str | GatewayTransportPort,
        transport: GatewayTransportPort | None = None,
    ) -> None:
        """Register, replace, or remove (`transport=None`) a pluggable `GatewayTransportPort`."""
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
        """Close any registered `GatewayTransportPort` or `GatewayCliPort` pools."""
        seen: set[int] = set()
        for tr in self._transports.values():
            if id(tr) not in seen:
                seen.add(id(tr))
                await shielded_best_effort(tr.close())
        if self._gateway_cli is not None and id(self._gateway_cli) not in seen:
            close_fn = getattr(self._gateway_cli, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    await shielded_best_effort(res)

    async def _collect_known_secrets(
        self,
        mgmt_names: Sequence[str],
        *,
        extra_sids: Sequence[str] | None = None,
    ) -> list[str] | None:
        secrets: list[str] = []
        seen: set[str] = set()

        def _add(val: str | None) -> None:
            if val and val not in seen:
                seen.add(val)
                secrets.append(val)

        if self._settings.gateway_ssh_password is not None:
            _add(self._settings.gateway_ssh_password.get_secret_value())
        if self._settings.gateway_ssh_passphrase is not None:
            _add(self._settings.gateway_ssh_passphrase.get_secret_value())

        for m_name in mgmt_names:
            if not m_name or m_name == "__raw__":
                continue
            for sid in collect_active_write_sids(m_name):
                _add(sid)
            for sid in await collect_known_sids(self._cache, m_name, extra_sids=extra_sids):
                _add(sid)
        for sid in extra_sids or ():
            _add(sid)
        return secrets or None

    async def _resolve_targets(
        self,
        *,
        mgmt_name: str | None,
        domain: str | None,
        domains: Sequence[str] | str | None,
        gateways: Sequence[str] | str | None,
        raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None,
        include_global: bool,
        include_non_sic: bool,
    ) -> list[GatewayCliTarget]:
        domain_set: set[str] | None = None
        if domains is not None:
            domain_set = set(normalize_str_sequence(domains))
        elif domain is not None and domain.strip():
            domain_set = {domain.strip()}

        gw_tokens = set(_normalize_gateway_filter_tokens(gateways))
        # When caller passes ONLY raw_targets and no inventory filters, skip asset hydration
        if raw_targets and mgmt_name is None and domain_set is None and not gw_tokens and not include_non_sic:
            return resolve_execution_targets(
                (),
                (),
                raw_targets=raw_targets,
                smo_mapping=self._settings.vsnext_smo_map or None,
                include_non_sic=include_non_sic,
            )

        all_mgmt_assets = await self._cache.get_assets(mgmt_name=mgmt_name)
        if domain_set is not None:
            cached_doms_by_mgmt: dict[str, set[str]] = defaultdict(set)
            for asset in all_mgmt_assets:
                cached_doms_by_mgmt[asset.mgmt_name].add(asset.domain_name)
            target_mgmts = [mgmt_name] if mgmt_name is not None else list(self._settings.servers.keys())
            missing_domains = sorted(
                {d for m_name in target_mgmts for d in domain_set if d not in cached_doms_by_mgmt.get(m_name, set())}
            )
            if missing_domains:
                await self._asset_service.refresh_assets(
                    mgmt_name=mgmt_name,
                    domains=missing_domains,
                    include_global=include_global or ("Global" in missing_domains),
                    mode="smart",
                )
                all_mgmt_assets = await self._cache.get_assets(mgmt_name=mgmt_name)
        elif not all_mgmt_assets or (
            mgmt_name is None and set(self._settings.servers.keys()) - {a.mgmt_name for a in all_mgmt_assets}
        ):
            if self._settings.servers:
                await self._asset_service.refresh_assets(
                    mgmt_name=mgmt_name,
                    domains=None,
                    include_global=include_global,
                    mode="smart",
                )
                all_mgmt_assets = await self._cache.get_assets(mgmt_name=mgmt_name)

        matched_assets: list[Asset] = []
        for a in all_mgmt_assets:
            if domain_set is not None and a.domain_name not in domain_set:
                continue
            if not (include_global or domain_set is not None or a.domain_name != "Global"):
                continue
            if not _matches_gateway_filter(a, gw_tokens):
                continue
            role = classify_execution_role(a)
            if (
                is_policy_enforcing_gateway(a)
                or (include_non_sic and role in NON_SIC_ROLES)
                or (gw_tokens and role in ("cluster_member", "vsx_cluster_member", "vsx_gateway", "vsx_cluster"))
            ):
                matched_assets.append(a)

        matched_assets.sort(key=lambda a: (a.mgmt_name, a.domain_name, a.name))
        return resolve_execution_targets(
            matched_assets,
            all_mgmt_assets,
            raw_targets=raw_targets,
            smo_mapping=self._settings.vsnext_smo_map or None,
            include_non_sic=include_non_sic,
        )

    def _build_transport_registry(
        self,
        *,
        eff_cli: GatewayCliPort | GatewayCliCallable | None,
        eff_cprid_mode: CpridScriptMode,
        eff_repo_name: str | None,
        cprid_session_getter: Callable[[str, str], Awaitable[tuple[str, str]]],
        auto_mode_resolver: AutoScriptModeResolver,
        transports_arg: Sequence[str | GatewayTransportPort] | None,
    ) -> tuple[list[str], dict[str, GatewayTransportPort]]:
        registry: dict[str, GatewayTransportPort] = dict(self._transports)
        if eff_cli is not None and (
            transports_arg is not None or "ssh" not in registry or self._gateway_cli is not eff_cli
        ):
            if isinstance(eff_cli, GatewayTransportPort):
                registry["ssh"] = eff_cli
            else:
                registry["ssh"] = CliPortGatewayTransport(eff_cli, name="ssh")

        if "cprid" not in registry:
            registry["cprid"] = CpridGatewayTransport(
                api=self._api,
                script_service=self._script_service,
                cprid_script_mode=eff_cprid_mode,
                repository_script_name=eff_repo_name,
                session_getter=cprid_session_getter,
                auto_mode_resolver=auto_mode_resolver,
            )

        if transports_arg is not None:
            order: list[str] = []
            for item in transports_arg:
                if isinstance(item, GatewayTransportPort):
                    registry[item.name] = item
                    if item.name not in order:
                        order.append(item.name)
                else:
                    t_name = str(item).strip()
                    if t_name and t_name not in order:
                        order.append(t_name)
            return order, registry

        custom_names = [k for k in registry if k not in ("ssh", "cprid")]
        order = []
        if "ssh" in registry:
            order.append("ssh")
        order.extend(custom_names)
        order.append("cprid")
        return order, registry

    async def _execute_over_chain(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        transport_order: Sequence[str],
        registry: Mapping[str, GatewayTransportPort],
        fallback: bool,
        timeout: float,
        bundle: GatewayCommandBundle | None,
        repository_script_name: str | None,
        ssh_concurrency: int,
        cprid_concurrency: int,
    ) -> GatewayCliResult:
        errors: list[str] = []
        last_res: GatewayCliResult | None = None
        skipped_non_sic_cprid = False

        for idx, t_name in enumerate(transport_order):
            tr = registry.get(t_name)
            if tr is None:
                continue
            if not tr.supports_target(target):
                if t_name == "cprid" and is_non_sic_target(target):
                    skipped_non_sic_cprid = True
                continue

            if t_name == "ssh":
                sem = self._get_ssh_semaphore(ssh_concurrency)
                async with sem:
                    res = await tr.execute(
                        target,
                        script,
                        timeout=timeout,
                        bundle=bundle,
                        repository_script_name=repository_script_name,
                    )
            elif t_name == "cprid":
                sem = self._get_cprid_semaphore(target.mgmt_name, cprid_concurrency)
                async with sem:
                    res = await tr.execute(
                        target,
                        script,
                        timeout=timeout,
                        bundle=bundle,
                        repository_script_name=repository_script_name,
                    )
            else:
                res = await tr.execute(
                    target,
                    script,
                    timeout=timeout,
                    bundle=bundle,
                    repository_script_name=repository_script_name,
                )

            last_res = res
            if res.success:
                return res
            detail = res.error_message or res.stderr or f"{t_name} exited with {res.exit_code}"
            errors.append(f"{t_name}: {detail}")
            if not fallback or idx == len(transport_order) - 1:
                break

        if (
            is_non_sic_target(target)
            and (skipped_non_sic_cprid or "cprid" in transport_order)
            and (last_res is None or not last_res.success)
        ):
            err_msg = (
                "; ".join(errors)
                if errors
                else (
                    f"Non-SIC target {target.node_name!r} ({target.target_role or 'non_sic'}) requires SSH transport "
                    "and cannot fall back to CPRID."
                )
            )
            return GatewayCliResult(
                success=False,
                stdout=last_res.stdout if last_res else "",
                stderr=last_res.stderr if last_res else err_msg,
                exit_code=last_res.exit_code if last_res else 1,
                executor=last_res.executor if last_res else "ssh",
                error_code="non_sic_requires_ssh",
                error_message=err_msg,
            )

        if last_res is not None:
            if len(errors) > 1:
                return last_res.model_copy(update={"error_message": "; ".join(errors)})
            return last_res

        return GatewayCliResult(
            success=False,
            exit_code=1,
            executor=transport_order[0] if transport_order else "ssh",
            error_code="no_available_transport",
            error_message=f"No compatible transport available for target {target.node_name!r}.",
        )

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
        eff_gexec_tmo = int(gexec_timeout) if gexec_timeout is not None else int(self._settings.gateway_gexec_timeout)
        compiled_script = compile_gateway_command_bundle(bundle, gexec_timeout=eff_gexec_tmo)

        eff_ssh_conc = (
            max(1, int(ssh_concurrency))
            if ssh_concurrency is not None
            else max(1, int(self._settings.gateway_ssh_concurrency))
        )
        eff_cprid_conc = (
            max(1, int(cprid_concurrency))
            if cprid_concurrency is not None
            else self._settings.effective_gateway_cprid_concurrency
        )
        eff_cprid_mode: CpridScriptMode = (
            cprid_script_mode if cprid_script_mode is not None else self._settings.cprid_script_mode
        )
        eff_repo_name = (repository_script_name or bundle.name).strip()
        eff_cli = gateway_cli if gateway_cli is not None else self._gateway_cli

        span_attrs(
            bundle_name=bundle.name,
            mgmt_name=mgmt_name,
            domain=domain,
            ssh_concurrency=eff_ssh_conc,
            cprid_concurrency=eff_cprid_conc,
            dedupe_sgms=dedupe_sgms,
        )

        targets = await self._resolve_targets(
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

        auto_mode_resolver = AutoScriptModeResolver()
        transport_order, registry = self._build_transport_registry(
            eff_cli=eff_cli,
            eff_cprid_mode=eff_cprid_mode,
            eff_repo_name=eff_repo_name,
            cprid_session_getter=_get_cprid_session,
            auto_mode_resolver=auto_mode_resolver,
            transports_arg=transports,
        )

        def _node_key(t: GatewayCliTarget) -> str:
            return str(t.node_uid or t.node_ipv4 or t.node_name or t.gateway_uid)

        use_cross_domain_coalesce = bool(transport_order) and transport_order[0] != "cprid"
        targets_per_node: Counter[tuple[str, ...]] = Counter(
            ((t.mgmt_name, _node_key(t)) if use_cross_domain_coalesce else (t.mgmt_name, t.domain_name, _node_key(t)))
            for t in targets
        )
        flight_locks: dict[tuple[str, ...], asyncio.Lock] = defaultdict(asyncio.Lock)
        flights: dict[tuple[str, ...], asyncio.Future[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]]] = {}

        async def _run_target(target: GatewayCliTarget) -> NodeExecutionResult:
            nk = _node_key(target)
            coalesce_key: tuple[str, ...] = (
                (target.mgmt_name, nk) if use_cross_domain_coalesce else (target.mgmt_name, target.domain_name, nk)
            )
            is_vs_target = (target.vsid is not None and int(target.vsid) > 0) or bool(
                target.vs_name and target.vs_name.strip()
            )
            should_coalesce = is_vs_target and targets_per_node[coalesce_key] > 1

            flight_fut: asyncio.Future[tuple[GatewayCliResult, dict[str, SgmExecutionResult]]] | None = None
            is_leader = False
            if should_coalesce:
                async with flight_locks[coalesce_key]:
                    existing = flights.get(coalesce_key)
                    if existing is None:
                        flight_fut = asyncio.get_running_loop().create_future()
                        flights[coalesce_key] = flight_fut
                        is_leader = True
                    else:
                        flight_fut = existing
                        is_leader = False

                if not is_leader:
                    try:
                        cli_res, full_sgms = await asyncio.shield(flight_fut)
                    except ServerIdentityError:
                        raise
                    except Exception as exc:
                        return NodeExecutionResult(
                            mgmt_name=target.mgmt_name,
                            domain_name=target.domain_name,
                            gateway_id=target.gateway_id,
                            gateway_asset_id=target.gateway_asset_id,
                            gateway_uid=target.gateway_uid,
                            gateway_name=target.gateway_name,
                            gateway_type=target.gateway_type,
                            node_uid=target.node_uid,
                            node_name=target.node_name,
                            node_ipv4=target.node_ipv4,
                            vsid=target.vsid,
                            vs_name=target.vs_name,
                            success=False,
                            executor="cprid",
                            exit_code=1,
                            error_code="coalesce_leader_failed",
                            error_message=f"Coalescing leader flight failed: {exc}",
                        )
                    return _build_node_result(target, cli_res, full_sgms, slice_vs=True)

            try:
                node_lock = self._get_node_lock(target.mgmt_name, nk)
                async with node_lock:
                    cli_res = await self._execute_over_chain(
                        target,
                        compiled_script,
                        transport_order=transport_order,
                        registry=registry,
                        fallback=fallback,
                        timeout=timeout,
                        bundle=bundle,
                        repository_script_name=eff_repo_name,
                        ssh_concurrency=eff_ssh_conc,
                        cprid_concurrency=eff_cprid_conc,
                    )
                    full_sgms = parse_bundle_stdout(cli_res.stdout, dedupe_sgms=False) if cli_res.stdout else {}
                if should_coalesce and is_leader and flight_fut is not None and not flight_fut.done():
                    flight_fut.set_result((cli_res, full_sgms))
                return _build_node_result(target, cli_res, full_sgms, slice_vs=should_coalesce)
            except BaseException as exc:
                if should_coalesce and is_leader and flight_fut is not None and not flight_fut.done():
                    if isinstance(exc, asyncio.CancelledError):
                        flight_fut.set_exception(RuntimeError("Coalescing leader flight was cancelled"))
                    else:
                        flight_fut.set_exception(exc)
                raise

        def _build_node_result(
            target: GatewayCliTarget,
            cli_res: GatewayCliResult,
            full_sgms: dict[str, SgmExecutionResult],
            *,
            slice_vs: bool,
        ) -> NodeExecutionResult:
            sgms = dict(full_sgms)
            eff_ok = cli_res.success
            eff_err_code = cli_res.error_code
            eff_err_msg = cli_res.error_message

            if (
                sgms
                and slice_vs
                and ((target.vsid is not None and int(target.vsid) > 0) or (target.vs_name and target.vs_name.strip()))
            ):
                sgms, slice_ok, slice_code, slice_msg = slice_sgms_for_vs(
                    sgms,
                    vsid=target.vsid,
                    vs_name=target.vs_name,
                )
                if eff_ok and not slice_ok:
                    eff_ok = False
                    eff_err_code = slice_code
                    eff_err_msg = slice_msg
            elif sgms and eff_ok:
                eff_ok = all(s.success for s in sgms.values())

            if dedupe_sgms and sgms:
                sgms = dedupe_sgm_results(sgms, normalize_headers=normalize_dedupe_headers)

            return NodeExecutionResult(
                mgmt_name=target.mgmt_name,
                domain_name=target.domain_name,
                gateway_id=target.gateway_id,
                gateway_asset_id=target.gateway_asset_id,
                gateway_uid=target.gateway_uid,
                gateway_name=target.gateway_name,
                gateway_type=target.gateway_type,
                node_uid=target.node_uid,
                node_name=target.node_name,
                node_ipv4=target.node_ipv4,
                vsid=target.vsid,
                vs_name=target.vs_name,
                success=eff_ok,
                executor=cli_res.executor,
                exit_code=cli_res.exit_code if not eff_ok or cli_res.exit_code == 0 else 1,
                error_code=eff_err_code,
                error_message=eff_err_msg,
                stderr=cli_res.stderr,
                raw_stdout=cli_res.stdout,
                sgms=sgms,
            )

        try:
            try:
                async with asyncio.TaskGroup() as tg:
                    tasks = [tg.create_task(_run_target(t)) for t in targets]
                nodes = [t.result() for t in tasks]
            except* ServerIdentityError as eg:
                raise eg.exceptions[0] from None
            except* Exception as eg:
                raise eg.exceptions[0] from None
        finally:
            for (m_name, _d_name), (ded_sid, ded_ip) in list(cprid_sessions.items()):
                await shielded_best_effort(self._api.logout_sid(m_name, ded_sid, server_ip=ded_ip))

        known_secrets = await self._collect_known_secrets(
            [t.mgmt_name for t in targets],
            extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
        )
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
        if not script or not script.strip():
            raise ValidationError("script must not be blank.")
        if "\x00" in script:
            raise ValidationError("script must not contain NUL bytes.")

        eff_ssh_conc = (
            max(1, int(ssh_concurrency))
            if ssh_concurrency is not None
            else max(1, int(self._settings.gateway_ssh_concurrency))
        )
        eff_cprid_conc = (
            max(1, int(cprid_concurrency))
            if cprid_concurrency is not None
            else self._settings.effective_gateway_cprid_concurrency
        )
        eff_cli = gateway_cli if gateway_cli is not None else self._gateway_cli

        targets = await self._resolve_targets(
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

        transport_order, registry = self._build_transport_registry(
            eff_cli=eff_cli,
            eff_cprid_mode="inline",
            eff_repo_name=None,
            cprid_session_getter=_get_cprid_session,
            auto_mode_resolver=AutoScriptModeResolver(),
            transports_arg=transports,
        )

        async def _run_target(target: GatewayCliTarget) -> NodeExecutionResult:
            eff_script = (
                compile_adhoc_vs_wrapped_script(
                    script,
                    vs_scope=vs_scope,
                    vsid=target.vsid,
                    vs_name=target.vs_name,
                )
                if wrap_vs_context
                else script
            )
            nk = str(target.node_uid or target.node_ipv4 or target.node_name or target.gateway_uid)
            node_lock = self._get_node_lock(target.mgmt_name, nk)
            async with node_lock:
                cli_res = await self._execute_over_chain(
                    target,
                    eff_script,
                    transport_order=transport_order,
                    registry=registry,
                    fallback=fallback,
                    timeout=timeout,
                    bundle=None,
                    repository_script_name=None,
                    ssh_concurrency=eff_ssh_conc,
                    cprid_concurrency=eff_cprid_conc,
                )
            sgms = parse_bundle_stdout(cli_res.stdout) if cli_res.stdout else {}
            return NodeExecutionResult(
                mgmt_name=target.mgmt_name,
                domain_name=target.domain_name,
                gateway_id=target.gateway_id,
                gateway_asset_id=target.gateway_asset_id,
                gateway_uid=target.gateway_uid,
                gateway_name=target.gateway_name,
                gateway_type=target.gateway_type,
                node_uid=target.node_uid,
                node_name=target.node_name,
                node_ipv4=target.node_ipv4,
                vsid=target.vsid,
                vs_name=target.vs_name,
                success=cli_res.success,
                executor=cli_res.executor,
                exit_code=cli_res.exit_code,
                error_code=cli_res.error_code,
                error_message=cli_res.error_message,
                stderr=cli_res.stderr,
                raw_stdout=cli_res.stdout,
                sgms=sgms,
            )

        try:
            try:
                async with asyncio.TaskGroup() as tg:
                    tasks = [tg.create_task(_run_target(t)) for t in targets]
                nodes = [t.result() for t in tasks]
            except* ServerIdentityError as eg:
                raise eg.exceptions[0] from None
            except* Exception as eg:
                raise eg.exceptions[0] from None
        finally:
            for (m_name, _d_name), (ded_sid, ded_ip) in list(cprid_sessions.items()):
                await shielded_best_effort(self._api.logout_sid(m_name, ded_sid, server_ip=ded_ip))

        known_secrets = await self._collect_known_secrets(
            [t.mgmt_name for t in targets],
            extra_sids=[sid for sid, _ in cprid_sessions.values() if sid],
        )
        scrubbed_nodes = [scrub_node_result(n, known_secrets) for n in nodes]
        succeeded = sum(1 for n in scrubbed_nodes if n.success)
        return GatewayExecutionOutcome(
            bundle_name="__adhoc__",
            total_targets=len(scrubbed_nodes),
            succeeded_targets=succeeded,
            failed_targets=len(scrubbed_nodes) - succeeded,
            nodes=scrubbed_nodes,
        )


__all__ = [
    "CliPortGatewayTransport",
    "CpridGatewayTransport",
    "GatewayExecutionService",
]
