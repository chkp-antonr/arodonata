"""Built-in `GatewayTransportPort` adapters and registry builder for gateway CLI execution."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Mapping, Sequence
from contextlib import asynccontextmanager

from arodonata.core.errors import ServerIdentityError
from arodonata.core.models.gateway_exec import GatewayCommandBundle
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import ApiPort, GatewayCliCallable, GatewayCliPort, GatewayTransportPort
from arodonata.core.services.gateway_exec._coalescer import target_execution_domain
from arodonata.core.services.gateway_exec._cprid_executor import CpridExecutor, scrub_known_sids
from arodonata.core.services.gateway_exec._hydration import has_valid_bundle_payload
from arodonata.core.services.gateway_exec.parser import parse_bundle_stdout
from arodonata.core.services.gateway_exec.resolver import is_non_sic_target
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.topology.route_scripts import AutoScriptModeResolver

#: Error codes that provably mean the script never reached the remote gateway on a transport result lacking
#: an explicit ``dispatch_phase`` (DA-005 pre-dispatch allow-list). ``no_available_transport`` is deliberately
#: absent: it is an orchestrator-generated final result, never a gated transport result.
_PRE_DISPATCH_ERROR_CODES: frozenset[str] = frozenset(
    {"missing_ssh_host", "non_sic_requires_ssh", "ssh_bounded_streaming_unsupported"}
)


def is_verified_pre_dispatch_failure(res: GatewayCliResult) -> bool:
    """Return True only when an unsuccessful result provably occurred before the script was dispatched."""
    if res.success:
        return False
    if res.dispatch_phase == "pre_dispatch":
        return True
    if res.dispatch_phase == "post_dispatch":
        return False
    return res.error_code in _PRE_DISPATCH_ERROR_CODES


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
                raw = await asyncio.wait_for(self._cli(target, script), timeout=timeout)
        except ServerIdentityError:
            raise
        except TimeoutError:
            msg = f"CLI execution timed out after {timeout:g}s."
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr=msg,
                exit_code=1,
                executor=self._name,
                error_code="cli_timeout",
                error_message=msg,
            )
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
        self._cprid_executor = CpridExecutor(
            api=api,
            script_service=script_service,
            session_name="arodonata-gateway-exec",
        )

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
        res, _ = await self._cprid_executor.run_inline(
            target,
            script,
            script_label=script_label,
            timeout=timeout,
            session_getter=self._session_getter,
        )
        return res

    async def _run_repository(
        self,
        target: GatewayCliTarget,
        *,
        script_name: str,
        timeout: float,
    ) -> GatewayCliResult:
        outcome, err_res, used_sids = await self._cprid_executor.run_repository(
            target,
            script_name=script_name,
            timeout=timeout,
            session_getter=self._session_getter,
        )
        if err_res is not None:
            return err_res
        assert outcome is not None
        known = used_sids or None
        stdout_str = scrub_known_sids(outcome.stdout, known)
        stderr_str = scrub_known_sids(outcome.stderr, known)
        err_msg: str | None = None
        if not outcome.success:
            err_msg = (
                stderr_str or scrub_known_sids(outcome.error_message or "", known) or "run-script task did not succeed"
            )
        return GatewayCliResult(
            success=outcome.success,
            stdout=stdout_str,
            stderr=stderr_str,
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
            exec_domain = target_execution_domain(target)
            resolved = self._auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
            if resolved == "inline":
                return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)
            if resolved == "repository":
                return await self._run_repository(target, script_name=eff_repo_name, timeout=timeout)

            is_prober = await self._auto_mode_resolver.acquire_probe_turn(target.mgmt_name, exec_domain)
            if not is_prober:
                resolved = self._auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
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
                    exec_domain,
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
                    exec_domain,
                    exc=probe_exc,
                )

        return await self._run_inline(target, script, timeout=timeout, script_label=eff_repo_name)

    async def close(self) -> None:
        return None


def build_transport_registry(
    base_transports: Mapping[str, GatewayTransportPort],
    *,
    registered_cli: GatewayCliPort | GatewayCliCallable | None,
    eff_cli: GatewayCliPort | GatewayCliCallable | None,
    api: ApiPort,
    script_service: ScriptRepositoryService,
    eff_cprid_mode: CpridScriptMode,
    eff_repo_name: str | None,
    cprid_session_getter: Callable[[str, str], Awaitable[tuple[str, str]]],
    auto_mode_resolver: AutoScriptModeResolver,
    transports_arg: Sequence[str | GatewayTransportPort] | None,
) -> tuple[list[str], dict[str, GatewayTransportPort]]:
    """Resolve ordered transport names and transport map for an execution run."""
    registry: dict[str, GatewayTransportPort] = dict(base_transports)
    if eff_cli is not None and (transports_arg is not None or "ssh" not in registry or registered_cli is not eff_cli):
        registry["ssh"] = (
            eff_cli if isinstance(eff_cli, GatewayTransportPort) else CliPortGatewayTransport(eff_cli, name="ssh")
        )

    if "cprid" not in registry:
        registry["cprid"] = CpridGatewayTransport(
            api=api,
            script_service=script_service,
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


@asynccontextmanager
async def acquire_shared_and_narrowing(
    shared_sem: asyncio.Semaphore,
    narrowing_sem: asyncio.Semaphore | None,
) -> AsyncIterator[None]:
    """Acquire per-call narrowing semaphore outer-first before the shared ceiling semaphore."""
    if narrowing_sem is not None:
        async with narrowing_sem, shared_sem:
            yield
    else:
        async with shared_sem:
            yield


async def invoke_transport(
    tr: GatewayTransportPort,
    target: GatewayCliTarget,
    script: str,
    *,
    timeout: float,
    bundle: GatewayCommandBundle | None,
    repository_script_name: str | None,
    allow_stale_retry: bool | None,
) -> GatewayCliResult:
    """Invoke a transport passing optional adapter-specific `allow_stale_retry` only when supported."""
    kwargs: dict[str, object] = {
        "timeout": timeout,
        "bundle": bundle,
        "repository_script_name": repository_script_name,
    }
    if allow_stale_retry is not None:
        try:
            if "allow_stale_retry" in inspect.signature(tr.execute).parameters:
                kwargs["allow_stale_retry"] = allow_stale_retry
        except (TypeError, ValueError):  # pragma: no cover
            pass
    return await tr.execute(target, script, **kwargs)  # type: ignore[arg-type]


async def execute_over_chain(
    target: GatewayCliTarget,
    script: str,
    *,
    transport_order: Sequence[str],
    registry: Mapping[str, GatewayTransportPort],
    fallback: bool,
    timeout: float,
    bundle: GatewayCommandBundle | None,
    repository_script_name: str | None,
    shared_ssh_sem: asyncio.Semaphore,
    call_ssh_sem: asyncio.Semaphore | None,
    shared_cprid_sem_fn: Callable[[str], asyncio.Semaphore],
    call_cprid_sems: dict[str, asyncio.Semaphore] | None,
    cprid_concurrency: int,
    cprid_ceiling: int,
    skip_transports: Collection[str] | None = None,
    allow_stale_retry: bool | None = None,
    vs_wrapped: bool = False,
) -> GatewayCliResult:
    """Execute `script` across ordered transports with split SSH/CPRID ceilings and fail-closed checks."""
    errors: list[str] = []
    last_res: GatewayCliResult | None = None
    skipped_non_sic_cprid = False

    for idx, t_name in enumerate(transport_order):
        if skip_transports and t_name in skip_transports:
            continue
        tr = registry.get(t_name)
        if tr is None:
            continue
        if not tr.supports_target(target):
            if t_name == "cprid" and is_non_sic_target(target):
                skipped_non_sic_cprid = True
            continue

        try:
            if t_name == "ssh":
                async with acquire_shared_and_narrowing(shared_ssh_sem, call_ssh_sem):
                    res = await invoke_transport(
                        tr,
                        target,
                        script,
                        timeout=timeout,
                        bundle=bundle,
                        repository_script_name=repository_script_name,
                        allow_stale_retry=allow_stale_retry,
                    )
            elif t_name == "cprid":
                narrow = (
                    call_cprid_sems.setdefault(target.mgmt_name, asyncio.Semaphore(cprid_concurrency))
                    if call_cprid_sems is not None and cprid_concurrency < cprid_ceiling
                    else None
                )
                async with acquire_shared_and_narrowing(shared_cprid_sem_fn(target.mgmt_name), narrow):
                    res = await invoke_transport(
                        tr,
                        target,
                        script,
                        timeout=timeout,
                        bundle=bundle,
                        repository_script_name=repository_script_name,
                        allow_stale_retry=allow_stale_retry,
                    )
            else:
                res = await invoke_transport(
                    tr,
                    target,
                    script,
                    timeout=timeout,
                    bundle=bundle,
                    repository_script_name=repository_script_name,
                    allow_stale_retry=allow_stale_retry,
                )
        except ServerIdentityError:
            raise
        except Exception as exc:
            res = GatewayCliResult(
                success=False,
                stdout="",
                stderr=str(exc),
                exit_code=1,
                executor=t_name,
                error_message=str(exc),
            )

        if res.success and (bundle is not None or vs_wrapped):
            parsed_check = parse_bundle_stdout(res.stdout, dedupe_sgms=False) if res.stdout else {}
            if not has_valid_bundle_payload(parsed_check):
                res = GatewayCliResult(
                    success=False,
                    stdout=res.stdout,
                    stderr=res.stderr,
                    exit_code=res.exit_code if res.exit_code != 0 else 1,
                    executor=res.executor or t_name,
                    error_code="bundle_output_malformed",
                    error_message=(
                        f"{t_name} returned empty or malformed bundle output without command/VS execution markers."
                        if bundle is not None
                        else (
                            f"{t_name} returned empty or marker-less VS-wrapped ad-hoc output without "
                            "command/VS execution markers."
                        )
                    ),
                    # The wrapped/bundle script already executed on the gateway: stamping post-dispatch keeps
                    # the DA-005 one-time execution invariant for ad-hoc scripts (fallback blocked below).
                    dispatch_phase="post_dispatch",
                )

        last_res = res
        if res.success:
            return res
        detail = res.error_message or res.stderr or f"{t_name} exited with {res.exit_code}"
        errors.append(f"{t_name}: {detail}")
        if not fallback or idx == len(transport_order) - 1:
            break
        if bundle is None and not is_verified_pre_dispatch_failure(res):
            # DA-005: an ad-hoc script whose failure is post-dispatch or unclassified must never be
            # re-executed on a fallback transport (e.g. CPRID ``run-script`` inline).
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
        return last_res.model_copy(update={"error_message": "; ".join(errors)}) if len(errors) > 1 else last_res

    return GatewayCliResult(
        success=False,
        exit_code=1,
        executor=transport_order[0] if transport_order else "ssh",
        error_code="no_available_transport",
        error_message=f"No compatible transport available for target {target.node_name!r}.",
    )
