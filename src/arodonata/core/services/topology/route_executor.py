"""Live CLI execution (`SSH` + `cprid` inline and repository `run-script` fallback)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Sequence

from arodonata.core.context import normalize_domain_key
from arodonata.core.errors import (
    ServerIdentityError,
)
from arodonata.core.models.scripts import CpridScriptMode
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import ApiPort, GatewayCliCallable, GatewayCliPort
from arodonata.core.services.gateway_exec._coalescer import target_execution_domain
from arodonata.core.services.gateway_exec._cprid_executor import (
    CpridExecutor,
    finalize_cli_result,
    format_cli_error,
    make_cprid_error_result,
    merge_known_sids,
    scrub_known_sids,
)
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.topology._shared import RepositoryScriptArgsCallable
from arodonata.core.services.topology.route_parsers import extract_vs_slice_from_bundle
from arodonata.core.services.topology.route_scripts import (
    DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME,
    VSX_BUNDLE_START_MARKER,
    AutoScriptModeResolver,
)


def _merge_known_sids(
    mgmt_name: str,
    extra_sids: Sequence[str] | None = None,
    *more_sids: str | None,
) -> list[str] | None:
    """Collect active write SIDs for `mgmt_name` merged with explicit extra SIDs."""
    return merge_known_sids(mgmt_name, extra_sids, *more_sids)


def _finalize_cli_result(
    result: GatewayCliResult,
    *,
    known_sids: Sequence[str] | None,
) -> GatewayCliResult:
    """Scrub bare `known_sids` across all text fields of `result` before returning."""
    return finalize_cli_result(result, known_sids=known_sids)


def _scrub_known_sids(text: str, known_sids: Sequence[str] | None) -> str:
    """Redact explicit session identifiers when bare `known_sids` are present; pattern scrubbing happens on models."""
    return scrub_known_sids(text, known_sids)


def _format_cli_error(
    ssh_error: str | None,
    cprid_detail: str,
    *,
    cprid_prefix: str = "",
    known_sids: Sequence[str] | None = None,
) -> str:
    """Format an SSH/cprid failure message with bare-SID scrubbing (`GatewayCliResult` redacts regex patterns)."""
    return format_cli_error(ssh_error, cprid_detail, cprid_prefix=cprid_prefix, known_sids=known_sids)


async def _execute_ssh_gateway_cli(
    target: GatewayCliTarget,
    script: str,
    *,
    gateway_cli: GatewayCliPort | GatewayCliCallable,
    fallback_to_cprid: bool,
    timeout: float,
) -> tuple[GatewayCliResult | None, str | None]:
    """Execute `script` over injected `gateway_cli`, returning `(result_or_None, ssh_error)`."""
    try:
        if isinstance(gateway_cli, GatewayCliPort):
            raw_res = await gateway_cli.execute_command(target, script, timeout=timeout)
        else:
            raw_res = await gateway_cli(target, script)

        if isinstance(raw_res, str):
            if VSX_BUNDLE_START_MARKER in raw_res:
                return (
                    GatewayCliResult(
                        success=True,
                        stdout=raw_res,
                        stderr="",
                        exit_code=0,
                        executor="ssh",
                        bundle_stdout=raw_res,
                    ),
                    None,
                )
            has_vs_err = "_vs_error=" in raw_res or "===ARODONATA_VS_ERROR " in raw_res
            missing_vsid_res = bool(
                target.vs_name
                and target.vsid is None
                and not has_vs_err
                and "===ARODONATA_VSID_RESOLVED=" not in raw_res
            )
            missing_route_marker = bool(
                not has_vs_err
                and not missing_vsid_res
                and (not raw_res.strip() or "===ARODONATA_IP_ROUTE_START===" not in raw_res)
            )
            ok = not has_vs_err and not missing_vsid_res and not missing_route_marker
            err_msg = (
                raw_res.strip()
                if has_vs_err
                else (
                    f"Unable to resolve VSID for Virtual System {target.vs_name!r}"
                    if missing_vsid_res
                    else (
                        "route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker"
                        if missing_route_marker
                        else None
                    )
                )
            )
            return (
                GatewayCliResult(
                    success=ok,
                    stdout=raw_res,
                    stderr=err_msg or "",
                    exit_code=0 if ok else 1,
                    executor="ssh",
                    error_code="route_output_malformed" if missing_route_marker else None,
                    error_message=err_msg,
                ),
                None,
            )

        if isinstance(raw_res, GatewayCliResult):
            if raw_res.success and VSX_BUNDLE_START_MARKER in raw_res.stdout:
                return (
                    GatewayCliResult(
                        success=True,
                        stdout=raw_res.stdout,
                        stderr=raw_res.stderr,
                        exit_code=raw_res.exit_code,
                        executor=raw_res.executor or "ssh",
                        error_code=raw_res.error_code,
                        error_message=raw_res.error_message,
                        bundle_stdout=raw_res.bundle_stdout or raw_res.stdout,
                    ),
                    None,
                )
            if ("_vs_error=" in raw_res.stdout or "===ARODONATA_VS_ERROR " in raw_res.stdout) and raw_res.success:
                return (
                    GatewayCliResult(
                        success=False,
                        stdout=raw_res.stdout,
                        stderr=raw_res.stderr,
                        exit_code=1,
                        executor=raw_res.executor,
                        error_code=raw_res.error_code,
                        error_message=raw_res.stdout.strip(),
                    ),
                    None,
                )
            if (
                target.vs_name
                and target.vsid is None
                and raw_res.success
                and "===ARODONATA_VSID_RESOLVED=" not in raw_res.stdout
            ):
                return (
                    GatewayCliResult(
                        success=False,
                        stdout=raw_res.stdout,
                        stderr=raw_res.stderr,
                        exit_code=1,
                        executor=raw_res.executor,
                        error_code=raw_res.error_code,
                        error_message=f"Unable to resolve VSID for Virtual System {target.vs_name!r}",
                    ),
                    None,
                )
            if raw_res.success and (
                not raw_res.stdout.strip() or "===ARODONATA_IP_ROUTE_START===" not in raw_res.stdout
            ):
                return (
                    GatewayCliResult(
                        success=False,
                        stdout=raw_res.stdout,
                        stderr=raw_res.stderr,
                        exit_code=1,
                        executor=raw_res.executor or "ssh",
                        error_code="route_output_malformed",
                        error_message="route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker",
                    ),
                    None,
                )
            if raw_res.success or not fallback_to_cprid:
                if raw_res.stdout or raw_res.stderr or raw_res.error_message or raw_res.bundle_stdout:
                    # Ensure boundary redaction even if raw_res was created via model_construct or mutated
                    return (
                        GatewayCliResult(
                            success=raw_res.success,
                            stdout=raw_res.stdout,
                            stderr=raw_res.stderr,
                            exit_code=raw_res.exit_code,
                            executor=raw_res.executor,
                            error_code=raw_res.error_code,
                            error_message=raw_res.error_message,
                            bundle_stdout=raw_res.bundle_stdout,
                        ),
                        None,
                    )
                return raw_res, None
            ssh_err = raw_res.error_message or raw_res.stderr or f"SSH exited with {raw_res.exit_code}"
            return None, ssh_err
    except ServerIdentityError:
        raise
    except Exception as exc:
        ssh_err = str(exc)
        if not fallback_to_cprid:
            return (
                GatewayCliResult(
                    success=False,
                    stdout="",
                    stderr=ssh_err,
                    exit_code=1,
                    executor="ssh",
                    error_message=ssh_err,
                ),
                ssh_err,
            )
        return None, ssh_err

    if not fallback_to_cprid:
        return (
            GatewayCliResult(
                success=False,
                stdout="",
                stderr="SSH execution failed",
                exit_code=1,
                executor="ssh",
                error_message="SSH execution failed",
            ),
            None,
        )
    return None, None


def _make_cprid_error_result(
    exc: BaseException | str,
    *,
    ssh_error: str | None,
    known_sids: Sequence[str] | None,
    error_code: str | None = None,
    cprid_prefix: str = "",
    scrub_exc_for_stderr: bool = False,
) -> GatewayCliResult:
    """Build a scrubbed failure `GatewayCliResult` for a `cprid` execution exception."""
    return make_cprid_error_result(
        exc,
        ssh_error=ssh_error,
        known_sids=known_sids,
        error_code=error_code,
        cprid_prefix=cprid_prefix,
        scrub_exc_for_stderr=scrub_exc_for_stderr,
    )


async def _run_inline_cprid(
    target: GatewayCliTarget,
    script: str,
    *,
    api: ApiPort,
    timeout: float,
    cprid_session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None,
    ssh_error: str | None,
    known_sids: Sequence[str] | None = None,
) -> GatewayCliResult:
    """Execute inline `run-script` (`one time`) via Check Point `cprid`."""
    executor = CpridExecutor(api=api, session_name="arodonata-route-collect")
    res, used_sids = await executor.run_inline(
        target,
        script,
        script_label=f"arodonata-route-collect-{target.gateway_name}",
        timeout=timeout,
        session_getter=cprid_session_getter,
        ssh_error=ssh_error,
        known_sids=known_sids,
    )
    if not res.success:
        return res

    known = used_sids or None
    has_vs_err = "_vs_error=" in res.stdout or "===ARODONATA_VS_ERROR " in res.stdout
    missing_vsid_res = bool(
        target.vs_name and target.vsid is None and not has_vs_err and "===ARODONATA_VSID_RESOLVED=" not in res.stdout
    )
    missing_route_marker = bool(
        not has_vs_err
        and not missing_vsid_res
        and (not res.stdout.strip() or "===ARODONATA_IP_ROUTE_START===" not in res.stdout)
    )
    if not has_vs_err and not missing_vsid_res and not missing_route_marker:
        return res

    err_code = "route_output_malformed" if missing_route_marker else res.error_code
    raw_err_out = (
        res.stdout.strip()
        if has_vs_err
        else (
            f"Unable to resolve VSID for Virtual System {target.vs_name!r}"
            if missing_vsid_res
            else "route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker"
        )
    )
    return res.model_copy(
        update={
            "success": False,
            "exit_code": 1,
            "error_code": err_code,
            "error_message": _format_cli_error(ssh_error, raw_err_out, known_sids=known),
        }
    )


async def _run_repository_cprid(
    target: GatewayCliTarget,
    *,
    api: ApiPort,
    timeout: float,
    cprid_session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None,
    repository_script_name: str,
    repository_script_args_fn: RepositoryScriptArgsCallable | None,
    max_routes: int | None,
    script_service: ScriptRepositoryService | None,
    ssh_error: str | None,
    known_sids: Sequence[str] | None = None,
) -> GatewayCliResult:
    """Execute pre-approved repository `run-script` via `ScriptRepositoryService`."""
    executor = CpridExecutor(api=api, script_service=script_service, session_name="arodonata-route-collect")
    used_sids = _merge_known_sids(target.mgmt_name, known_sids) or []
    try:
        args_val = repository_script_args_fn(target, max_routes) if repository_script_args_fn is not None else None
    except ServerIdentityError:
        raise
    except Exception as exc:
        return _make_cprid_error_result(exc, ssh_error=ssh_error, known_sids=used_sids or None)

    outcome, err_res, run_sids = await executor.run_repository(
        target,
        script_name=repository_script_name,
        args=args_val,
        timeout=timeout,
        session_getter=cprid_session_getter,
        ssh_error=ssh_error,
        known_sids=used_sids or None,
    )
    if err_res is not None:
        return err_res
    assert outcome is not None

    known = run_sids or None
    stdout_str = _scrub_known_sids(outcome.stdout, known)
    stderr_str = _scrub_known_sids(outcome.stderr, known)
    is_vs = (target.vsid is not None and int(target.vsid) > 0) or bool(target.vs_name and target.vs_name.strip())
    is_bundle = VSX_BUNDLE_START_MARKER in stdout_str

    if is_bundle:
        overall_ok = outcome.success
        err_out: str | None = None
        if not overall_ok:
            raw_err_out = (
                stderr_str or _scrub_known_sids(outcome.error_message or "", known) or "run-script task did not succeed"
            )
            err_out = _format_cli_error(ssh_error, raw_err_out, known_sids=known)

        base_res = GatewayCliResult(
            success=overall_ok,
            stdout=stdout_str,
            stderr=stderr_str,
            exit_code=0 if overall_ok else 1,
            executor="cprid",
            error_code=None if overall_ok else outcome.error_code,
            error_message=err_out,
            bundle_stdout=stdout_str,
        )
        if is_vs:
            slice_res = extract_vs_slice_from_bundle(
                stdout_str,
                vsid=target.vsid,
                vs_name=target.vs_name,
                executor="cprid",
                base_result=base_res,
            )
            return slice_res.model_copy(update={"bundle_stdout": stdout_str})
        return base_res

    # Non-bundle output:
    if outcome.success and args_val is None and is_vs:
        err_msg = _format_cli_error(
            ssh_error,
            f"Virtual System {target.vs_name or target.vsid} expected VSX bundle output, but no "
            "bundle markers were found in repository script output. The repository script may be outdated.",
            known_sids=known,
        )
        return GatewayCliResult(
            success=False,
            stdout="",
            stderr=stderr_str,
            exit_code=1,
            executor="cprid",
            error_code="vsx_bundle_missing",
            error_message=err_msg,
        )

    has_vs_err = "_vs_error=" in stdout_str or "===ARODONATA_VS_ERROR " in stdout_str
    missing_vsid_res = bool(
        target.vs_name and target.vsid is None and not has_vs_err and "===ARODONATA_VSID_RESOLVED=" not in stdout_str
    )
    missing_route_marker = bool(
        outcome.success
        and not has_vs_err
        and not missing_vsid_res
        and (not stdout_str.strip() or "===ARODONATA_IP_ROUTE_START===" not in stdout_str)
    )
    overall_ok = outcome.success and not has_vs_err and not missing_vsid_res and not missing_route_marker
    err_out = None
    err_code_out = None if overall_ok else outcome.error_code
    if not overall_ok:
        if missing_route_marker:
            err_code_out = "route_output_malformed"
        raw_err_out = (
            (stdout_str.strip() if has_vs_err else None)
            or stderr_str
            or _scrub_known_sids(outcome.error_message or "", known)
            or (
                f"Unable to resolve VSID for Virtual System {target.vs_name!r}"
                if missing_vsid_res
                else (
                    "route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker"
                    if missing_route_marker
                    else "run-script task did not succeed"
                )
            )
        )
        err_out = _format_cli_error(ssh_error, raw_err_out, known_sids=known)

    return GatewayCliResult(
        success=overall_ok,
        stdout=stdout_str,
        stderr=stderr_str,
        exit_code=0 if overall_ok else 1,
        executor="cprid",
        error_code=err_code_out,
        error_message=err_out,
    )


async def execute_gateway_cli(
    target: GatewayCliTarget,
    script: str,
    *,
    api: ApiPort,
    gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
    fallback_to_cprid: bool = True,
    timeout: float = 30.0,
    cprid_session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None = None,
    cprid_script_mode: CpridScriptMode = "inline",
    repository_script_name: str = DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME,
    repository_script_args_fn: RepositoryScriptArgsCallable | None = None,
    max_routes: int | None = None,
    script_service: ScriptRepositoryService | None = None,
    domain_fallback_inline: dict[tuple[str, str], bool] | None = None,
    auto_mode_resolver: AutoScriptModeResolver | None = None,
    preclaimed_auto_probe: bool = False,
    known_sids: Sequence[str] | None = None,
    ssh_semaphore: asyncio.Semaphore | None = None,
    cprid_semaphore: asyncio.Semaphore | None = None,
) -> GatewayCliResult:
    """Execute `script` on `target` via injected `gateway_cli` (SSH) with optional `cprid` `run-script` fallback."""
    ssh_error: str | None = None
    merged_sids = _merge_known_sids(target.mgmt_name, known_sids)
    if gateway_cli is not None:
        if ssh_semaphore is not None:
            async with ssh_semaphore:
                ssh_result, ssh_error = await _execute_ssh_gateway_cli(
                    target,
                    script,
                    gateway_cli=gateway_cli,
                    fallback_to_cprid=fallback_to_cprid,
                    timeout=timeout,
                )
        else:
            ssh_result, ssh_error = await _execute_ssh_gateway_cli(
                target,
                script,
                gateway_cli=gateway_cli,
                fallback_to_cprid=fallback_to_cprid,
                timeout=timeout,
            )
        if ssh_result is not None:
            return _finalize_cli_result(ssh_result, known_sids=merged_sids)

    async def _run_inline() -> GatewayCliResult:
        if cprid_semaphore is not None:
            async with cprid_semaphore:
                return await _run_inline_cprid(
                    target,
                    script,
                    api=api,
                    timeout=timeout,
                    cprid_session_getter=cprid_session_getter,
                    ssh_error=ssh_error,
                    known_sids=merged_sids,
                )
        return await _run_inline_cprid(
            target,
            script,
            api=api,
            timeout=timeout,
            cprid_session_getter=cprid_session_getter,
            ssh_error=ssh_error,
            known_sids=merged_sids,
        )

    async def _run_repo() -> GatewayCliResult:
        if cprid_semaphore is not None:
            async with cprid_semaphore:
                return await _run_repository_cprid(
                    target,
                    api=api,
                    timeout=timeout,
                    cprid_session_getter=cprid_session_getter,
                    repository_script_name=repository_script_name,
                    repository_script_args_fn=repository_script_args_fn,
                    max_routes=max_routes,
                    script_service=script_service,
                    ssh_error=ssh_error,
                    known_sids=merged_sids,
                )
        return await _run_repository_cprid(
            target,
            api=api,
            timeout=timeout,
            cprid_session_getter=cprid_session_getter,
            repository_script_name=repository_script_name,
            repository_script_args_fn=repository_script_args_fn,
            max_routes=max_routes,
            script_service=script_service,
            ssh_error=ssh_error,
            known_sids=merged_sids,
        )

    if cprid_script_mode == "repository":
        return await _run_repo()

    if cprid_script_mode == "auto":
        exec_domain = target_execution_domain(target)
        exec_dom_key = normalize_domain_key(exec_domain)
        if auto_mode_resolver is not None:
            resolved = auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
            if resolved == "inline":
                return await _run_inline()
            if resolved == "repository":
                return await _run_repo()

            is_prober = preclaimed_auto_probe or await auto_mode_resolver.acquire_probe_turn(
                target.mgmt_name,
                exec_domain,
            )
            if not is_prober:
                resolved = auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
                if resolved == "inline":
                    return await _run_inline()
                return await _run_repo()

            probe_exc: BaseException | None = None
            try:
                repo_res = await _run_repo()
                should_fallback = repo_res.error_code in (
                    "repository_script_not_found",
                    "repository_script_unsupported",
                )
                auto_mode_resolver.resolve_probe(
                    target.mgmt_name,
                    exec_domain,
                    "inline" if should_fallback else "repository",
                )
                if should_fallback:
                    if domain_fallback_inline is not None:
                        domain_fallback_inline[(target.mgmt_name, exec_dom_key)] = True
                    return await _run_inline()
                return repo_res
            except BaseException as exc:
                probe_exc = exc
                raise
            finally:
                auto_mode_resolver.abort_probe_if_unresolved(
                    target.mgmt_name,
                    exec_domain,
                    exc=probe_exc,
                )

        dom_key = (target.mgmt_name, exec_dom_key)
        if domain_fallback_inline is not None and domain_fallback_inline.get(dom_key):
            return await _run_inline()
        repo_res = await _run_repo()
        if repo_res.error_code in ("repository_script_not_found", "repository_script_unsupported"):
            if domain_fallback_inline is not None:
                domain_fallback_inline[dom_key] = True
            return await _run_inline()
        return repo_res

    return await _run_inline()


__all__ = [
    "execute_gateway_cli",
]
