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
    acquire_shared_and_narrowing,
    finalize_cli_result,
    format_cli_error,
    invoke_gateway_cli,
    make_cprid_error_result,
    merge_known_sids,
    run_with_auto_script_mode,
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


def _validate_route_cli_output(
    target: GatewayCliTarget,
    result: GatewayCliResult,
    *,
    expect_bundle_for_vs: bool = False,
    ssh_error: str | None = None,
    known_sids: Sequence[str] | None = None,
    failure_detail: str | None = None,
) -> GatewayCliResult:
    """Single shared fail-closed validation ladder for route-collection CLI output (`DA-024`).

    All transport sites (SSH `str`, SSH `GatewayCliResult`, inline CPRID, repository CPRID) route
    successful execution output through this ladder:

    1. Unsuccessful transport/task results pass through unchanged; the caller composes the
       transport-specific failure message before invocation.
    2. Successful bundle-framed output (`VSX_BUNDLE_START_MARKER`) is accepted with
       `bundle_stdout` populated; per-VS slicing and broken-sibling error isolation are delegated
       to `extract_vs_slice_from_bundle()` and the coalescing leader (`SCN-TOPO-022-4`).
    3. Successful marker-less output for a VS target that must run a bundle script fails closed
       with `vsx_bundle_missing`.
    4. Single-VS output fails closed on `===ARODONATA_VS_ERROR` markers, unresolved VSIDs for
       `vs_name`-only targets, or missing `===ARODONATA_IP_ROUTE_START===` markers, preserving all
       other fields and scrubbing the composed message via `failure_detail` / `ssh_error` /
       `known_sids`.
    """
    if not result.success:
        return result
    if VSX_BUNDLE_START_MARKER in result.stdout:
        return result.model_copy(update={"bundle_stdout": result.bundle_stdout or result.stdout})

    is_vs = (target.vsid is not None and int(target.vsid) > 0) or bool(target.vs_name and target.vs_name.strip())
    if expect_bundle_for_vs and is_vs:
        return GatewayCliResult(
            success=False,
            stdout="",
            stderr=result.stderr,
            exit_code=1,
            executor=result.executor,
            error_code="vsx_bundle_missing",
            error_message=_format_cli_error(
                ssh_error,
                f"Virtual System {target.vs_name or target.vsid} expected VSX bundle output, but no "
                "bundle markers were found in repository script output. The repository script may be outdated.",
                known_sids=known_sids,
            ),
        )

    has_vs_err = "_vs_error=" in result.stdout or "===ARODONATA_VS_ERROR " in result.stdout
    missing_vsid_res = bool(
        target.vs_name and target.vsid is None and not has_vs_err and "===ARODONATA_VSID_RESOLVED=" not in result.stdout
    )
    missing_route_marker = bool(
        not has_vs_err
        and not missing_vsid_res
        and (not result.stdout.strip() or "===ARODONATA_IP_ROUTE_START===" not in result.stdout)
    )
    if not has_vs_err and not missing_vsid_res and not missing_route_marker:
        return result

    raw_err = (
        (result.stdout.strip() if has_vs_err else None)
        or failure_detail
        or (
            f"Unable to resolve VSID for Virtual System {target.vs_name!r}"
            if missing_vsid_res
            else "route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker"
        )
    )
    return result.model_copy(
        update={
            "success": False,
            "exit_code": 1,
            "error_code": "route_output_malformed" if missing_route_marker else result.error_code,
            "error_message": _format_cli_error(ssh_error, raw_err, known_sids=known_sids),
            "stderr": result.stderr or raw_err,
        }
    )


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
        raw_res = await invoke_gateway_cli(gateway_cli, target, script, timeout=timeout)

        if isinstance(raw_res, str):
            # DA-024: normalize `str` SSH returns into `GatewayCliResult` first, then validate
            # through the single shared ladder.
            return (
                _validate_route_cli_output(
                    target,
                    GatewayCliResult(success=True, stdout=raw_res, stderr="", exit_code=0, executor="ssh"),
                ),
                None,
            )

        if isinstance(raw_res, GatewayCliResult):
            if raw_res.success or not fallback_to_cprid:
                validated = _validate_route_cli_output(target, raw_res)
                if validated.stdout or validated.stderr or validated.error_message or validated.bundle_stdout:
                    # Ensure boundary redaction even if raw_res was created via model_construct or mutated
                    return (
                        GatewayCliResult(
                            success=validated.success,
                            stdout=validated.stdout,
                            stderr=validated.stderr,
                            exit_code=validated.exit_code,
                            executor=validated.executor,
                            error_code=validated.error_code,
                            error_message=validated.error_message,
                            bundle_stdout=validated.bundle_stdout,
                        ),
                        None,
                    )
                return validated, None
            ssh_err = raw_res.error_message or raw_res.stderr or f"SSH exited with {raw_res.exit_code}"
            return None, ssh_err
    except ServerIdentityError:
        raise
    except TimeoutError:
        ssh_err = f"SSH CLI execution timed out after {timeout:g}s."
        if not fallback_to_cprid:
            return (
                GatewayCliResult(
                    success=False,
                    stdout="",
                    stderr=ssh_err,
                    exit_code=1,
                    executor="ssh",
                    error_code="cli_timeout",
                    error_message=ssh_err,
                    dispatch_phase="unknown",
                ),
                ssh_err,
            )
        return None, ssh_err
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
    # DA-008 / SCN-TOPO-022-4: the shared ladder accepts successful VSX-bundle-framed output with
    # `bundle_stdout` populated (per-VS slicing stays with `_ssh_leader()` / `extract_vs_slice_from_bundle()`)
    # before applying the single-VS `has_vs_err` / `missing_vsid_res` / `missing_route_marker` checks.
    return _validate_route_cli_output(target, res, ssh_error=ssh_error, known_sids=known)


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
    failure_detail = stderr_str or _scrub_known_sids(outcome.error_message or "", known) or None

    if is_bundle:
        overall_ok = outcome.success
        err_out: str | None = None
        if not overall_ok:
            err_out = _format_cli_error(
                ssh_error, failure_detail or "run-script task did not succeed", known_sids=known
            )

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

    # Non-bundle output: build the base result and route all marker validation through the
    # shared ladder (DA-024); failed task outcomes keep their composed transport-level message.
    err_out = None
    if not outcome.success:
        raw_err_out = (
            (stdout_str.strip() if "_vs_error=" in stdout_str or "===ARODONATA_VS_ERROR " in stdout_str else None)
            or failure_detail
            or "run-script task did not succeed"
        )
        err_out = _format_cli_error(ssh_error, raw_err_out, known_sids=known)

    base_res = GatewayCliResult(
        success=outcome.success,
        stdout=stdout_str,
        stderr=stderr_str,
        exit_code=0 if outcome.success else 1,
        executor="cprid",
        error_code=None if outcome.success else outcome.error_code,
        error_message=err_out,
    )
    return _validate_route_cli_output(
        target,
        base_res,
        expect_bundle_for_vs=args_val is None,
        ssh_error=ssh_error,
        known_sids=known,
        failure_detail=failure_detail,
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
    cprid_narrowing_semaphore: asyncio.Semaphore | None = None,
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
            async with acquire_shared_and_narrowing(cprid_semaphore, cprid_narrowing_semaphore):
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
            async with acquire_shared_and_narrowing(cprid_semaphore, cprid_narrowing_semaphore):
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

            def _mark_fallback() -> None:
                if domain_fallback_inline is not None:
                    domain_fallback_inline[(target.mgmt_name, exec_dom_key)] = True

            return await run_with_auto_script_mode(
                target,
                auto_mode_resolver=auto_mode_resolver,
                run_repo=_run_repo,
                run_inline=_run_inline,
                preclaimed_probe=preclaimed_auto_probe,
                on_fallback_inline=_mark_fallback if domain_fallback_inline is not None else None,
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
