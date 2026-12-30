"""Shared CPRID inline/repository `run-script` executor, SID scrubbing, and session cleanup."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from typing import TYPE_CHECKING, Any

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
    redact_sid,
)
from arodonata.core.models.scripts import RepositoryScriptExecutionOutcome, decode_base64_task_message
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import ApiPort, GatewayCliCallable, GatewayCliPort
from arodonata.core.services.gateway_exec._coalescer import target_execution_domain
from arodonata.core.services.script_service import ScriptRepositoryService
from arodonata.core.services.sync.probe import collect_active_write_sids

if TYPE_CHECKING:
    from arodonata.core.services.topology.route_scripts import AutoScriptModeResolver


def decode_cprid_task_output(data: dict[str, Any]) -> tuple[bool, str, str]:
    """Extract and Base64-decode `responseMessage` / `responseError` from Check Point `run-script` / `show-task`."""
    if not isinstance(data, dict):
        return False, "", "Empty task response payload"
    if not any(k in data for k in ("tasks", "task-details", "status", "responseMessage", "response-message", "output")):
        return False, "", "cprid_empty_payload"

    tasks: list[dict[str, Any]] = []
    if "tasks" in data:
        if not isinstance(data["tasks"], list):
            # DA-009: a present `tasks` value that is not a list is never decodable; fail closed instead of
            # falling through to legacy top-level output decoding.
            return False, "", "cprid_empty_payload"
        tasks = [t for t in data["tasks"] if isinstance(t, dict)]
        if not tasks:
            # SCN-GWEXEC-012-3 / INV-SCRIPT-003: a present `tasks` list with no valid task dicts is an empty
            # payload even when top-level `responseMessage`/`output` suggests success (e.g. `{"tasks": [],
            # "output": "ok"}`); fail closed before any top-level extraction.
            return False, "", "cprid_empty_payload"
    elif "task-details" in data or "status" in data:
        tasks = [data]

    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    any_failed = False

    for task in tasks:
        st = str(task.get("status") or "").strip().lower()
        task_ok = st in ("succeeded", "ok")
        if not task_ok:
            any_failed = True
        details = task.get("task-details")
        if isinstance(details, list):
            for detail in details:
                if not isinstance(detail, dict):
                    continue
                det_code_raw = detail.get("statusCode")
                det_code = str(det_code_raw).strip().lower() if det_code_raw is not None else ""
                if det_code_raw is not None and det_code not in ("succeeded", "ok"):
                    any_failed = True
                resp_msg = detail.get("responseMessage") or detail.get("response-message")
                if isinstance(resp_msg, str) and resp_msg.strip():
                    stdout_parts.append(decode_base64_task_message(resp_msg))
                resp_err = (
                    detail.get("responseError")
                    or detail.get("response-error")
                    or detail.get("fault-message")
                    or detail.get("error-message")
                )
                if isinstance(resp_err, str) and resp_err.strip():
                    stderr_parts.append(decode_base64_task_message(resp_err))
                status_desc = detail.get("statusDescription")
                if isinstance(status_desc, str) and status_desc.strip() and not resp_msg:
                    if not task_ok or (det_code_raw is not None and det_code not in ("succeeded", "ok")):
                        stderr_parts.append(status_desc.strip())
                    else:
                        stdout_parts.append(status_desc.strip())

    # Direct `responseMessage` at top level (some mocks/versions). SCN-GWEXEC-012-3 / INV-SCRIPT-003:
    # legacy top-level synthesis runs ONLY when the `tasks` key is entirely absent (DA-020), so a
    # present-but-decodable-to-empty `tasks` list never yields spoofed top-level stdout.
    if "tasks" not in data:
        top_msg = data.get("responseMessage") or data.get("response-message") or data.get("output")
        if isinstance(top_msg, str) and top_msg.strip() and not stdout_parts:
            stdout_parts.append(decode_base64_task_message(top_msg))

    stdout_str = "\n".join(stdout_parts).strip()
    stderr_str = "\n".join(stderr_parts).strip()
    if "_vs_error=" in stdout_str:
        return False, stdout_str, stderr_str or stdout_str
    return not any_failed, stdout_str, stderr_str


def merge_known_sids(
    mgmt_name: str,
    extra_sids: Sequence[str] | None = None,
    *more_sids: str | None,
) -> list[str] | None:
    """Collect active write SIDs for `mgmt_name` merged with explicit extra SIDs."""
    merged: list[str] = []
    seen: set[str] = set()
    for sid in collect_active_write_sids(mgmt_name):
        if sid and sid not in seen:
            seen.add(sid)
            merged.append(sid)
    for group in (extra_sids, more_sids):
        if not group:
            continue
        for raw_sid in group:
            if raw_sid and raw_sid not in seen:
                seen.add(raw_sid)
                merged.append(raw_sid)
    return merged or None


def scrub_known_sids(text: str, known_sids: Sequence[str] | None) -> str:
    """Redact explicit session identifiers and bare regex SIDs from `text`."""
    if not text:
        return text
    return redact_sid(text, known_sids=known_sids or None)


def format_cli_error(
    ssh_error: str | None,
    cprid_detail: str,
    *,
    cprid_prefix: str = "",
    known_sids: Sequence[str] | None = None,
) -> str:
    """Format an SSH/cprid failure message with bare-SID scrubbing."""
    msg = (
        f"SSH failed ({ssh_error}); cprid fallback failed ({cprid_detail})"
        if ssh_error
        else (f"{cprid_prefix}{cprid_detail}" if cprid_prefix else cprid_detail)
    )
    return scrub_known_sids(msg, known_sids)


def finalize_cli_result(
    result: GatewayCliResult,
    *,
    known_sids: Sequence[str] | None,
) -> GatewayCliResult:
    """Scrub bare `known_sids` and regex SIDs across all text fields of `result` before returning."""
    updates: dict[str, str | None] = {}
    if result.stdout:
        scrubbed_stdout = scrub_known_sids(result.stdout, known_sids)
        if scrubbed_stdout != result.stdout:
            updates["stdout"] = scrubbed_stdout
    if result.stderr:
        scrubbed_stderr = scrub_known_sids(result.stderr, known_sids)
        if scrubbed_stderr != result.stderr:
            updates["stderr"] = scrubbed_stderr
    if result.error_message:
        scrubbed_err = scrub_known_sids(result.error_message, known_sids)
        if scrubbed_err != result.error_message:
            updates["error_message"] = scrubbed_err
    if result.bundle_stdout:
        scrubbed_bundle = scrub_known_sids(result.bundle_stdout, known_sids)
        if scrubbed_bundle != result.bundle_stdout:
            updates["bundle_stdout"] = scrubbed_bundle
    return result.model_copy(update=updates) if updates else result


def make_cprid_error_result(
    exc: BaseException | str,
    *,
    ssh_error: str | None,
    known_sids: Sequence[str] | None,
    error_code: str | None = None,
    cprid_prefix: str = "",
    scrub_exc_for_stderr: bool = False,
) -> GatewayCliResult:
    """Build a scrubbed failure `GatewayCliResult` for a `cprid` execution exception."""
    known = list(known_sids) if known_sids else None
    raw_msg = str(exc)
    detail = scrub_known_sids(raw_msg, known) if scrub_exc_for_stderr or cprid_prefix else raw_msg
    err_msg = format_cli_error(ssh_error, detail, cprid_prefix=cprid_prefix, known_sids=known)
    return GatewayCliResult(
        success=False,
        stdout="",
        stderr=detail if scrub_exc_for_stderr else err_msg,
        exit_code=1,
        executor="cprid",
        error_code=error_code,
        error_message=err_msg,
    )


async def logout_cprid_sessions(
    api: ApiPort,
    cprid_sessions: Mapping[tuple[str, str], tuple[str, str]],
) -> None:
    """Log out cached dedicated CPRID sessions in a cancellation-safe loop."""
    pending_cancel: asyncio.CancelledError | None = None
    for (m_name, _d_name), (ded_sid, ded_ip) in list(cprid_sessions.items()):
        try:
            await shielded_best_effort(
                api.logout_sid(m_name, ded_sid, server_ip=ded_ip),
                known_sids=[ded_sid] if ded_sid else None,
                label="logout_cprid_session",
            )
        except asyncio.CancelledError as exc:
            if pending_cancel is None:
                pending_cancel = exc
    if pending_cancel is not None:
        raise pending_cancel


class CpridExecutor:
    """Shared CPRID inline and repository `run-script` executor used by `gateway_exec` and `topology`."""

    def __init__(
        self,
        *,
        api: ApiPort,
        script_service: ScriptRepositoryService | None = None,
        session_name: str = "arodonata-gateway-exec",
    ) -> None:
        self._api = api
        self._script_service = script_service or ScriptRepositoryService(api=api)
        self._session_name = session_name

    async def run_inline(
        self,
        target: GatewayCliTarget,
        script: str,
        *,
        script_label: str,
        timeout: float,
        session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None = None,
        ssh_error: str | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> tuple[GatewayCliResult, list[str]]:
        """Execute an inline `run-script` command with dedicated-session fallback and bare-SID scrubbing."""
        exec_domain = target_execution_domain(target)
        payload = {
            "script-name": script_label,
            "script": script,
            "targets": [target.node_uid or target.node_name],
        }
        used_sids = merge_known_sids(target.mgmt_name, known_sids) or []
        try:
            try:
                res = await self._api.api_call(
                    target.mgmt_name,
                    "run-script",
                    payload,
                    domain=exec_domain,
                    wait_for_task=True,
                    timeout=timeout,
                )
            except SessionStateError:
                if session_getter is not None:
                    ded_sid, ded_ip = await session_getter(target.mgmt_name, exec_domain)
                    if ded_sid and ded_sid not in used_sids:
                        used_sids.append(ded_sid)
                    res = await self._api.api_call(
                        target.mgmt_name,
                        "run-script",
                        payload,
                        domain=exec_domain,
                        sid=ded_sid,
                        server_ip=ded_ip,
                        wait_for_task=True,
                        timeout=timeout,
                    )
                else:
                    ded_sid, ded_ip = await self._api.create_dedicated_session(
                        target.mgmt_name,
                        domain=exec_domain,
                        session_name=self._session_name,
                    )
                    if ded_sid and ded_sid not in used_sids:
                        used_sids.append(ded_sid)
                    try:
                        res = await self._api.api_call(
                            target.mgmt_name,
                            "run-script",
                            payload,
                            domain=exec_domain,
                            sid=ded_sid,
                            server_ip=ded_ip,
                            wait_for_task=True,
                            timeout=timeout,
                        )
                    finally:
                        await shielded_best_effort(
                            self._api.logout_sid(target.mgmt_name, ded_sid, server_ip=ded_ip),
                            known_sids=used_sids or None,
                            label="cprid_inline_logout_sid",
                        )
        except ServerIdentityError:
            raise
        except (SessionError, AuthenticationError) as exc:
            known = used_sids or None
            exc_msg = scrub_known_sids(str(exc), known)
            err_code = "repository_script_permission_denied" if is_script_permission_error(None, exc_msg) else None
            return (
                make_cprid_error_result(
                    exc_msg,
                    ssh_error=ssh_error,
                    known_sids=known,
                    error_code=err_code,
                    cprid_prefix="run-script failed: ",
                ),
                used_sids,
            )
        except Exception as exc:
            return (
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=used_sids or None,
                    cprid_prefix="run-script failed: ",
                ),
                used_sids,
            )

        ok_decode, stdout_str, stderr_str = decode_cprid_task_output(res.data)
        known = used_sids or None
        clean_stdout = scrub_known_sids(stdout_str, known)
        clean_stderr = scrub_known_sids(stderr_str, known)
        overall_ok = res.success and ok_decode
        err_code_out: str | None = None
        err_msg: str | None = None
        if not overall_ok:
            if not res.success and is_script_permission_error(res.error_code, res.error_message):
                err_code_out = "repository_script_permission_denied"
            raw_err = (
                clean_stderr or scrub_known_sids(res.error_message or "", known) or "run-script task did not succeed"
            )
            err_msg = format_cli_error(ssh_error, raw_err, known_sids=known) if ssh_error else raw_err
        return (
            GatewayCliResult(
                success=overall_ok,
                stdout=clean_stdout,
                stderr=clean_stderr,
                exit_code=0 if overall_ok else 1,
                executor="cprid",
                error_code=err_code_out,
                error_message=err_msg,
            ),
            used_sids,
        )

    async def run_repository(
        self,
        target: GatewayCliTarget,
        *,
        script_name: str,
        args: str | Sequence[str] | None = None,
        timeout: float,
        session_getter: Callable[[str, str], Awaitable[tuple[str, str]]] | None = None,
        ssh_error: str | None = None,
        known_sids: Sequence[str] | None = None,
    ) -> tuple[RepositoryScriptExecutionOutcome | None, GatewayCliResult | None, list[str]]:
        """Execute a repository `run-script`, returning `(outcome, error_result, used_sids)`."""
        exec_domain = target_execution_domain(target)
        used_sids = merge_known_sids(target.mgmt_name, known_sids) or []
        wrapped_getter: Callable[[str, str | None], Awaitable[tuple[str, str]]] | None = None
        if session_getter is not None:

            async def _wrapped(m_name: str, d_name: str | None) -> tuple[str, str]:
                sid_val, ip_val = await session_getter(m_name, d_name or exec_domain)
                if sid_val and sid_val not in used_sids:
                    used_sids.append(sid_val)
                return sid_val, ip_val

            wrapped_getter = _wrapped

        try:
            outcome = await self._script_service.run_repository_script(
                target.mgmt_name,
                script_name,
                [target.node_uid or target.node_name],
                domain=exec_domain,
                args=args,
                timeout=timeout,
                session_getter=wrapped_getter,
            )
            return outcome, None, used_sids
        except ServerIdentityError:
            raise
        except RepositoryScriptNotFoundError as exc:
            return (
                None,
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=used_sids or None,
                    error_code="repository_script_not_found",
                    scrub_exc_for_stderr=True,
                ),
                used_sids,
            )
        except RepositoryScriptPermissionError as exc:
            return (
                None,
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=used_sids or None,
                    error_code="repository_script_permission_denied",
                    scrub_exc_for_stderr=True,
                ),
                used_sids,
            )
        except RepositoryScriptUnsupportedError as exc:
            return (
                None,
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=used_sids or None,
                    error_code="repository_script_unsupported",
                    scrub_exc_for_stderr=True,
                ),
                used_sids,
            )
        except RepositoryScriptError as exc:
            known = used_sids or None
            exc_msg = scrub_known_sids(str(exc), known)
            err_code = "repository_script_unsupported" if is_unsupported_script_command_error(None, exc_msg) else None
            return (
                None,
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=known,
                    error_code=err_code,
                    scrub_exc_for_stderr=True,
                ),
                used_sids,
            )
        except Exception as exc:
            return (
                None,
                make_cprid_error_result(
                    exc,
                    ssh_error=ssh_error,
                    known_sids=used_sids or None,
                    cprid_prefix="run-script failed: ",
                ),
                used_sids,
            )


def validate_positive_int(value: Any, *, label: str, minimum: int = 1, maximum: int | None = None) -> int:
    """Validate integer parameter bounds strictly rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer (got {value!r}).")
    if value < minimum or (maximum is not None and value > maximum):
        bound_desc = f"[{minimum}, {maximum}]" if maximum is not None else f">= {minimum}"
        raise ValidationError(f"{label} must be {bound_desc} (got {value!r}).")
    return value


def scrub_exception_preserving_type[E: BaseException](exc: E, known_secrets: Sequence[str] | None) -> E:
    """Scrub secrets from `exc.args` and `.message` in-place while preserving exception type and metadata."""
    known = list(known_secrets) if known_secrets else None
    if exc.args:
        exc.args = tuple(redact_sid(arg, known_sids=known) if isinstance(arg, str) else arg for arg in exc.args)
    msg_attr = getattr(exc, "message", None)
    if isinstance(msg_attr, str):
        with suppress(Exception):  # pragma: no cover - frozen dataclass/slot exceptions
            exc.message = redact_sid(msg_attr, known_sids=known)  # type: ignore[attr-defined]
    return exc


def extract_prioritized_exception(eg: BaseExceptionGroup[BaseException]) -> BaseException:
    """Walk nested `BaseExceptionGroup` leaves and return the first `ServerIdentityError`, else first `Exception`."""
    leaves: list[BaseException] = []

    def _collect(group: BaseExceptionGroup[BaseException]) -> None:
        for item in group.exceptions:
            if isinstance(item, BaseExceptionGroup):
                _collect(item)
            else:
                leaves.append(item)

    _collect(eg)
    for leaf in leaves:
        if isinstance(leaf, ServerIdentityError):
            return leaf
    for leaf in leaves:
        if isinstance(leaf, Exception):
            return leaf
    return leaves[0]


async def invoke_gateway_cli(
    cli: GatewayCliPort | GatewayCliCallable,
    target: GatewayCliTarget,
    script: str,
    *,
    timeout: float,
) -> GatewayCliResult | str:
    """Invoke a `GatewayCliPort` or timeout-bounded `GatewayCliCallable`."""
    if isinstance(cli, GatewayCliPort):
        return await cli.execute_command(target, script, timeout=timeout)
    return await asyncio.wait_for(cli(target, script), timeout=timeout)


@asynccontextmanager
async def acquire_shared_and_narrowing(
    shared_sem: asyncio.Semaphore,
    narrowing_sem: asyncio.Semaphore | None,
) -> AsyncIterator[None]:
    """Acquire optional per-call narrowing semaphore outside the shared ceiling semaphore (deadlock-free)."""
    if narrowing_sem is not None:
        async with narrowing_sem, shared_sem:
            yield
    else:
        async with shared_sem:
            yield


def make_cprid_session_getter(
    api: ApiPort,
    sessions: dict[tuple[str, str], tuple[str, str]],
    *,
    session_name: str,
) -> Callable[[str, str], Awaitable[tuple[str, str]]]:
    """Return a locked per-`(mgmt_name, normalized_domain)` dedicated CPRID session getter."""
    session_locks: dict[tuple[str, str], asyncio.Lock] = defaultdict(asyncio.Lock)

    async def _get_cprid_session(m_name: str, d_name: str) -> tuple[str, str]:
        key = (m_name, normalize_domain_key(d_name))
        async with session_locks[key]:
            if key not in sessions:
                created = await api.create_dedicated_session(
                    m_name,
                    domain=d_name,
                    session_name=session_name,
                )
                # Register immediately after creation with zero intermediate awaits so
                # caller cancellation never orphans a dedicated SID from finally logout.
                sessions[key] = created
            return sessions[key]

    return _get_cprid_session


async def run_with_auto_script_mode(
    target: GatewayCliTarget,
    *,
    auto_mode_resolver: AutoScriptModeResolver,
    run_repo: Callable[[], Awaitable[GatewayCliResult]],
    run_inline: Callable[[], Awaitable[GatewayCliResult]],
    preclaimed_probe: bool = False,
    on_fallback_inline: Callable[[], None] | None = None,
) -> GatewayCliResult:
    """Execute CPRID `auto` mode using `AutoScriptModeResolver` with probe-turn serialization."""
    exec_domain = target_execution_domain(target)
    resolved = auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
    if resolved == "inline":
        return await run_inline()
    if resolved == "repository":
        return await run_repo()

    is_prober = preclaimed_probe or await auto_mode_resolver.acquire_probe_turn(
        target.mgmt_name,
        exec_domain,
    )
    if not is_prober:
        resolved = auto_mode_resolver.get_resolved(target.mgmt_name, exec_domain)
        if resolved == "inline":
            return await run_inline()
        return await run_repo()

    probe_exc: BaseException | None = None
    try:
        repo_res = await run_repo()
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
            if on_fallback_inline is not None:
                on_fallback_inline()
            return await run_inline()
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


__all__ = [
    "CpridExecutor",
    "acquire_shared_and_narrowing",
    "decode_cprid_task_output",
    "extract_prioritized_exception",
    "finalize_cli_result",
    "format_cli_error",
    "invoke_gateway_cli",
    "logout_cprid_sessions",
    "make_cprid_error_result",
    "make_cprid_session_getter",
    "merge_known_sids",
    "run_with_auto_script_mode",
    "scrub_exception_preserving_type",
    "scrub_known_sids",
    "validate_positive_int",
]
