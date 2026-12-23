"""Session invocation and `run-script` task decoding helpers for repository scripts."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from arodonata.core.context import WriteSession, shielded_best_effort
from arodonata.core.errors import RepositoryScriptPermissionError, is_script_permission_error, redact_sid
from arodonata.core.models.common import ApiCallResult
from arodonata.core.models.scripts import (
    RepositoryScriptExecutionOutcome,
    ScriptTargetExecutionResult,
    decode_base64_task_message,
)
from arodonata.core.ports import ApiPort
from arodonata.core.services.scripts.errors import _classify_api_error, _map_script_session_errors


def _format_run_args(args: Sequence[str] | str | None) -> str:
    """Format positional `args` for `run-script` (`str` verbatim or space-joined sequence)."""
    if args is None:
        return ""
    if isinstance(args, str):
        return args
    parts = [str(item) for item in args if str(item) != ""]
    return " ".join(parts)


async def _invoke_run_script_with_session(
    api: ApiPort,
    *,
    mgmt_name: str,
    dom_key: str,
    ref: str,
    payload: dict[str, Any],
    timeout: float | None,
    sid: str | None,
    server_ip: str | None,
    active_ws: WriteSession | None,
    session_getter: Callable[[str, str | None], Awaitable[tuple[str, str]]] | None,
) -> tuple[ApiCallResult, list[str] | None]:
    """Acquire or reuse the appropriate session and invoke `run-script` with SID scrubbing."""
    used_sids: list[str] = []

    async def _call_run_script(eff_sid: str | None, eff_ip: str | None) -> ApiCallResult:
        if eff_sid and eff_sid not in used_sids:
            used_sids.append(eff_sid)
        async with _map_script_session_errors(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            operation="run-script",
            known_sids=lambda: used_sids or None,
        ):
            return await api.api_call(
                mgmt_name,
                "run-script",
                payload,
                domain=dom_key,
                sid=eff_sid,
                server_ip=eff_ip,
                wait_for_task=True,
                timeout=timeout,
            )

    async def _acquire_session() -> tuple[str, str]:
        async with _map_script_session_errors(
            mgmt_name=mgmt_name,
            dom_key=dom_key,
            ref=ref,
            operation="login",
            known_sids=lambda: used_sids or None,
        ):
            if session_getter is not None:
                return await session_getter(mgmt_name, dom_key)
            return await api.create_dedicated_session(
                mgmt_name,
                domain=dom_key,
                session_name="arodonata-run-repo-script",
            )

    if sid is not None:
        res = await _call_run_script(sid, server_ip)
    elif active_ws is not None:
        res = await _call_run_script(active_ws.sid, active_ws.server_ip)
    elif session_getter is not None:
        ded_sid, ded_ip = await _acquire_session()
        res = await _call_run_script(ded_sid, ded_ip)
    else:
        ded_sid, ded_ip = await _acquire_session()
        try:
            res = await _call_run_script(ded_sid, ded_ip)
        finally:
            await shielded_best_effort(
                api.logout_sid(mgmt_name, ded_sid, server_ip=ded_ip),
                label="script_repository.logout_dedicated_sid",
                known_sids=[ded_sid] if ded_sid else None,
            )

    return res, (used_sids or None)


def _decode_task_detail(
    detail: dict[str, Any],
    *,
    tid: str,
    task_status: str,
    task_ok: bool,
    task_idx: int,
    target_list: list[str],
    api_success: bool,
    known_sids: list[str] | None,
) -> ScriptTargetExecutionResult:
    """Decode one `task-details[]` dictionary and scrub any leaked session identifiers."""
    t_uid = str(detail.get("gatewayId") or detail.get("target-uid") or "")
    t_name = str(detail.get("gatewayName") or detail.get("target-name") or detail.get("target") or "")
    t_label = target_list[task_idx] if not t_name and not t_uid and task_idx < len(target_list) else t_name or t_uid
    raw_msg = detail.get("responseMessage") or detail.get("response-message") or detail.get("output") or ""
    raw_err = (
        detail.get("responseError")
        or detail.get("response-error")
        or detail.get("fault-message")
        or detail.get("error-message")
        or ""
    )
    stdout_str = decode_base64_task_message(str(raw_msg)) if raw_msg else ""
    if stdout_str:
        stdout_str = redact_sid(stdout_str, known_sids=known_sids)
    stderr_str = decode_base64_task_message(str(raw_err)) if raw_err else ""
    if stderr_str:
        stderr_str = redact_sid(stderr_str, known_sids=known_sids)
    status_desc = str(detail.get("statusDescription") or "").strip()
    if status_desc:
        status_desc = redact_sid(status_desc, known_sids=known_sids)
    detail_status = str(detail.get("statusCode") or task_status or "").strip()
    detail_ok = bool(task_ok and api_success and detail_status.lower() in ("succeeded", "ok"))
    rev_raw = detail.get("revision")
    return ScriptTargetExecutionResult(
        target=t_label,
        target_name=t_name,
        target_uid=t_uid,
        task_id=tid,
        status=detail_status or task_status,
        success=detail_ok,
        stdout=stdout_str,
        stderr=stderr_str,
        status_description=status_desc,
        revision=str(rev_raw) if rev_raw is not None else None,
    )


def _decode_single_task_entry(
    task_dict: dict[str, Any],
    *,
    task_idx: int,
    target_list: list[str],
    res: ApiCallResult,
    known_sids: list[str] | None,
    task_ids: list[str],
) -> list[ScriptTargetExecutionResult]:
    """Decode one `tasks[]` entry into `ScriptTargetExecutionResult` items."""
    tid = str(task_dict.get("task-id") or task_dict.get("uid") or "")
    if tid and tid not in task_ids:
        task_ids.append(tid)
    task_status = str(task_dict.get("status") or "").strip()
    task_ok = task_status.lower() in ("succeeded", "ok")
    details = task_dict.get("task-details")
    results: list[ScriptTargetExecutionResult] = []
    if isinstance(details, list) and details:
        for detail in details:
            if not isinstance(detail, dict):
                continue
            results.append(
                _decode_task_detail(
                    detail,
                    tid=tid,
                    task_status=task_status,
                    task_ok=task_ok,
                    task_idx=task_idx,
                    target_list=target_list,
                    api_success=res.success,
                    known_sids=known_sids,
                )
            )
        return results

    t_label = str(task_dict.get("target") or (target_list[task_idx] if task_idx < len(target_list) else ""))
    fallback_stderr = str(res.error_message or "") if not res.success else ""
    if fallback_stderr:
        fallback_stderr = redact_sid(fallback_stderr, known_sids=known_sids)
    results.append(
        ScriptTargetExecutionResult(
            target=t_label,
            target_name=t_label,
            task_id=tid,
            status=task_status,
            success=task_ok and bool(res.success),
            stdout="",
            stderr=fallback_stderr,
        )
    )
    return results


def _decode_run_script_tasks(
    res: ApiCallResult,
    *,
    mgmt_name: str,
    dom_key: str,
    ref: str,
    args_str: str,
    target_list: list[str],
    known_sids: list[str] | None,
) -> RepositoryScriptExecutionOutcome:
    """Decode `run-script` task details, scrub any leaked SIDs, and assemble the outcome."""
    # DA-007: scrub the formatted args once up front so every `RepositoryScriptExecutionOutcome`
    # construction below (empty-payload and normal paths) carries `known_sids`-scrubbed `args`,
    # including bare explicit SIDs that match no `redact_sid()` regex pattern (INV-SCRIPT-003).
    args_str = redact_sid(args_str, known_sids=known_sids)
    tasks_raw = res.data.get("tasks") if isinstance(res.data, dict) else None
    has_tasks = isinstance(tasks_raw, list) and len(tasks_raw) > 0
    if not res.success and not has_tasks:
        raise _classify_api_error(
            mgmt_name,
            dom_key,
            ref,
            operation="run-script",
            res=res,
            target_refs=target_list,
            known_sids=known_sids,
        )

    if (
        not res.success
        and res.error_message
        and is_script_permission_error(str(res.error_code or ""), str(res.error_message))
    ):
        raise RepositoryScriptPermissionError(
            mgmt_name,
            dom_key,
            ref,
            operation="run-script",
            message=res.error_message,
            known_sids=known_sids,
        )

    task_ids: list[str] = []
    target_results: list[ScriptTargetExecutionResult] = []
    tasks_list = [t for t in tasks_raw if isinstance(t, dict)] if isinstance(tasks_raw, list) else []
    # DA-009 / SCN-GWEXEC-012-3: a present `tasks` key with no decodable task entries (non-list, or a list
    # without dict entries) is an empty payload; it must not be rescued by top-level `responseMessage`/
    # `output` synthesis below, so the fail-closed empty-`target_results` path reports `cprid_empty_payload`.
    tasks_present_empty = isinstance(res.data, dict) and "tasks" in res.data and not tasks_list

    for task_idx, task_dict in enumerate(tasks_list):
        target_results.extend(
            _decode_single_task_entry(
                task_dict,
                task_idx=task_idx,
                target_list=target_list,
                res=res,
                known_sids=known_sids,
                task_ids=task_ids,
            )
        )

    if not target_results and isinstance(res.data, dict) and not tasks_present_empty:
        top_msg = res.data.get("responseMessage") or res.data.get("response-message") or res.data.get("output")
        if isinstance(top_msg, str) and top_msg.strip():
            top_stdout = decode_base64_task_message(top_msg)
            if top_stdout:
                top_stdout = redact_sid(top_stdout, known_sids=known_sids)
            target_results.append(
                ScriptTargetExecutionResult(
                    target=target_list[0],
                    target_name=target_list[0],
                    status="succeeded" if res.success else "failed",
                    success=bool(res.success),
                    stdout=top_stdout,
                )
            )

    combined_stdout = "\n".join(r.stdout for r in target_results if r.stdout)
    if combined_stdout:
        combined_stdout = redact_sid(combined_stdout, known_sids=known_sids)
    combined_stderr = "\n".join(r.stderr for r in target_results if r.stderr)
    if combined_stderr:
        combined_stderr = redact_sid(combined_stderr, known_sids=known_sids)
    if not target_results:
        err_msg = redact_sid(
            res.error_message or "Repository script execution returned an empty task payload.", known_sids=known_sids
        )
        return RepositoryScriptExecutionOutcome(
            mgmt_name=mgmt_name,
            domain_name=dom_key,
            script_ref=ref,
            args=args_str,
            success=False,
            task_ids=task_ids,
            targets=[],
            stdout="",
            stderr="",
            error_code=res.error_code or "cprid_empty_payload",
            error_message=err_msg,
        )

    overall_ok = bool(res.success) and all(r.success for r in target_results)
    final_err_msg: str | None = None
    if not overall_ok:
        final_err_msg = redact_sid(
            res.error_message or combined_stderr or "Repository script execution failed.", known_sids=known_sids
        )

    return RepositoryScriptExecutionOutcome(
        mgmt_name=mgmt_name,
        domain_name=dom_key,
        script_ref=ref,
        args=args_str,
        success=overall_ok,
        task_ids=task_ids,
        targets=target_results,
        stdout=combined_stdout,
        stderr=combined_stderr,
        error_code=None if overall_ok else (res.error_code or "task_failed"),
        error_message=final_err_msg,
    )


__all__ = [
    "_decode_run_script_tasks",
    "_decode_single_task_entry",
    "_decode_task_detail",
    "_format_run_args",
    "_invoke_run_script_with_session",
]
