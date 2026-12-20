"""Stateful `run-script` handler for one-time, repository, and zero-arg VSX bundle execution."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from arodonata.core.models.common import ApiCallResult

from ._cli_hooks import CliCallContext, CliHookResult, resolve_cli_command_output
from ._emulator_models import SidBinding, WorkSession, cp_error, summarize_payload
from ._faults import build_cprid_failed_task
from ._overlays import _is_safe_token
from ._replay_cli import VS_NAME_SCRIPT_RE, VSID_SCRIPT_RE
from ._replay_repo_scripts import extract_repo_script_body

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock


def _task_fixture_path(tasks_dir: Path, node_name: str, suffix: str) -> Path | None:
    """Resolve the `tasks/` fixture `node_name`+`suffix`, or `None` when unsafe or outside `tasks/`.

    Caller-supplied run-script targets can carry traversal payloads (e.g. `../../evil`), so the
    filename token must satisfy `SAFE_TOKEN_RE` and the resolved candidate must stay inside
    `tasks_dir` (same containment pattern as `_overlays._safe_cli_file`). Unsafe input fails
    closed to `None`: the run falls back to the ordinary CLI-stdout task path.
    """
    if not _is_safe_token(node_name) or "/" in suffix or "\\" in suffix or ".." in suffix:
        return None
    candidate = tasks_dir / f"{node_name}{suffix}"
    try:
        resolved = candidate.resolve()
        base = tasks_dir.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(base):
        return None
    return candidate


def _extract_domain_gateway_target_refs(domain_data: Mapping[str, Any]) -> set[str]:
    """Collect gateway, server, cluster-member UIDs and names owned by one domain."""
    refs: set[str] = set()
    gw_listing = domain_data.get("show-gateways-and-servers")
    objects = gw_listing.get("objects") if isinstance(gw_listing, Mapping) else None
    if not isinstance(objects, list):
        return refs
    for item in objects:
        if not isinstance(item, Mapping):
            continue
        for key in ("uid", "name"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                refs.add(val.strip())
        for m_key in ("cluster-member-names", "cluster-members"):
            raw_members = item.get(m_key)
            members = raw_members.get("objects") if isinstance(raw_members, Mapping) else raw_members
            if not isinstance(members, list):
                continue
            for member in members:
                if isinstance(member, Mapping):
                    for key in ("uid", "name"):
                        m_val = member.get(key)
                        if isinstance(m_val, str) and m_val.strip():
                            refs.add(m_val.strip())
                elif isinstance(member, str) and member.strip():
                    refs.add(member.strip())
    return refs


def handle_run_script(
    mock: FileReplayApiMock,
    dom_name: str,
    payload: dict[str, Any],
    *,
    binding: SidBinding | None = None,
    active_ws: WorkSession | None = None,
    wait_for_task: bool,
) -> ApiCallResult:
    """Emulate Check Point `run-script` for one-time inline scripts and repository scripts."""
    if (binding is not None and binding.read_only) or (active_ws is not None and active_ws.read_only):
        return cp_error(
            "err_validation_failed",
            "Operation is not allowed in read only mode",
            status_code=400,
        )

    script_type = str(payload.get("script-type") or "one time").strip().lower()
    if script_type not in ("one time", "repository"):
        return cp_error(
            "err_validation_failed",
            f"Invalid script-type {script_type!r}; expected 'one time' or 'repository'",
            status_code=400,
        )

    inline_script = ""
    repo_script: dict[str, Any] | None = None
    if script_type == "one time":
        if not mock.allow_one_time_script:
            return cp_error(
                "generic_err_no_permissions",
                "No permission to run action",
                status_code=400,
            )
        raw_inline = payload.get("script")
        if isinstance(raw_inline, str) and raw_inline:
            inline_script = raw_inline
        elif isinstance(payload.get("script-base64"), str) and payload["script-base64"].strip():
            inline_script = extract_repo_script_body({"script-body-base64": payload["script-base64"]}) or ""
        if not inline_script:
            return cp_error(
                "err_validation_failed",
                "Missing parameter: [Didn't Provide script or script-base64 for one time script.]",
                status_code=400,
            )
    else:
        if not mock.allow_repository_script:
            return cp_error(
                "generic_err_no_permissions",
                "No permission to run action",
                status_code=400,
            )
        if payload.get("script") or payload.get("script-base64"):
            return cp_error(
                "err_validation_failed",
                "Cannot provide inline 'script' or 'script-base64' when script-type is 'repository'",
                status_code=400,
            )
        raw_args = str(payload.get("args") or "").strip()
        if not mock.allow_one_time_script and raw_args:
            return cp_error(
                "err_validation_failed",
                "Insufficient permissions to run this script with arguments.",
                status_code=400,
            )
        lookup_ref = str(payload.get("uid") or payload.get("script-name") or "").strip()
        if not lookup_ref:
            return cp_error(
                "err_validation_failed",
                "Missing parameter: 'script-name' or 'uid' is required for repository script",
                status_code=400,
            )
        published_scripts = mock._domain_data.get(dom_name, {}).get("show-repository-scripts", {}).get("objects", [])
        repo_script = next(
            (
                s
                for s in published_scripts
                if isinstance(s, dict) and (s.get("uid") == lookup_ref or s.get("name") == lookup_ref)
            ),
            None,
        )
        if repo_script is None:
            return cp_error(
                "generic_err_object_not_found",
                f"Requested repository script [{lookup_ref}] not found in domain [{dom_name}]",
                status_code=404,
            )

    raw_targets = payload.get("targets") or []
    if isinstance(raw_targets, str):
        targets = [raw_targets] if raw_targets.strip() else ["unknown-target"]
    else:
        targets = [str(t) for t in raw_targets if str(t).strip()] or ["unknown-target"]

    domain_refs = _extract_domain_gateway_target_refs(mock._domain_data.get(dom_name, {}))
    foreign_refs: set[str] = set()
    for other_dom, other_data in mock._domain_data.items():
        if other_dom != dom_name and isinstance(other_data, Mapping):
            foreign_refs.update(_extract_domain_gateway_target_refs(other_data))
    for target_ref in targets:
        if target_ref not in domain_refs and target_ref in foreign_refs:
            return cp_error(
                "generic_err_object_not_found",
                f"Requested object [{target_ref}] not found",
                status_code=404,
            )

    built_tasks: list[dict[str, Any]] = []
    async_task_refs: list[dict[str, Any]] = []
    first_script_error: str | None = None

    for target_ref in targets:
        node_name = mock._node_uid_to_name.get(target_ref, target_ref)
        vsid = 0
        prepend_resolved = False
        script_error: str | None = None
        custom_stdout: str | None = None
        hook_result: CliHookResult | None = None

        task_id = mock._next_task_id()
        default_task_name = (
            str(repo_script.get("name"))
            if repo_script is not None
            else str(payload.get("script-name") or f"arodonata-route-collect-{node_name}")
        )

        fault_state = mock.__dict__.get("_fault_state")
        cprid_fault_msg = fault_state.consume_cprid_fault(node_name, target_ref) if fault_state is not None else None
        if cprid_fault_msg is not None:
            if first_script_error is None:
                first_script_error = cprid_fault_msg
            task_obj = build_cprid_failed_task(
                task_id=task_id,
                task_name=default_task_name,
                target_ref=target_ref,
                node_name=node_name,
                error_message=cprid_fault_msg,
            )
            mock._tasks[task_id] = task_obj
            built_tasks.append(task_obj)
            async_task_refs.append(
                {
                    "target": target_ref,
                    "task-id": task_id,
                    "task-name": task_obj.get("task-name", "run-script"),
                }
            )
            continue

        if script_type == "one time":
            if "===ARODONATA_EXEC_BUNDLE_START===" in inline_script:
                custom_stdout = mock._cli_mock.render_exec_bundle_stdout(
                    node_name,
                    inline_script,
                    transport="cprid",
                    domain=dom_name,
                    script_type="one time",
                    script_name=default_task_name,
                )
            else:
                m_vsid = VSID_SCRIPT_RE.search(inline_script)
                m_vs_name = VS_NAME_SCRIPT_RE.search(inline_script)
                if m_vsid is not None:
                    vsid = int(m_vsid.group(1))
                    if 'vsenv "$vsid"' not in inline_script or "CTX%05d" not in inline_script:
                        script_error = f"_vs_error=vsenv_{vsid}_missing_guard"
                elif m_vs_name is not None:
                    vs_name_val = m_vs_name.group(1)
                    if (
                        "vsx stat -l" not in inline_script
                        or 'vsenv "$vsid"' not in inline_script
                        or "CTX%05d" not in inline_script
                    ):
                        script_error = f"_vs_error=vsx_stat_missing_guard:{vs_name_val}"
                    else:
                        resolved = mock._cli_mock.resolve_vsid_from_stat(node_name, vs_name_val)
                        if resolved is None:
                            script_error = f"_vs_error=vs_not_found:{vs_name_val}"
                        else:
                            vsid = resolved
                            prepend_resolved = True
                if script_error is None:
                    cprid_ctx = CliCallContext(
                        node_name=node_name,
                        command=inline_script,
                        transport="cprid",
                        vsid=vsid,
                        script_type="one time",
                        script_name=default_task_name,
                        domain=dom_name,
                    )
                    hook_result = resolve_cli_command_output(
                        mock._cli_mock,
                        cprid_ctx,
                        include_legacy_disk_fixtures=False,
                    )
        else:
            assert repo_script is not None
            repo_body = str(repo_script.get("script-body") or "")
            raw_args = str(payload.get("args") or "").strip()
            if "===ARODONATA_EXEC_BUNDLE_START===" in repo_body:
                custom_stdout = mock._cli_mock.render_exec_bundle_stdout(
                    node_name,
                    repo_body,
                    transport="cprid",
                    domain=dom_name,
                    script_type="repository",
                    script_name=default_task_name,
                    args=raw_args,
                )
            elif "===ARODONATA_IP_ROUTE_START===" in repo_body or "===ARODONATA_VSX_BUNDLE_START===" in repo_body:
                if raw_args:
                    tokens = raw_args.split()
                    max_tok = tokens[0] if len(tokens) >= 1 else "0"
                    vsid_tok = tokens[1] if len(tokens) >= 2 else "0"
                    vs_name_val = " ".join(tokens[2:]) if len(tokens) >= 3 else ""
                    if not max_tok.isdigit():
                        script_error = f"_vs_error=invalid max_routes argument: {max_tok}"
                    elif not vsid_tok.isdigit():
                        script_error = f"_vs_error=invalid vsid argument: {vsid_tok}"
                    else:
                        vsid = int(vsid_tok)
                        if vsid == 0 and vs_name_val:
                            resolved = mock._cli_mock.resolve_vsid_from_stat(node_name, vs_name_val)
                            if resolved is None:
                                script_error = f"_vs_error=vs_not_found:{vs_name_val}"
                            else:
                                vsid = resolved
                                prepend_resolved = True
                else:
                    vs_list = mock._cli_mock.list_virtual_systems(node_name)
                    if vs_list:
                        bundle_parts = ["===ARODONATA_VSX_BUNDLE_START===\n"]
                        for v_id, v_name in vs_list:
                            v_out = mock._cli_mock.get_raw_cli_stdout(node_name, v_id)
                            bundle_parts.append(f"===ARODONATA_VS_START vsid={v_id} name={v_name}===\n")
                            if v_out is not None:
                                bundle_parts.append(v_out.rstrip() + "\n")
                            else:
                                bundle_parts.append(
                                    f"===ARODONATA_VS_ERROR vsid={v_id} name={v_name} error=vsenv {v_id} failed===\n"
                                )
                            bundle_parts.append("===ARODONATA_VS_END===\n")
                        bundle_parts.append("===ARODONATA_VSX_BUNDLE_END===\n")
                        custom_stdout = "".join(bundle_parts)
                    else:
                        vsid = 0
                if script_error is None and custom_stdout is None:
                    cprid_ctx = CliCallContext(
                        node_name=node_name,
                        command=repo_body,
                        transport="cprid",
                        vsid=vsid,
                        script_type="repository",
                        script_name=default_task_name,
                        args=raw_args,
                        domain=dom_name,
                    )
                    hook_result = resolve_cli_command_output(
                        mock._cli_mock,
                        cprid_ctx,
                        include_legacy_disk_fixtures=False,
                    )
            else:
                cprid_ctx = CliCallContext(
                    node_name=node_name,
                    command=repo_body,
                    transport="cprid",
                    vsid=0,
                    script_type="repository",
                    script_name=default_task_name,
                    args=raw_args,
                    domain=dom_name,
                )
                hook_result = resolve_cli_command_output(
                    mock._cli_mock,
                    cprid_ctx,
                    include_legacy_disk_fixtures=False,
                )
                if hook_result is None:
                    custom_stdout = f"target={node_name} script={repo_script.get('name')} args={raw_args}\n"

        if hook_result is not None:
            if hook_result.exit_code != 0:
                err_text = (hook_result.stderr or hook_result.stdout or f"exit_code={hook_result.exit_code}").strip()
                if first_script_error is None:
                    first_script_error = err_text
                b64_out = base64.b64encode(hook_result.stdout.encode("utf-8")).decode("ascii")
                b64_err = base64.b64encode((err_text + "\n").encode("utf-8")).decode("ascii")
                task_obj = {
                    "uid": task_id,
                    "task-id": task_id,
                    "task-name": default_task_name,
                    "status": "failed",
                    "progress-percentage": 100,
                    "suppressed": False,
                    "task-details": [
                        {
                            "uid": f"td-{task_id}",
                            "gatewayId": target_ref,
                            "gatewayName": node_name,
                            "statusCode": "failed",
                            "statusDescription": err_text,
                            "responseMessage": b64_out,
                            "responseError": b64_err,
                        }
                    ],
                }
            else:
                out_str = hook_result.stdout
                if prepend_resolved and out_str and f"===ARODONATA_VSID_RESOLVED={vsid}===" not in out_str:
                    out_str = f"===ARODONATA_VSID_RESOLVED={vsid}===\n{out_str}"
                b64_msg = base64.b64encode(out_str.encode("utf-8")).decode("ascii")
                task_obj = {
                    "uid": task_id,
                    "task-id": task_id,
                    "task-name": default_task_name,
                    "status": "succeeded",
                    "progress-percentage": 100,
                    "suppressed": False,
                    "task-details": [
                        {
                            "uid": f"td-{task_id}",
                            "gatewayId": target_ref,
                            "gatewayName": node_name,
                            "statusCode": "succeeded",
                            "statusDescription": "Succeeded",
                            "responseMessage": b64_msg,
                            "responseError": "",
                        }
                    ],
                }
        elif script_error is not None:
            if first_script_error is None:
                first_script_error = script_error
            b64_err = base64.b64encode((script_error + "\n").encode("utf-8")).decode("ascii")
            task_obj = {
                "uid": task_id,
                "task-id": task_id,
                "task-name": default_task_name,
                "status": "failed",
                "progress-percentage": 100,
                "suppressed": False,
                "task-details": [
                    {
                        "uid": f"td-{task_id}",
                        "gatewayId": target_ref,
                        "gatewayName": node_name,
                        "statusCode": "failed",
                        "statusDescription": "Failed",
                        "responseMessage": b64_err,
                        "responseError": b64_err,
                    }
                ],
            }
        elif custom_stdout is not None:
            b64_msg = base64.b64encode(custom_stdout.encode("utf-8")).decode("ascii")
            task_obj = {
                "uid": task_id,
                "task-id": task_id,
                "task-name": default_task_name,
                "status": "succeeded",
                "progress-percentage": 100,
                "suppressed": False,
                "task-details": [
                    {
                        "uid": f"td-{task_id}",
                        "gatewayId": target_ref,
                        "gatewayName": node_name,
                        "statusCode": "succeeded",
                        "statusDescription": "Succeeded",
                        "responseMessage": b64_msg,
                        "responseError": "",
                    }
                ],
            }
        else:
            tasks_dir = mock._dataset_dir / "tasks"
            task_file = _task_fixture_path(tasks_dir, node_name, f"__vs_{vsid}.json")
            if task_file is not None and not task_file.is_file() and vsid == 0:
                alt_task_file = _task_fixture_path(tasks_dir, node_name, "__vs_none.json")
                if alt_task_file is not None and alt_task_file.is_file():
                    task_file = alt_task_file
            override_stdout = mock._cli_mock.get_raw_cli_stdout(node_name, vsid)

            if (
                task_file is not None
                and task_file.is_file()
                and (node_name, vsid) not in mock._cli_mock._cli_overrides
                and not prepend_resolved
            ):
                task_payload = json.loads(task_file.read_text(encoding="utf-8"))
                tasks_list = task_payload.get("tasks", [])
                if tasks_list:
                    task_obj = copy.deepcopy(tasks_list[0])
                    task_obj["task-id"] = task_id
                else:
                    task_obj = {"task-id": task_id, "status": "succeeded", "task-details": []}
            else:
                stdout_str = override_stdout or ""
                if prepend_resolved and stdout_str and f"===ARODONATA_VSID_RESOLVED={vsid}===" not in stdout_str:
                    stdout_str = f"===ARODONATA_VSID_RESOLVED={vsid}===\n{stdout_str}"
                b64_msg = base64.b64encode(stdout_str.encode("utf-8")).decode("ascii")
                task_obj = {
                    "uid": task_id,
                    "task-id": task_id,
                    "task-name": default_task_name,
                    "status": "succeeded" if stdout_str else "failed",
                    "progress-percentage": 100,
                    "suppressed": False,
                    "task-details": [
                        {
                            "uid": f"td-{task_id}",
                            "gatewayId": target_ref,
                            "gatewayName": node_name,
                            "statusCode": "succeeded" if stdout_str else "failed",
                            "statusDescription": "Succeeded" if stdout_str else "Failed",
                            "responseMessage": b64_msg,
                            "responseError": "",
                        }
                    ],
                }

        mock._tasks[task_id] = task_obj
        built_tasks.append(task_obj)
        async_task_refs.append(
            {
                "target": target_ref,
                "task-id": task_id,
                "task-name": task_obj.get("task-name", "run-script"),
            }
        )

    if wait_for_task:
        if first_script_error is not None:
            return ApiCallResult(
                success=False,
                status_code=200,
                error_code="generic_err_task_failed",
                error_message=first_script_error,
                data={"tasks": [copy.deepcopy(t) for t in built_tasks]},
            )
        for t_obj in built_tasks:
            tid_str = str(t_obj.get("task-id") or "")
            mock.api_call_counts[(dom_name, "show-task")] += 1
            mock.command_counts["show-task"] += 1
            show_task_payload = {"task-id": tid_str, "details-level": "full"}
            mock.call_log.append(
                {
                    "mgmt_name": "mds",
                    "domain": dom_name,
                    "command": "show-task",
                    "is_mutating": False,
                    "mutating": False,
                    "sid_ref": None,
                    "session_uid": None,
                    "read_only_session": False,
                    "payload": show_task_payload,
                    "payload_summary": summarize_payload("show-task", show_task_payload),
                    "status_code": 200,
                    "success": True,
                    "error_code": None,
                }
            )
        return ApiCallResult(
            success=True,
            status_code=200,
            data={"tasks": [copy.deepcopy(t) for t in built_tasks]},
        )

    return ApiCallResult(
        success=True,
        status_code=200,
        data={"tasks": async_task_refs},
    )
