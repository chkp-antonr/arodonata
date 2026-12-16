"""Pure-Python handlers for `/__testing__/*` runtime control endpoints and server IP helpers."""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

from arodonata.core.models.common import ApiCallResult
from arodonata.core.primitives import validate_command_name
from arodonata.core.telemetry import span_attrs

from ._emulator_models import (
    ApiHookHandler,
    RegisteredApiHook,
    is_mutating_command,
    sanitize_call_payload,
    summarize_payload,
)
from ._faults import ApiFaultRule, MockFaultState, parse_api_fault_rules, parse_cprid_fault_specs
from ._overlays import deep_merge_dicts, validate_safe_token
from ._replay_logs import handle_testing_seed_logs
from .contract import ApiContractChecker
from .profiles import ServerProfile, TransportProfile, resolve_mock_profile, resolve_transport_profile

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock

_IMMUTABLE_GATEWAY_FIELDS: frozenset[str] = frozenset({"uid", "name", "type"})


def is_loopback_host(host: str) -> bool:
    """Return `True` when `host` resolves syntactically to a loopback interface address."""
    clean = host.strip().strip("[]").lower()
    if clean in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def rewrite_server_ips(data: dict[str, Any], target_host: str) -> dict[str, Any]:
    """Rewrite CMA and MDS `ipv4-address` fields in `show-domains` / `show-global-domain` / `show-mdss` to `target_host`."""
    rewritten = copy.deepcopy(data)

    def _patch_domain_dict(dom_obj: dict[str, Any]) -> None:
        servers = dom_obj.get("servers")
        if isinstance(servers, list):
            for srv in servers:
                if isinstance(srv, dict):
                    if "ipv4-address" in srv:
                        srv["original-ipv4-address"] = srv["ipv4-address"]
                        srv["ipv4-address"] = target_host
                    mds_sub = srv.get("multi-domain-server")
                    if isinstance(mds_sub, dict) and "ipv4-address" in mds_sub:
                        mds_sub["original-ipv4-address"] = mds_sub["ipv4-address"]
                        mds_sub["ipv4-address"] = target_host

    if isinstance(rewritten.get("objects"), list):
        for item in rewritten["objects"]:
            if isinstance(item, dict):
                if "ipv4-address" in item and item.get("type") == "mds":
                    item["original-ipv4-address"] = item["ipv4-address"]
                    item["ipv4-address"] = target_host
                _patch_domain_dict(item)
    else:
        _patch_domain_dict(rewritten)

    return rewritten


def handle_testing_profile(
    mock: FileReplayApiMock,
    payload: Mapping[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Handle `POST /__testing__/profile` to switch active server and/or transport profile."""
    raw_profile = payload.get("profile")
    raw_transport = payload.get("transport_profile")
    if raw_transport is None and "transport" in payload:
        raw_transport = payload.get("transport")
    if raw_profile is None and raw_transport is None:
        return (
            400,
            {
                "code": "err_validation_failed",
                "message": "At least one of 'profile' or 'transport_profile' is required",
            },
        )
    reset_sessions = bool(payload.get("reset_sessions", True))
    target_profile = mock.profile if raw_profile is None else str(raw_profile)
    try:
        mock.set_profile(
            target_profile,
            transport_profile=str(raw_transport) if raw_transport is not None else None,
            reset_sessions=reset_sessions,
        )
    except (ValueError, TypeError) as exc:
        return 400, {"code": "err_validation_failed", "message": str(exc)}
    return (
        200,
        {
            "status": "ok",
            "profile": mock.profile.name,
            "api_version": mock.api_version,
            "transport_profile": mock.transport_profile.name if mock.transport_profile is not None else None,
            "reset_sessions": reset_sessions,
        },
    )


def handle_testing_cli_override(
    mock: FileReplayApiMock,
    payload: Mapping[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Handle `POST /__testing__/cli-override` to set, clear, or `clear_all` runtime CLI overrides."""
    if payload.get("clear_all") is True:
        mock.cli_mock.clear_command_overrides(clear_all=True)
        return 200, {"status": "ok", "cleared": "all"}

    raw_node = payload.get("node_name")
    if not isinstance(raw_node, str) or not raw_node.strip():
        return 400, {"code": "err_validation_failed", "message": "Parameter 'node_name' is required"}
    try:
        node_name = validate_safe_token(raw_node, field_name="node_name")
        raw_vsid = payload.get("vsid")
        if isinstance(raw_vsid, bool):
            raise ValueError("Parameter 'vsid' must be an integer, not a boolean.")
        vsid = int(raw_vsid) if raw_vsid is not None else None
        raw_sgm = payload.get("sgm_id")
        sgm_id = validate_safe_token(str(raw_sgm), field_name="sgm_id") if raw_sgm is not None else None
        raw_cmd_key = payload.get("command_key")
        command_key = (
            validate_safe_token(str(raw_cmd_key), field_name="command_key") if raw_cmd_key is not None else None
        )
    except (ValueError, TypeError) as exc:
        return 400, {"code": "err_validation_failed", "message": str(exc)}

    if payload.get("clear") is True:
        mock.cli_mock.clear_command_overrides(
            node_name=node_name,
            vsid=vsid,
            sgm_id=sgm_id,
            command_key=command_key,
        )
        return 200, {"status": "ok", "cleared": node_name}

    stdout = payload.get("stdout")
    if not isinstance(stdout, str):
        return 400, {"code": "err_validation_failed", "message": "Parameter 'stdout' must be a string"}
    stderr = str(payload.get("stderr") or "")
    raw_rc = payload.get("exit_code", 0)
    if isinstance(raw_rc, bool) or not isinstance(raw_rc, int):
        return 400, {"code": "err_validation_failed", "message": "Parameter 'exit_code' must be an integer"}

    mock.cli_mock.set_command_override(
        node_name,
        stdout,
        stderr=stderr,
        exit_code=raw_rc,
        vsid=vsid,
        sgm_id=sgm_id,
        command_key=command_key,
    )
    return (
        200,
        {
            "status": "ok",
            "node_name": node_name,
            "vsid": vsid,
            "sgm_id": sgm_id,
            "command_key": command_key,
            "exit_code": raw_rc,
        },
    )


def handle_testing_faults(
    mock: FileReplayApiMock,
    payload: Mapping[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Handle `POST /__testing__/faults` to configure or clear structured runtime faults."""
    if payload.get("clear") is True:
        mock.clear_faults()
        return 200, {"status": "ok", "cleared": True}

    try:
        mock.configure_faults(
            fail_all_ssh=payload.get("fail_all_ssh"),
            fail_ssh_nodes=payload.get("fail_ssh_nodes"),
            fail_cprid_nodes=payload.get("fail_cprid_nodes"),
            allow_one_time_script=payload.get("allow_one_time_script"),
            allow_repository_script=payload.get("allow_repository_script"),
            manage_repository_scripts=payload.get("manage_repository_scripts"),
            api_faults=payload.get("api_faults"),
            clear_existing=bool(payload.get("clear_existing", False)),
        )
    except (ValueError, TypeError) as exc:
        return 400, {"code": "err_validation_failed", "message": str(exc)}

    fault_state = mock.__dict__.get("_fault_state")
    summary = fault_state.describe() if fault_state is not None else {"api_faults": [], "cprid_faults": {}}
    return (
        200,
        {
            "status": "ok",
            "fail_all_ssh": mock.cli_mock.fail_all_ssh,
            "fail_ssh_nodes": sorted(mock.cli_mock.fail_ssh_nodes),
            "allow_one_time_script": mock.allow_one_time_script,
            "allow_repository_script": mock.allow_repository_script,
            "manage_repository_scripts": mock.manage_repository_scripts,
            **summary,
        },
    )


def handle_testing_seed(
    mock: FileReplayApiMock,
    payload: Mapping[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Handle `POST /__testing__/seed` for domain object upserts and gateway attribute patches."""
    if "logs" in payload or "reference_time" in payload:
        return handle_testing_seed_logs(mock, payload)
    raw_domain = payload.get("domain")
    if not isinstance(raw_domain, str) or not raw_domain.strip():
        return 400, {"code": "err_validation_failed", "message": "Parameter 'domain' is required"}
    norm_dom = mock._normalize_domain(raw_domain)
    if norm_dom == "System Data":
        return 400, {"code": "err_validation_failed", "message": "Cannot seed or patch objects in System Data domain"}
    if norm_dom not in mock._domain_data:
        return 404, {"code": "generic_err_object_not_found", "message": f"Domain [{raw_domain}] not found"}

    gw_ref = payload.get("gateway") or payload.get("gateway_name_or_uid")
    if gw_ref is not None:
        patch = payload.get("patch")
        if not isinstance(patch, Mapping):
            return 400, {"code": "err_validation_failed", "message": "Parameter 'patch' must be a JSON object"}
        try:
            updated = mock.patch_gateway_attributes(norm_dom, str(gw_ref), patch)
        except LookupError as exc:
            return 404, {"code": "generic_err_object_not_found", "message": str(exc)}
        except (ValueError, TypeError) as exc:
            return 400, {"code": "err_validation_failed", "message": str(exc)}
        return 200, {"status": "ok", "domain": norm_dom, "gateway": updated}

    col_cmd = payload.get("collection_command") or payload.get("command")
    obj = payload.get("object")
    if col_cmd is not None and obj is not None:
        if not isinstance(obj, Mapping):
            return 400, {"code": "err_validation_failed", "message": "Parameter 'object' must be a JSON object"}
        try:
            stored = mock.seed_domain_object(norm_dom, str(col_cmd), obj)
        except (ValueError, TypeError) as exc:
            return 400, {"code": "err_validation_failed", "message": str(exc)}
        return 200, {"status": "ok", "domain": norm_dom, "object": stored}

    return (
        400,
        {
            "code": "err_validation_failed",
            "message": "Provide either ('gateway' + 'patch') or ('collection_command' + 'object')",
        },
    )


def rebuild_contract_checker(mock: FileReplayApiMock, api_version: str) -> ApiContractChecker:
    """Rebuild `ApiContractChecker` for `api_version` while preserving custom extensions/waivers/cache size."""
    prev = mock._contract_checker
    if prev is not None:
        return ApiContractChecker(
            api_version=api_version,
            engine=prev.engine,
            extension_commands=prev.extension_commands,
            waivers=prev.waivers,
            max_cache_size=prev._max_cache_size,
        )
    return ApiContractChecker(api_version=api_version)


def set_mock_profile(
    mock: FileReplayApiMock,
    profile: ServerProfile | str,
    *,
    transport_profile: TransportProfile | str | None = None,
    reset_sessions: bool = True,
) -> None:
    """Switch active server profile, schema version, and transport toggles at runtime."""
    resolved_profile = resolve_mock_profile(profile, None)
    resolved_transport = resolve_transport_profile(transport_profile, resolved_profile)
    mock._profile = resolved_profile
    mock._transport_profile = resolved_transport
    if resolved_profile.api_version != mock._api_version or mock._contract_checker is None:
        mock._contract_checker = rebuild_contract_checker(mock, resolved_profile.api_version)
        mock._api_version = mock._contract_checker.api_version
    if resolved_transport is not None:
        mock.allow_one_time_script = resolved_transport.allow_one_time_script
        mock.allow_repository_script = resolved_transport.allow_repository_script
        mock.manage_repository_scripts = resolved_transport.manage_repository_scripts
        mock._cli_mock.fail_all_ssh = resolved_transport.fail_all_ssh
        if resolved_transport.fail_ssh_nodes is not None:
            mock._cli_mock.fail_ssh_nodes = set(resolved_transport.fail_ssh_nodes)
        else:
            mock._cli_mock.fail_ssh_nodes = set(mock._cli_mock._initial_fail_ssh_nodes)
    if reset_sessions:
        mock._sid_bindings.clear()
        mock._work_sessions.clear()


def register_api_hook(
    mock: FileReplayApiMock,
    handler: ApiHookHandler,
    *,
    commands: Iterable[str] | None = None,
) -> None:
    """Register a composable API middleware hook evaluated in LIFO order after contract and fault layers."""
    if not callable(handler):
        raise TypeError("API hook handler must be callable.")
    norm_cmds: frozenset[str] | None = (
        frozenset(validate_command_name(c) for c in commands) if commands is not None else None
    )
    hooks = mock.__dict__.get("_api_hooks")
    if not isinstance(hooks, list):
        hooks = list(hooks) if hooks else []
        mock._api_hooks = hooks
    hooks.append(RegisteredApiHook(handler=handler, commands=norm_cmds))


def clear_api_hooks(mock: FileReplayApiMock) -> None:
    """Clear all registered composable API middleware hooks."""
    hooks = mock.__dict__.get("_api_hooks")
    if isinstance(hooks, list):
        hooks.clear()
    else:
        mock._api_hooks = []


def _ensure_fault_state(mock: FileReplayApiMock) -> MockFaultState:
    fs = mock.__dict__.get("_fault_state")
    if not isinstance(fs, MockFaultState):
        fs = MockFaultState()
        mock._fault_state = fs
    return fs


def configure_mock_faults(
    mock: FileReplayApiMock,
    *,
    fail_all_ssh: bool | None = None,
    fail_ssh_nodes: Iterable[str] | None = None,
    fail_cprid_nodes: Mapping[str, Any] | Iterable[str] | None = None,
    allow_one_time_script: bool | None = None,
    allow_repository_script: bool | None = None,
    manage_repository_scripts: str | None = None,
    api_faults: Sequence[ApiFaultRule | Mapping[str, Any]] | None = None,
    clear_existing: bool = False,
) -> None:
    """Configure runtime SSH, CPRID, script-RBAC, and API fault injection rules atomically."""
    # Phase 1: parse and validate all inputs before mutating any state
    parsed_ssh_nodes: set[str] | None = None
    if fail_ssh_nodes is not None:
        if isinstance(fail_ssh_nodes, (str, bytes)):
            raise TypeError("fail_ssh_nodes must be an iterable of node names, not a string.")
        parsed_ssh_nodes = {str(n) for n in fail_ssh_nodes}

    parsed_manage_mode: str | None = None
    if manage_repository_scripts is not None:
        clean_mode = str(manage_repository_scripts).strip()
        if clean_mode not in ("write", "read", "none"):
            raise ValueError(f"Invalid manage_repository_scripts={manage_repository_scripts!r}.")
        parsed_manage_mode = clean_mode

    parsed_cprid = parse_cprid_fault_specs(fail_cprid_nodes) if fail_cprid_nodes is not None else []
    parsed_rules = parse_api_fault_rules(api_faults) if api_faults is not None else None

    # Phase 2: apply validated state atomically
    fs = _ensure_fault_state(mock)
    if clear_existing:
        fs.clear()
    if fail_all_ssh is not None:
        mock._cli_mock.fail_all_ssh = bool(fail_all_ssh)
    if parsed_ssh_nodes is not None:
        mock._cli_mock.fail_ssh_nodes = parsed_ssh_nodes
    if allow_one_time_script is not None:
        mock.allow_one_time_script = bool(allow_one_time_script)
    if allow_repository_script is not None:
        mock.allow_repository_script = bool(allow_repository_script)
    if parsed_manage_mode is not None:
        mock.manage_repository_scripts = parsed_manage_mode
    for cf in parsed_cprid:
        fs.set_cprid_fault(cf.node, message=cf.message, count=cf.count)
    if parsed_rules is not None:
        if clear_existing:
            fs.set_api_faults(parsed_rules)
        else:
            for rule in parsed_rules:
                fs.add_api_fault(rule)


def clear_mock_faults(mock: FileReplayApiMock) -> None:
    """Clear all runtime API/CPRID faults and restore initial SSH/script-RBAC toggles."""
    fs = mock.__dict__.get("_fault_state")
    if isinstance(fs, MockFaultState):
        fs.clear()
    if hasattr(mock, "_cli_mock"):
        mock._cli_mock.fail_all_ssh = bool(getattr(mock._cli_mock, "_initial_fail_all_ssh", False))
        mock._cli_mock.fail_ssh_nodes = set(getattr(mock._cli_mock, "_initial_fail_ssh_nodes", ()))
    mock.allow_one_time_script = bool(getattr(mock, "_initial_allow_one_time_script", True))
    mock.allow_repository_script = bool(getattr(mock, "_initial_allow_repository_script", True))
    mock.manage_repository_scripts = str(getattr(mock, "_initial_manage_repository_scripts", "write"))


def patch_gateway_attributes(
    mock: FileReplayApiMock,
    domain: str,
    gateway_name_or_uid: str,
    patch: Mapping[str, Any],
) -> dict[str, Any]:
    """Deep-merge `patch` onto a gateway across summary and detail stores in memory."""
    if not isinstance(patch, Mapping):
        raise TypeError(f"patch must be a mapping, got {type(patch).__name__}.")
    bad_keys = sorted(k for k in patch if k in _IMMUTABLE_GATEWAY_FIELDS)
    if bad_keys:
        raise ValueError(f"Cannot patch immutable gateway identity field(s): {', '.join(bad_keys)}.")
    dom_name = mock._normalize_domain(domain)
    if dom_name == "System Data":
        raise ValueError("Cannot patch gateway attributes in System Data domain.")
    if dom_name not in mock._domain_data:
        raise LookupError(f"Domain [{domain}] not found.")

    dom_files = mock._domain_data[dom_name]
    summary_objs = dom_files.get("show-gateways-and-servers", {}).get("objects", [])
    target_idx: int | None = None
    target_uid: str | None = None
    target_name: str | None = None
    for idx, obj in enumerate(summary_objs):
        if isinstance(obj, dict) and (obj.get("uid") == gateway_name_or_uid or obj.get("name") == gateway_name_or_uid):
            target_idx = idx
            target_uid = str(obj.get("uid") or "")
            target_name = str(obj.get("name") or "")
            break
    if target_idx is None:
        raise LookupError(f"Gateway [{gateway_name_or_uid}] not found in domain [{dom_name}].")

    mock._mark_domain_mutated(dom_name)
    dom_files = mock._domain_data[dom_name]
    merged_summary = deep_merge_dicts(dom_files["show-gateways-and-servers"]["objects"][target_idx], patch)
    dom_files["show-gateways-and-servers"]["objects"][target_idx] = merged_summary

    for detail_cmd in ("show-simple-gateway", "show-simple-cluster", "show-generic-object"):
        store = dom_files.get(detail_cmd)
        if not isinstance(store, dict):
            continue
        for key in (gateway_name_or_uid, target_uid, target_name):
            if key and key in store and isinstance(store[key], dict):
                store[key] = deep_merge_dicts(store[key], patch)
    return copy.deepcopy(merged_summary)


def filter_calls(
    mock: FileReplayApiMock,
    *,
    domain: str | None = None,
    command: str | None = None,
    mutating_only: bool = False,
) -> list[dict[str, Any]]:
    """Return recorded `call_log` entries matching optional `domain`, `command`, and `mutating_only` filters."""
    norm_dom = mock._normalize_domain(domain) if domain is not None else None
    out: list[dict[str, Any]] = []
    for entry in mock.call_log:
        if norm_dom is not None and entry.get("domain") != norm_dom:
            continue
        if command is not None and entry.get("command") != command:
            continue
        if mutating_only and not entry.get("is_mutating", entry.get("mutating")):
            continue
        out.append(entry)
    return out


def assert_no_global_mutations(mock: FileReplayApiMock) -> None:
    """Fail if any mutating API command targeted the `Global` domain."""
    global_writes = [
        f"{e.get('command')} ({e.get('payload_summary')})"
        for e in mock.call_log
        if e.get("domain") == "Global" and e.get("is_mutating", e.get("mutating"))
    ]
    if global_writes:
        raise AssertionError(f"Unexpected mutating commands in Global domain: {', '.join(global_writes)}")


def assert_no_full_object_scans(
    mock: FileReplayApiMock,
    commands: Iterable[str] = ("show-hosts", "show-networks", "show-address-ranges", "show-groups"),
) -> None:
    """Fail if any command in `commands` was invoked (e.g., to guard against uncached full-table scans)."""
    target_cmds = set(commands)
    hits = [f"{e.get('domain')}:{e.get('command')}" for e in mock.call_log if e.get("command") in target_cmds]
    if hits:
        raise AssertionError(f"Unexpected full-object scan commands invoked: {', '.join(hits)}")


def assert_command_called(
    mock: FileReplayApiMock,
    command: str,
    *,
    domain: str | None = None,
    times: int | None = None,
) -> None:
    """Assert that `command` was called (optionally within `domain` and exact `times` count)."""
    matches = filter_calls(mock, domain=domain, command=command)
    if times is None:
        if not matches:
            scope = f" in domain {domain!r}" if domain else ""
            raise AssertionError(f"Expected command {command!r}{scope} to be called at least once, got 0")
    elif len(matches) != times:
        scope = f" in domain {domain!r}" if domain else ""
        raise AssertionError(f"Expected command {command!r}{scope} {times} time(s), got {len(matches)}")


def assert_command_not_called(mock: FileReplayApiMock, command: str, *, domain: str | None = None) -> None:
    """Assert that `command` was never called (optionally restricted to `domain`)."""
    matches = filter_calls(mock, domain=domain, command=command)
    if matches:
        scope = f" in domain {domain!r}" if domain else ""
        raise AssertionError(f"Expected command {command!r}{scope} not to be called, got {len(matches)}")


def execute_api_call(
    mock: FileReplayApiMock,
    mgmt_name: str,
    command: str,
    payload: dict[str, Any] | None,
    *,
    domain: str | None,
    sid: str | None,
    wait_for_task: bool,
) -> ApiCallResult:
    """Execute a single normalized Check Point Management API command with call-log & OTEL recording."""
    clean_cmd = validate_command_name(command)
    req = dict(payload) if payload else {}
    binding = mock._sid_bindings.get(sid) if sid is not None else None

    if clean_cmd == "login":
        dom_name = mock._normalize_domain(req.get("domain") or domain)
    elif domain is not None:
        dom_name = mock._normalize_domain(domain)
    elif req.get("domain") is not None:
        dom_name = mock._normalize_domain(req.get("domain"))
    elif binding is not None:
        dom_name = binding.domain
    else:
        dom_name = mock._normalize_domain(None)

    sid_ref: str | None = binding.sid_ref if binding is not None else ("invalid-sid" if sid is not None else None)
    known_sids = mock._known_sids(sid)

    is_mut = is_mutating_command(clean_cmd)
    mock.api_call_counts[(dom_name, clean_cmd)] += 1
    mock.command_counts[clean_cmd] += 1
    log_entry: dict[str, Any] = {
        "mgmt_name": mgmt_name,
        "domain": dom_name,
        "command": clean_cmd,
        "is_mutating": is_mut,
        "mutating": is_mut,
        "sid_ref": sid_ref,
        "session_uid": binding.session_uid if binding is not None else None,
        "read_only_session": binding.read_only if binding is not None else None,
        "payload": sanitize_call_payload(req, known_sids=known_sids),
        "payload_summary": summarize_payload(clean_cmd, req, known_sids=known_sids),
        "status_code": 200,
        "success": True,
        "error_code": None,
    }
    mock.call_log.append(log_entry)

    span_attrs(
        mgmt_name=mgmt_name,
        domain=dom_name,
        command=clean_cmd,
        sid_ref=sid_ref or "",
        session_uid=binding.session_uid if binding is not None else "",
        mutating=is_mut,
    )

    res = mock._dispatch_api_call(
        mgmt_name,
        clean_cmd,
        req,
        dom_name=dom_name,
        sid=sid,
        binding=binding,
        wait_for_task=wait_for_task,
    )

    log_entry["status_code"] = res.status_code
    log_entry["success"] = res.success
    log_entry["error_code"] = res.error_code
    if clean_cmd == "login" and res.success and isinstance(res.data, dict):
        new_sid = str(res.data.get("sid") or "")
        new_binding = mock._sid_bindings.get(new_sid)
        if new_binding is not None:
            log_entry["sid_ref"] = new_binding.sid_ref
            log_entry["session_uid"] = new_binding.session_uid
            log_entry["read_only_session"] = new_binding.read_only
            span_attrs(sid_ref=new_binding.sid_ref, session_uid=new_binding.session_uid)

    span_attrs(status_code=res.status_code, success=res.success, error_code=res.error_code or "")
    if not res.success:
        span = trace.get_current_span()
        span.set_status(Status(StatusCode.ERROR, res.error_code or "api_error"))
    return res


__all__ = [
    "assert_command_called",
    "assert_command_not_called",
    "assert_no_full_object_scans",
    "assert_no_global_mutations",
    "clear_api_hooks",
    "clear_mock_faults",
    "configure_mock_faults",
    "execute_api_call",
    "filter_calls",
    "handle_testing_cli_override",
    "handle_testing_faults",
    "handle_testing_profile",
    "handle_testing_seed",
    "is_loopback_host",
    "patch_gateway_attributes",
    "rebuild_contract_checker",
    "register_api_hook",
    "rewrite_server_ips",
    "set_mock_profile",
]
