"""Snapshot/restore, call-log assertions, and in-memory test mutation helpers for `FileReplayApiMock`."""

from __future__ import annotations

import copy
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from arodonata.api_reference.engine import DEFAULT_API_VERSION
from arodonata.core.primitives import validate_command_name

from ._cli_builtin_fixtures import build_gateway_metadata_from_domain_data
from ._emulator_models import (
    CommandOverrideHandler,
    ReplayStateSnapshot,
    SidBinding,
    WorkSession,
    format_domain_meta,
    sanitize_call_payload,
    summarize_payload,
)
from ._extensions import MockExtension, collect_extension_overlay_dirs, validate_extensions
from ._faults import MockFaultState
from ._overlays import (
    collect_logs_dirs,
    discover_domains,
    load_layered_domain_files,
    load_layered_json,
    validate_overlay_dirs,
)
from ._replay_logs import init_log_state, reset_log_state, restore_log_state, snapshot_log_state
from ._testing_control import rebuild_contract_checker
from .contract import ApiContractChecker
from .dataset_generator import ALL_DOMAINS
from .profiles import (
    MDSM_DEFAULT,
    ServerKind,
    ServerProfile,
    TransportProfile,
    resolve_mock_profile,
    resolve_transport_profile,
)

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock


def initialize_mock_runtime(
    mock: FileReplayApiMock,
    *,
    profile: ServerProfile | str | None,
    transport_profile: TransportProfile | str | None,
    api_version: str | None,
    enforce_api_contract: bool,
    overlay_dirs: Sequence[Path | str],
    extensions: Sequence[MockExtension],
    cli_mock: Any,
    allow_one_time_script: bool | None,
    allow_repository_script: bool | None,
    manage_repository_scripts: str | None,
) -> None:
    """Resolve profiles, overlays, extensions, contract checker, and runtime counters on `mock`."""
    from ._replay_cli import FileReplayCliMock

    resolved_profile = resolve_mock_profile(profile, api_version)
    resolved_transport = resolve_transport_profile(transport_profile, resolved_profile)
    validated_exts = validate_extensions(extensions)
    ext_overlays = collect_extension_overlay_dirs(validated_exts)
    explicit_overlays = validate_overlay_dirs(overlay_dirs)
    effective_overlays = (*ext_overlays, *explicit_overlays)

    mock._profile = resolved_profile
    mock._initial_profile = resolved_profile
    mock._transport_profile = resolved_transport
    mock._initial_transport_profile = resolved_transport
    mock._extensions = validated_exts
    mock._overlay_dirs = effective_overlays
    mock._logs_dirs = collect_logs_dirs(mock._dataset_dir, effective_overlays)

    if cli_mock is not None:
        mock._cli_mock = cli_mock
    else:
        fail_all = resolved_transport.fail_all_ssh if resolved_transport is not None else False
        fail_nodes = (
            set(resolved_transport.fail_ssh_nodes)
            if resolved_transport is not None and resolved_transport.fail_ssh_nodes is not None
            else None
        )
        mock._cli_mock = FileReplayCliMock(
            mock._dataset_dir,
            fail_ssh_nodes=fail_nodes,
            fail_all_ssh=fail_all,
            overlay_dirs=effective_overlays,
        )

    eff_one_time = (
        bool(allow_one_time_script)
        if allow_one_time_script is not None
        else (resolved_transport.allow_one_time_script if resolved_transport is not None else True)
    )
    eff_repo = (
        bool(allow_repository_script)
        if allow_repository_script is not None
        else (resolved_transport.allow_repository_script if resolved_transport is not None else True)
    )
    eff_manage_repo = (
        str(manage_repository_scripts)
        if manage_repository_scripts is not None
        else (resolved_transport.manage_repository_scripts if resolved_transport is not None else "write")
    )
    mock.allow_one_time_script = eff_one_time
    mock.allow_repository_script = eff_repo
    mock.manage_repository_scripts = eff_manage_repo

    mock._contract_checker = ApiContractChecker(api_version=resolved_profile.api_version)
    mock._api_version = mock._contract_checker.api_version
    mock._enforce_api_contract = bool(enforce_api_contract)
    mock._command_overrides = {}
    mock._api_hooks = []
    mock._fault_state = MockFaultState()
    mock._initial_allow_one_time_script = mock.allow_one_time_script
    mock._initial_allow_repository_script = mock.allow_repository_script
    mock._initial_manage_repository_scripts = mock._manage_repository_scripts
    mock._initial_encode_repository_script_body_base64 = mock.encode_repository_script_body_base64
    mock._initial_api_version = mock._api_version
    mock._initial_enforce_api_contract = mock._enforce_api_contract

    initialize_dataset_state(mock)
    if hasattr(mock._cli_mock, "attach_live_metadata_provider"):
        mock._cli_mock.attach_live_metadata_provider(
            lambda node_name: build_gateway_metadata_from_domain_data(mock._domain_data, node_name)
        )

    mock._sid_seq = 0
    mock._task_seq = 0
    mock._session_seq = 0
    mock._uid_seq = 0
    mock._ts_seq = 1794300000000

    mock.api_call_counts = Counter()
    mock.api_query_counts = Counter()
    mock.command_counts = Counter()
    mock.gateway_detail_queries = []
    mock.call_log = []

    for ext in validated_exts:
        ext.apply(mock)


def load_domain_files(mock: FileReplayApiMock, dom_name: str) -> dict[str, Any]:
    """Load all per-command JSON fixture files for `dom_name` across base dataset and overlays."""
    overlays = getattr(mock, "_overlay_dirs", ())
    if overlays:
        return load_layered_domain_files(dom_name, mock._dataset_dir, overlays)
    dom_dir = mock._dataset_dir / "domains" / dom_name
    dom_files: dict[str, Any] = {}
    if dom_dir.is_dir():
        for json_file in sorted(dom_dir.glob("*.json")):
            dom_files[json_file.stem] = json.loads(json_file.read_text(encoding="utf-8"))
    return dom_files


def _rebuild_node_uid_index(mock: FileReplayApiMock) -> None:
    mock._node_uid_to_name = {}
    for dom_files in mock._domain_data.values():
        gw_and_srv = dom_files.get("show-gateways-and-servers", {}).get("objects", [])
        for obj in gw_and_srv:
            if isinstance(obj, dict) and obj.get("uid") and obj.get("name"):
                mock._node_uid_to_name[str(obj["uid"])] = str(obj["name"])
                members = obj.get("cluster-member-names")
                if isinstance(members, list):
                    for m in members:
                        if isinstance(m, dict) and m.get("uid") and m.get("name"):
                            mock._node_uid_to_name[str(m["uid"])] = str(m["name"])


def initialize_dataset_state(mock: FileReplayApiMock) -> None:
    """Load MDS/domain JSON fixtures (with optional overlays) and index node UIDs and sessions."""
    overlays = getattr(mock, "_overlay_dirs", ())
    mock._manifest = load_layered_json(Path("manifest.json"), mock._dataset_dir, overlays, stem="manifest", default={})
    mock._show_domains = load_layered_json(
        Path("mds") / "show-domains.json", mock._dataset_dir, overlays, stem="show-domains", default={"objects": []}
    )
    mock._show_global_domain = load_layered_json(
        Path("mds") / "show-global-domain.json", mock._dataset_dir, overlays, stem="show-global-domain", default={}
    )
    mock._show_mdss = load_layered_json(
        Path("mds") / "show-mdss.json", mock._dataset_dir, overlays, stem="show-mdss", default={"objects": []}
    )
    domains = discover_domains(mock._dataset_dir, overlays, ALL_DOMAINS)
    mock._domain_data = {dom_name: load_domain_files(mock, dom_name) for dom_name in domains}
    _rebuild_node_uid_index(mock)

    raw_ga = load_layered_json(
        Path("mds") / "show-global-assignments.json",
        mock._dataset_dir,
        overlays,
        stem="show-global-assignments",
        default={"objects": []},
    )
    mock._show_global_assignments = list(raw_ga.get("objects", [])) if isinstance(raw_ga, dict) else []
    mock._initial_domain_data = {}
    mock._initial_global_assignments = copy.deepcopy(mock._show_global_assignments)
    mock._dirty_domains = set()
    mock._domain_generation = Counter()

    mock._tasks = {}
    mock._sid_bindings = {}
    mock._work_sessions = {}
    mock._published_session_by_domain = {}
    for dom_n, d_files in mock._domain_data.items():
        last_pub = d_files.get("show-last-published-session", {})
        if isinstance(last_pub, dict) and last_pub.get("uid"):
            mock._published_session_by_domain[dom_n] = str(last_pub["uid"])
    mock._published_deltas = {}
    init_log_state(mock)


def capture_snapshot(mock: FileReplayApiMock) -> ReplayStateSnapshot:
    """Capture an in-memory snapshot of modified domains, sessions, locks, tasks, and CLI overrides."""
    domain_copies = {
        dom_name: copy.deepcopy(mock._domain_data[dom_name])
        for dom_name in mock._dirty_domains
        if dom_name in mock._domain_data
    }
    cur_fs = mock.__dict__.get("_fault_state")
    return ReplayStateSnapshot(
        domain_copies=domain_copies,
        dirty_domains=set(domain_copies.keys()),
        work_sessions=copy.deepcopy(mock._work_sessions),
        sid_bindings=copy.deepcopy(mock._sid_bindings),
        published_session_by_domain=dict(mock._published_session_by_domain),
        published_deltas=copy.deepcopy(mock._published_deltas),
        tasks=copy.deepcopy(mock._tasks),
        show_global_assignments=copy.deepcopy(mock._show_global_assignments),
        counters={
            "sid_seq": mock._sid_seq,
            "task_seq": mock._task_seq,
            "session_seq": mock._session_seq,
            "uid_seq": mock._uid_seq,
            "ts_seq": mock._ts_seq,
        },
        cli_overrides=copy.deepcopy(mock._cli_mock._cli_overrides),
        fail_ssh_nodes=set(mock._cli_mock.fail_ssh_nodes),
        bundle_overrides=copy.deepcopy(mock._cli_mock._bundle_overrides),
        sgm_command_overrides=copy.deepcopy(mock._cli_mock._sgm_command_overrides),
        call_log=copy.deepcopy(mock.call_log),
        domain_generations=dict(mock._domain_generation),
        allow_one_time_script=mock.allow_one_time_script,
        allow_repository_script=mock.allow_repository_script,
        manage_repository_scripts=mock.manage_repository_scripts,
        encode_repository_script_body_base64=mock.encode_repository_script_body_base64,
        api_version=mock.api_version,
        enforce_api_contract=mock.enforce_api_contract,
        command_overrides=dict(mock.__dict__.get("_command_overrides") or {}),
        profile=mock._profile,
        transport_profile=mock._transport_profile,
        fail_all_ssh=mock._cli_mock.fail_all_ssh,
        cli_command_overrides=copy.deepcopy(mock._cli_mock._command_overrides),
        cli_command_handlers=list(mock._cli_mock._command_handlers),
        api_hooks=list(mock.__dict__.get("_api_hooks") or ()),
        fault_state=(cur_fs.copy() if isinstance(cur_fs, MockFaultState) else None),
        node_uid_to_name=dict(mock._node_uid_to_name),
        log_state=snapshot_log_state(mock),
    )


def apply_snapshot(mock: FileReplayApiMock, snapshot: ReplayStateSnapshot) -> None:
    """Restore emulator state rapidly from a previously captured `ReplayStateSnapshot`."""
    for dom_name in snapshot.dirty_domains | mock._dirty_domains:
        if dom_name in snapshot.domain_copies:
            mock._domain_data[dom_name] = copy.deepcopy(snapshot.domain_copies[dom_name])
        elif dom_name in mock._domain_data:
            mock._domain_data[dom_name] = copy.deepcopy(mock._get_clean_domain_baseline(dom_name))

    mock._dirty_domains = set(snapshot.dirty_domains)
    mock._domain_generation = Counter(snapshot.domain_generations)
    mock._work_sessions = copy.deepcopy(snapshot.work_sessions)
    mock._sid_bindings = copy.deepcopy(snapshot.sid_bindings)
    mock._published_session_by_domain = dict(snapshot.published_session_by_domain)
    mock._published_deltas = copy.deepcopy(snapshot.published_deltas)
    mock._tasks = copy.deepcopy(snapshot.tasks)
    mock._show_global_assignments = copy.deepcopy(snapshot.show_global_assignments)
    mock.allow_one_time_script = bool(snapshot.allow_one_time_script)
    mock.allow_repository_script = bool(snapshot.allow_repository_script)
    mock.manage_repository_scripts = str(snapshot.manage_repository_scripts)
    mock.encode_repository_script_body_base64 = bool(getattr(snapshot, "encode_repository_script_body_base64", False))
    restored_prof = getattr(snapshot, "profile", None)
    if isinstance(restored_prof, ServerProfile):
        mock._profile = restored_prof
    mock._transport_profile = getattr(snapshot, "transport_profile", None)
    restored_ver = str(getattr(snapshot, "api_version", DEFAULT_API_VERSION))
    if restored_ver != mock.api_version:
        mock._api_version = restored_ver
        mock._contract_checker = rebuild_contract_checker(mock, restored_ver)
    mock._enforce_api_contract = bool(getattr(snapshot, "enforce_api_contract", True))
    mock._command_overrides = dict(getattr(snapshot, "command_overrides", None) or {})
    mock._api_hooks = list(getattr(snapshot, "api_hooks", None) or ())
    snap_fs = getattr(snapshot, "fault_state", None)
    mock._fault_state = snap_fs.copy() if isinstance(snap_fs, MockFaultState) else MockFaultState()
    snap_nodes = getattr(snapshot, "node_uid_to_name", None)
    if isinstance(snap_nodes, dict) and snap_nodes:
        mock._node_uid_to_name = dict(snap_nodes)
    restore_log_state(mock, getattr(snapshot, "log_state", None))

    mock._sid_seq = snapshot.counters.get("sid_seq", mock._sid_seq)
    mock._task_seq = snapshot.counters.get("task_seq", mock._task_seq)
    mock._session_seq = snapshot.counters.get("session_seq", mock._session_seq)
    mock._uid_seq = snapshot.counters.get("uid_seq", mock._uid_seq)
    mock._ts_seq = snapshot.counters.get("ts_seq", mock._ts_seq)

    mock._cli_mock._cli_overrides = copy.deepcopy(snapshot.cli_overrides)
    mock._cli_mock.fail_ssh_nodes = set(snapshot.fail_ssh_nodes)
    mock._cli_mock.fail_all_ssh = bool(getattr(snapshot, "fail_all_ssh", False))
    mock._cli_mock._bundle_overrides = copy.deepcopy(snapshot.bundle_overrides)
    mock._cli_mock._sgm_command_overrides = copy.deepcopy(snapshot.sgm_command_overrides)
    mock._cli_mock._command_overrides = copy.deepcopy(getattr(snapshot, "cli_command_overrides", None) or {})
    mock._cli_mock._command_handlers = list(getattr(snapshot, "cli_command_handlers", None) or ())
    if hasattr(mock._cli_mock, "invalidate_gateway_index"):
        mock._cli_mock.invalidate_gateway_index()
    mock.call_log = copy.deepcopy(snapshot.call_log)
    mock.api_call_counts.clear()
    mock.command_counts.clear()
    mock.api_query_counts.clear()
    mock.gateway_detail_queries.clear()
    for entry in mock.call_log:
        if not isinstance(entry, dict):
            continue
        cmd = str(entry.get("command") or "")
        dom = str(entry.get("domain") or "")
        if cmd:
            mock.api_call_counts[(dom, cmd)] += 1
            mock.command_counts[cmd] += 1


def reset_mock_state(mock: FileReplayApiMock) -> None:
    """Reset all in-memory domain data, sessions, locks, tasks, counters, and CLI overrides to baseline."""
    for dom_name in list(mock._dirty_domains):
        if dom_name in mock._domain_data:
            mock._domain_data[dom_name] = copy.deepcopy(mock._get_clean_domain_baseline(dom_name))
    mock._dirty_domains.clear()
    mock._domain_generation.clear()
    mock._show_global_assignments = copy.deepcopy(mock._initial_global_assignments)
    mock._work_sessions.clear()
    mock._sid_bindings.clear()
    mock._published_deltas.clear()
    mock._tasks.clear()
    mock._published_session_by_domain.clear()
    for dom_n, d_files in mock._domain_data.items():
        last_pub = d_files.get("show-last-published-session", {})
        if isinstance(last_pub, dict) and last_pub.get("uid"):
            mock._published_session_by_domain[dom_n] = str(last_pub["uid"])
    mock._sid_seq = 0
    mock._task_seq = 0
    mock._session_seq = 0
    mock._uid_seq = 0
    mock._ts_seq = 1794300000000
    mock._cli_mock._cli_overrides.clear()
    mock._cli_mock._bundle_overrides.clear()
    mock._cli_mock._sgm_command_overrides.clear()
    mock._cli_mock._command_overrides.clear()
    mock._cli_mock._command_handlers.clear()
    if hasattr(mock._cli_mock, "invalidate_gateway_index"):
        mock._cli_mock.invalidate_gateway_index()
    mock._cli_mock.fail_ssh_nodes = set(mock._cli_mock._initial_fail_ssh_nodes)
    mock._cli_mock.fail_all_ssh = bool(getattr(mock._cli_mock, "_initial_fail_all_ssh", False))
    mock._profile = getattr(mock, "_initial_profile", MDSM_DEFAULT)
    mock._transport_profile = getattr(mock, "_initial_transport_profile", None)
    mock.allow_one_time_script = bool(getattr(mock, "_initial_allow_one_time_script", True))
    mock.allow_repository_script = bool(getattr(mock, "_initial_allow_repository_script", True))
    mock.manage_repository_scripts = str(getattr(mock, "_initial_manage_repository_scripts", "write"))
    mock.encode_repository_script_body_base64 = bool(
        getattr(mock, "_initial_encode_repository_script_body_base64", False)
    )
    init_ver = str(getattr(mock, "_initial_api_version", DEFAULT_API_VERSION))
    if init_ver != mock.api_version:
        mock._api_version = init_ver
        mock._contract_checker = rebuild_contract_checker(mock, init_ver)
    mock._enforce_api_contract = bool(getattr(mock, "_initial_enforce_api_contract", True))
    mock._command_overrides = {}
    mock._api_hooks = []
    cur_fs = mock.__dict__.get("_fault_state")
    if isinstance(cur_fs, MockFaultState):
        cur_fs.clear()
    else:
        mock._fault_state = MockFaultState()
    _rebuild_node_uid_index(mock)
    reset_log_state(mock)
    for ext in getattr(mock, "_extensions", ()):
        ext.apply(mock)
    mock.reset_counters()


def update_gateway_interfaces(
    mock: FileReplayApiMock,
    domain: str,
    gateway_name_or_uid: str,
    interfaces: list[dict[str, Any]],
) -> None:
    """Update the raw `interfaces` list for a single gateway across summary and detail payloads in memory."""
    mock._mark_domain_mutated(domain)
    dom_files = mock._domain_data[domain]
    target_uid: str | None = None
    target_name: str | None = None

    for obj in dom_files.get("show-gateways-and-servers", {}).get("objects", []):
        if obj.get("uid") == gateway_name_or_uid or obj.get("name") == gateway_name_or_uid:
            target_uid = str(obj["uid"])
            target_name = str(obj["name"])
            obj["interfaces"] = copy.deepcopy(interfaces)
            break

    for detail_cmd in ("show-simple-gateway", "show-simple-cluster", "show-generic-object"):
        store = dom_files.get(detail_cmd, {})
        for key in (gateway_name_or_uid, target_uid, target_name):
            if key and key in store:
                store[key]["interfaces"] = copy.deepcopy(interfaces)


def bump_published_session(
    mock: FileReplayApiMock,
    domain: str,
    *,
    new_session_uid: str,
    new_iso_time: str = "2026-11-09T12:00:00Z",
    new_posix_time: int = 1794225600000,
) -> None:
    """Simulate a new `publish` in `domain` by updating `show-last-published-session` and `show-sessions`."""
    mock._mark_domain_mutated(domain)
    mock._published_session_by_domain[domain] = new_session_uid
    dom_files = mock._domain_data[domain]
    new_sess = {
        "uid": new_session_uid,
        "name": f"session-{domain.lower()}-updated",
        "type": "session",
        "state": "published",
        "locks": 0,
        "published-changes": 1,
        "number-of-published-changes": 0,
        "publish-time": {"posix": new_posix_time, "iso-8601": new_iso_time},
        "last-login-was-at": {"posix": new_posix_time - 5000, "iso-8601": new_iso_time},
    }
    dom_files["show-last-published-session"] = copy.deepcopy(new_sess)
    sessions_list = dom_files.setdefault("show-sessions", {}).setdefault("objects", [])
    sessions_list.insert(0, copy.deepcopy(new_sess))
    dom_files["show-sessions"]["total"] = len(sessions_list)
    dom_files["show-sessions"]["to"] = len(sessions_list)


def create_work_session(
    mock: FileReplayApiMock,
    domain: str,
    *,
    user_name: str = "admin",
    name: str = "",
    description: str = "",
    application: str = "WEB_API",
    read_only: bool = False,
) -> WorkSession:
    """Allocate and register a new `WorkSession` inside `mock._work_sessions`."""
    mock._session_seq += 1
    ts_ms = mock._next_timestamp_ms()
    ws = WorkSession(
        uid=f"sess-{domain.lower().replace(' ', '-')}-{mock._session_seq:06d}",
        domain=domain,
        user_name=user_name,
        name=name,
        description=description,
        application=application,
        read_only=read_only,
        state="open",
        base_published_uid=mock._published_session_by_domain.get(domain, ""),
        created_time_posix=ts_ms,
        last_modify_posix=ts_ms,
        base_domain_gen=mock._domain_generation[domain],
        domain_meta=format_domain_meta(domain),
    )
    mock._work_sessions[ws.uid] = ws
    return ws


def build_dedicated_login_payload(
    dom_name: str,
    domain: str | None,
    *,
    auth: Any,
    session_name: str | None,
    session_description: str | None,
    is_sms: bool = False,
) -> dict[str, Any]:
    """Build a schema-valid `login` payload for `FileReplayApiMock.create_dedicated_session`."""
    user_name = str(auth.username) if auth is not None and getattr(auth, "username", None) else "admin"
    payload: dict[str, Any] = {"user": user_name}
    if not is_sms:
        payload["domain"] = "Global" if domain == "Global" else dom_name
    if auth is not None and getattr(auth, "api_key", None):
        payload["api-key"] = str(auth.api_key)
    elif auth is not None and getattr(auth, "password", None):
        payload["password"] = str(auth.password)
    else:
        payload["password"] = "mock-password"
    if session_name:
        payload["session-name"] = session_name
    if session_description:
        payload["session-description"] = session_description
    return payload


def build_call_log_entry(
    *,
    mgmt_name: str,
    dom_name: str,
    clean_cmd: str,
    is_mut: bool,
    sid_ref: str | None,
    binding: SidBinding | None,
    req: dict[str, Any],
    known_sids: set[str],
) -> dict[str, Any]:
    """Build a sanitized `call_log` dictionary for `FileReplayApiMock.api_call`."""
    return {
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


def normalize_mock_domain(mock: FileReplayApiMock, domain: str | None) -> str:
    """Resolve `domain` string/UID to canonical mock domain name (`System Data`, `Global`, or CMA)."""
    prof = mock._profile
    if prof.kind == ServerKind.SMS:
        if not domain or not domain.strip() or domain.strip() in ("System Data", "SMC User", prof.backing_domain):
            return str(prof.backing_domain)
        return domain.strip()
    if not domain or not domain.strip() or domain.strip() == "System Data":
        return "System Data"
    clean = domain.strip()
    if clean in mock._domain_data:
        return clean
    for d_obj in mock._show_domains.get("objects", []):
        if d_obj.get("uid") == clean or str(d_obj.get("name", "")).lower() == clean.lower():
            return str(d_obj["name"])
    if clean.lower() == "global" or mock._show_global_domain.get("uid") == clean:
        return "Global"
    return clean


def register_command_override(mock: FileReplayApiMock, command: str, handler: CommandOverrideHandler) -> None:
    """Register a handler intercepting `command` after API contract validation and before built-in dispatch."""
    clean_cmd = validate_command_name(command)
    if not callable(handler):
        raise TypeError(f"Command override handler for {clean_cmd!r} must be callable.")
    overrides = mock.__dict__.get("_command_overrides")
    if overrides is None:
        overrides = {}
        mock._command_overrides = overrides
    overrides[clean_cmd] = handler


def clear_command_overrides(mock: FileReplayApiMock, command: str | None = None) -> None:
    """Clear a single command override or all registered command overrides."""
    overrides = mock.__dict__.get("_command_overrides")
    if not overrides:
        return
    if command is None:
        overrides.clear()
        return
    overrides.pop(validate_command_name(command), None)


def seed_domain_object(
    mock: FileReplayApiMock,
    domain: str,
    collection_command: str,
    obj: Mapping[str, Any],
) -> dict[str, Any]:
    """Insert or replace an object in `domain`'s `collection_command` fixture bucket cleanly."""
    clean_cmd = validate_command_name(collection_command)
    if not clean_cmd.startswith("show-"):
        raise ValueError(f"collection_command must be a 'show-*' listing command, got {collection_command!r}.")
    if not isinstance(obj, Mapping):
        raise TypeError(f"seed_domain_object expects a mapping object, got {type(obj).__name__}.")
    dom_name = mock._normalize_domain(domain)
    if dom_name == "System Data" or dom_name not in mock._domain_data:
        raise ValueError(f"Cannot seed object into unsupported or unknown domain {domain!r} (resolved {dom_name!r}).")

    mock._mark_domain_mutated(dom_name)
    dom_files = mock._domain_data[dom_name]
    col_key_map = {
        "show-https-layers": "https-layers",
        "show-access-layers": "access-layers",
        "show-threat-layers": "threat-layers",
        "show-packages": "packages",
    }
    col_key = col_key_map.get(clean_cmd, "objects")
    bucket = dom_files.get(clean_cmd)
    if not isinstance(bucket, dict):
        bucket = {col_key: [], "from": 0, "to": 0, "total": 0}
        dom_files[clean_cmd] = bucket
    legacy_objs = bucket.pop("objects", None) if col_key != "objects" else None
    items = bucket.get(col_key)
    if not isinstance(items, list):
        items = legacy_objs if isinstance(legacy_objs, list) else []
        bucket[col_key] = items

    stored = copy.deepcopy(dict(obj))
    if not stored.get("uid"):
        stored["uid"] = mock._allocate_uid(str(stored.get("type") or clean_cmd.removeprefix("show-")))
    uid_val = str(stored["uid"])
    replaced = False
    for idx, existing in enumerate(items):
        if isinstance(existing, dict) and str(existing.get("uid") or "") == uid_val:
            items[idx] = stored
            replaced = True
            break
    if not replaced:
        items.append(stored)
    bucket["total"] = len(items)
    bucket["to"] = len(items)
    if items and not bucket.get("from"):
        bucket["from"] = 1

    if clean_cmd == "show-gateways-and-servers" and stored.get("name"):
        mock._node_uid_to_name[uid_val] = str(stored["name"])
        members = stored.get("cluster-member-names")
        if isinstance(members, list):
            for member in members:
                if isinstance(member, dict) and member.get("uid") and member.get("name"):
                    mock._node_uid_to_name[str(member["uid"])] = str(member["name"])
    return copy.deepcopy(stored)
