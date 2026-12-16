"""File-backed Check Point Management API and Gateway CLI replay adapters (`replay_mock.py`)."""

from __future__ import annotations

import copy
import warnings
from collections import Counter
from collections.abc import Awaitable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from arodonata.adapters.checkpoint.pager import DEFAULT_PAGE_LIMIT, PageStopPredicate, paginate_objects
from arodonata.core.context import AuthContext
from arodonata.core.errors import REDACTED_PLACEHOLDER, SessionError
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.ports import ApiPort
from arodonata.core.primitives import validate_command_name
from arodonata.core.telemetry import span_attrs, traced
from arodonata.testing import _replay_logs as _rl
from arodonata.testing import _replay_state as _rs
from arodonata.testing import _testing_control as _tc
from arodonata.testing._emulator_models import (
    ApiHookHandler,
    CommandOverrideHandler,
    PublishedDelta,
    RegisteredApiHook,
    ReplayStateSnapshot,
    SidBinding,
    WorkSession,
)
from arodonata.testing._emulator_projection import paginate_items, project_replay_details_level
from arodonata.testing._extensions import MockExtension
from arodonata.testing._faults import ApiFaultRule, MockFaultState
from arodonata.testing._replay_cli import FileReplayCliMock
from arodonata.testing._replay_dispatch import apply_domain_mutation, dispatch_api_call
from arodonata.testing.dataset_generator import DEFAULT_DATASET_DIR, ensure_enterprise_raw_dataset
from arodonata.testing.profiles import MDSM_DEFAULT, ServerKind, ServerProfile, TransportProfile

if TYPE_CHECKING:
    from arodonata.testing.contract import ApiContractChecker


class FileReplayApiMock(ApiPort):
    """File-backed `ApiPort` replay adapter emulating Check Point MDSM and CMA domains from disk fixtures."""

    _cli_mock: FileReplayCliMock
    allow_one_time_script: bool = True
    allow_repository_script: bool = True
    _log_state: Any = None
    _manifest: dict[str, Any]
    _show_domains: dict[str, Any]
    _show_global_domain: dict[str, Any]
    _show_mdss: dict[str, Any]
    _domain_data: dict[str, dict[str, Any]]
    _node_uid_to_name: dict[str, str]
    _show_global_assignments: list[dict[str, Any]]
    _initial_domain_data: dict[str, dict[str, Any]]
    _initial_global_assignments: list[dict[str, Any]]
    _dirty_domains: set[str]
    _domain_generation: Counter[str]
    _tasks: dict[str, dict[str, Any]]
    _sid_bindings: dict[str, SidBinding]
    _work_sessions: dict[str, WorkSession]
    _published_session_by_domain: dict[str, str]
    _published_deltas: dict[str, list[PublishedDelta]]
    _profile: ServerProfile = MDSM_DEFAULT
    _initial_profile: ServerProfile = MDSM_DEFAULT
    _transport_profile: TransportProfile | None = None
    _initial_transport_profile: TransportProfile | None = None
    _overlay_dirs: tuple[Path, ...] = ()
    _logs_dirs: tuple[Path, ...] = ()
    _extensions: tuple[MockExtension, ...] = ()
    _contract_checker: ApiContractChecker | None = None
    _api_version: str = MDSM_DEFAULT.api_version
    _enforce_api_contract: bool = True
    _command_overrides: dict[str, CommandOverrideHandler] | None = None
    _api_hooks: list[RegisteredApiHook] | tuple[RegisteredApiHook, ...] = ()
    _fault_state: MockFaultState | None = None
    _initial_allow_one_time_script: bool
    _initial_allow_repository_script: bool
    _initial_manage_repository_scripts: str
    _initial_encode_repository_script_body_base64: bool
    _initial_api_version: str
    _initial_enforce_api_contract: bool
    _sid_seq: int
    _task_seq: int
    _session_seq: int
    _uid_seq: int
    _ts_seq: int

    def __init__(
        self,
        dataset_dir: Path | str = DEFAULT_DATASET_DIR,
        *,
        cli_mock: FileReplayCliMock | None = None,
        allow_one_time_script: bool | None = None,
        allow_repository_script: bool | None = None,
        manage_repository_scripts: str | None = None,
        encode_repository_script_body_base64: bool = False,
        profile: ServerProfile | str | None = None,
        transport_profile: TransportProfile | str | None = None,
        api_version: str | None = None,
        enforce_api_contract: bool = True,
        overlay_dirs: Sequence[Path | str] = (),
        extensions: Sequence[MockExtension] = (),
    ) -> None:
        self._dataset_dir = ensure_enterprise_raw_dataset(dataset_dir)
        self._manage_repository_scripts: str = "write"
        self.encode_repository_script_body_base64: bool = bool(encode_repository_script_body_base64)
        self.api_call_counts: Counter[tuple[str, str]]
        self.api_query_counts: Counter[tuple[str, str]]
        self.command_counts: Counter[str]
        self.gateway_detail_queries: list[tuple[str, str, str]]
        self.call_log: list[dict[str, Any]]
        _rs.initialize_mock_runtime(
            self,
            profile=profile,
            transport_profile=transport_profile,
            api_version=api_version,
            enforce_api_contract=enforce_api_contract,
            overlay_dirs=overlay_dirs,
            extensions=extensions,
            cli_mock=cli_mock,
            allow_one_time_script=allow_one_time_script,
            allow_repository_script=allow_repository_script,
            manage_repository_scripts=manage_repository_scripts,
        )
        if not self._enforce_api_contract:
            warnings.warn(
                "FileReplayApiMock(enforce_api_contract=False) is deprecated and will be removed in v2.11.0.",
                DeprecationWarning,
                stacklevel=2,
            )

    def __repr__(self) -> str:
        return (
            f"FileReplayApiMock(dataset_dir={self._dataset_dir!s}, "
            f"domains={len(self._domain_data)}, active_sessions={sum(1 for b in self._sid_bindings.values() if b.active)})"
        )

    @property
    def dataset_dir(self) -> Path:
        """Path to the backing `enterprise_raw_dataset` fixture directory."""
        return self._dataset_dir

    @property
    def cli_mock(self) -> FileReplayCliMock:
        """Associated `FileReplayCliMock` instance."""
        return self._cli_mock

    @property
    def manage_repository_scripts(self) -> str:
        """Repository script RBAC mode (`'write'`, `'read'`, or `'none'`)."""
        return self._manage_repository_scripts

    @manage_repository_scripts.setter
    def manage_repository_scripts(self, value: str) -> None:
        valid_modes: Final[frozenset[str]] = frozenset({"write", "read", "none"})
        clean = str(value).strip()
        if clean not in valid_modes:
            raise ValueError(f"Invalid manage_repository_scripts={value!r}: expected one of {sorted(valid_modes)}.")
        self._manage_repository_scripts = clean

    @property
    def manifest(self) -> dict[str, Any]:
        """Loaded `manifest.json` metadata dictionary."""
        return self._manifest

    @property
    def profile(self) -> ServerProfile:
        """Configured immutable server profile for this mock adapter."""
        return self._profile

    @property
    def transport_profile(self) -> TransportProfile | None:
        """Configured orthogonal transport profile for this mock adapter, if any."""
        return self._transport_profile

    @property
    def overlay_dirs(self) -> tuple[Path, ...]:
        """Ordered declarative dataset overlay directories layered over `dataset_dir`."""
        return self._overlay_dirs

    @property
    def logs_dirs(self) -> tuple[Path, ...]:
        """Resolved `logs/` directories discovered across base dataset and overlays."""
        return self._logs_dirs

    @property
    def api_version(self) -> str:
        """Configured Check Point Management API version validated by this mock."""
        return self._api_version

    @property
    def enforce_api_contract(self) -> bool:
        """Whether incoming requests are validated against the versioned Check Point API schema."""
        return self._enforce_api_contract

    def reset_counters(self) -> None:
        """Reset all API and CLI call counters and logs."""
        self.api_call_counts.clear()
        self.api_query_counts.clear()
        self.command_counts.clear()
        self.gateway_detail_queries.clear()
        self.call_log.clear()
        self._cli_mock.reset_counters()

    # ------------------------------------------------------------------
    # State Snapshots, Reset, Session Inspection & Call-Log Assertions
    # ------------------------------------------------------------------

    def get_active_sid_binding(self, sid: str | None) -> SidBinding | None:
        """Return the active `SidBinding` for `sid`, or `None` if unknown or logged out."""
        if not sid:
            return None
        binding = self._sid_bindings.get(sid)
        if binding is None or not binding.active:
            return None
        return binding

    def _load_domain_files(self, dom_name: str) -> dict[str, Any]:
        return _rs.load_domain_files(self, dom_name)

    def _get_clean_domain_baseline(self, dom_name: str) -> dict[str, Any]:
        baseline = self._initial_domain_data.get(dom_name)
        if baseline is None:
            if dom_name in self._domain_data and dom_name not in self._dirty_domains:
                baseline = copy.deepcopy(self._domain_data[dom_name])
            else:
                baseline = self._load_domain_files(dom_name)
            self._initial_domain_data[dom_name] = baseline
        return baseline

    def _mark_domain_mutated(self, dom_name: str) -> None:
        self._get_clean_domain_baseline(dom_name)
        self._dirty_domains.add(dom_name)
        self._domain_generation[dom_name] += 1

    def snapshot_state(self) -> ReplayStateSnapshot:
        """Capture an in-memory snapshot of modified domains, sessions, locks, tasks, and CLI overrides."""
        return _rs.capture_snapshot(self)

    def restore_state(self, snapshot: ReplayStateSnapshot) -> None:
        """Restore emulator state rapidly from a previously captured `ReplayStateSnapshot`."""
        _rs.apply_snapshot(self, snapshot)

    def reset(self) -> None:
        """Reset all in-memory domain data, sessions, locks, tasks, counters, and CLI overrides to baseline."""
        _rs.reset_mock_state(self)

    def register_command_override(self, command: str, handler: CommandOverrideHandler) -> None:
        """Register a handler intercepting `command` after API contract validation and before built-in dispatch."""
        _rs.register_command_override(self, command, handler)

    def clear_command_overrides(self, command: str | None = None) -> None:
        """Clear a single command override or all registered command overrides."""
        _rs.clear_command_overrides(self, command)

    def set_profile(
        self,
        profile: ServerProfile | str,
        *,
        transport_profile: TransportProfile | str | None = None,
        reset_sessions: bool = True,
    ) -> None:
        """Switch active server profile, schema version, and transport toggles at runtime."""
        _tc.set_mock_profile(self, profile, transport_profile=transport_profile, reset_sessions=reset_sessions)

    def register_api_hook(self, handler: ApiHookHandler, *, commands: Iterable[str] | None = None) -> None:
        """Register a composable API middleware hook evaluated in LIFO order."""
        _tc.register_api_hook(self, handler, commands=commands)

    def clear_api_hooks(self) -> None:
        """Remove all registered composable API middleware hooks."""
        _tc.clear_api_hooks(self)

    def configure_faults(
        self,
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
        """Configure runtime SSH, CPRID, script-RBAC, and structured API fault injection rules."""
        _tc.configure_mock_faults(
            self,
            fail_all_ssh=fail_all_ssh,
            fail_ssh_nodes=fail_ssh_nodes,
            fail_cprid_nodes=fail_cprid_nodes,
            allow_one_time_script=allow_one_time_script,
            allow_repository_script=allow_repository_script,
            manage_repository_scripts=manage_repository_scripts,
            api_faults=api_faults,
            clear_existing=clear_existing,
        )

    def clear_faults(self) -> None:
        """Clear all active runtime faults and restore initial transport toggles."""
        _tc.clear_mock_faults(self)

    def patch_gateway_attributes(
        self, domain: str, gateway_name_or_uid: str, patch: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Deep-merge `patch` onto a gateway across summary and detail stores in memory."""
        return _tc.patch_gateway_attributes(self, domain, gateway_name_or_uid, patch)

    def seed_domain_object(self, domain: str, collection_command: str, obj: Mapping[str, Any]) -> dict[str, Any]:
        """Insert or replace an object in `domain`'s `collection_command` fixture bucket cleanly."""
        return _rs.seed_domain_object(self, domain, collection_command, obj)

    def get_calls(
        self,
        *,
        domain: str | None = None,
        command: str | None = None,
        mutating_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Return recorded `call_log` entries matching optional `domain`, `command`, and `mutating_only` filters."""
        return _tc.filter_calls(self, domain=domain, command=command, mutating_only=mutating_only)

    def assert_no_global_mutations(self) -> None:
        """Fail if any mutating API command targeted the `Global` domain."""
        _tc.assert_no_global_mutations(self)

    def assert_no_full_object_scans(
        self,
        commands: Iterable[str] = ("show-hosts", "show-networks", "show-address-ranges", "show-groups"),
    ) -> None:
        """Fail if any command in `commands` was invoked (e.g., to guard against uncached full-table scans)."""
        _tc.assert_no_full_object_scans(self, commands)

    def assert_command_called(self, command: str, *, domain: str | None = None, times: int | None = None) -> None:
        """Assert that `command` was called (optionally within `domain` and exact `times` count)."""
        _tc.assert_command_called(self, command, domain=domain, times=times)

    def assert_command_not_called(self, command: str, *, domain: str | None = None) -> None:
        """Assert that `command` was never called (optionally restricted to `domain`)."""
        _tc.assert_command_not_called(self, command, domain=domain)

    # ------------------------------------------------------------------
    # Internal Session, Timestamp & Overlay Helpers
    # ------------------------------------------------------------------

    def _next_timestamp_ms(self) -> int:
        self._ts_seq += 1000
        return self._ts_seq

    def _allocate_uid(self, prefix: str) -> str:
        self._uid_seq += 1
        clean = prefix.replace("-", "_")
        return f"uid-{clean}-{self._uid_seq:06d}"

    def _next_task_id(self) -> str:
        self._task_seq += 1
        return f"12345678-9999-4999-8999-{self._task_seq:012d}"

    def _allocate_repo_script_uid(self) -> str:
        self._uid_seq += 1
        return f"00000000-7777-4777-8777-{self._uid_seq:012d}"

    def _known_sids(self, extra_sid: str | None = None) -> set[str]:
        sids = set(self._sid_bindings.keys())
        if extra_sid:
            sids.add(extra_sid)
        return sids

    def _create_work_session(
        self,
        domain: str,
        *,
        user_name: str = "admin",
        name: str = "",
        description: str = "",
        application: str = "WEB_API",
        read_only: bool = False,
    ) -> WorkSession:
        return _rs.create_work_session(
            self,
            domain,
            user_name=user_name,
            name=name,
            description=description,
            application=application,
            read_only=read_only,
        )

    def _effective_domain_files(self, dom_name: str, binding: SidBinding | None) -> dict[str, Any] | None:
        if binding is not None and binding.active and binding.domain == dom_name:
            ws = self._work_sessions.get(binding.session_uid)
            if ws is not None and ws.state == "open" and ws.overlay_data is not None:
                return ws.overlay_data
        return self._domain_data.get(dom_name)

    def _ensure_overlay(self, ws: WorkSession) -> dict[str, Any]:
        if ws.overlay_data is None:
            published = self._domain_data.get(ws.domain, {})
            ws.base_snapshot = copy.deepcopy(published)
            ws.overlay_data = copy.deepcopy(published)
            ws.base_published_uid = self._published_session_by_domain.get(ws.domain, "")
            ws.base_domain_gen = self._domain_generation[ws.domain]
        return ws.overlay_data

    def _effective_all_domains(self, binding: SidBinding | None) -> dict[str, Mapping[str, Any]]:
        out: dict[str, Mapping[str, Any]] = {}
        for dom_n in self._domain_data:
            eff = self._effective_domain_files(dom_n, binding)
            if eff is not None:
                out[dom_n] = eff
        return out

    # ------------------------------------------------------------------
    # In-Memory Mutation Helpers for Step 6 Targeted Gateway Refresh
    # ------------------------------------------------------------------

    def update_gateway_interfaces(
        self, domain: str, gateway_name_or_uid: str, interfaces: list[dict[str, Any]]
    ) -> None:
        """Update the raw `interfaces` list for a single gateway across summary and detail payloads in memory."""
        _rs.update_gateway_interfaces(self, domain, gateway_name_or_uid, interfaces)

    def update_gateway_cli_stdout(self, node_name: str, stdout: str, *, vsid: int = 0) -> None:
        """Update the raw CLI routing stdout for `(node_name, vsid)` in the associated `FileReplayCliMock`."""
        self._cli_mock.set_cli_stdout(node_name, vsid, stdout)

    def bump_published_session(
        self,
        domain: str,
        *,
        new_session_uid: str,
        new_iso_time: str = "2026-11-09T12:00:00Z",
        new_posix_time: int = 1794225600000,
    ) -> None:
        """Simulate a new `publish` in `domain` by updating `show-last-published-session` and `show-sessions`."""
        _rs.bump_published_session(
            self,
            domain,
            new_session_uid=new_session_uid,
            new_iso_time=new_iso_time,
            new_posix_time=new_posix_time,
        )

    # ------------------------------------------------------------------
    # Internal Command Dispatch
    # ------------------------------------------------------------------

    def _normalize_domain(self, domain: str | None) -> str:
        return _rs.normalize_mock_domain(self, domain)

    @staticmethod
    def _paginate_list(
        items: list[dict[str, Any]],
        payload: dict[str, Any],
        *,
        collection_key: str = "objects",
    ) -> dict[str, Any]:
        return paginate_items(
            items,
            payload,
            collection_key=collection_key,
            default_limit=DEFAULT_PAGE_LIMIT,
            default_details_level="standard",
            min_limit=0,
            projector=project_replay_details_level,
        )

    def _apply_domain_mutation(
        self,
        clean_cmd: str,
        req: Mapping[str, Any],
        *,
        dom_name: str,
        target_files: dict[str, Any],
        global_files: Mapping[str, Any],
        all_domains: Mapping[str, Mapping[str, Any]],
        user_name: str,
        locked_uids_out: set[str],
        override_now_ms: int | None = None,
    ) -> tuple[ApiCallResult, str | None] | None:
        return apply_domain_mutation(
            self,
            clean_cmd,
            req,
            dom_name=dom_name,
            target_files=target_files,
            global_files=global_files,
            all_domains=all_domains,
            user_name=user_name,
            locked_uids_out=locked_uids_out,
            override_now_ms=override_now_ms,
        )

    def _dispatch_api_call(
        self,
        mgmt_name: str,
        clean_cmd: str,
        req: dict[str, Any],
        *,
        dom_name: str,
        sid: str | None,
        binding: SidBinding | None,
        wait_for_task: bool,
    ) -> ApiCallResult:
        return dispatch_api_call(
            self, mgmt_name, clean_cmd, req, dom_name=dom_name, sid=sid, binding=binding, wait_for_task=wait_for_task
        )

    @traced
    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
        task_timeout: float | None = None,
    ) -> ApiCallResult:
        """Execute a single Check Point Management API command with stateful sessions, overlays, and OTEL spans."""
        _ = (server_ip, timeout, task_timeout)
        return _tc.execute_api_call(
            self, mgmt_name, command, payload, domain=domain, sid=sid, wait_for_task=wait_for_task
        )

    @traced
    async def api_query(
        self,
        mgmt_name: str,
        command: str,
        *,
        domain: str | None = None,
        details_level: str = "standard",
        payload: dict[str, Any] | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        stop_when: PageStopPredicate | None = None,
    ) -> ApiQueryResult:
        """Execute a continuity-verified paginated listing query via `paginate_objects`."""
        clean_cmd = validate_command_name(command)
        binding = self._sid_bindings.get(sid) if sid is not None else None
        dom_name = self._normalize_domain(domain if domain is not None else (binding.domain if binding else None))
        self.api_query_counts[(dom_name, clean_cmd)] += 1
        span_attrs(mgmt_name=mgmt_name, domain=dom_name, command=clean_cmd, details_level=details_level, limit=limit)

        async def _call_page(page_payload: dict[str, Any]) -> ApiCallResult:
            return await self.api_call(
                mgmt_name,
                clean_cmd,
                page_payload,
                domain=domain,
                sid=sid,
                server_ip=server_ip,
            )

        return await paginate_objects(
            clean_cmd,
            _call_page,
            details_level=details_level,
            payload=payload,
            limit=limit,
            stop_when=stop_when,
        )

    @traced
    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        """Open a registered stateful mock session and return `(sid, server_ip)`."""
        dom_name = self._normalize_domain(domain)
        login_payload = _rs.build_dedicated_login_payload(
            dom_name,
            domain,
            auth=auth,
            session_name=session_name,
            session_description=session_description,
            is_sms=(self._profile.kind == ServerKind.SMS),
        )
        res = await self.api_call(mgmt_name, "login", login_payload, domain=dom_name)
        new_sid = str(res.data.get("sid") or "") if isinstance(res.data, dict) else ""
        if not res.success or not new_sid:
            err_detail = res.error_message or res.error_code or f"HTTP {res.status_code}"
            raise SessionError(
                f"Failed to create dedicated session for domain {dom_name!r}: {err_detail}",
                known_sids=[new_sid] if new_sid else None,
            )
        span_attrs(mgmt_name=mgmt_name, domain=dom_name, sid_ref=REDACTED_PLACEHOLDER)
        return new_sid, "127.0.0.1"

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        """Log out a registered mock session identifier and clean up uncommitted work."""
        _ = server_ip

        async def _do_logout() -> bool:
            binding = self.get_active_sid_binding(sid)
            if binding is None:
                return False
            res = await self.api_call(mgmt_name, "logout", {}, domain=binding.domain, sid=sid)
            return res.success

        return _do_logout()

    def seed_logs(
        self, domain: str, entries: Sequence[Mapping[str, Any]], *, replace: bool = False
    ) -> list[dict[str, Any]]:
        """Append/upsert or replace in-memory `show-logs` entries for `domain`."""
        return _rl.seed_logs(self, domain, entries, replace=replace)

    def set_log_reference_time(self, reference_time: Any) -> Any:
        """Pin or clear the deterministic UTC clock for relative-age `show-logs` materialization."""
        return _rl.set_log_reference_time(self, reference_time)

    async def close(self, *, logout: bool | None = None) -> None:
        """Close the mock adapter, optionally logging out all active sessions."""
        if logout:
            for sid in [s for s, b in self._sid_bindings.items() if b.active]:
                await self.logout_sid("mds", sid)
        return None


__all__ = [
    "FileReplayApiMock",
    "FileReplayCliMock",
    "ReplayStateSnapshot",
    "ensure_enterprise_raw_dataset",
]
