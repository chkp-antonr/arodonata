"""File-backed `GatewayCliPort` replay adapter for gateway SSH and VSX route collection."""

from __future__ import annotations

import base64
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import GatewayCliPort

from ._cli_hooks import (
    CliCallContext,
    CliCommandHandler,
    CliCommandOverride,
    CliHookResult,
    CliOverrideKey,
    CliPredicate,
    RegisteredCliHook,
    invoke_cli_hooks,
    match_runtime_cli_override,
    resolve_cli_command_output,
)
from ._overlays import (
    cli_search_dirs,
    resolve_legacy_cli_fixture,
    resolve_m2_cli_fixture,
    resolve_vsx_stat_fixture,
    validate_overlay_dirs,
)
from .dataset_generator import DEFAULT_DATASET_DIR, ensure_enterprise_raw_dataset

VSID_SCRIPT_RE = re.compile(r"(?:^|\n)vsid=(\d+)\b")
VS_NAME_SCRIPT_RE = re.compile(r"(?:^|\n)vs_name=([^\n]+)")
_EXEC_CMD_START_RE = re.compile(r"===ARODONATA_CMD_START\s+([A-Za-z0-9._-]+)===")
_GEXEC_B64_RE = re.compile(r"echo\s+([A-Za-z0-9+/=]+)\s+\|\s+base64\s+-d\s+\|\s+bash")


class FileReplayCliMock(GatewayCliPort):
    """File-backed `GatewayCliPort` replay adapter for gateway SSH route collection."""

    def __init__(
        self,
        dataset_dir: Path | str = DEFAULT_DATASET_DIR,
        *,
        fail_ssh_nodes: set[str] | None = None,
        fail_all_ssh: bool = False,
        overlay_dirs: Sequence[Path | str] = (),
    ) -> None:
        self._dataset_dir = ensure_enterprise_raw_dataset(dataset_dir)
        self._overlay_dirs: tuple[Path, ...] = validate_overlay_dirs(overlay_dirs)
        self._cli_dir = self._dataset_dir / "cli"
        self._cli_dirs: tuple[Path, ...] = cli_search_dirs(self._dataset_dir, self._overlay_dirs)
        # Default branch gateways that fail SSH so cprid `run-script` fallback is exercised
        self.fail_ssh_nodes: set[str] = (
            set(fail_ssh_nodes) if fail_ssh_nodes is not None else {"br-reg-gw-138", "br-reg-gw-139", "br-reg-gw-140"}
        )
        self._initial_fail_ssh_nodes: frozenset[str] = frozenset(self.fail_ssh_nodes)
        self.fail_all_ssh: bool = bool(fail_all_ssh)
        self._initial_fail_all_ssh: bool = self.fail_all_ssh
        self._cli_overrides: dict[tuple[str, int], str] = {}
        self._bundle_overrides: dict[str, str] = {}
        self._sgm_command_overrides: dict[str, dict[str, list[tuple[int, str, str, str, int]]]] = {}
        self._command_overrides: dict[CliOverrideKey, CliCommandOverride] = {}
        self._command_handlers: list[RegisteredCliHook] = []
        self.cli_call_counts: Counter[tuple[str, int]] = Counter()
        self.node_call_counts: Counter[str] = Counter()
        self.cli_call_log: list[dict[str, Any]] = []

    def set_command_override(
        self,
        node_name: str,
        stdout: str,
        *,
        stderr: str = "",
        exit_code: int = 0,
        vsid: int | None = None,
        sgm_id: str | None = None,
        command_key: str | None = None,
    ) -> None:
        """Set a runtime CLI/CPRID override keyed by `(node_name, vsid, sgm_id, command_key)`."""
        key: CliOverrideKey = (node_name, int(vsid) if vsid is not None else None, sgm_id, command_key)
        self._command_overrides[key] = CliCommandOverride(
            node_name=node_name,
            stdout=stdout,
            stderr=stderr,
            exit_code=int(exit_code),
            vsid=int(vsid) if vsid is not None else None,
            sgm_id=sgm_id,
            command_key=command_key,
        )

    def clear_command_overrides(
        self,
        *,
        node_name: str | None = None,
        vsid: int | None = None,
        sgm_id: str | None = None,
        command_key: str | None = None,
        clear_all: bool = False,
    ) -> None:
        """Clear a specific runtime CLI/CPRID override or all runtime overrides."""
        if clear_all or node_name is None:
            self._command_overrides.clear()
            return
        key: CliOverrideKey = (node_name, int(vsid) if vsid is not None else None, sgm_id, command_key)
        self._command_overrides.pop(key, None)

    def register_cli_command_handler(
        self,
        handler: CliCommandHandler,
        *,
        command_key: str | None = None,
        node_name: str | None = None,
        predicate: CliPredicate | None = None,
    ) -> None:
        """Register a unified SSH/CPRID CLI command hook evaluated in LIFO order."""
        if not callable(handler):
            raise TypeError("CLI command handler must be callable.")
        self._command_handlers.append(
            RegisteredCliHook(
                handler=handler,
                command_key=command_key,
                node_name=node_name,
                predicate=predicate,
            )
        )

    def clear_cli_command_handlers(self) -> None:
        """Remove all registered unified CLI command hooks."""
        self._command_handlers.clear()

    def reset_counters(self) -> None:
        """Clear all CLI execution counters and logs."""
        self.cli_call_counts.clear()
        self.node_call_counts.clear()
        self.cli_call_log.clear()

    def set_cli_stdout(self, node_name: str, vsid: int, stdout: str) -> None:
        """Override the raw CLI stdout returned for `(node_name, vsid)` in memory."""
        self._cli_overrides[(node_name, int(vsid))] = stdout

    def set_bundle_stdout(self, node_name: str, stdout: str) -> None:
        """Override the full multi-SGM/bundle stdout returned for `node_name`."""
        self._bundle_overrides[node_name] = stdout

    def set_sgm_command_output(
        self,
        node_name: str,
        sgm_id: str,
        command_key: str,
        stdout: str,
        *,
        vsid: int = 0,
        vs_name: str = "",
        exit_code: int = 0,
    ) -> None:
        """Register synthetic per-SGM/per-VS command output for `GatewayCommandBundle` replay tests."""
        by_sgm = self._sgm_command_overrides.setdefault(node_name, {})
        entries = by_sgm.setdefault(sgm_id, [])
        entries.append((int(vsid), vs_name, command_key, stdout, int(exit_code)))

    def render_exec_bundle_stdout(
        self,
        node_name: str,
        command: str,
        *,
        transport: Literal["ssh", "cprid"] = "ssh",
        vsid: int = 0,
        sgm_id: str = "local",
        domain: str | None = None,
        script_type: str | None = None,
        script_name: str | None = None,
        args: str = "",
    ) -> str:
        """Render a synthetic `GatewayCommandBundle` execution output honoring unified precedence."""
        cmd_keys = self._extract_exec_command_keys(command)

        # Tier 1 & 2: check per-key runtime overrides or registered CLI hooks first
        key_hits: dict[str, CliHookResult] = {}
        for key in cmd_keys:
            ctx = CliCallContext(
                node_name=node_name,
                command=command,
                transport=transport,
                vsid=vsid,
                sgm_id=sgm_id,
                command_key=key,
                script_type=script_type,
                script_name=script_name,
                args=args,
                domain=domain,
            )
            hit = match_runtime_cli_override(self._command_overrides, ctx) or invoke_cli_hooks(
                self._command_handlers, ctx
            )
            if hit is not None:
                key_hits[key] = hit

        if key_hits:
            return self._render_resolved_bundle(
                node_name,
                cmd_keys,
                key_hits,
                vsid=vsid,
                sgm_id=sgm_id,
            )

        # Tier 3: legacy bundle and SGM overrides
        if node_name in self._bundle_overrides:
            return self._bundle_overrides[node_name]

        by_sgm = self._sgm_command_overrides.get(node_name)
        if by_sgm:
            lines: list[str] = ["===ARODONATA_EXEC_BUNDLE_START==="]
            gexec_sgms: list[tuple[str, list[tuple[int, str, str, str, int]]]] = []
            for cur_sgm, entries in by_sgm.items():
                if cur_sgm in ("local", "global"):
                    lines.append(f"===ARODONATA_SGM_START id={cur_sgm}===")
                    lines.extend(self._format_sgm_entries(entries))
                    lines.append("===ARODONATA_SGM_END===")
                else:
                    gexec_sgms.append((cur_sgm, entries))
            if gexec_sgms:
                lines.append("===ARODONATA_GEXEC_START===")
                for cur_sgm, entries in gexec_sgms:
                    for inner_line in self._format_sgm_entries(entries):
                        lines.append(f"[{cur_sgm}] {inner_line}")
                lines.append("===ARODONATA_GEXEC_END===")
            lines.append("===ARODONATA_EXEC_BUNDLE_END===")
            return "\n".join(lines) + "\n"

        # Tier 4 & 5: M2 command-keyed disk fixtures -> legacy fallback
        return self._render_resolved_bundle(node_name, cmd_keys, {}, vsid=vsid, sgm_id=sgm_id)

    def _render_resolved_bundle(
        self,
        node_name: str,
        cmd_keys: list[str],
        key_hits: dict[str, CliHookResult],
        *,
        vsid: int = 0,
        sgm_id: str = "local",
    ) -> str:
        fallback_text = (self.get_raw_cli_stdout(node_name, vsid) or f"replay-ok:{node_name}").rstrip()
        lines = [
            "===ARODONATA_EXEC_BUNDLE_START===",
            f"===ARODONATA_SGM_START id={sgm_id}===",
            f"===ARODONATA_VS_START vsid={vsid} name={'VS0' if vsid == 0 else f'VS_{vsid}'}===",
        ]
        for key in cmd_keys or ["default"]:
            hit = key_hits.get(key)
            if hit is not None:
                text = hit.stdout.rstrip("\n")
                rc = hit.exit_code
            else:
                m2_disk = resolve_m2_cli_fixture(
                    self._cli_dirs,
                    node_name=node_name,
                    command_key=key,
                    vsid=vsid,
                    sgm_id=sgm_id,
                )
                text = m2_disk.rstrip("\n") if m2_disk is not None else fallback_text
                rc = 0
            lines.append(f"===ARODONATA_CMD_START {key}===")
            if text:
                lines.append(text)
            lines.append(f"===ARODONATA_CMD_END {key} rc={rc}===")
        lines.extend(
            [
                "===ARODONATA_VS_END===",
                "===ARODONATA_SGM_END===",
                "===ARODONATA_EXEC_BUNDLE_END===",
            ]
        )
        return "\n".join(lines) + "\n"

    @staticmethod
    def _format_sgm_entries(entries: list[tuple[int, str, str, str, int]]) -> list[str]:
        by_vs: dict[tuple[int, str], list[tuple[str, str, int]]] = defaultdict(list)
        for vsid, vs_name, key, stdout, rc in entries:
            eff_name = vs_name or (f"VS_{vsid}" if vsid > 0 else "VS0")
            by_vs[(vsid, eff_name)].append((key, stdout, rc))

        lines: list[str] = []
        for (vsid, vs_name), cmds in by_vs.items():
            if vsid >= 0:
                lines.append(f"===ARODONATA_VS_START vsid={vsid} name={vs_name}===")
            for key, stdout, rc in cmds:
                lines.append(f"===ARODONATA_CMD_START {key}===")
                if stdout:
                    lines.extend(stdout.rstrip("\n").splitlines())
                lines.append(f"===ARODONATA_CMD_END {key} rc={rc}===")
            if vsid >= 0:
                lines.append("===ARODONATA_VS_END===")
        return lines

    @staticmethod
    def _extract_exec_command_keys(command: str) -> list[str]:
        keys = _EXEC_CMD_START_RE.findall(command)
        for b64_tok in _GEXEC_B64_RE.findall(command):
            try:
                decoded = base64.b64decode(b64_tok).decode("utf-8", errors="replace")
                keys.extend(_EXEC_CMD_START_RE.findall(decoded))
            except Exception:
                pass
        deduped: list[str] = []
        for key in keys:
            if key not in deduped:
                deduped.append(key)
        return deduped

    def get_raw_cli_stdout(self, node_name: str, vsid: int | None = 0) -> str | None:
        """Return the raw CLI stdout for `(node_name, vsid)` from memory override or layered disk fixture."""
        eff_vsid = int(vsid) if vsid is not None else 0
        key = (node_name, eff_vsid)
        if key in self._cli_overrides:
            return self._cli_overrides[key]
        return resolve_legacy_cli_fixture(self._cli_dirs, node_name=node_name, vsid=eff_vsid)

    def resolve_vsid_from_stat(self, node_name: str, vs_name: str) -> int | None:
        """Emulate `vsx stat -l` awk resolution of `vs_name` -> `vsid` on `node_name` (`VS0`)."""
        stat_text = resolve_vsx_stat_fixture(self._cli_dirs, node_name=node_name)
        if stat_text is None:
            return None
        current_id: int | None = None
        clean_target = vs_name.strip().strip("'\"")
        for raw_line in stat_text.splitlines():
            line = raw_line.strip()
            if line.startswith("VSID:"):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        current_id = int(parts[1])
                    except ValueError:
                        current_id = None
            elif line.startswith("Name:"):
                parts = line.split(None, 1)
                if len(parts) >= 2 and parts[1].strip() == clean_target and current_id is not None:
                    return current_id
        return None

    def list_virtual_systems(self, node_name: str) -> list[tuple[int, str]]:
        """Return list of `(vsid, vs_name)` for all non-switch Virtual Systems on `node_name`."""
        stat_text = resolve_vsx_stat_fixture(self._cli_dirs, node_name=node_name)
        results: list[tuple[int, str]] = []
        seen_vsids: set[int] = set()

        if stat_text is not None:
            current_id: int | None = None
            current_name: str | None = None
            current_type: str | None = None

            def _flush() -> None:
                nonlocal current_id, current_name, current_type
                if (
                    current_id is not None
                    and current_id > 0
                    and current_id != 500
                    and current_id not in seen_vsids
                    and (not current_type or "switch" not in current_type.lower())
                ):
                    eff_name = current_name or f"VS_{current_id}"
                    results.append((current_id, eff_name))
                    seen_vsids.add(current_id)
                current_id = None
                current_name = None
                current_type = None

            for raw_line in stat_text.splitlines():
                line = raw_line.strip()
                if line.startswith("VSID:"):
                    _flush()
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            current_id = int(parts[1])
                        except ValueError:
                            current_id = None
                elif line.startswith("Name:"):
                    parts = line.split(None, 1)
                    current_name = parts[1].strip() if len(parts) >= 2 else None
                elif line.startswith("Type:"):
                    parts = line.split(None, 1)
                    current_type = parts[1].strip() if len(parts) >= 2 else None
            _flush()

        for n_name, v_id in self._cli_overrides:
            if n_name == node_name and v_id > 0 and v_id not in seen_vsids:
                results.append((v_id, f"VS_{v_id}"))
                seen_vsids.add(v_id)

        results.sort(key=lambda item: item[0])
        return results

    async def execute_command(
        self,
        target: GatewayCliTarget,
        command: str,
        *,
        timeout: float = 30.0,
    ) -> GatewayCliResult:
        """Validate the incoming route-collection bash script and return raw CLI output from `cli/`."""
        _ = timeout
        node_name = target.node_name
        self.node_call_counts[node_name] += 1

        if self.fail_all_ssh or node_name in self.fail_ssh_nodes or target.gateway_name in self.fail_ssh_nodes:
            self.cli_call_log.append(
                {
                    "node_name": node_name,
                    "gateway_name": target.gateway_name,
                    "vsid": target.vsid,
                    "vs_name": target.vs_name,
                    "status": "ssh_failed",
                }
            )
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr=f"ssh: connect to host {target.node_ipv4 or node_name} port 22: Connection timed out",
                exit_code=255,
                executor="ssh",
                error_message=f"SSH connection timed out to {node_name}",
            )

        if "===ARODONATA_EXEC_BUNDLE_START===" in command:
            eff_vsid = int(target.vsid) if target.vsid is not None else 0
            bundle_out = self.render_exec_bundle_stdout(
                node_name,
                command,
                transport="ssh",
                vsid=eff_vsid,
            )
            self.cli_call_counts[(node_name, eff_vsid)] += 1
            self.cli_call_log.append(
                {
                    "node_name": node_name,
                    "gateway_name": target.gateway_name,
                    "vsid": eff_vsid,
                    "vs_name": target.vs_name,
                    "status": "ok",
                    "exec_bundle": True,
                }
            )
            return GatewayCliResult(
                success=True,
                stdout=bundle_out,
                stderr="",
                exit_code=0,
                executor="ssh",
                bundle_stdout=bundle_out,
            )

        if "===ARODONATA_VSX_BUNDLE_START===" in command:
            vs_list = self.list_virtual_systems(node_name)
            if vs_list:
                bundle_parts = ["===ARODONATA_VSX_BUNDLE_START===\n"]
                for vid, vname in vs_list:
                    self.cli_call_counts[(node_name, vid)] += 1
                    v_out = self.get_raw_cli_stdout(node_name, vid)
                    bundle_parts.append(f"===ARODONATA_VS_START vsid={vid} name={vname}===\n")
                    if v_out is not None:
                        bundle_parts.append(v_out.rstrip() + "\n")
                    else:
                        bundle_parts.append(
                            f"===ARODONATA_VS_ERROR vsid={vid} name={vname} error=vsenv {vid} failed===\n"
                        )
                    bundle_parts.append("===ARODONATA_VS_END===\n")
                bundle_parts.append("===ARODONATA_VSX_BUNDLE_END===\n")
                bundle_out = "".join(bundle_parts)
                self.cli_call_log.append(
                    {
                        "node_name": node_name,
                        "gateway_name": target.gateway_name,
                        "vsid": None,
                        "vs_name": target.vs_name,
                        "status": "ok",
                        "vsx_bundle": True,
                    }
                )
                return GatewayCliResult(
                    success=True,
                    stdout=bundle_out,
                    stderr="",
                    exit_code=0,
                    executor="ssh",
                    bundle_stdout=bundle_out,
                )

        resolved_vsid = 0
        prepend_resolved_marker = False
        m_vsid = VSID_SCRIPT_RE.search(command)
        m_vs_name = VS_NAME_SCRIPT_RE.search(command)

        if m_vsid is not None:
            resolved_vsid = int(m_vsid.group(1))
            if 'vsenv "$vsid"' not in command or "CTX%05d" not in command:
                return GatewayCliResult(
                    success=False,
                    stdout="_vs_error=missing vsenv or CTX%05d check in script\n",
                    stderr="Invalid VSX script structure",
                    exit_code=1,
                    executor="ssh",
                    error_message="_vs_error=missing vsenv or CTX%05d check in script",
                )
        elif m_vs_name is not None:
            raw_vs_name = m_vs_name.group(1).strip()
            if "vsx stat -l" not in command or 'vsenv "$vsid"' not in command or "CTX%05d" not in command:
                return GatewayCliResult(
                    success=False,
                    stdout="_vs_error=missing vsx stat -l or vsenv check in script\n",
                    stderr="Invalid VSX stat script structure",
                    exit_code=1,
                    executor="ssh",
                    error_message="_vs_error=missing vsx stat -l or vsenv check in script",
                )
            vsid_lookup = self.resolve_vsid_from_stat(node_name, raw_vs_name)
            if vsid_lookup is None or vsid_lookup <= 0:
                clean_vs = raw_vs_name.strip("'\"")
                err_out = f"_vs_error=unable to resolve vsid for {clean_vs}\n"
                return GatewayCliResult(
                    success=False,
                    stdout=err_out,
                    stderr=err_out.strip(),
                    exit_code=1,
                    executor="ssh",
                    error_message=err_out.strip(),
                )
            resolved_vsid = vsid_lookup
            prepend_resolved_marker = True

        self.cli_call_counts[(node_name, resolved_vsid)] += 1
        self.cli_call_log.append(
            {
                "node_name": node_name,
                "gateway_name": target.gateway_name,
                "vsid": resolved_vsid,
                "vs_name": target.vs_name,
                "status": "ok",
            }
        )

        ctx = CliCallContext(
            node_name=node_name,
            command=command,
            transport="ssh",
            vsid=resolved_vsid,
            vs_name=target.vs_name,
            sgm_id=None,
            command_key=None,
        )
        resolved_hook = resolve_cli_command_output(self, ctx)
        if resolved_hook is None:
            err_msg = f"_vs_error=vsenv {resolved_vsid} failed\n" if resolved_vsid > 0 else "No CLI fixture found"
            return GatewayCliResult(
                success=False,
                stdout=err_msg if resolved_vsid > 0 else "",
                stderr=err_msg,
                exit_code=1,
                executor="ssh",
                error_message=err_msg.strip(),
            )

        stdout = resolved_hook.stdout
        if prepend_resolved_marker and f"===ARODONATA_VSID_RESOLVED={resolved_vsid}===" not in stdout:
            stdout = f"===ARODONATA_VSID_RESOLVED={resolved_vsid}===\n{stdout}"

        ok = resolved_hook.exit_code == 0
        return GatewayCliResult(
            success=ok,
            stdout=stdout,
            stderr=resolved_hook.stderr,
            exit_code=resolved_hook.exit_code,
            executor="ssh",
            error_message=(resolved_hook.stderr or stdout).strip() if not ok else None,
        )
