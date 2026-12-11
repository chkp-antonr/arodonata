"""File-backed `GatewayCliPort` replay adapter for gateway SSH and VSX route collection."""

from __future__ import annotations

import base64
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import GatewayCliPort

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
    ) -> None:
        self._dataset_dir = ensure_enterprise_raw_dataset(dataset_dir)
        self._cli_dir = self._dataset_dir / "cli"
        # Default branch gateways that fail SSH so cprid `run-script` fallback is exercised
        self.fail_ssh_nodes: set[str] = (
            set(fail_ssh_nodes) if fail_ssh_nodes is not None else {"br-reg-gw-138", "br-reg-gw-139", "br-reg-gw-140"}
        )
        self._initial_fail_ssh_nodes: frozenset[str] = frozenset(self.fail_ssh_nodes)
        self._cli_overrides: dict[tuple[str, int], str] = {}
        self._bundle_overrides: dict[str, str] = {}
        self._sgm_command_overrides: dict[str, dict[str, list[tuple[int, str, str, str, int]]]] = {}
        self.cli_call_counts: Counter[tuple[str, int]] = Counter()
        self.node_call_counts: Counter[str] = Counter()
        self.cli_call_log: list[dict[str, Any]] = []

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

    def render_exec_bundle_stdout(self, node_name: str, command: str) -> str:
        """Render a synthetic `GatewayCommandBundle` execution output for `node_name`."""
        if node_name in self._bundle_overrides:
            return self._bundle_overrides[node_name]

        by_sgm = self._sgm_command_overrides.get(node_name)
        if by_sgm:
            lines: list[str] = ["===ARODONATA_EXEC_BUNDLE_START==="]
            gexec_sgms: list[tuple[str, list[tuple[int, str, str, str, int]]]] = []
            for sgm_id, entries in by_sgm.items():
                if sgm_id in ("local", "global"):
                    lines.append(f"===ARODONATA_SGM_START id={sgm_id}===")
                    lines.extend(self._format_sgm_entries(entries))
                    lines.append("===ARODONATA_SGM_END===")
                else:
                    gexec_sgms.append((sgm_id, entries))
            if gexec_sgms:
                lines.append("===ARODONATA_GEXEC_START===")
                for sgm_id, entries in gexec_sgms:
                    for inner_line in self._format_sgm_entries(entries):
                        lines.append(f"[{sgm_id}] {inner_line}")
                lines.append("===ARODONATA_GEXEC_END===")
            lines.append("===ARODONATA_EXEC_BUNDLE_END===")
            return "\n".join(lines) + "\n"

        cmd_keys = self._extract_exec_command_keys(command)
        fallback_text = (self.get_raw_cli_stdout(node_name, 0) or f"replay-ok:{node_name}").rstrip()
        lines = [
            "===ARODONATA_EXEC_BUNDLE_START===",
            "===ARODONATA_SGM_START id=local===",
            "===ARODONATA_VS_START vsid=0 name=VS0===",
        ]
        for key in cmd_keys or ["default"]:
            lines.append(f"===ARODONATA_CMD_START {key}===")
            lines.append(fallback_text)
            lines.append(f"===ARODONATA_CMD_END {key} rc=0===")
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
        """Return the raw CLI stdout for `(node_name, vsid)` from memory override or disk fixture."""
        eff_vsid = int(vsid) if vsid is not None else 0
        key = (node_name, eff_vsid)
        if key in self._cli_overrides:
            return self._cli_overrides[key]
        candidates = [self._cli_dir / f"{node_name}__vs_{eff_vsid}.txt"]
        if eff_vsid == 0:
            candidates.append(self._cli_dir / f"{node_name}__vs_none.txt")
        for cli_path in candidates:
            if cli_path.is_file():
                return cli_path.read_text(encoding="utf-8")
        return None

    def resolve_vsid_from_stat(self, node_name: str, vs_name: str) -> int | None:
        """Emulate `vsx stat -l` awk resolution of `vs_name` -> `vsid` on `node_name` (`VS0`)."""
        stat_path = self._cli_dir / f"{node_name}__vsx_stat_l.txt"
        if not stat_path.is_file():
            return None
        current_id: int | None = None
        clean_target = vs_name.strip().strip("'\"")
        for raw_line in stat_path.read_text(encoding="utf-8").splitlines():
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
        stat_path = self._cli_dir / f"{node_name}__vsx_stat_l.txt"
        results: list[tuple[int, str]] = []
        seen_vsids: set[int] = set()

        if stat_path.is_file():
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

            for raw_line in stat_path.read_text(encoding="utf-8").splitlines():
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

        if node_name in self.fail_ssh_nodes or target.gateway_name in self.fail_ssh_nodes:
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
            bundle_out = self.render_exec_bundle_stdout(node_name, command)
            eff_vsid = int(target.vsid) if target.vsid is not None else 0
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

        stdout = self.get_raw_cli_stdout(node_name, resolved_vsid)
        if stdout is None:
            err_msg = f"_vs_error=vsenv {resolved_vsid} failed\n" if resolved_vsid > 0 else "No CLI fixture found"
            return GatewayCliResult(
                success=False,
                stdout=err_msg if resolved_vsid > 0 else "",
                stderr=err_msg,
                exit_code=1,
                executor="ssh",
                error_message=err_msg.strip(),
            )

        if prepend_resolved_marker and f"===ARODONATA_VSID_RESOLVED={resolved_vsid}===" not in stdout:
            stdout = f"===ARODONATA_VSID_RESOLVED={resolved_vsid}===\n{stdout}"

        return GatewayCliResult(
            success=True,
            stdout=stdout,
            stderr="",
            exit_code=0,
            executor="ssh",
        )
