"""Built-in Check Point operational CLI fixtures, bundle parser, and gateway metadata index."""

from __future__ import annotations

import base64
import hashlib
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

from ._cli_vpn_fixtures import VPN_BUILTIN_COMMAND_KEYS, infer_vpn_command_key, render_vpn_cli_command
from ._overlays import discover_domains, load_layered_json

ROUTE_COLLECTION_MARKERS: Final[tuple[str, ...]] = (
    "===ARODONATA_IP_ROUTE_START===",
    "===ARODONATA_CLISH_ROUTE_START===",
    "===ARODONATA_VSX_BUNDLE_START===",
    "===ARODONATA_EXEC_BUNDLE_START===",
)

BUILTIN_COMMAND_KEYS: Final[frozenset[str]] = (
    frozenset(
        {
            "fw_ver",
            "cpinfo_y_all",
            "cpstat_os",
            "cphaprob_state",
            "asg_stat",
            "show_asset_all",
            "show_version_all",
            "show_configuration",
        }
    )
    | VPN_BUILTIN_COMMAND_KEYS
)

_SGM_BLOCK_RE = re.compile(
    r'echo\s+"===ARODONATA_SGM_START id=(global|local)==="\n(.*?)echo\s+"===ARODONATA_SGM_END==="',
    re.DOTALL,
)
_GEXEC_BLOCK_RE = re.compile(
    r'echo\s+"===ARODONATA_GEXEC_START==="\n(.*?)echo\s+"===ARODONATA_GEXEC_END==="',
    re.DOTALL,
)
_GEXEC_B64_RE = re.compile(r"echo\s+([^\s\"']+)\s+\|\s+base64\s+-d\s+\|\s+bash")
_CMD_BLOCK_RE = re.compile(
    r'echo\s+"===ARODONATA_CMD_START\s+([A-Za-z0-9._-]+)==="\n(.*?)(?:printf[^\n]*===ARODONATA_CMD_END\s+\1\b|echo\s+"===ARODONATA_CMD_END\s+\1\b)',
    re.DOTALL,
)
_CMD_START_ONLY_RE = re.compile(r"===ARODONATA_CMD_START\s+([A-Za-z0-9._-]+)===")
_SHELL_EXEC_RE = re.compile(r"^\s*(gclish|clish|bash)\s+-c\s+(.+?)(?:\s+</dev/null|\s+\|\|\s+_rc=\$\?|\s*$)")
_EXPLICIT_VID_RE = re.compile(r"^\s*_vid=(\d+)\s*$")
_EXPLICIT_TARGET_VS_RE = re.compile(r"^\s*_target_vs=(.+?)\s*$")
_EXPLICIT_VS0_RE = re.compile(r'echo\s+"===ARODONATA_VS_START vsid=0 name=VS0==="')
_SCALABLE_NAME_RE = re.compile(r"(?:^|[-_])(?:exl|maestro)(?:[-_]|$)")


@dataclass(frozen=True, slots=True)
class ParsedBundleCommand:
    """Single command extracted from a compiled `GatewayCommandBundle` script."""

    key: str
    shell: str
    inner_command: str


@dataclass(frozen=True, slots=True)
class ParsedVsSpec:
    """Virtual System targeting mode parsed from a compiled bundle section."""

    mode: Literal["vs0", "all", "auto", "explicit"]
    explicit_items: tuple[int | str, ...] = ()


@dataclass(frozen=True, slots=True)
class ParsedBundleSection:
    """One SGM-scoped section inside a compiled `GatewayCommandBundle` script."""

    sgm_scope: Literal["global", "local", "all_sgms"]
    vs_spec: ParsedVsSpec
    commands: tuple[ParsedBundleCommand, ...]
    gexec_decode_error: bool = False


@dataclass(frozen=True, slots=True)
class ParsedExecBundle:
    """Structured representation of a compiled `GatewayCommandBundle` script."""

    sections: tuple[ParsedBundleSection, ...]


@dataclass(frozen=True, slots=True)
class GatewayFixtureMetadata:
    """Immutable gateway metadata snapshot used by built-in CLI fixture responders."""

    node_name: str
    domain: str = ""
    obj_type: str = "simple-gateway"
    version: str = "R81.20"
    hardware: str = "Open server"
    ipv4_address: str = "192.0.2.1"
    interfaces: tuple[dict[str, Any], ...] = ()
    cluster_name: str | None = None
    cluster_members: tuple[tuple[str, str], ...] = ()
    is_scalable_platform: bool = False
    is_vsx_chassis: bool = False
    is_virtual_switch: bool = False
    vsid: int | None = None
    parent_chassis: str | None = None


def is_route_collection_script(command: str) -> bool:
    """Return True when `command` is a multi-marker route or exec bundle script."""
    return bool(command) and any(marker in command for marker in ROUTE_COLLECTION_MARKERS)


def _unwrap_shell_command(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    text = re.sub(r"\s*(?:</dev/null|2>&1|\|\|\s*_rc=\$\?)\s*$", "", text).strip()
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    if len(tokens) >= 3 and tokens[0] in ("bash", "sh", "clish", "gclish") and tokens[1] == "-c":
        return " ".join(tokens[2].strip().split())
    return " ".join(tokens)


def infer_command_key(command: str) -> str | None:
    """Infer canonical built-in command key from a standalone shell/clish command."""
    if not command or is_route_collection_script(command):
        return None
    norm = _unwrap_shell_command(command).lower()
    if not norm:
        return None
    if norm in BUILTIN_COMMAND_KEYS:
        return norm
    if norm == "fw ver" or norm.startswith("fw ver "):
        return "fw_ver"
    if norm == "cpinfo -y all" or norm.startswith("cpinfo -y all "):
        return "cpinfo_y_all"
    if norm in ("cpstat os", "cpstat os -f all") or norm.startswith("cpstat os -f all "):
        return "cpstat_os"
    if norm in ("cphaprob state", "cphaprob stat"):
        return "cphaprob_state"
    if norm == "asg stat" or norm.startswith("asg stat "):
        return "asg_stat"
    if norm == "show asset all":
        return "show_asset_all"
    if norm == "show version all":
        return "show_version_all"
    if norm == "show configuration":
        return "show_configuration"
    return infer_vpn_command_key(norm)


def _unquote_shell_arg(raw_arg: str) -> str:
    clean = re.sub(r"\s*(?:</dev/null|\|\|\s*_rc=\$\?)\s*$", "", raw_arg.strip()).strip()
    try:
        parts = shlex.split(clean)
        if parts:
            return parts[0]
    except ValueError:
        pass
    return clean.strip("'\"")


def _extract_commands_from_block(block_text: str) -> tuple[ParsedBundleCommand, ...]:
    cmds: list[ParsedBundleCommand] = []
    seen_keys: set[str] = set()
    for match in _CMD_BLOCK_RE.finditer(block_text):
        key = match.group(1)
        body = match.group(2)
        shell = "bash"
        inner_cmd = ""
        for line in body.splitlines():
            m_shell = _SHELL_EXEC_RE.match(line)
            if m_shell is not None:
                shell = m_shell.group(1)
                inner_cmd = _unquote_shell_arg(m_shell.group(2))
                break
        if key not in seen_keys:
            seen_keys.add(key)
            cmds.append(ParsedBundleCommand(key=key, shell=shell, inner_command=inner_cmd))
    if not cmds:
        for key in _CMD_START_ONLY_RE.findall(block_text):
            if key not in seen_keys:
                seen_keys.add(key)
                cmds.append(ParsedBundleCommand(key=key, shell="bash", inner_command=""))
    return tuple(cmds)


def _detect_vs_spec(block_text: str) -> ParsedVsSpec:
    if 'if [ "$_is_vsx" -eq 1 ]; then' in block_text or "while IFS=" in block_text:
        while_pos = block_text.find("while IFS=")
        vs0_pos = block_text.find("===ARODONATA_VS_START vsid=0 name=VS0===")
        if while_pos != -1 and vs0_pos != -1 and vs0_pos < while_pos:
            return ParsedVsSpec(mode="all")
        return ParsedVsSpec(mode="auto")

    explicit_items: list[int | str] = []
    for line in block_text.splitlines():
        m_vid = _EXPLICIT_VID_RE.match(line)
        if m_vid is not None:
            explicit_items.append(int(m_vid.group(1)))
            continue
        m_target = _EXPLICIT_TARGET_VS_RE.match(line)
        if m_target is not None:
            explicit_items.append(_unquote_shell_arg(m_target.group(1)))
            continue
        if _EXPLICIT_VS0_RE.search(line):
            explicit_items.append(0)
    if explicit_items and not (len(explicit_items) == 1 and explicit_items[0] == 0):
        return ParsedVsSpec(mode="explicit", explicit_items=tuple(explicit_items))
    return ParsedVsSpec(mode="vs0")


def parse_exec_bundle_script(command: str) -> ParsedExecBundle:
    """Parse compiled `GatewayCommandBundle` sections, VS scopes, and base64 `gexec` payloads."""
    sections: list[tuple[int, ParsedBundleSection]] = []

    for m_gexec in _GEXEC_BLOCK_RE.finditer(command):
        m_b64 = _GEXEC_B64_RE.search(m_gexec.group(1))
        decoded = None
        if m_b64 is not None:
            try:
                decoded = base64.b64decode(m_b64.group(1).encode("ascii"), validate=True).decode("utf-8")
            except Exception:
                decoded = None
        if decoded is None:
            sec = ParsedBundleSection(
                sgm_scope="all_sgms", vs_spec=ParsedVsSpec(mode="vs0"), commands=(), gexec_decode_error=True
            )
        else:
            sec = ParsedBundleSection(
                sgm_scope="all_sgms", vs_spec=_detect_vs_spec(decoded), commands=_extract_commands_from_block(decoded)
            )
        sections.append((m_gexec.start(), sec))

    gexec_spans = [(m.start(), m.end()) for m in _GEXEC_BLOCK_RE.finditer(command)]
    for m_sgm in _SGM_BLOCK_RE.finditer(command):
        # Skip the `else` fallback block immediately following a `gexec` block
        if any(0 <= m_sgm.start() - g_end < 120 for _, g_end in gexec_spans) and _GEXEC_B64_RE.search(m_sgm.group(2)):
            continue
        sgm_kind: Literal["global", "local"] = "global" if m_sgm.group(1) == "global" else "local"
        body = m_sgm.group(2)
        cmds = _extract_commands_from_block(body)
        vs_spec = ParsedVsSpec(mode="vs0") if sgm_kind == "global" else _detect_vs_spec(body)
        sections.append(
            (
                m_sgm.start(),
                ParsedBundleSection(sgm_scope=sgm_kind, vs_spec=vs_spec, commands=cmds),
            )
        )

    sections.sort(key=lambda item: item[0])
    if sections:
        return ParsedExecBundle(sections=tuple(sec for _, sec in sections))

    # Fallback for hand-crafted test bundles without explicit SGM wrappers
    fallback_cmds = _extract_commands_from_block(command)
    return ParsedExecBundle(
        sections=(
            ParsedBundleSection(
                sgm_scope="local",
                vs_spec=_detect_vs_spec(command),
                commands=fallback_cmds,
            ),
        )
    )


def _extract_version_str(obj: Mapping[str, Any]) -> str:
    raw_ver = obj.get("version")
    if isinstance(raw_ver, str) and raw_ver.strip():
        return raw_ver.strip()
    if isinstance(raw_ver, Mapping):
        for key in ("display-name", "name"):
            val = raw_ver.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return "R81.20"


def is_scalable_node_name(node_name: str) -> bool:
    """Return True when `node_name` contains a word-bounded `exl` or `maestro` token."""
    return bool(_SCALABLE_NAME_RE.search(node_name.lower()))


def _is_scalable_platform(node_name: str, hardware: str) -> bool:
    hw_low = hardware.strip().lower()
    if any(tok in hw_low for tok in ("elasticxl", "maestro", "scalable")):
        return True
    if hw_low and hw_low != "open server":
        return False
    return is_scalable_node_name(node_name)


def _extract_interfaces(obj: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    raw_ifaces = obj.get("interfaces")
    items = raw_ifaces.get("objects", []) if isinstance(raw_ifaces, Mapping) else raw_ifaces
    if not isinstance(items, list):
        return ()
    return tuple(dict(item) for item in items if isinstance(item, Mapping))


def _metadata_from_obj(
    obj: Mapping[str, Any],
    *,
    domain: str,
    cluster_name: str | None = None,
    cluster_members: tuple[tuple[str, str], ...] = (),
) -> GatewayFixtureMetadata:
    name = str(obj.get("name") or "")
    obj_type = str(obj.get("type") or "simple-gateway")
    hardware = str(obj.get("hardware") or "Open server")
    version = _extract_version_str(obj)
    ipv4 = str(obj.get("ipv4-address") or obj.get("ipaddr") or "192.0.2.1")
    is_vsw = bool(obj.get("isBridge")) and str(obj.get("firewall") or "") == "NOT_MINUS_INSTALLED"
    raw_vsid = obj.get("vsid")
    vsid = int(raw_vsid) if isinstance(raw_vsid, int) and not isinstance(raw_vsid, bool) else None
    vsx_gw = obj.get("vsx-gateway")
    parent_chassis = str(vsx_gw.get("name")) if isinstance(vsx_gw, Mapping) and vsx_gw.get("name") else None
    return GatewayFixtureMetadata(
        node_name=name,
        domain=domain,
        obj_type=obj_type,
        version=version,
        hardware=hardware,
        ipv4_address=ipv4,
        interfaces=_extract_interfaces(obj),
        cluster_name=cluster_name,
        cluster_members=cluster_members,
        is_scalable_platform=_is_scalable_platform(name, hardware),
        is_vsx_chassis=(obj_type == "CpmiVsxNetobj"),
        is_virtual_switch=is_vsw,
        vsid=vsid,
        parent_chassis=parent_chassis,
    )


def build_gateway_metadata_from_domain_data(
    domain_data: Mapping[str, Mapping[str, Any]],
    node_name: str,
) -> GatewayFixtureMetadata | None:
    """Resolve fresh immutable `GatewayFixtureMetadata` for `node_name` from live `_domain_data`."""
    for dom_name, dom_files in domain_data.items():
        if not isinstance(dom_files, Mapping):
            continue
        gw_bucket = dom_files.get("show-gateways-and-servers")
        objects = gw_bucket.get("objects", []) if isinstance(gw_bucket, Mapping) else []
        if not isinstance(objects, list):
            continue
        cluster_by_uid: dict[str, Mapping[str, Any]] = {}
        for obj in objects:
            if (
                isinstance(obj, Mapping)
                and obj.get("uid")
                and (isinstance(obj.get("cluster-members"), list) or isinstance(obj.get("cluster-member-names"), list))
            ):
                cluster_by_uid[str(obj["uid"])] = obj
        for obj in objects:
            if not isinstance(obj, Mapping):
                continue
            if str(obj.get("name") or "") == node_name:
                cl_name: str | None = None
                cl_members: list[tuple[str, str]] = []
                cl_uid = str(obj.get("cluster-uid") or "")
                parent_cl = cluster_by_uid.get(cl_uid) if cl_uid else None
                if parent_cl is not None:
                    cl_name = str(parent_cl.get("name") or "")
                    for raw_m in parent_cl.get("cluster-members") or parent_cl.get("cluster-member-names") or []:
                        if isinstance(raw_m, Mapping) and raw_m.get("name"):
                            cl_members.append((str(raw_m["name"]), str(raw_m.get("ipv4-address") or "192.0.2.2")))
                elif isinstance(obj.get("cluster-members"), list) or isinstance(obj.get("cluster-member-names"), list):
                    cl_name = node_name
                    for raw_m in obj.get("cluster-members") or obj.get("cluster-member-names") or []:
                        if isinstance(raw_m, Mapping) and raw_m.get("name"):
                            cl_members.append((str(raw_m["name"]), str(raw_m.get("ipv4-address") or "192.0.2.2")))
                return _metadata_from_obj(
                    obj,
                    domain=dom_name,
                    cluster_name=cl_name,
                    cluster_members=tuple(cl_members),
                )
            for m_key in ("cluster-members", "cluster-member-names"):
                raw_ms = obj.get(m_key)
                if not isinstance(raw_ms, list):
                    continue
                for member in raw_ms:
                    if isinstance(member, Mapping) and str(member.get("name") or "") == node_name:
                        peers = tuple(
                            (str(m.get("name") or ""), str(m.get("ipv4-address") or "192.0.2.2"))
                            for m in raw_ms
                            if isinstance(m, Mapping) and m.get("name")
                        )
                        return _metadata_from_obj(
                            member,
                            domain=dom_name,
                            cluster_name=str(obj.get("name") or ""),
                            cluster_members=peers,
                        )
    return None


class GatewayFixtureIndex:
    """Lazy disk-backed gateway metadata index for standalone `FileReplayCliMock` instances."""

    def __init__(self, dataset_dir: Path, overlay_dirs: Sequence[Path] = ()) -> None:
        self._dataset_dir = dataset_dir
        self._overlay_dirs = tuple(overlay_dirs)
        self._loaded = False
        self._domain_data: dict[str, dict[str, Any]] = {}
        self._cache: dict[str, GatewayFixtureMetadata | None] = {}

    def clear(self) -> None:
        """Invalidate cached disk metadata so subsequent reads reload fresh fixtures."""
        self._loaded = False
        self._domain_data.clear()
        self._cache.clear()

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        for dom in discover_domains(self._dataset_dir, self._overlay_dirs, ()):
            gws = load_layered_json(
                Path("domains") / dom / "show-gateways-and-servers.json",
                self._dataset_dir,
                self._overlay_dirs,
                stem="show-gateways-and-servers",
                default={"objects": []},
            )
            if isinstance(gws, Mapping):
                self._domain_data[dom] = {"show-gateways-and-servers": dict(gws)}

    def get(self, node_name: str) -> GatewayFixtureMetadata | None:
        """Return cached `GatewayFixtureMetadata` for `node_name`, loading lazily from disk."""
        if node_name in self._cache:
            return self._cache[node_name]
        self._ensure_loaded()
        meta = build_gateway_metadata_from_domain_data(self._domain_data, node_name)
        self._cache[node_name] = meta
        return meta


def derive_hardware_identity(
    node_name: str,
    *,
    sgm_id: str | None = None,
    hardware: str = "",
) -> dict[str, str]:
    """Derive deterministic SHA-256 hardware identity (`Serial Number`, `Model`, `Mgmt MAC`, `LOM`)."""
    digest = hashlib.sha256(f"{node_name}:{sgm_id or 'local'}".encode()).hexdigest()
    hw_low = hardware.lower()
    if "elasticxl" in hw_low or (is_scalable_node_name(node_name) and "maestro" not in node_name.lower()):
        model = "Check Point Quantum ElasticXL"
    elif "maestro" in hw_low or (is_scalable_node_name(node_name) and "maestro" in node_name.lower()):
        model = "Check Point Quantum Maestro"
    elif hardware and hardware.lower() != "open server":
        model = hardware
    else:
        model = "Check Point 6900"
    return {
        "serial_number": f"CP{digest[:10].upper()}",
        "mgmt_mac": f"00:1c:7f:{digest[10:12]}:{digest[12:14]}:{digest[14:16]}",
        "model": model,
        "lom_ip": f"198.51.100.{10 + (int(digest[16:18], 16) % 230)}",
        "lom_version": "4.18",
    }


def render_builtin_cli_command(
    node_name: str,
    *,
    command: str,
    command_key: str | None = None,
    vsid: int | None = None,
    vs_name: str | None = None,
    sgm_id: str | None = None,
    metadata: GatewayFixtureMetadata | None = None,
) -> tuple[str, str, int] | None:
    """Render deterministic built-in Check Point CLI output or `None` if command is not built-in."""
    if is_route_collection_script(command):
        return None
    eff_key = command_key if command_key in BUILTIN_COMMAND_KEYS else infer_command_key(command)
    if eff_key is None:
        return None

    meta = metadata or GatewayFixtureMetadata(
        node_name=node_name,
        is_scalable_platform=_is_scalable_platform(node_name, ""),
    )

    vpn_hit = render_vpn_cli_command(node_name, command=command, command_key=eff_key, metadata=meta)
    if vpn_hit is not None:
        return vpn_hit

    ver = meta.version or "R81.20"
    is_r82 = ver.startswith("R82")
    build_num = "996001" if is_r82 else "631"
    jhf_take = "JHF_R82_20_T14" if is_r82 else "JHF_R81_20_T89"
    hw_id = derive_hardware_identity(node_name, sgm_id=sgm_id, hardware=meta.hardware)

    if eff_key == "fw_ver":
        lines = [f"This is Check Point's software version {ver} - Build {build_num}"]
        if vsid is not None and vsid > 0:
            lines.append(f"Virtual System Context: VSID={vsid} ({vs_name or f'VS_{vsid}'})")
        return ("\n".join(lines) + "\n", "", 0)

    if eff_key == "cpinfo_y_all":
        return (f"Installed Hotfixes:\n  {jhf_take}\n  BUNDLE_{ver.replace('.', '_')}_JUMBO_HF_MAIN\n", "", 0)

    if eff_key == "cpstat_os":
        return (
            f"OS Name: Gaia\n"
            f"OS Version: {ver}\n"
            f"OS Build: {build_num}\n"
            f"OS Kernel: {'4.18.0-372' if is_r82 else '3.10.0-1160'}\n"
            f"CPU Usage (%): 14\n"
            f"Memory Free (MB): 12288\n"
            f"Uptime: 42 days, 06:15:00\n",
            "",
            0,
        )

    if eff_key == "cphaprob_state":
        if meta.cluster_members:
            rows = [
                "Cluster Mode:   High Availability (Active Up)",
                "",
                "ID         Unique Address  Assigned Load   State          Name",
                "",
            ]
            for idx, (m_name, m_ip) in enumerate(meta.cluster_members, start=1):
                local_tag = " (local)" if m_name == node_name else ""
                state = "ACTIVE" if idx == 1 else "STANDBY"
                load = "100%" if idx == 1 else "0%"
                rows.append(f"{idx}{local_tag:<10} {m_ip:<15} {load:<15} {state:<14} {m_name}")
            return ("\n".join(rows) + "\n", "", 0)
        return (
            f"HA module not started on standalone gateway {node_name}.\n",
            "",
            0,
        )

    if eff_key == "asg_stat":
        if meta.is_scalable_platform:
            return (
                f"System Status - {meta.hardware} ({node_name}, {ver})\n"
                f"------------------------------------------------------------\n"
                f"| Member | State  | Role | Policy           | Version      |\n"
                f"| 1_01   | ACTIVE | SMO  | {meta.domain or 'Standard':<16} | {ver:<12} |\n"
                f"| 1_02   | ACTIVE | SGM  | {meta.domain or 'Standard':<16} | {ver:<12} |\n"
                f"------------------------------------------------------------\n",
                "",
                0,
            )
        return (f"asg stat is not applicable on non-scalable appliance {node_name}.\n", "", 0)

    if eff_key == "show_asset_all":
        lines = [
            f"Platform: {meta.hardware}",
            f"Model: {hw_id['model']}",
            f"Serial Number: {hw_id['serial_number']}",
            "CPU Model: Intel(R) Xeon(R) Gold 6338",
            "Number of Cores: 16",
            "Memory: 32768 MB",
            f"Mgmt MAC: {hw_id['mgmt_mac']}",
            "LOM Status: Installed",
            f"LOM Firmware Version: {hw_id['lom_version']}",
            f"LOM IPv4 Address: {hw_id['lom_ip']}",
        ]
        if sgm_id and sgm_id not in ("local", "global"):
            lines.append(f"SGM ID: {sgm_id}")
        return ("\n".join(lines) + "\n", "", 0)

    if eff_key == "show_version_all":
        return (
            f"Product version Check Point Gaia {ver}\n"
            f"OS build {build_num}\n"
            f"OS kernel version {'4.18.0-372' if is_r82 else '3.10.0-1160'}\n"
            "OS edition 64-bit\n",
            "",
            0,
        )

    # show_configuration
    host_label = f"{node_name}-{vs_name}" if vs_name and vsid and vsid > 0 else node_name
    cfg_lines = [
        f"# Gaia CLISH configuration for {host_label} ({ver})",
        f"set hostname {host_label}",
        "set timezone Etc / UTC",
    ]
    if meta.interfaces:
        for iface in meta.interfaces:
            if_name = str(iface.get("name") or "eth0")
            if_ip = str(iface.get("ipv4-address") or "")
            if_mask = iface.get("ipv4-mask-length", 24)
            if if_ip:
                cfg_lines.append(f"set interface {if_name} ipv4-address {if_ip} mask-length {if_mask}")
            cfg_lines.append(f"set interface {if_name} state on")
    else:
        cfg_lines.append(f"set interface eth0 ipv4-address {meta.ipv4_address} mask-length 24")
        cfg_lines.append("set interface eth0 state on")

    if is_r82:
        cfg_lines.extend(
            [
                "set ntp active on",
                "set ntp server primary 10.250.0.10 version 4 prefer on",
                "set web ssl3-enabled off",
                "set web tls-min-version 1.2",
                "set clish-config-version R82",
            ]
        )
    else:
        cfg_lines.extend(
            [
                "set ntp active on",
                "set ntp server primary 10.250.0.10 version 4",
                "set web ssl-port 443",
                "set edition default 64-bit",
            ]
        )
    return ("\n".join(cfg_lines) + "\n", "", 0)


__all__ = [
    "BUILTIN_COMMAND_KEYS",
    "ROUTE_COLLECTION_MARKERS",
    "GatewayFixtureIndex",
    "GatewayFixtureMetadata",
    "ParsedBundleCommand",
    "ParsedBundleSection",
    "ParsedExecBundle",
    "ParsedVsSpec",
    "build_gateway_metadata_from_domain_data",
    "derive_hardware_identity",
    "infer_command_key",
    "is_route_collection_script",
    "is_scalable_node_name",
    "parse_exec_bundle_script",
    "render_builtin_cli_command",
]
