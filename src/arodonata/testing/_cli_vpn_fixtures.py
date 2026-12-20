"""Built-in R82.10/R82.20 VPN operational CLI fixtures (live-verified, EA-049).

Pure-leaf responders for the built-in `vpn tu tlist`, `fw tab -t <table> [-s]`, and
case-sensitive `cpstat vpn -f <flavor>` command families. The module imports only the
stdlib and `._dataset_logs.PQC_ACTIVE_DOMAINS` so `_cli_builtin_fixtures` can delegate
to it without an import cycle, keeping the ADR-017 Option 3 SDK extraction boundary
untouched. Output shapes follow the live-verified captures in
`docs/troubleshooting/checkpoint-ops-quirks.md` section 5.
"""

from __future__ import annotations

import re
import shlex
from typing import TYPE_CHECKING, Final

from ._dataset_logs import PQC_ACTIVE_DOMAINS

if TYPE_CHECKING:
    from ._cli_builtin_fixtures import GatewayFixtureMetadata

VPN_BUILTIN_COMMAND_KEYS: Final[frozenset[str]] = frozenset(
    {
        "vpn_tu_tlist",
        "fw_tab_summary",
        "cpstat_vpn",
    }
)

# Real kernel tables emulated by `fw tab -t <table> [-s]`: whitespace-delimited
# `localhost <table> <id> <vals> <peak> <slinks>` summary rows without a `#VALS =`
# header. The `ikev2_sas` row is the exact live-lab capture (checkpoint-ops-quirks.md).
_FW_TAB_SUMMARY_ROWS: Final[dict[str, str]] = {
    "ikev2_sas": "localhost ikev2_sas 461 1 1 0",
    "IKE_SA_table": "localhost IKE_SA_table 462 2 2 0",
    "userc_users": "localhost userc_users 380 1 1 0",
    "connections": "localhost connections 55 4 4 0",
}

# `ike2sas` never existed on the live lab: every `fw tab -t ike2sas ...` probe (with or
# without `-s`) returns empty output with RC=0 – the documented silent-failure quirk.
_FW_TAB_SILENT_TABLES: Final[frozenset[str]] = frozenset({"ike2sas"})

# `cpstat vpn` flavors are case-sensitive on R82.10/R82.20; anything else fails closed.
_CPSTAT_VPN_FLAVORS: Final[frozenset[str]] = frozenset({"IKE", "ipsec"})

_SHELL_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(r"\s*(?:</dev/null|2>&1|\|\|\s*_rc=\$\?)\s*$")


def _unwrap_shell_command(raw: str) -> str:
    """Local clone of the `_cli_builtin_fixtures` unwrap loop (leaf-local to avoid an import cycle)."""
    text = _SHELL_SUFFIX_RE.sub("", raw.strip()).strip()
    if not text:
        return ""
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    if len(tokens) >= 3 and tokens[0] in ("bash", "sh", "clish", "gclish") and tokens[1] == "-c":
        return " ".join(tokens[2].strip().split())
    return " ".join(tokens)


def infer_vpn_command_key(norm: str) -> str | None:
    """Infer a VPN command key from an already-normalized (unwrapped, lowercased) command."""
    if not norm:
        return None
    if norm == "vpn tu tlist" or norm.startswith("vpn tu tlist "):
        return "vpn_tu_tlist"
    if (norm == "fw tab" or norm.startswith("fw tab ")) and "-t" in norm.split():
        return "fw_tab_summary"
    if norm == "cpstat vpn" or norm.startswith("cpstat vpn "):
        return "cpstat_vpn"
    return None


def _vpn_tunnel_boxes(domain: str) -> tuple[dict[str, str], ...]:
    """Deterministic R82.10/R82.20 tunnel boxes for a PQC-active domain (aligned with `_dataset_logs`)."""
    if domain not in PQC_ACTIVE_DOMAINS:
        return ()
    dom_idx = PQC_ACTIVE_DOMAINS.index(domain) + 1
    peer_ip = f"198.51.101.{10 + dom_idx}"
    peer_gw = f"Peer_{domain}_External_GW_01"
    return (
        {
            "peer_ip": peer_ip,
            "peer_gw": peer_gw,
            "community": f"VPN_Meshed_{domain}_PQC",
            "out_spi": f"0x{dom_idx:02x}11aa01",
            "in_spi": f"0x{dom_idx:02x}22bb01",
        },
        {
            "peer_ip": peer_ip,
            "peer_gw": peer_gw,
            "community": f"VPN_Star_{domain}_Hub",
            "out_spi": f"0x{dom_idx:02x}33cc02",
            "in_spi": f"0x{dom_idx:02x}44dd02",
        },
    )


def _cluster_role(metadata: GatewayFixtureMetadata | None) -> str:
    """Return the ClusterXL role of the target node: `active`, `standby`, or `standalone`."""
    if metadata is None or not metadata.cluster_members:
        return "standalone"
    if metadata.cluster_name and metadata.node_name == metadata.cluster_name:
        return "active"
    names = [name for name, _ in metadata.cluster_members]
    if metadata.node_name in names:
        return "active" if names.index(metadata.node_name) == 0 else "standby"
    return "standalone"


def _render_vpn_tu_tlist(node_name: str, metadata: GatewayFixtureMetadata | None) -> tuple[str, str, int]:
    """Render `vpn tu tlist`: `|`-bordered Connected tunnel boxes with ClusterXL stat fidelity."""
    domain = metadata.domain if metadata is not None else ""
    boxes = _vpn_tunnel_boxes(domain)
    if not boxes:
        return (f"No active IKE tunnels on {node_name}.\n", "", 0)
    with_stats = _cluster_role(metadata) != "standby"
    lines: list[str] = []
    for box in boxes:
        lines.append(f"| Peer: {box['peer_ip']} - {box['peer_gw']} | MSA: {box['peer_ip']} | i: 1 ref: 1 |")
        lines.append(f"  Community: {box['community']}")
        lines.append(f"  Out SPI: {box['out_spi']}")
        lines.append(f"  In SPI: {box['in_spi']}")
        lines.append("  State: Connected")
        lines.append("  IKEv2")
        if with_stats:
            lines.append(f"  In Stat: {box['in_spi']}")
            lines.append(f"  Out Stat: {box['out_spi']}")
        lines.append("")
    return ("\n".join(lines).rstrip("\n") + "\n", "", 0)


def _render_fw_tab_summary(unwrapped: str) -> tuple[str, str, int]:
    """Render `fw tab -t <table> [-s]`: positional summary row, silent `ike2sas`, fail-closed otherwise."""
    tokens = unwrapped.split()
    table = ""
    for idx, tok in enumerate(tokens):
        if tok == "-t" and idx + 1 < len(tokens):
            table = tokens[idx + 1]
            break
    if not table:
        return ("", "fw tab: missing table name after '-t'\n", 1)
    if table in _FW_TAB_SILENT_TABLES:
        return ("", "", 0)
    row = _FW_TAB_SUMMARY_ROWS.get(table)
    if row is None:
        return ("", f"fw tab: table '{table}' does not exist\n", 1)
    return (row + "\n", "", 0)


def _render_cpstat_vpn(unwrapped: str) -> tuple[str, str, int]:
    """Render `cpstat vpn -f <flavor>`: exact-case IKE/ipsec succeed, everything else fails closed."""
    tokens = unwrapped.split()
    flavor = ""
    for idx, tok in enumerate(tokens):
        if tok == "-f" and idx + 1 < len(tokens):
            flavor = tokens[idx + 1]
            break
    if flavor not in _CPSTAT_VPN_FLAVORS:
        reason = f"invalid flavor '{flavor}'" if flavor else "missing required '-f <flavor>' argument"
        return (
            "",
            f"cpstat: {reason} for the 'vpn' monitoring object; valid flavors are case-sensitive: IKE, ipsec\n",
            1,
        )
    if flavor == "IKE":
        return (
            "IKE Statistics\n"
            "==============\n"
            "IKEv2 Security Associations: 2\n"
            "IKEv1 Security Associations: 0\n"
            "IKE Negotiation Failures: 0\n"
            "IKE Peer Entries: 2\n",
            "",
            0,
        )
    return (
        "IPsec Statistics\n"
        "================\n"
        "IPsec Security Associations: 4\n"
        "IPsec Remote Access Licenses: 25\n"
        "IPsec Failures: 0\n",
        "",
        0,
    )


def render_vpn_cli_command(
    node_name: str,
    *,
    command: str,
    command_key: str | None = None,
    metadata: GatewayFixtureMetadata | None = None,
) -> tuple[str, str, int] | None:
    """Render built-in R82.10/R82.20 VPN CLI output, or `None` when `command` is not a VPN command."""
    if not command or "ARODONATA_" in command:
        return None
    unwrapped = _unwrap_shell_command(command)
    key = command_key if command_key in VPN_BUILTIN_COMMAND_KEYS else infer_vpn_command_key(unwrapped.lower())
    if key is None:
        return None
    if key == "vpn_tu_tlist":
        return _render_vpn_tu_tlist(node_name, metadata)
    if key == "fw_tab_summary":
        return _render_fw_tab_summary(unwrapped)
    return _render_cpstat_vpn(unwrapped)


__all__ = ["VPN_BUILTIN_COMMAND_KEYS", "infer_vpn_command_key", "render_vpn_cli_command"]
