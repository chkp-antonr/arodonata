"""Parsers for Check Point `run-script` task output, Gaia `ip route` / `clish` tables, and topology entry conversion."""

from __future__ import annotations

import io
import ipaddress
import itertools
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from arodonata.core.models.assets import Asset
from arodonata.core.models.common import utc_now
from arodonata.core.models.topology import GatewayCliResult, GatewayTopologyEntry, TopologySourceType, TopologyZone
from arodonata.core.primitives import MAX_IPV4_INT, MAX_IPV6_INT, strip_ipv6_scope
from arodonata.core.services.gateway_exec._cprid_executor import (
    decode_cprid_task_output as decode_cprid_task_output,
)
from arodonata.core.services.topology.route_scripts import (
    ROUTE_LIMIT_MARKER,
    VS_END_MARKER,
    VSX_BUNDLE_END_MARKER,
    VSX_BUNDLE_START_MARKER,
    ParsedCliRoute,
)

_CLISH_PROTOCOL_MAP: dict[str, TopologySourceType] = {
    "C": "connected_route",
    "S": "gaia_static_route",
    "R": "clish_route",
    "B": "bgp_route",
    "O": "ospf_route",
    "A": "clish_route",
    "K": "gaia_static_route",
    "I": "clish_route",
}

_IP_ROUTE_PROTO_MAP: dict[str, TopologySourceType] = {
    "kernel": "connected_route",
    "bgp": "bgp_route",
    "ospf": "ospf_route",
    "rip": "clish_route",
    "routed": "clish_route",
    "7": "gaia_static_route",
    "gated": "gaia_static_route",
    "static": "gaia_static_route",
    "boot": "gaia_static_route",
    "zebra": "clish_route",
}

_SKIP_IF_NAMES: frozenset[str] = frozenset({"lo", "loopback"})
_EXCLUDED_IF_RE = re.compile(
    r"^(?:lo|loopback|loop\d+|sync|.*-sync|cpfifo_.*|br500|wrpj.*)$",
    re.IGNORECASE,
)
_CPHAPROB_SYNC_IF_RE = re.compile(
    r"^\s*(?P<ifname>[A-Za-z0-9_.:-]+)\s+.*\((?:LS|S)\)(?:\s|$)",
    re.IGNORECASE,
)
_GCLISH_SGM_PREFIX_RE = re.compile(r"^\d+_\d+:\s*")
_VSX_INTERNAL_V4_NET = ipaddress.IPv4Network("192.168.196.0/24")
_VSX_INTERNAL_V6_NET = ipaddress.IPv6Network("fd9a::/16")

_SKIP_ROUTE_KEYWORDS: frozenset[str] = frozenset(
    {
        "local",
        "broadcast",
        "unreachable",
        "prohibit",
        "blackhole",
        "throw",
        "nat",
        "multicast",
    }
)

MAX_CLI_ROUTE_SCAN_LINES = 500_000


def _is_unroutable_cli_net(dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Return `True` for loopback, multicast, IPv6 link-local, or host-unspecified `::/128` (preserving `::/0`)."""
    if dest_net.is_loopback or dest_net.is_multicast:
        return True
    if dest_net.version == 6:
        return dest_net.is_link_local or (dest_net.is_unspecified and dest_net.prefixlen > 0)
    return False


_CLISH_ROUTE_RE = re.compile(
    r"^(?P<code>(?:O\s+(?:IA|E[12]?|N[12]?)|B\s+D|[CSRBOKAI]))\s+"
    r"(?P<dest>[0-9a-fA-F:.%A-Za-z0-9_-]+(?:/\d+)?|(?i:default))"
    r"(?:\s+(?:(?i:is\s+directly\s+connected),\s*(?P<conn_if>\S+)"
    r"|(?i:via)\s+(?P<nh>[0-9a-fA-F:.%A-Za-z0-9_-]+),\s*(?P<via_if>[^,\s]+))|\s*$)",
)


_CLISH_CONT_RE = re.compile(
    r"^(?:(?i:is\s+directly\s+connected),\s*(?P<conn_if>\S+)|via\s+(?P<nh>[0-9a-fA-F:.%A-Za-z0-9_-]+),\s*(?P<via_if>[^,\s]+))",
    re.IGNORECASE,
)


_VS_START_RE = re.compile(r"^===ARODONATA_VS_START\s+vsid=(?P<vsid>\d+)\s+name=(?P<name>.*?)===$")
_VS_ERROR_RE = re.compile(r"^===ARODONATA_VS_ERROR\s+vsid=\d+\s+name=.*?\s+error=(?P<err>.*?)===$")


@dataclass(slots=True)
class VsxBundleSlice:
    """Parsed Virtual System slice from a zero-argument VSX repository bundle."""

    vsid: int
    vs_name: str
    raw_output: str
    error: str | None = None


def parse_vsx_bundle_output(stdout: str) -> list[VsxBundleSlice]:
    """Parse a multi-VS text bundle emitted by zero-argument `arodonata-collect-routes-v1`."""
    if VSX_BUNDLE_START_MARKER not in stdout:
        return []

    slices: list[VsxBundleSlice] = []
    in_bundle = False
    in_slice = False
    cur_vsid: int = 0
    cur_name: str = ""
    cur_error: str | None = None
    cur_lines: list[str] = []

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line == VSX_BUNDLE_START_MARKER:
            in_bundle = True
            continue
        if not in_bundle:
            continue
        if line == VSX_BUNDLE_END_MARKER:
            if in_slice:
                slices.append(
                    VsxBundleSlice(
                        vsid=cur_vsid,
                        vs_name=cur_name,
                        raw_output="\n".join(cur_lines).strip(),
                        error=cur_error,
                    )
                )
                in_slice = False
            break

        start_match = _VS_START_RE.match(line)
        if start_match:
            if in_slice:
                slices.append(
                    VsxBundleSlice(
                        vsid=cur_vsid,
                        vs_name=cur_name,
                        raw_output="\n".join(cur_lines).strip(),
                        error=cur_error,
                    )
                )
            in_slice = True
            cur_vsid = int(start_match.group("vsid"))
            cur_name = start_match.group("name").strip()
            cur_error = None
            cur_lines = []
            continue

        if line == VS_END_MARKER:
            if in_slice:
                slices.append(
                    VsxBundleSlice(
                        vsid=cur_vsid,
                        vs_name=cur_name,
                        raw_output="\n".join(cur_lines).strip(),
                        error=cur_error,
                    )
                )
                in_slice = False
                cur_vsid = 0
                cur_name = ""
                cur_error = None
                cur_lines = []
            continue

        if in_slice:
            err_match = _VS_ERROR_RE.match(line)
            if err_match:
                cur_error = err_match.group("err").strip()
            cur_lines.append(raw_line)

    return slices


def extract_vs_slice_from_bundle(
    stdout: str,
    *,
    vsid: int | None = None,
    vs_name: str | None = None,
    executor: str = "cprid",
    base_result: GatewayCliResult | None = None,
) -> GatewayCliResult:
    """Extract a specific Virtual System slice from VSX bundle output, or return original output if not bundled."""
    is_vs = (vsid is not None and int(vsid) > 0) or bool(vs_name and vs_name.strip())
    if VSX_BUNDLE_START_MARKER not in stdout:
        if (
            base_result is not None
            and not base_result.success
            and base_result.error_code not in ("vs_context_error", "vs_not_found_in_bundle")
        ):
            return base_result
        if is_vs:
            return GatewayCliResult(
                success=False,
                stdout="",
                stderr=base_result.stderr if base_result else "",
                exit_code=base_result.exit_code if base_result and base_result.exit_code else 1,
                executor=executor,
                error_code="vsx_bundle_missing",
                error_message=(
                    f"Virtual System vsid={vsid} vs_name={vs_name!r} expected VSX bundle output "
                    f"from {executor}, but no VSX bundle start marker was found. The repository script "
                    "may be outdated or failed to detect VSX."
                ),
            )
        return GatewayCliResult(success=True, stdout=stdout, executor=executor)

    if VSX_BUNDLE_END_MARKER not in stdout:
        if (
            base_result is not None
            and not base_result.success
            and base_result.error_code not in ("vs_context_error", "vs_not_found_in_bundle")
        ):
            return base_result
        return GatewayCliResult(
            success=False,
            stdout="",
            stderr=base_result.stderr if base_result else "",
            exit_code=base_result.exit_code if base_result and base_result.exit_code else 1,
            executor=executor,
            error_code="vsx_bundle_truncated",
            error_message=f"VSX bundle output from {executor} is truncated (missing bundle end marker)",
        )

    slices = parse_vsx_bundle_output(stdout)

    matched: VsxBundleSlice | None = None
    if vsid is not None and int(vsid) > 0:
        target_vsid = int(vsid)
        for s in slices:
            if s.vsid == target_vsid:
                matched = s
                break

    if matched is None and vs_name is not None and vs_name.strip():
        norm_name = vs_name.strip().lower()
        for s in slices:
            if s.vs_name.lower() == norm_name:
                matched = s
                break
        if matched is None and norm_name.startswith("vs_"):
            short_name = norm_name[3:]
            for s in slices:
                if s.vs_name.lower() == short_name:
                    matched = s
                    break

    if (
        base_result is not None
        and not base_result.success
        and base_result.error_code not in ("vs_context_error", "vs_not_found_in_bundle")
    ):
        err_code = base_result.error_code or "vsx_bundle_run_failed"
        err_msg = base_result.error_message or (matched.error if matched else "") or "Underlying run-script task failed"
        return GatewayCliResult(
            success=False,
            stdout=matched.raw_output if matched is not None else "",
            stderr=base_result.stderr or (matched.error if matched else "") or "",
            exit_code=base_result.exit_code or 1,
            executor=executor,
            error_code=err_code,
            error_message=err_msg,
        )

    if matched is None:
        avail = [f"{s.vsid}:{s.vs_name}" for s in slices]
        return GatewayCliResult(
            success=False,
            stdout="",
            stderr=base_result.stderr if base_result else "",
            exit_code=base_result.exit_code if base_result and base_result.exit_code else 1,
            executor=executor,
            error_code="vs_not_found_in_bundle",
            error_message=(
                f"Virtual System vsid={vsid} vs_name={vs_name!r} not found in VSX bundle (available: {avail})"
            ),
        )

    if matched.error:
        return GatewayCliResult(
            success=False,
            stdout=matched.raw_output,
            stderr=matched.error,
            exit_code=1,
            executor=executor,
            error_code="vs_context_error",
            error_message=f"Virtual System vsid={matched.vsid} ({matched.vs_name}) error: {matched.error}",
        )

    return GatewayCliResult(
        success=True,
        stdout=matched.raw_output,
        stderr="",
        exit_code=0,
        executor=executor,
    )


def _extract_cphaprob_sync_interfaces(output: str) -> set[str]:
    """Extract interface names flagged as `(S)` or `(LS)` in `cphaprob -a if` output."""
    sync_ifs: set[str] = set()
    for raw_line in output.splitlines():
        m = _CPHAPROB_SYNC_IF_RE.match(raw_line)
        if m:
            sync_ifs.add(m.group("ifname").strip().lower())
    return sync_ifs


def _is_excluded_interface(if_name: str, sync_ifs: set[str] | frozenset[str] | None = None) -> bool:
    """Return `True` for loopback, sync, IPC, `mgmt-switch` (`br500`), or `(S)`/`(LS)` interfaces."""
    clean = if_name.strip().rstrip(",")
    if not clean:
        return True
    low = clean.lower()
    if low in _SKIP_IF_NAMES or _EXCLUDED_IF_RE.match(clean):
        return True
    return bool(sync_ifs and low in sync_ifs)


def _is_vsx_kernel_internal_subnet(dest: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Return `True` for Legacy VSX kernel-only internal cluster subnets (`192.168.196.*/28`, `fd9a:*:1ffe::/112`)."""
    if dest.version == 4:
        return dest.prefixlen == 28 and dest.subnet_of(_VSX_INTERNAL_V4_NET)
    return dest.prefixlen == 112 and dest.subnet_of(_VSX_INTERNAL_V6_NET) and ":1ffe:" in dest.exploded.lower()


def _parse_nexthop_ip(
    raw_nh: str | None,
    *,
    ip_version: int,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a nexthop IPv4/IPv6 address, normalizing `0.0.0.0` and `::` logical placeholders to `None`."""
    if not raw_nh:
        return None
    cleaned = raw_nh.strip().split("%", 1)[0]
    if not cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if addr.version != ip_version:
        return None
    if addr.is_unspecified:
        return None
    return addr


def _build_ip_cli_route(
    dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    dev_name: str,
    via_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    proto_str: str,
    scope_str: str,
) -> ParsedCliRoute:
    if proto_str in _IP_ROUTE_PROTO_MAP:
        src_type = _IP_ROUTE_PROTO_MAP[proto_str]
    elif scope_str == "link" or (via_ip is None and dest_net.prefixlen > 0):
        src_type = "connected_route"
    else:
        src_type = "gaia_static_route"
    return ParsedCliRoute(
        destination=dest_net,
        interface_name=dev_name,
        nexthop=via_ip,
        source_type=src_type,
        protocol_label=proto_str or ("connected" if src_type == "connected_route" else "static"),
    )


def _parse_ip_route_tokens(
    tokens: list[str],
    *,
    start_idx: int,
    dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    base_proto: str = "",
    base_scope: str = "",
    sync_ifs: set[str] | None = None,
) -> tuple[list[ParsedCliRoute], str, str]:
    """Parse attributes and single/multi-`nexthop` legs from `ip -4/-6 route show` tokens."""
    proto_str = base_proto
    scope_str = base_scope
    leg_slices: list[list[str]] = []
    cur_leg: list[str] = []
    idx = start_idx
    while idx < len(tokens):
        tok = tokens[idx].lower()
        if tok == "nexthop":
            if cur_leg:
                leg_slices.append(cur_leg)
                cur_leg = []
            idx += 1
            continue
        if tok == "proto" and idx + 1 < len(tokens):
            proto_str = tokens[idx + 1].strip().lower()
            idx += 2
            continue
        if tok == "scope" and idx + 1 < len(tokens):
            scope_str = tokens[idx + 1].strip().lower()
            idx += 2
            continue
        cur_leg.append(tokens[idx])
        idx += 1
    if cur_leg:
        leg_slices.append(cur_leg)

    parsed: list[ParsedCliRoute] = []
    for leg in leg_slices:
        dev_name: str | None = None
        via_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        j = 0
        while j < len(leg):
            lt = leg[j].lower()
            if lt == "dev" and j + 1 < len(leg):
                dev_name = leg[j + 1].strip()
                j += 2
            elif lt == "via" and j + 1 < len(leg):
                via_ip = _parse_nexthop_ip(leg[j + 1], ip_version=dest_net.version)
                j += 2
            else:
                j += 1
        if dev_name and not _is_excluded_interface(dev_name, sync_ifs):
            parsed.append(_build_ip_cli_route(dest_net, dev_name, via_ip, proto_str, scope_str))
    return parsed, proto_str, scope_str


def parse_ip_route_show(
    output: str,
    *,
    default_ip_version: Literal[4, 6] | None = None,
    sync_ifs: set[str] | None = None,
    max_lines: int | None = MAX_CLI_ROUTE_SCAN_LINES,
) -> list[ParsedCliRoute]:
    """Parse Linux/Gaia `ip -4/-6 route show` output into `ParsedCliRoute` items (including multi-line ECMP)."""
    eff_sync_ifs = sync_ifs if sync_ifs is not None else _extract_cphaprob_sync_interfaces(output)
    routes: list[ParsedCliRoute] = []
    active_ecmp: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str, str] | None = None

    line_iter = itertools.islice(io.StringIO(output), max_lines) if max_lines is not None else io.StringIO(output)
    for raw_line in line_iter:
        line = _GCLISH_SGM_PREFIX_RE.sub("", raw_line.rstrip("\r\n")).strip()
        if not line or line.startswith("===") or line.startswith("_vs_error=") or line.startswith("#"):
            active_ecmp = None
            continue

        tokens = line.split()
        if not tokens:
            continue

        first_tok = tokens[0].lower()
        if first_tok == "nexthop":
            if active_ecmp is not None:
                ecmp_dest, proto_str, scope_str = active_ecmp
                legs, _, _ = _parse_ip_route_tokens(
                    tokens,
                    start_idx=1,
                    dest_net=ecmp_dest,
                    base_proto=proto_str,
                    base_scope=scope_str,
                    sync_ifs=eff_sync_ifs,
                )
                routes.extend(legs)
            continue

        active_ecmp = None
        if first_tok in _SKIP_ROUTE_KEYWORDS:
            continue

        dest_tok = tokens[0]
        clean_dest = strip_ipv6_scope(dest_tok)
        if clean_dest.lower() in {"default", "0.0.0.0", "::"}:
            if clean_dest == "::":
                use_v6 = True
            else:
                use_v6 = clean_dest.lower() == "default" and (
                    default_ip_version == 6 or (default_ip_version is None and any(":" in tok for tok in tokens[1:]))
                )
            dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network = (
                ipaddress.IPv6Network("::/0") if use_v6 else ipaddress.IPv4Network("0.0.0.0/0")
            )
        else:
            try:
                dest_net = ipaddress.ip_network(clean_dest, strict=False)
            except ValueError:
                continue

        if _is_unroutable_cli_net(dest_net):
            continue

        legs, proto_str, scope_str = _parse_ip_route_tokens(
            tokens,
            start_idx=1,
            dest_net=dest_net,
            sync_ifs=eff_sync_ifs,
        )
        if legs:
            routes.extend(legs)
        else:
            active_ecmp = (dest_net, proto_str, scope_str)
    return routes


def parse_clish_show_route(
    output: str,
    *,
    default_ip_version: Literal[4, 6] | None = None,
    sync_ifs: set[str] | None = None,
    max_lines: int | None = MAX_CLI_ROUTE_SCAN_LINES,
) -> list[ParsedCliRoute]:
    """Parse Gaia `clish -c "show route"` and `show ipv6 route` output (including R81.20/R82+/gclish/ECMP)."""
    eff_sync_ifs = sync_ifs if sync_ifs is not None else _extract_cphaprob_sync_interfaces(output)
    routes: list[ParsedCliRoute] = []
    active_header: tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None

    line_iter = itertools.islice(io.StringIO(output), max_lines) if max_lines is not None else io.StringIO(output)
    for raw_line in line_iter:
        stripped_sgm = _GCLISH_SGM_PREFIX_RE.sub("", raw_line.rstrip("\r\n"))
        is_indented = bool(stripped_sgm) and stripped_sgm[0].isspace()
        line = stripped_sgm.strip()
        if not line or line.startswith("===") or line.startswith("Codes:") or line.startswith("_vs_error="):
            active_header = None
            continue

        m = _CLISH_ROUTE_RE.match(line)
        if not m:
            if active_header is not None:
                cont = _CLISH_CONT_RE.match(line)
                if cont:
                    code, cont_dest = active_header
                    if_raw = cont.group("conn_if") or cont.group("via_if") or ""
                    if_name = if_raw.strip().rstrip(",")
                    if if_name and not _is_excluded_interface(if_name, eff_sync_ifs):
                        nh_ip = _parse_nexthop_ip(cont.group("nh"), ip_version=cont_dest.version)
                        src_type = _CLISH_PROTOCOL_MAP.get(code.split()[0], "clish_route")
                        routes.append(
                            ParsedCliRoute(
                                destination=cont_dest,
                                interface_name=if_name,
                                nexthop=nh_ip,
                                source_type=src_type,
                                protocol_label=f"clish:{code}",
                            )
                        )
                    continue
                if is_indented or line in {"Lic"}:
                    # Wrapped comment/license column on continuation line — preserve active_header and skip cleanly
                    continue
            active_header = None
            continue

        code = " ".join(m.group("code").split())
        dest_raw = strip_ipv6_scope(m.group("dest"))
        conn_if = m.group("conn_if")
        nh_raw = m.group("nh")
        via_if = m.group("via_if")

        if dest_raw.lower() in {"default", "0.0.0.0", "::"}:
            if dest_raw == "::":
                use_v6 = True
            else:
                use_v6 = dest_raw.lower() == "default" and (
                    default_ip_version == 6 or (default_ip_version is None and bool(nh_raw and ":" in nh_raw))
                )
            dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network = (
                ipaddress.IPv6Network("::/0") if use_v6 else ipaddress.IPv4Network("0.0.0.0/0")
            )
        else:
            try:
                dest_net = ipaddress.ip_network(dest_raw, strict=False)
            except ValueError:
                active_header = None
                continue

        if _is_unroutable_cli_net(dest_net):
            active_header = None
            continue

        active_header = (code, dest_net)
        if_name = (conn_if or via_if or "").strip().rstrip(",")
        if not if_name:
            # Header-only two-line wrapped route; wait for continuation line
            continue
        if _is_excluded_interface(if_name, eff_sync_ifs):
            continue

        nh_ip = _parse_nexthop_ip(nh_raw, ip_version=dest_net.version)
        src_type = _CLISH_PROTOCOL_MAP.get(code.split()[0], "clish_route")
        routes.append(
            ParsedCliRoute(
                destination=dest_net,
                interface_name=if_name,
                nexthop=nh_ip,
                source_type=src_type,
                protocol_label=f"clish:{code}",
            )
        )
    return routes


def parse_clish_bgp_peers(output: str) -> list[dict[str, str]]:
    """Parse Gaia `clish -c "show bgp peers"` output including wrapped two-line IPv6 peer rows."""
    peers: list[dict[str, str]] = []
    pending_peer: str | None = None
    for raw_line in output.splitlines():
        stripped_sgm = _GCLISH_SGM_PREFIX_RE.sub("", raw_line)
        line = stripped_sgm.strip()
        if (
            not line
            or line.startswith("===")
            or line.startswith("Peer")
            or line.startswith("Flags")
            or line.startswith("---")
        ):
            pending_peer = None
            continue
        tokens = line.split()
        if len(tokens) == 1:
            try:
                addr = ipaddress.ip_address(tokens[0].split("%", 1)[0])
                pending_peer = addr.compressed
                continue
            except ValueError:
                pending_peer = None
                continue
        if pending_peer is not None and tokens[0].isdigit():
            peers.append(
                {
                    "peer": pending_peer,
                    "as": tokens[0],
                    "state": tokens[1] if len(tokens) > 1 else "",
                }
            )
            pending_peer = None
            continue
        pending_peer = None
        try:
            addr = ipaddress.ip_address(tokens[0].split("%", 1)[0])
        except ValueError:
            continue
        if len(tokens) >= 2 and tokens[1].isdigit():
            peers.append(
                {
                    "peer": addr.compressed,
                    "as": tokens[1],
                    "state": tokens[2] if len(tokens) > 2 else "",
                }
            )
    return peers


def _extract_marker_section(stdout: str, start_marker: str, end_marker: str) -> str:
    if start_marker not in stdout:
        return ""
    after_start = stdout.split(start_marker, 1)[1]
    return after_start.split(end_marker, 1)[0]


def parse_combined_cli_routes_with_status(
    stdout: str,
    *,
    max_routes: int | None = None,
    require_markers: bool = False,
) -> tuple[list[ParsedCliRoute], bool]:
    """Parse combined IPv4/IPv6 `ip route` and `clish` stdout with independent per-address-family `max_routes` quotas.

    When `max_routes` is set (`> 0`), IPv4 and IPv6 each receive an independent budget of `max_routes` unique
    `(ip_version, destination, interface_name)` entries (matching `route_scripts.py`), so large IPv4 tables never
    starve IPv6 routes, and scanning is hard-capped against oversized stdout DoS.
    """
    if require_markers and "===ARODONATA_IP_ROUTE_START===" not in stdout:
        raise ValueError("route_output_malformed: missing ===ARODONATA_IP_ROUTE_START=== marker.")

    eff_max = (
        int(max_routes) if max_routes is not None and not isinstance(max_routes, bool) and int(max_routes) > 0 else None
    )
    scan_cap = (
        min(MAX_CLI_ROUTE_SCAN_LINES, max(eff_max * 8, 200_000)) if eff_max is not None else MAX_CLI_ROUTE_SCAN_LINES
    )

    sync_ifs = _extract_cphaprob_sync_interfaces(stdout)
    has_ip_markers = "===ARODONATA_IP_ROUTE_START===" in stdout or "===ARODONATA_IP6_ROUTE_START===" in stdout
    if has_ip_markers:
        ip4_section = _extract_marker_section(stdout, "===ARODONATA_IP_ROUTE_START===", "===ARODONATA_IP_ROUTE_END===")
        ip6_section = _extract_marker_section(
            stdout, "===ARODONATA_IP6_ROUTE_START===", "===ARODONATA_IP6_ROUTE_END==="
        )
        clish4_section = _extract_marker_section(
            stdout, "===ARODONATA_CLISH_ROUTE_START===", "===ARODONATA_CLISH_ROUTE_END==="
        )
        clish6_section = _extract_marker_section(
            stdout, "===ARODONATA_CLISH_IP6_ROUTE_START===", "===ARODONATA_CLISH_IP6_ROUTE_END==="
        )
        ip4_routes = parse_ip_route_show(ip4_section, default_ip_version=4, sync_ifs=sync_ifs, max_lines=scan_cap)
        ip6_routes = parse_ip_route_show(ip6_section, default_ip_version=6, sync_ifs=sync_ifs, max_lines=scan_cap)
        ip_routes = ip4_routes + ip6_routes
        clish_routes = (
            parse_clish_show_route(clish4_section, default_ip_version=4, sync_ifs=sync_ifs, max_lines=scan_cap)
            if clish4_section
            else []
        ) + (
            parse_clish_show_route(clish6_section, default_ip_version=6, sync_ifs=sync_ifs, max_lines=scan_cap)
            if clish6_section
            else []
        )
    else:
        clish_section = _extract_marker_section(
            stdout, "===ARODONATA_CLISH_ROUTE_START===", "===ARODONATA_CLISH_ROUTE_END==="
        )
        ip_routes = parse_ip_route_show(stdout, sync_ifs=sync_ifs, max_lines=scan_cap)
        clish_routes = parse_clish_show_route(clish_section or stdout, sync_ifs=sync_ifs, max_lines=scan_cap)

    clish_dests: set[tuple[int, str]] = {(cr.ip_version, str(cr.destination)) for cr in clish_routes}

    by_key: dict[tuple[int, str, str], ParsedCliRoute] = {}
    count_by_ver: dict[int, int] = {4: 0, 6: 0}
    truncated = ROUTE_LIMIT_MARKER in stdout
    if sum(1 for _ in itertools.islice(io.StringIO(stdout), scan_cap + 1)) > scan_cap:
        truncated = True

    if has_ip_markers and eff_max is not None:
        for af_routes in (ip4_routes, ip6_routes):
            for r in af_routes:
                if (r.ip_version, str(r.destination)) not in clish_dests and _is_vsx_kernel_internal_subnet(
                    r.destination
                ):
                    continue
                key = (r.ip_version, str(r.destination), r.interface_name)
                if key not in by_key:
                    if count_by_ver[r.ip_version] >= eff_max:
                        truncated = True
                        break
                    count_by_ver[r.ip_version] += 1
                by_key[key] = r
    else:
        for r in ip_routes:
            if (r.ip_version, str(r.destination)) not in clish_dests and _is_vsx_kernel_internal_subnet(r.destination):
                continue
            key = (r.ip_version, str(r.destination), r.interface_name)
            if eff_max is not None and key not in by_key:
                if count_by_ver[4] >= eff_max and count_by_ver[6] >= eff_max:
                    truncated = True
                    break
                if count_by_ver[r.ip_version] >= eff_max:
                    truncated = True
                    continue
                count_by_ver[r.ip_version] += 1
            elif key not in by_key:
                count_by_ver[r.ip_version] += 1
            by_key[key] = r

    for cr in clish_routes:
        key = (cr.ip_version, str(cr.destination), cr.interface_name)
        existing = by_key.get(key)
        if existing is None:
            if eff_max is not None and count_by_ver[cr.ip_version] >= eff_max:
                truncated = True
                continue
            by_key[key] = cr
            count_by_ver[cr.ip_version] += 1
        else:
            # Authoritative clish protocol classification takes precedence over kernel/proto-7 fallback
            by_key[key] = cr

    return list(by_key.values()), truncated


def parse_combined_cli_routes(
    stdout: str,
    *,
    max_routes: int | None = None,
) -> list[ParsedCliRoute]:
    """Parse combined `ip -4 route show` and `clish -c "show route"` stdout, upgrading protocol specificity from clish when both report the same `(destination, interface)`."""
    routes, _ = parse_combined_cli_routes_with_status(stdout, max_routes=max_routes)
    return routes


def routes_to_topology_entries(
    *,
    gateway_asset: Asset,
    parsed_routes_by_node: dict[str, list[ParsedCliRoute]],
    interface_meta: Mapping[
        str,
        tuple[str | None, int | None, bool, str]
        | tuple[str | None, int | None, bool, str, bool]
        | tuple[str | None, int | None, bool, str, bool, str | None, int | None],
    ],
    installed_access_policy: str | None,
    policy_packages: list[str],
    now: datetime | None = None,
) -> tuple[list[GatewayTopologyEntry], bool, dict[tuple[str, str], list[str]]]:
    """Convert per-node `ParsedCliRoute` lists into `GatewayTopologyEntry` rows and detect cluster member drift.

    Returns `(entries, member_drift_detected, drift_map)` where `drift_map` maps `(interface_name, cidr_or_range)`
    to the subset of cluster node names that reported the route whenever not all nodes reported it.
    """
    ts = now or utc_now()
    node_names = sorted(parsed_routes_by_node.keys())
    total_nodes = len(node_names)

    # Group by (interface_name, cidr_str) -> list of (node_name, ParsedCliRoute)
    by_if_cidr: dict[tuple[str, str], list[tuple[str, ParsedCliRoute]]] = {}
    for node_name in node_names:
        for r in parsed_routes_by_node[node_name]:
            key = (r.interface_name, str(r.destination))
            by_if_cidr.setdefault(key, []).append((node_name, r))

    entries: list[GatewayTopologyEntry] = []
    drift_map: dict[tuple[str, str], list[str]] = {}
    member_drift_detected = False

    for (if_name, cidr_str), node_route_pairs in sorted(by_if_cidr.items()):
        present_nodes = sorted({n for n, _ in node_route_pairs})
        sample_route = node_route_pairs[0][1]
        dest_net = sample_route.destination
        is_default = dest_net.prefixlen == 0 and int(dest_net.network_address) == 0

        # Do not flag connected interface subnet mismatches across cluster member physical IPs if they share the same CIDR,
        # only flag when a prefix is missing on one or more cluster members.
        if total_nodes > 1 and len(present_nodes) < total_nodes:
            member_drift_detected = True
            drift_map[(if_name, cidr_str)] = present_nodes

        meta_val = interface_meta.get(if_name)
        if_ip6: str | None = None
        if_mask6: int | None = None
        if meta_val is None:
            if_ip, if_mask, leads_dmz, anti_spoof, is_ext_if = None, None, False, "unknown", False
        elif len(meta_val) == 7:
            if_ip, if_mask, leads_dmz, anti_spoof, is_ext_if, if_ip6, if_mask6 = meta_val
        elif len(meta_val) == 5:
            if_ip, if_mask, leads_dmz, anti_spoof, is_ext_if = meta_val
        else:
            if_ip, if_mask, leads_dmz, anti_spoof = meta_val
            is_ext_if = False

        zone: TopologyZone = "external" if (is_default or is_ext_if) else "internal"

        nh_part = f"nexthop:{sample_route.nexthop}" if sample_route.nexthop is not None else sample_route.protocol_label
        if total_nodes > 1:
            members_tag = ",".join(present_nodes)
            drift_tag = f";drift:{len(present_nodes)}/{total_nodes}" if len(present_nodes) < total_nodes else ""
            src_ref = f"{nh_part};members:{members_tag}{drift_tag}"
        else:
            src_ref = nh_part

        default_cidr = "::/0" if dest_net.version == 6 else "0.0.0.0/0"
        max_ip_int = MAX_IPV6_INT if dest_net.version == 6 else MAX_IPV4_INT
        is_v6_route = sample_route.ip_version == 6
        entries.append(
            GatewayTopologyEntry(
                mgmt_name=gateway_asset.mgmt_name,
                domain_name=gateway_asset.domain_name,
                gateway_id=gateway_asset.id,
                gateway_asset_id=gateway_asset.asset_id,
                gateway_uid=gateway_asset.uid,
                gateway_name=gateway_asset.name,
                gateway_type=gateway_asset.type,
                interface_name=if_name,
                ip_version=sample_route.ip_version,
                interface_ipv4=None if is_v6_route else if_ip,
                interface_mask_length=None if is_v6_route else if_mask,
                interface_ipv6=if_ip6 if is_v6_route else None,
                interface_ipv6_mask_length=if_mask6 if is_v6_route else None,
                topology_zone=zone,
                leads_to_dmz=leads_dmz,
                anti_spoofing_mode=anti_spoof,  # type: ignore[arg-type]
                source_type=sample_route.source_type,
                source_ref=src_ref,
                cidr_or_range=default_cidr if is_default else str(dest_net),
                ip_first_int=0 if is_default else int(dest_net.network_address),
                ip_last_int=max_ip_int if is_default else int(dest_net.broadcast_address),
                prefix_len=0 if is_default else dest_net.prefixlen,
                installed_access_policy=installed_access_policy,
                policy_packages=list(policy_packages),
                updated_at=ts,
            )
        )

    return entries, member_drift_detected, drift_map


__all__ = [
    "VsxBundleSlice",
    "decode_cprid_task_output",
    "extract_vs_slice_from_bundle",
    "parse_clish_bgp_peers",
    "parse_clish_show_route",
    "parse_combined_cli_routes",
    "parse_combined_cli_routes_with_status",
    "parse_ip_route_show",
    "parse_vsx_bundle_output",
    "routes_to_topology_entries",
]
