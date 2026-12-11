"""Route-collection bash script builders, argument formatting, VSX target resolution, and auto-mode resolver."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shlex
from dataclasses import dataclass
from typing import Literal

from arodonata.core.context import normalize_domain_key
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.topology import GatewayCliTarget, TopologySourceType
from arodonata.core.services.gateway_exec.resolver import (
    _extract_raw_vsid as _extract_raw_vsid,
)
from arodonata.core.services.gateway_exec.resolver import (
    _is_unlinked_vgw_candidate as _is_unlinked_vgw_candidate,
)
from arodonata.core.services.gateway_exec.resolver import (
    resolve_gateway_cli_targets as resolve_gateway_cli_targets,
)
from arodonata.core.services.topology._shared import RepositoryScriptArgsCallable

ROUTE_LIMIT_MARKER = "===ARODONATA_ROUTE_LIMIT_REACHED==="
CLISH_SKIPPED_LARGE_TABLE_MARKER = "===ARODONATA_CLISH_SKIPPED_LARGE_TABLE==="
DEFAULT_CLISH_SKIP_THRESHOLD = 10000
DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME = "arodonata-collect-routes-v1"
DEFAULT_REPOSITORY_MAX_ROUTES = 50000
VSX_BUNDLE_START_MARKER = "===ARODONATA_VSX_BUNDLE_START==="
VSX_BUNDLE_END_MARKER = "===ARODONATA_VSX_BUNDLE_END==="
VS_START_PREFIX = "===ARODONATA_VS_START "
VS_END_MARKER = "===ARODONATA_VS_END==="
VS_ERROR_PREFIX = "===ARODONATA_VS_ERROR "

_UNSAFE_VS_NAME_RE = re.compile(r"[\s\x00-\x1f\x7f'\"\\$`;&|<>()\[\]{}*?!~]")


class AutoScriptModeResolver:
    """Single-flight per-domain resolver for `cprid_script_mode='auto'`."""

    def __init__(self) -> None:
        self._resolved: dict[tuple[str, str], Literal["repository", "inline"]] = {}
        self._flights: dict[tuple[str, str], asyncio.Future[Literal["repository", "inline"]]] = {}

    def get_resolved(self, mgmt_name: str, domain_name: str | None) -> Literal["repository", "inline"] | None:
        """Return the cached script mode decision for `(mgmt_name, domain_name)` if already resolved."""
        return self._resolved.get((mgmt_name, normalize_domain_key(domain_name)))

    async def acquire_probe_turn(self, mgmt_name: str, domain_name: str | None) -> bool:
        """Acquire a single per-domain probe slot or await the in-flight probe without holding `mgmt_sem`."""
        key = (mgmt_name, normalize_domain_key(domain_name))
        while key not in self._resolved:
            fut = self._flights.get(key)
            if fut is None:
                self._flights[key] = asyncio.get_running_loop().create_future()
                return True
            try:
                await asyncio.shield(fut)
            except ServerIdentityError:
                raise
            except asyncio.CancelledError:
                cur_task = asyncio.current_task()
                if not fut.done() or (cur_task is not None and cur_task.cancelling() > 0):
                    raise
            except Exception:
                pass
        return False

    def resolve_probe(
        self,
        mgmt_name: str,
        domain_name: str | None,
        mode: Literal["repository", "inline"],
    ) -> None:
        """Record the domain's script mode decision and wake waiting targets."""
        key = (mgmt_name, normalize_domain_key(domain_name))
        self._resolved[key] = mode
        fut = self._flights.pop(key, None)
        if fut is not None and not fut.done():
            fut.set_result(mode)

    def abort_probe_if_unresolved(
        self,
        mgmt_name: str,
        domain_name: str | None,
        *,
        exc: BaseException | None = None,
    ) -> None:
        """Release the in-flight probe slot if the prober exited before resolving."""
        key = (mgmt_name, normalize_domain_key(domain_name))
        if key in self._resolved:
            return
        fut = self._flights.pop(key, None)
        if fut is not None and not fut.done():
            fut.set_exception(
                exc if isinstance(exc, ServerIdentityError) else RuntimeError("auto script probe aborted")
            )
            fut.exception()


@dataclass(frozen=True)
class ParsedCliRoute:
    """Normalized IPv4 or IPv6 route entry parsed from `ip` or `clish` output."""

    destination: ipaddress.IPv4Network | ipaddress.IPv6Network
    interface_name: str
    nexthop: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    source_type: TopologySourceType
    protocol_label: str
    ip_version: Literal[4, 6] = 4

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip_version", 6 if self.destination.version == 6 else 4)


def _profile_source_snippet(*, include_vsenv: bool = True) -> str:
    """Source Gaia profile scripts when readable so non-login SSH shells initialize Check Point tooling."""
    lines = ["[ -r /etc/profile.d/CP.sh ] && . /etc/profile.d/CP.sh >/dev/null 2>&1 || true\n"]
    if include_vsenv:
        lines.append("[ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1 || true\n")
    return "".join(lines)


def _vsenv_restore_trap_snippet(*, indent: str = "") -> str:
    """Restore VS 0 network namespace on script exit."""
    return f"{indent}trap 'vsenv 0 >/dev/null 2>&1 </dev/null || true' EXIT\n"


def _vsid_lookup_awk_snippet(*, indent: str = "") -> str:
    """Return the `vsx stat -l` VSID-by-name lookup command fragment."""
    return (
        f'{indent}vsid=$(vsx stat -l 2>/dev/null </dev/null | awk -v target="$vs_name" '
        '\'/^VSID:/ {id=$2} /^Name:[ \\t]*/ {sub(/^Name:[ \\t]*/, ""); sub(/[ \\t\\r]+$/, ""); if ($0 == target) {print id; exit}}\')\n'
        f'{indent}case "$vsid" in\n'
        f'{indent}  ""|0|*[!0-9]*) echo "_vs_error=unable to resolve vsid for $vs_name"; exit 1 ;;\n'
        f"{indent}esac\n"
    )


def _vsenv_verify_snippet(*, indent: str = "") -> str:
    """Return the `vsenv "$vsid"` + `CTX%05d` `$FWDIR` verification fragment."""
    return (
        f'{indent}ctx=$(printf "CTX%05d" "$vsid")\n'
        f'{indent}if ! vsenv "$vsid" >/dev/null 2>&1 </dev/null; then\n'
        f'{indent}  echo "_vs_error=vsenv $vsid failed"\n'
        f"{indent}  exit 1\n"
        f"{indent}fi\n"
        f'{indent}case "$FWDIR" in\n'
        f'{indent}  *"$ctx"*) ;;\n'
        f'{indent}  *) echo "_vs_error=context not switched (FWDIR=$FWDIR)"; exit 1 ;;\n'
        f"{indent}esac\n"
    )


def _ip_and_clish_route_snippet(
    *,
    limit_expr: str = "0",
    skip_threshold_expr: str = "0",
    indent: str = "",
    unlimited: bool = False,
) -> str:
    """Return bounded/unbounded IPv4 & IPv6 kernel (`ip -4/-6 route show`) + `clish` route collection fragment."""
    if unlimited:
        return (
            f'{indent}echo "===ARODONATA_IP_ROUTE_START==="\n'
            f"{indent}ip -4 route show 2>/dev/null </dev/null || true\n"
            f'{indent}echo "===ARODONATA_IP_ROUTE_END==="\n'
            f'{indent}echo "===ARODONATA_IP6_ROUTE_START==="\n'
            f"{indent}ip -6 route show 2>/dev/null </dev/null || true\n"
            f'{indent}echo "===ARODONATA_IP6_ROUTE_END==="\n'
            f'{indent}echo "===ARODONATA_CLISH_ROUTE_START==="\n'
            f'{indent}clish -c "show route" 2>/dev/null </dev/null || true\n'
            f'{indent}echo "===ARODONATA_CLISH_ROUTE_END==="\n'
            f'{indent}echo "===ARODONATA_CLISH_IP6_ROUTE_START==="\n'
            f'{indent}clish -c "show ipv6 route" 2>/dev/null </dev/null || true\n'
            f'{indent}echo "===ARODONATA_CLISH_IP6_ROUTE_END==="\n'
        )
    return (
        f'{indent}echo "===ARODONATA_IP_ROUTE_START==="\n'
        f"{indent}_ip_rc=0\n"
        f"{indent}ip -4 route show 2>/dev/null </dev/null | awk -v lim={limit_expr} -v thr={skip_threshold_expr} "
        f'\'NR<=lim {{print}} NR==lim+1 {{print "{ROUTE_LIMIT_MARKER}"; exit 42}} '
        "END {if (NR>thr) exit 42}' || _ip_rc=$?\n"
        f'{indent}echo "===ARODONATA_IP_ROUTE_END==="\n'
        f'{indent}echo "===ARODONATA_IP6_ROUTE_START==="\n'
        f"{indent}_ip6_rc=0\n"
        f"{indent}ip -6 route show 2>/dev/null </dev/null | awk -v lim={limit_expr} -v thr={skip_threshold_expr} "
        f'\'NR<=lim {{print}} NR==lim+1 {{print "{ROUTE_LIMIT_MARKER}"; exit 42}} '
        "END {if (NR>thr) exit 42}' || _ip6_rc=$?\n"
        f'{indent}echo "===ARODONATA_IP6_ROUTE_END==="\n'
        f'{indent}if [ "$_ip_rc" -eq 42 ] || [ "$_ip6_rc" -eq 42 ]; then\n'
        f'{indent}  echo "{CLISH_SKIPPED_LARGE_TABLE_MARKER}"\n'
        f"{indent}else\n"
        f'{indent}  echo "===ARODONATA_CLISH_ROUTE_START==="\n'
        f'{indent}  clish -c "show route" 2>/dev/null </dev/null | awk -v lim={limit_expr} '
        f"'NR<=lim {{print}} NR==lim+1 {{print \"{ROUTE_LIMIT_MARKER}\"; exit}}' || true\n"
        f'{indent}  echo "===ARODONATA_CLISH_ROUTE_END==="\n'
        f'{indent}  echo "===ARODONATA_CLISH_IP6_ROUTE_START==="\n'
        f'{indent}  clish -c "show ipv6 route" 2>/dev/null </dev/null | awk -v lim={limit_expr} '
        f"'NR<=lim {{print}} NR==lim+1 {{print \"{ROUTE_LIMIT_MARKER}\"; exit}}' || true\n"
        f'{indent}  echo "===ARODONATA_CLISH_IP6_ROUTE_END==="\n'
        f"{indent}fi\n"
    )


def build_route_collection_script(
    vsid: int | None = None,
    vs_name: str | None = None,
    *,
    max_routes: int | None = None,
) -> str:
    """Build a safe bash script for collecting IPv4 and IPv6 routes from Gaia OS or a VSX Virtual System context.

    When `vsid` is specified (`> 0`) or `vs_name` is set, sources `/etc/profile.d/CP.sh` and
    `/etc/profile.d/vsenv.sh` when readable, restores `vsenv 0` on exit, switches context via
    `vsenv "$vsid" >/dev/null 2>&1 </dev/null`, and verifies `$FWDIR` contains `CTX%05d` before
    collecting IPv4/IPv6 kernel routes and `clish` routes (preferring `clish` over `gclish`).
    """
    eff_limit = int(max_routes) if max_routes is not None and int(max_routes) > 0 else None
    if eff_limit is not None:
        skip_thr = min(eff_limit, DEFAULT_CLISH_SKIP_THRESHOLD)
        routes_block = _ip_and_clish_route_snippet(limit_expr=str(eff_limit), skip_threshold_expr=str(skip_thr))
    else:
        routes_block = _ip_and_clish_route_snippet(unlimited=True)

    if vsid is not None and vsid > 0:
        return (
            _profile_source_snippet(include_vsenv=True)
            + _vsenv_restore_trap_snippet()
            + f"vsid={int(vsid)}\n"
            + _vsenv_verify_snippet()
            + routes_block
        )
    if vs_name:
        safe_vs_name = shlex.quote(vs_name)
        return (
            _profile_source_snippet(include_vsenv=True)
            + _vsenv_restore_trap_snippet()
            + f"vs_name={safe_vs_name}\n"
            + _vsid_lookup_awk_snippet()
            + _vsenv_verify_snippet()
            + 'echo "===ARODONATA_VSID_RESOLVED=${vsid}==="\n'
            + routes_block
        )
    return _profile_source_snippet(include_vsenv=False) + routes_block


def build_route_collection_repository_script(
    *,
    default_max_routes: int = DEFAULT_REPOSITORY_MAX_ROUTES,
    default_skip_threshold: int = DEFAULT_CLISH_SKIP_THRESHOLD,
) -> str:
    """Build the canonical self-detecting bash script (`arodonata-collect-routes-v1`) for Check Point Script Repository.

    Sources `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when readable before detecting VSX.
    Iterates Virtual Systems without pipeline subshells around `vsenv` so `vsset $$ $VSID` mutates
    the active shell namespace, skips Virtual Switches (including `VSID 500`), restores `vsenv 0`
    on exit, and collects IPv4/IPv6 kernel and `clish` routes inside each L3 VS (`vsid >= 0`).
    """
    eff_skip_thr = min(default_skip_threshold, default_max_routes) if default_max_routes > 0 else default_skip_threshold
    return (
        _profile_source_snippet(include_vsenv=True) + 'if [ "$#" -eq 0 ]; then\n'
        "  _is_vsx=0\n"
        '  _vs_list=""\n'
        "  if command -v vsx >/dev/null 2>&1 && command -v vsenv >/dev/null 2>&1; then\n"
        "    _vs_list=$(vsx stat -l </dev/null 2>/dev/null | awk '\n"
        "function flush() {\n"
        '  if (vid != "" && (vid + 0) > 0 && (vid + 0) != 500 && index(tolower(vtype), "switch") == 0) {\n'
        '    if (vname == "") vname = "VS_" vid;\n'
        '    print vid "\\t" vname;\n'
        "  }\n"
        '  vid = ""; vname = ""; vtype = "";\n'
        "}\n"
        "/^VSID:[ \\t]*/ { flush(); vid = $2; next }\n"
        '/^Name:[ \\t]*/ { sub(/^Name:[ \\t]*/, ""); sub(/[ \\t\\r]+$/, ""); vname = $0; next }\n'
        '/^Type:[ \\t]*/ { sub(/^Type:[ \\t]*/, ""); vtype = $0; next }\n'
        "END { flush() }')\n"
        '    if [ -n "$_vs_list" ]; then\n'
        "      _is_vsx=1\n"
        "    fi\n"
        "  fi\n"
        '  if [ "$_is_vsx" -eq 1 ]; then\n'
        + _vsenv_restore_trap_snippet(indent="    ")
        + f'    echo "{VSX_BUNDLE_START_MARKER}"\n'
        "    while IFS=\"$(printf '\\t')\" read -r vid vname; do\n"
        '      [ -n "$vid" ] || continue\n'
        f'      echo "{VS_START_PREFIX}vsid=${{vid}} name=${{vname}}==="\n'
        '      ctx=$(printf "CTX%05d" "$vid")\n'
        '      if ! vsenv "$vid" >/dev/null 2>&1 </dev/null; then\n'
        f'        echo "{VS_ERROR_PREFIX}vsid=${{vid}} name=${{vname}} error=vsenv ${{vid}} failed==="\n'
        "      else\n"
        '        case "$FWDIR" in\n'
        '          *"$ctx"*) ;;\n'
        f'          *) echo "{VS_ERROR_PREFIX}vsid=${{vid}} name=${{vname}} error=context not switched (FWDIR=$FWDIR)===" ;;\n'
        "        esac\n"
        '        case "$FWDIR" in\n'
        '          *"$ctx"*)\n'
        + _ip_and_clish_route_snippet(
            limit_expr=str(default_max_routes),
            skip_threshold_expr=str(eff_skip_thr),
            indent="            ",
        )
        + "            ;;\n"
        "        esac\n"
        "      fi\n"
        f'      echo "{VS_END_MARKER}"\n'
        "    done <<__ARODONATA_VS_LIST__\n"
        "$_vs_list\n"
        "__ARODONATA_VS_LIST__\n"
        f'    echo "{VSX_BUNDLE_END_MARKER}"\n'
        "    exit 0\n"
        "  else\n"
        f"    max_routes={default_max_routes}\n"
        f"    skip_thr={eff_skip_thr}\n"
        + _ip_and_clish_route_snippet(limit_expr='"$max_routes"', skip_threshold_expr='"$skip_thr"', indent="    ")
        + "    exit 0\n"
        "  fi\n"
        "fi\n"
        'max_routes="${1:-0}"\n'
        'vsid="${2:-0}"\n'
        'vs_name="${3:-}"\n'
        'case "$max_routes" in\n'
        '  ""|*[!0-9]*) echo "_vs_error=invalid max_routes argument"; exit 1 ;;\n'
        "esac\n"
        'case "$vsid" in\n'
        '  ""|*[!0-9]*) echo "_vs_error=invalid vsid argument"; exit 1 ;;\n'
        "esac\n"
        'if [ "$vsid" -gt 0 ]; then\n'
        + _vsenv_restore_trap_snippet(indent="  ")
        + _vsenv_verify_snippet(indent="  ")
        + '  if [ "$max_routes" -gt 0 ]; then\n'
        f"    skip_thr={DEFAULT_CLISH_SKIP_THRESHOLD}\n"
        '    if [ "$max_routes" -lt "$skip_thr" ]; then\n'
        '      skip_thr="$max_routes"\n'
        "    fi\n"
        + _ip_and_clish_route_snippet(limit_expr='"$max_routes"', skip_threshold_expr='"$skip_thr"', indent="    ")
        + "  else\n"
        + _ip_and_clish_route_snippet(indent="    ", unlimited=True)
        + "  fi\n"
        "  exit 0\n"
        "fi\n"
        'if [ -n "$vs_name" ]; then\n'
        + _vsenv_restore_trap_snippet(indent="  ")
        + _vsid_lookup_awk_snippet(indent="  ")
        + _vsenv_verify_snippet(indent="  ")
        + '  echo "===ARODONATA_VSID_RESOLVED=${vsid}==="\n'
        '  if [ "$max_routes" -gt 0 ]; then\n'
        f"    skip_thr={DEFAULT_CLISH_SKIP_THRESHOLD}\n"
        '    if [ "$max_routes" -lt "$skip_thr" ]; then\n'
        '      skip_thr="$max_routes"\n'
        "    fi\n"
        + _ip_and_clish_route_snippet(limit_expr='"$max_routes"', skip_threshold_expr='"$skip_thr"', indent="    ")
        + "  else\n"
        + _ip_and_clish_route_snippet(indent="    ", unlimited=True)
        + "  fi\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$max_routes" -gt 0 ]; then\n'
        f"  skip_thr={DEFAULT_CLISH_SKIP_THRESHOLD}\n"
        '  if [ "$max_routes" -lt "$skip_thr" ]; then\n'
        '    skip_thr="$max_routes"\n'
        "  fi\n"
        + _ip_and_clish_route_snippet(limit_expr='"$max_routes"', skip_threshold_expr='"$skip_thr"', indent="  ")
        + "else\n"
        + _ip_and_clish_route_snippet(indent="  ", unlimited=True)
        + "fi\n"
    )


def format_route_collection_repository_args(
    target: GatewayCliTarget,
    *,
    max_routes: int | None = None,
) -> str:
    """Format safe positional `args` (`<max_routes> <vsid> [<vs_name>]`) for `arodonata-collect-routes-v1`."""
    eff_max = int(max_routes) if max_routes is not None and int(max_routes) > 0 else 0
    eff_vsid = int(target.vsid) if target.vsid is not None and int(target.vsid) > 0 else 0
    if eff_vsid > 0:
        return f"{eff_max} {eff_vsid}"
    if target.vs_name is not None and target.vs_name.strip():
        clean_vs = target.vs_name.strip()
        if _UNSAFE_VS_NAME_RE.search(clean_vs):
            raise ValidationError(
                f"Unsafe Virtual System name {target.vs_name!r} for repository script positional args."
            )
        return f"{eff_max} 0 {clean_vs}"
    return f"{eff_max} 0"


__all__ = [
    "AutoScriptModeResolver",
    "CLISH_SKIPPED_LARGE_TABLE_MARKER",
    "DEFAULT_CLISH_SKIP_THRESHOLD",
    "DEFAULT_REPOSITORY_MAX_ROUTES",
    "DEFAULT_ROUTE_COLLECT_REPOSITORY_SCRIPT_NAME",
    "ParsedCliRoute",
    "ROUTE_LIMIT_MARKER",
    "RepositoryScriptArgsCallable",
    "VSX_BUNDLE_END_MARKER",
    "VSX_BUNDLE_START_MARKER",
    "VS_END_MARKER",
    "VS_ERROR_PREFIX",
    "VS_START_PREFIX",
    "build_route_collection_repository_script",
    "build_route_collection_script",
    "format_route_collection_repository_args",
    "resolve_gateway_cli_targets",
]
