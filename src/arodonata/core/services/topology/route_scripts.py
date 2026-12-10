"""Route-collection bash script builders, argument formatting, VSX target resolution, and auto-mode resolver."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from arodonata.core.context import normalize_domain_key
from arodonata.core.errors import ServerIdentityError, ValidationError
from arodonata.core.models.assets import Asset, classify_asset_platform, classify_asset_role
from arodonata.core.models.topology import GatewayCliTarget, TopologySourceType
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


def _extract_raw_vsid(asset: Asset) -> int | None:
    """Extract an integer VSID from `asset.raw_data` or trailing/delimited `VS_<n>` name token."""
    for key in ("vsid", "vs-id", "vs_id", "virtual-system-id"):
        raw_vsid = asset.raw_data.get(key)
        if raw_vsid is not None and raw_vsid != "":
            try:
                return int(raw_vsid)
            except (TypeError, ValueError):
                pass
    m = re.search(r"(?:^|_)VS_?(\d+)(?:_|$)", asset.name, re.IGNORECASE)
    return int(m.group(1)) if m else None


def _extract_ref_tokens(raw_ref: Any) -> list[str]:
    """Extract identifier tokens from a scalar string or Check Point object reference dict."""
    if isinstance(raw_ref, str):
        tok = raw_ref.strip()
        return [tok] if tok else []
    if isinstance(raw_ref, Mapping):
        tokens: list[str] = []
        for key in ("uid", "id", "asset_id", "asset-id", "name"):
            val = raw_ref.get(key)
            if isinstance(val, str) and val.strip():
                tokens.append(val.strip())
        return tokens
    return []


def _match_asset_by_ref(
    ref: str,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    *,
    exclude_uid: str | None = None,
) -> Asset | None:
    """Resolve an asset reference token (`uid`, `id`, `asset_id`, `name`, or `ipv4_address`) within `scoped_assets`."""
    tok = ref.strip()
    if not tok:
        return None
    for lookup in (by_uid, by_id, by_asset_id):
        cand = lookup.get(tok)
        if cand is not None and cand.uid != exclude_uid:
            return cand
    tok_cf = tok.casefold()
    for asset in scoped_assets:
        if asset.uid == exclude_uid:
            continue
        if asset.name.casefold() == tok_cf or (asset.ipv4_address and asset.ipv4_address == tok):
            return asset
    return None


def _is_vs_slot_stub(asset: Asset) -> bool:
    """Return `True` when `asset` represents a standalone VSX slot stub (`vs_slot_obj`)."""
    t_low = asset.type.lower()
    return t_low == "vs_slot_obj" or "vsslotobj" in t_low


def _resolve_slot_parent(
    slot_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    *,
    exclude_uid: str,
) -> Asset | None:
    """Locate the physical VSX/ElasticXL parent referenced by a `vs_slot_obj` stub."""
    direct_refs: list[str] = [r for r in (slot_asset.parent_id, slot_asset.parent_uid, slot_asset.parent_asset_id) if r]
    for key in ("vsx-gateway", "vsxGateway", "vsx-cluster", "contained-in", "parent"):
        direct_refs.extend(_extract_ref_tokens(slot_asset.raw_data.get(key)))
    for ref in direct_refs:
        parent = _match_asset_by_ref(ref, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=exclude_uid)
        if parent is not None and not _is_vs_slot_stub(parent):
            return parent
    return None


def _slot_matches_target(slot_asset: Asset, target_asset: Asset, parent: Asset) -> bool:
    """Return `True` if `slot_asset` describes `target_asset` (by target UID or name)."""
    for key in ("linked-target", "target-uid", "virtual-system-uid"):
        if target_asset.uid in _extract_ref_tokens(slot_asset.raw_data.get(key)):
            return True
    s_cf = slot_asset.name.casefold()
    t_cf = target_asset.name.casefold()
    return s_cf == t_cf or s_cf == f"{parent.name.casefold()}_{t_cf}"


def _find_vsx_parent(
    gateway_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
) -> tuple[Asset | None, int | None]:
    """Locate the physical VSX parent across domains and optional inherited VSID from slot metadata."""
    for lookup, key in (
        (by_id, gateway_asset.parent_id),
        (by_uid, gateway_asset.parent_uid),
        (by_asset_id, gateway_asset.parent_asset_id),
    ):
        if key and key in lookup:
            return lookup[key], None

    for key in ("vsx-gateway", "vsx-cluster", "contained-in", "parent", "vsx"):
        for tok in _extract_ref_tokens(gateway_asset.raw_data.get(key)):
            parent = _match_asset_by_ref(tok, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid)
            if parent is not None:
                return parent, None

    for other in scoped_assets:
        if other.uid == gateway_asset.uid or _is_vs_slot_stub(other):
            continue
        if gateway_asset.uid in other.virtual_system_uids or gateway_asset.asset_id in other.virtual_system_asset_ids:
            return other, None

    for slot_asset in scoped_assets:
        if slot_asset.uid == gateway_asset.uid or not _is_vs_slot_stub(slot_asset):
            continue
        parent = _resolve_slot_parent(
            slot_asset, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid
        )
        if parent is not None and _slot_matches_target(slot_asset, gateway_asset, parent):
            return parent, _extract_raw_vsid(slot_asset)

    return None, None


def _lookup_smo_ref(gateway_asset: Asset, smo_mapping: Mapping[str, str] | None) -> str | None:
    """Resolve an explicit SMO chassis reference from `smo_mapping` or `raw_data` annotations."""
    for key in ("smo-chassis", "smo_chassis", "parent-smo"):
        tokens = _extract_ref_tokens(gateway_asset.raw_data.get(key))
        if tokens:
            return tokens[0]
    if not smo_mapping:
        return None
    candidates = [
        gateway_asset.uid,
        gateway_asset.asset_id,
        gateway_asset.name,
        f"{gateway_asset.domain_name}/{gateway_asset.name}",
    ]
    if gateway_asset.ipv4_address:
        candidates.append(gateway_asset.ipv4_address)
    for cand in candidates:
        if cand in smo_mapping and str(smo_mapping[cand]).strip():
            return str(smo_mapping[cand]).strip()
    lowered = {str(k).strip().casefold(): str(v).strip() for k, v in smo_mapping.items() if str(v).strip()}
    for cand in candidates:
        matched = lowered.get(cand.casefold())
        if matched:
            return matched
    return None


def _is_unlinked_vgw_candidate(gateway_asset: Asset) -> bool:
    """Return `True` when `gateway_asset` is an unlinked Open-server / VSNext Virtual Gateway candidate."""
    if gateway_asset.type not in ("simple-gateway", "CpmiGatewayPlain"):
        return False
    if gateway_asset.parent_id or gateway_asset.parent_uid or gateway_asset.parent_asset_id:
        return False
    hw_low = (gateway_asset.hardware or "").lower()
    return (
        "open server" in hw_low
        or "vgw" in gateway_asset.name.lower()
        or classify_asset_platform(gateway_asset) == "elasticxl"
    )


def _find_vsnext_smo_parent(
    gateway_asset: Asset,
    scoped_assets: Sequence[Asset],
    by_uid: Mapping[str, Asset],
    by_id: Mapping[str, Asset],
    by_asset_id: Mapping[str, Asset],
    smo_mapping: Mapping[str, str] | None,
) -> tuple[Asset | None, str | None, int | None]:
    """Resolve a parent ElasticXL/SMO chassis for a VSNext Virtual Gateway from config or inventory."""
    vsid_val = _extract_raw_vsid(gateway_asset)
    smo_ref = _lookup_smo_ref(gateway_asset, smo_mapping)
    if smo_ref is not None:
        matched = _match_asset_by_ref(smo_ref, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid)
        return (matched, None, vsid_val) if matched is not None else (None, smo_ref, vsid_val)

    if not _is_unlinked_vgw_candidate(gateway_asset):
        return None, None, None

    smo_candidates = [
        cand
        for cand in scoped_assets
        if cand.uid != gateway_asset.uid
        and not _is_vs_slot_stub(cand)
        and (
            classify_asset_platform(cand) == "elasticxl"
            or "elasticxl" in (cand.hardware or "").lower()
            or classify_asset_role(cand) in ("vsx_gateway", "vsx_cluster")
        )
    ]
    for cand in smo_candidates:
        if gateway_asset.uid in cand.virtual_system_uids or gateway_asset.asset_id in cand.virtual_system_asset_ids:
            return cand, None, vsid_val

    smo_by_uid = {c.uid: c for c in smo_candidates}
    for slot_asset in scoped_assets:
        if slot_asset.uid == gateway_asset.uid or not _is_vs_slot_stub(slot_asset):
            continue
        parent = _resolve_slot_parent(
            slot_asset, scoped_assets, by_uid, by_id, by_asset_id, exclude_uid=gateway_asset.uid
        )
        if parent is not None and parent.uid in smo_by_uid and _slot_matches_target(slot_asset, gateway_asset, parent):
            return parent, None, vsid_val if vsid_val is not None else _extract_raw_vsid(slot_asset)

    return None, None, None


def resolve_gateway_cli_targets(
    gateway_asset: Asset,
    all_assets: Sequence[Asset],
    *,
    smo_mapping: Mapping[str, str] | None = None,
) -> list[GatewayCliTarget]:
    """Resolve a policy-enforcing gateway, cluster, or VSX/VSNext Virtual System into CLI execution targets.

    - `virtual_switch` -> `[]` (L2-only switch excluded from CLI route collection)
    - `simple-gateway` -> `[gateway_asset]` (or ElasticXL SMO chassis/members when mapped/discovered for VSNext VGW)
    - `simple-cluster` / `CpmiGatewayCluster` -> each `cluster-member` linked to the cluster
    - `virtual-system` / `CpmiVsNetobj` / `CpmiVsClusterNetobj` -> cross-domain physical VSX parent (`VS0`) or members
    """
    if classify_asset_role(gateway_asset) == "virtual_switch":
        return []

    scoped_assets = [a for a in all_assets if a.mgmt_name == gateway_asset.mgmt_name]
    by_uid: dict[str, Asset] = {a.uid: a for a in scoped_assets}
    by_id: dict[str, Asset] = {a.id: a for a in scoped_assets}
    by_asset_id: dict[str, Asset] = {a.asset_id: a for a in scoped_assets}

    is_vs = (
        classify_asset_role(gateway_asset) == "virtual_system"
        or "virtual-system" in gateway_asset.type.lower()
        or gateway_asset.type in ("vs-netobj", "CpmiVsNetobj", "CpmiVsClusterNetobj")
    )
    vsid_val: int | None = _extract_raw_vsid(gateway_asset) if is_vs else None
    use_vs_context = is_vs
    execution_root = gateway_asset

    if is_vs:
        parent, slot_vsid = _find_vsx_parent(gateway_asset, scoped_assets, by_uid, by_id, by_asset_id)
        if parent is not None:
            execution_root = parent
        if vsid_val is None and slot_vsid is not None:
            vsid_val = slot_vsid
    else:
        smo_parent, smo_host, smo_vsid = _find_vsnext_smo_parent(
            gateway_asset, scoped_assets, by_uid, by_id, by_asset_id, smo_mapping
        )
        if smo_host is not None:
            smo_ipv4: str | None = None
            try:
                if isinstance(ipaddress.ip_address(smo_host), ipaddress.IPv4Address):
                    smo_ipv4 = smo_host
            except ValueError:
                smo_ipv4 = None
            return [
                GatewayCliTarget(
                    mgmt_name=gateway_asset.mgmt_name,
                    domain_name=gateway_asset.domain_name,
                    gateway_id=gateway_asset.id,
                    gateway_asset_id=gateway_asset.asset_id,
                    gateway_uid=gateway_asset.uid,
                    gateway_name=gateway_asset.name,
                    gateway_type=gateway_asset.type,
                    node_uid="",
                    node_name=smo_host,
                    node_ipv4=smo_ipv4,
                    vsid=smo_vsid,
                    vs_name=gateway_asset.name,
                )
            ]
        if smo_parent is not None:
            execution_root = smo_parent
            use_vs_context = True
            if vsid_val is None and smo_vsid is not None:
                vsid_val = smo_vsid

    # Check if `execution_root` is a cluster with member assets
    member_assets: list[Asset] = []
    seen_member_uids: set[str] = set()
    for m_uid in execution_root.member_uids:
        m_asset = by_uid.get(m_uid)
        if m_asset is not None and m_asset.uid not in seen_member_uids:
            seen_member_uids.add(m_asset.uid)
            member_assets.append(m_asset)

    for other in scoped_assets:
        if other.uid in seen_member_uids or other.uid == execution_root.uid:
            continue
        if (
            other.parent_uid == execution_root.uid
            or other.parent_id == execution_root.id
            or other.parent_asset_id == execution_root.asset_id
        ) and "member" in other.type.lower():
            seen_member_uids.add(other.uid)
            member_assets.append(other)

    nodes = member_assets if member_assets else [execution_root]
    targets: list[GatewayCliTarget] = []
    for node in nodes:
        targets.append(
            GatewayCliTarget(
                mgmt_name=gateway_asset.mgmt_name,
                domain_name=gateway_asset.domain_name,
                gateway_id=gateway_asset.id,
                gateway_asset_id=gateway_asset.asset_id,
                gateway_uid=gateway_asset.uid,
                gateway_name=gateway_asset.name,
                gateway_type=gateway_asset.type,
                node_uid=node.uid,
                node_name=node.name,
                node_ipv4=node.ipv4_address or gateway_asset.ipv4_address,
                vsid=vsid_val,
                vs_name=gateway_asset.name if use_vs_context else None,
            )
        )
    return targets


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
