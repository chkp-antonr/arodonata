"""Validation, target hydration, secret collection, and result assembly helpers for gateway execution."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from contextlib import suppress
from typing import Any, Protocol

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ValidationError, redact_sid
from arodonata.core.models.assets import Asset
from arodonata.core.models.gateway_exec import (
    GatewayCommandBundle,
    NodeExecutionResult,
    RawSshTarget,
    SgmExecutionResult,
)
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import AssetCachePort, SidCachePort
from arodonata.core.primitives import normalize_str_sequence
from arodonata.core.services.asset_service import AssetRefreshService
from arodonata.core.services.gateway_exec._coalescer import is_vs_target
from arodonata.core.services.gateway_exec.parser import (
    dedupe_sgm_results,
    extract_gexec_error_rc,
    parse_bundle_stdout,
    slice_sgms_for_vs,
)
from arodonata.core.services.gateway_exec.resolver import (
    NON_SIC_ROLES,
    classify_execution_role,
    resolve_execution_targets,
)
from arodonata.core.services.sync.probe import collect_active_write_sids, collect_known_sids
from arodonata.core.services.topology._shared import (
    _matches_gateway_filter,
    _normalize_gateway_filter_tokens,
    is_policy_enforcing_gateway,
)


class ExecCachePort(AssetCachePort, SidCachePort, Protocol):
    """Combined cache capabilities needed for target resolution and SID redaction."""


def validate_positive_timeout(value: Any, *, label: str) -> float:
    """Validate finite positive numeric timeout, rejecting booleans, NaN, and Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{label} must be a finite positive number (got {value!r}).")
    fval = float(value)
    if math.isnan(fval) or math.isinf(fval) or fval <= 0:
        raise ValidationError(f"{label} must be a finite number > 0 (got {value!r}).")
    return fval


def validate_positive_int(value: Any, *, label: str, minimum: int = 1, maximum: int | None = None) -> int:
    """Validate integer parameter bounds strictly rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer (got {value!r}).")
    if value < minimum or (maximum is not None and value > maximum):
        bound_desc = f"[{minimum}, {maximum}]" if maximum is not None else f">= {minimum}"
        raise ValidationError(f"{label} must be {bound_desc} (got {value!r}).")
    return value


def validate_optional_repo_script_name(value: str | None) -> str | None:
    """Reject whitespace-only or NUL-containing `repository_script_name` overrides."""
    if value is None:
        return None
    if not isinstance(value, str) or "\x00" in value or not value.strip():
        raise ValidationError(f"repository_script_name must be a non-empty string without NUL (got {value!r}).")
    return value.strip()


def bundle_is_vs0_only(bundle: GatewayCommandBundle) -> bool:
    """Return True when every command in `bundle` targets only `vs_scope='vs0'`."""
    return all(
        (cmd.vs_scope if "vs_scope" in cmd.model_fields_set else bundle.vs_scope) == "vs0"
        for cmd in bundle.commands.values()
    )


def bundle_is_global_only(bundle: GatewayCommandBundle) -> bool:
    """Return True when every command in `bundle` compiles solely into the `global` (`gclish`) section."""
    for cmd in bundle.commands.values():
        eff_sgm = cmd.sgm_scope if "sgm_scope" in cmd.model_fields_set else bundle.sgm_scope
        if cmd.shell == "gexec":
            return False
        if cmd.shell == "gclish" and eff_sgm == "local":
            eff_sgm = "global"
        if eff_sgm != "global":
            return False
    return True


def has_valid_bundle_payload(sgms: Mapping[str, SgmExecutionResult]) -> bool:
    """Return True when parsed bundle SGMs contain at least one command, VS result, or error."""
    return any(bool(s.commands or s.vs_results or s.error) for s in sgms.values())


def _extract_adapter_secrets(obj: Any) -> list[str]:
    secrets: list[str] = []
    if obj is None:
        return secrets
    fn = getattr(obj, "_known_secrets", None)
    if callable(fn):
        res = fn()
        if isinstance(res, Sequence) and not isinstance(res, (str, bytes)):
            for item in res:
                if isinstance(item, str) and item:
                    secrets.append(item)
    for attr in ("_password", "_passphrase"):
        val = getattr(obj, attr, None)
        if isinstance(val, str) and val:
            secrets.append(val)
    inner = getattr(obj, "_cli", None)
    if inner is not None and inner is not obj:
        secrets.extend(_extract_adapter_secrets(inner))
    return secrets


async def collect_known_secrets(
    *,
    settings: ArodonataSettings,
    cache: ExecCachePort,
    mgmt_names: Sequence[str],
    extra_sids: Sequence[str] | None = None,
    secret_sources: Sequence[Any] = (),
) -> list[str] | None:
    """Collect SSH credentials, active write SIDs, cache SIDs, and adapter secrets for log/error redaction."""
    secrets: list[str] = []
    seen: set[str] = set()

    def _add(val: str | None) -> None:
        if val and val not in seen:
            seen.add(val)
            secrets.append(val)

    if settings.gateway_ssh_password is not None:
        _add(settings.gateway_ssh_password.get_secret_value())
    if settings.gateway_ssh_passphrase is not None:
        _add(settings.gateway_ssh_passphrase.get_secret_value())
    for src in secret_sources:
        for sec in _extract_adapter_secrets(src):
            _add(sec)

    for m_name in mgmt_names:
        if not m_name or m_name == "__raw__":
            continue
        for sid in collect_active_write_sids(m_name):
            _add(sid)
        for sid in await collect_known_sids(cache, m_name, extra_sids=extra_sids):
            _add(sid)
    for sid in extra_sids or ():
        _add(sid)
    return secrets or None


def scrub_exception_preserving_type[E: BaseException](exc: E, known_secrets: Sequence[str] | None) -> E:
    """Scrub secrets from `exc.args` and `.message` in-place while preserving exception type and metadata."""
    known = list(known_secrets) if known_secrets else None
    if exc.args:
        exc.args = tuple(redact_sid(arg, known_sids=known) if isinstance(arg, str) else arg for arg in exc.args)
    msg_attr = getattr(exc, "message", None)
    if isinstance(msg_attr, str):
        with suppress(Exception):  # pragma: no cover - frozen dataclass/slot exceptions
            exc.message = redact_sid(msg_attr, known_sids=known)  # type: ignore[attr-defined]
    return exc


async def resolve_orchestrator_targets(
    *,
    settings: ArodonataSettings,
    cache: ExecCachePort,
    asset_service: AssetRefreshService,
    mgmt_name: str | None,
    domain: str | None,
    domains: Sequence[str] | str | None,
    gateways: Sequence[str] | str | None,
    raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None,
    include_global: bool,
    include_non_sic: bool,
) -> list[GatewayCliTarget]:
    """Hydrate assets as needed and resolve ordered deduplicated `GatewayCliTarget` records."""
    domain_set: set[str] | None = None
    if domains is not None:
        domain_set = set(normalize_str_sequence(domains))
    elif domain is not None and domain.strip():
        domain_set = {domain.strip()}

    gw_tokens = set(_normalize_gateway_filter_tokens(gateways))
    if raw_targets and mgmt_name is None and domain_set is None and not gw_tokens and not include_non_sic:
        return resolve_execution_targets(
            (),
            (),
            raw_targets=raw_targets,
            smo_mapping=settings.vsnext_smo_map or None,
            include_non_sic=include_non_sic,
        )

    all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)
    if domain_set is not None:
        cached_doms_by_mgmt: dict[str, set[str]] = defaultdict(set)
        for asset in all_mgmt_assets:
            cached_doms_by_mgmt[asset.mgmt_name].add(asset.domain_name)
        target_mgmts = [mgmt_name] if mgmt_name is not None else list(settings.servers.keys())
        missing_domains = sorted(
            {d for m_name in target_mgmts for d in domain_set if d not in cached_doms_by_mgmt.get(m_name, set())}
        )
        if missing_domains:
            await asset_service.refresh_assets(
                mgmt_name=mgmt_name,
                domains=missing_domains,
                include_global=include_global or ("Global" in missing_domains),
                mode="smart",
            )
            all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)
    elif not all_mgmt_assets or (
        mgmt_name is None and set(settings.servers.keys()) - {a.mgmt_name for a in all_mgmt_assets}
    ):
        if settings.servers:
            await asset_service.refresh_assets(
                mgmt_name=mgmt_name,
                domains=None,
                include_global=include_global,
                mode="smart",
            )
            all_mgmt_assets = await cache.get_assets(mgmt_name=mgmt_name)

    matched_assets: list[Asset] = []
    for a in all_mgmt_assets:
        if domain_set is not None and a.domain_name not in domain_set:
            continue
        if not (include_global or domain_set is not None or a.domain_name != "Global"):
            continue
        if not _matches_gateway_filter(a, gw_tokens):
            continue
        role = classify_execution_role(a)
        if (
            is_policy_enforcing_gateway(a)
            or (include_non_sic and role in NON_SIC_ROLES)
            or (gw_tokens and role in ("cluster_member", "vsx_cluster_member", "vsx_gateway", "vsx_cluster"))
        ):
            matched_assets.append(a)

    matched_assets.sort(key=lambda a: (a.mgmt_name, a.domain_name, a.name))
    return resolve_execution_targets(
        matched_assets,
        all_mgmt_assets,
        raw_targets=raw_targets,
        smo_mapping=settings.vsnext_smo_map or None,
        include_non_sic=include_non_sic,
    )


def build_bundle_node_result(
    target: GatewayCliTarget,
    cli_res: GatewayCliResult,
    full_sgms: Mapping[str, SgmExecutionResult],
    *,
    slice_vs: bool,
    dedupe_sgms: bool,
    normalize_dedupe_headers: bool,
) -> NodeExecutionResult:
    """Assemble `NodeExecutionResult` from parsed bundle SGM output with VS slicing and dedupe."""
    sgms = dict(full_sgms)
    eff_ok = cli_res.success
    eff_err_code = cli_res.error_code
    eff_err_msg = cli_res.error_message
    gexec_rc = extract_gexec_error_rc(cli_res.stdout)

    if eff_ok and not has_valid_bundle_payload(sgms):
        eff_ok = False
        eff_err_code = eff_err_code or "bundle_output_malformed"
        eff_err_msg = eff_err_msg or "Bundle execution returned no parsed command or VS output."

    if gexec_rc is not None and eff_ok:
        eff_ok = False
        eff_err_code = eff_err_code or "gexec_failed"
        eff_err_msg = eff_err_msg or f"gexec exited with code {gexec_rc}."

    if sgms and slice_vs and is_vs_target(target):
        sgms, slice_ok, slice_code, slice_msg = slice_sgms_for_vs(
            sgms,
            vsid=target.vsid,
            vs_name=target.vs_name,
        )
        if eff_ok and not slice_ok:
            eff_ok = False
            eff_err_code = slice_code or eff_err_code
            eff_err_msg = slice_msg or eff_err_msg
    elif sgms and eff_ok:
        eff_ok = all(s.success for s in sgms.values())

    if dedupe_sgms and sgms:
        sgms = dedupe_sgm_results(sgms, normalize_headers=normalize_dedupe_headers)

    eff_exit = 0 if eff_ok else (gexec_rc if gexec_rc is not None else (cli_res.exit_code or 1))
    return NodeExecutionResult(
        mgmt_name=target.mgmt_name,
        domain_name=target.domain_name,
        gateway_id=target.gateway_id,
        gateway_asset_id=target.gateway_asset_id,
        gateway_uid=target.gateway_uid,
        gateway_name=target.gateway_name,
        gateway_type=target.gateway_type,
        node_uid=target.node_uid,
        node_name=target.node_name,
        node_ipv4=target.node_ipv4,
        vsid=target.vsid,
        vs_name=target.vs_name,
        success=eff_ok,
        executor=cli_res.executor,
        exit_code=eff_exit,
        error_code=eff_err_code,
        error_message=eff_err_msg,
        stderr=cli_res.stderr,
        raw_stdout=cli_res.stdout,
        sgms=sgms,
    )


def build_adhoc_node_result(
    target: GatewayCliTarget,
    cli_res: GatewayCliResult,
    *,
    wrap_vs_context: bool,
) -> NodeExecutionResult:
    """Assemble `NodeExecutionResult` for an ad-hoc `run_gateway_script` invocation."""
    sgms = (parse_bundle_stdout(cli_res.stdout) if cli_res.stdout else {}) if wrap_vs_context else {}
    eff_ok = cli_res.success
    eff_err_code = cli_res.error_code
    eff_err_msg = cli_res.error_message
    if wrap_vs_context and sgms and eff_ok:
        eff_ok = all(s.success for s in sgms.values())
        if not eff_ok and not eff_err_msg:
            errs = [s.error for s in sgms.values() if s.error]
            for s in sgms.values():
                errs.extend(vv.error for vv in s.vs_results.values() if vv.error)
            eff_err_msg = "; ".join(errs) if errs else "VS-wrapped ad-hoc script failed"
            eff_err_code = eff_err_code or "vs_context_error"
    eff_exit = 0 if eff_ok else (cli_res.exit_code if cli_res.exit_code != 0 else 1)
    return NodeExecutionResult(
        mgmt_name=target.mgmt_name,
        domain_name=target.domain_name,
        gateway_id=target.gateway_id,
        gateway_asset_id=target.gateway_asset_id,
        gateway_uid=target.gateway_uid,
        gateway_name=target.gateway_name,
        gateway_type=target.gateway_type,
        node_uid=target.node_uid,
        node_name=target.node_name,
        node_ipv4=target.node_ipv4,
        vsid=target.vsid,
        vs_name=target.vs_name,
        success=eff_ok,
        executor=cli_res.executor,
        exit_code=eff_exit,
        error_code=eff_err_code,
        error_message=eff_err_msg,
        stderr=cli_res.stderr,
        raw_stdout=cli_res.stdout,
        sgms=sgms,
    )
