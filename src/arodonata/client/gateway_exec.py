"""Unified gateway execution and bundle repository lifecycle facades for `ArodonataClient`."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from arodonata.client._base import ClientBase
from arodonata.core.models.gateway_exec import (
    GatewayCommandBundle,
    GatewayExecutionOutcome,
    RawSshTarget,
    VsScope,
)
from arodonata.core.models.scripts import (
    CpridScriptMode,
    EnsureRepositoryScriptResult,
    RepositoryScriptStatus,
)
from arodonata.core.models.topology import GatewayCliTarget
from arodonata.core.ports import GatewayCliCallable, GatewayCliPort, GatewayTransportPort
from arodonata.core.services.gateway_exec.compiler import compile_gateway_command_bundle
from arodonata.core.services.gateway_exec.lifecycle import (
    build_mgmt_cli_bootstrap_script,
    build_mgmt_cli_cleanup_script,
    check_command_bundle_script,
    delete_command_bundle_script,
    ensure_command_bundle_script,
)
from arodonata.core.telemetry import traced


class ClientGatewayExecMixin(ClientBase):
    """Provides unified gateway command bundle execution, ad-hoc scripts, and offline bootstrap facades."""

    def set_gateway_transport(
        self,
        name_or_transport: str | GatewayTransportPort,
        transport: GatewayTransportPort | None = None,
    ) -> None:
        """Register, replace, or remove (`transport=None`) a pluggable `GatewayTransportPort`."""
        self._gateway_exec_service.set_gateway_transport(name_or_transport, transport)

    def compile_gateway_command_bundle(
        self,
        bundle: GatewayCommandBundle,
        *,
        gexec_timeout: int | None = None,
    ) -> str:
        """Compile `bundle` into a deterministic, zero-argument, self-detecting bash script."""
        eff_tmo = gexec_timeout if gexec_timeout is not None else self._settings.gateway_gexec_timeout
        return compile_gateway_command_bundle(bundle, gexec_timeout=eff_tmo)

    @traced
    async def collect_gateway_commands(
        self,
        bundle: GatewayCommandBundle,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None = None,
        include_global: bool = False,
        include_non_sic: bool = False,
        transports: Sequence[str | GatewayTransportPort] | None = None,
        fallback: bool = True,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        cprid_script_mode: CpridScriptMode | None = None,
        repository_script_name: str | None = None,
        timeout: float = 45.0,
        gexec_timeout: int | None = None,
        ssh_concurrency: int | None = None,
        cprid_concurrency: int | None = None,
        dedupe_sgms: bool = False,
        normalize_dedupe_headers: bool = True,
    ) -> GatewayExecutionOutcome:
        """Compile `bundle` and execute concurrently across resolved gateways, SMOs, non-SIC hosts, or raw SSH targets."""
        await self._ensure_initialized()
        return await self._gateway_exec_service.collect_gateway_commands(
            bundle,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            raw_targets=raw_targets,
            include_global=include_global,
            include_non_sic=include_non_sic,
            transports=transports,
            fallback=fallback,
            gateway_cli=gateway_cli,
            cprid_script_mode=cprid_script_mode,
            repository_script_name=repository_script_name,
            timeout=timeout,
            gexec_timeout=gexec_timeout,
            ssh_concurrency=ssh_concurrency,
            cprid_concurrency=cprid_concurrency,
            dedupe_sgms=dedupe_sgms,
            normalize_dedupe_headers=normalize_dedupe_headers,
        )

    @traced
    async def run_gateway_script(
        self,
        script: str,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        raw_targets: Sequence[RawSshTarget | Mapping[str, Any] | str] | None = None,
        include_global: bool = False,
        include_non_sic: bool = False,
        wrap_vs_context: bool = False,
        vs_scope: VsScope | list[int | str] = "auto",
        transports: Sequence[str | GatewayTransportPort] | None = None,
        fallback: bool = True,
        gateway_cli: GatewayCliPort | GatewayCliCallable | None = None,
        timeout: float = 45.0,
        ssh_concurrency: int | None = None,
        cprid_concurrency: int | None = None,
    ) -> GatewayExecutionOutcome:
        """Execute an ad-hoc bash script (optionally VS-wrapped) without writing to Script Repository."""
        await self._ensure_initialized()
        return await self._gateway_exec_service.run_gateway_script(
            script,
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            raw_targets=raw_targets,
            include_global=include_global,
            include_non_sic=include_non_sic,
            wrap_vs_context=wrap_vs_context,
            vs_scope=vs_scope,
            transports=transports,
            fallback=fallback,
            gateway_cli=gateway_cli,
            timeout=timeout,
            ssh_concurrency=ssh_concurrency,
            cprid_concurrency=cprid_concurrency,
        )

    @traced
    async def resolve_cprid_execution_domains(
        self,
        *,
        mgmt_name: str | None = None,
        domain: str | None = None,
        domains: Sequence[str] | str | None = None,
        gateways: Sequence[str] | str | None = None,
        include_global: bool = False,
    ) -> dict[str, list[str]]:
        """Resolve sorted unique physical CPRID execution domains per management server for script provisioning."""
        await self._ensure_initialized()
        return await self._gateway_exec_service.resolve_cprid_execution_domains(
            mgmt_name=mgmt_name,
            domain=domain,
            domains=domains,
            gateways=gateways,
            include_global=include_global,
        )

    @traced
    async def check_command_bundle_script(
        self,
        mgmt_name: str,
        bundle: GatewayCommandBundle,
        *,
        domain: str | None = None,
        script_name: str | None = None,
        gexec_timeout: int | None = None,
    ) -> RepositoryScriptStatus:
        """Check read-only whether the compiled zero-arg bundle repository script exists and matches."""
        await self._ensure_initialized()
        eff_tmo = gexec_timeout if gexec_timeout is not None else self._settings.gateway_gexec_timeout
        return await check_command_bundle_script(
            self._script_service,
            mgmt_name,
            bundle,
            domain=domain,
            script_name=script_name,
            gexec_timeout=eff_tmo,
        )

    @traced
    async def ensure_command_bundle_script(
        self,
        mgmt_name: str,
        bundle: GatewayCommandBundle,
        *,
        domain: str | None = None,
        script_name: str | None = None,
        comments: str | None = None,
        color: str | None = None,
        tags: Sequence[str] | None = None,
        gexec_timeout: int | None = None,
    ) -> EnsureRepositoryScriptResult:
        """Idempotently provision or update the compiled zero-arg bundle repository script."""
        await self._ensure_initialized()
        eff_tmo = gexec_timeout if gexec_timeout is not None else self._settings.gateway_gexec_timeout
        return await ensure_command_bundle_script(
            self._script_service,
            mgmt_name,
            bundle,
            domain=domain,
            script_name=script_name,
            comments=comments,
            color=color,
            tags=tags,
            gexec_timeout=eff_tmo,
        )

    @traced
    async def delete_command_bundle_script(
        self,
        mgmt_name: str,
        bundle_or_name: GatewayCommandBundle | str,
        *,
        domain: str | None = None,
    ) -> bool:
        """Delete a provisioned bundle repository script from `domain`."""
        await self._ensure_initialized()
        return await delete_command_bundle_script(
            self._script_service,
            mgmt_name,
            bundle_or_name,
            domain=domain,
        )

    def build_mgmt_cli_bootstrap_script(
        self,
        bundle: GatewayCommandBundle,
        domain_statuses: Sequence[RepositoryScriptStatus] | Mapping[str, str],
        *,
        script_name: str | None = None,
        comments: str | None = None,
        gexec_timeout: int | None = None,
    ) -> str:
        """Generate an offline `mgmt_cli -r true` shell script provisioning missing/outdated domains."""
        eff_tmo = gexec_timeout if gexec_timeout is not None else self._settings.gateway_gexec_timeout
        return build_mgmt_cli_bootstrap_script(
            bundle,
            domain_statuses,
            script_name=script_name,
            comments=comments,
            gexec_timeout=eff_tmo,
        )

    def build_mgmt_cli_cleanup_script(
        self,
        bundle_or_name: GatewayCommandBundle | str,
        domains: Sequence[str],
        *,
        script_name: str | None = None,
    ) -> str:
        """Generate an offline `mgmt_cli -r true` shell script deleting a bundle repository script."""
        return build_mgmt_cli_cleanup_script(bundle_or_name, domains, script_name=script_name)


__all__ = ["ClientGatewayExecMixin", "GatewayCliTarget"]
