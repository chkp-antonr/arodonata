"""Provider-supplied port conformance suites for `GatewayTransportPort` and `SshHostKeyVerifier`."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from arodonata.core.config import ArodonataSettings
from arodonata.core.errors import ArodonataError, ServerIdentityError
from arodonata.core.models.assets import Asset
from arodonata.core.models.gateway_exec import GatewayCommand, GatewayCommandBundle, RawSshTarget
from arodonata.core.models.topology import GatewayCliResult, GatewayCliTarget
from arodonata.core.ports import GatewayTransportPort, SshHostKeyVerifier
from arodonata.core.services import GatewayExecutionService
from arodonata.testing.kit import make_replay_client

GatewayTransportFactory = Callable[[], GatewayTransportPort] | Callable[[], Awaitable[GatewayTransportPort]]


def _openssh_fingerprint(raw_key: bytes) -> str:
    wire_bytes = raw_key
    if raw_key.startswith((b"ssh-", b"ecdsa-", b"sk-")):
        parts = raw_key.strip().split()
        if len(parts) >= 2:
            wire_bytes = base64.b64decode(parts[1], validate=True)
    digest = hashlib.sha256(wire_bytes).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _build_openssh_key(key_type: str, seed: bytes) -> tuple[bytes, str]:
    raw_blob = hashlib.sha256(seed).digest()
    b64_blob = base64.b64encode(raw_blob).decode("ascii")
    raw_key = f"{key_type} {b64_blob}".encode("ascii")
    return raw_key, _openssh_fingerprint(raw_key)


@dataclass(frozen=True, slots=True)
class SshHostKeyConformanceScenario:
    """Deterministic SSH host-key test vectors for `assert_ssh_host_key_verifier_conformance`."""

    host: str
    port: int
    key_type: str
    trusted_fingerprint: str
    trusted_raw_key: bytes
    mismatched_fingerprint: str
    mismatched_raw_key: bytes
    other_key_type: str
    unknown_host: str
    unknown_port: int

    @classmethod
    def default(cls) -> SshHostKeyConformanceScenario:
        """Create a deterministic default scenario with distinct trusted and mismatched OpenSSH keys."""
        trusted_raw, trusted_fp = _build_openssh_key("ssh-ed25519", b"arodonata-conformance-trusted-key-v1")
        mismatch_raw, mismatch_fp = _build_openssh_key("ssh-ed25519", b"arodonata-conformance-mismatched-key-v1")
        return cls(
            host="10.200.1.10",
            port=22,
            key_type="ssh-ed25519",
            trusted_fingerprint=trusted_fp,
            trusted_raw_key=trusted_raw,
            mismatched_fingerprint=mismatch_fp,
            mismatched_raw_key=mismatch_raw,
            other_key_type="ssh-rsa",
            unknown_host="10.200.1.99",
            unknown_port=2222,
        )


async def _materialize_transport(factory: GatewayTransportFactory) -> GatewayTransportPort:
    result = factory()
    if inspect.isawaitable(result):
        result = await result
    if not isinstance(result, GatewayTransportPort):
        raise AssertionError(
            f"Transport factory must return a GatewayTransportPort implementation, got {type(result).__name__}."
        )
    return result


def _default_supported_target() -> GatewayCliTarget:
    return GatewayCliTarget(
        mgmt_name="mds",
        domain_name="Branch",
        gateway_uid="gw-conformance-1",
        gateway_name="gw-conformance-1",
        gateway_type="simple-gateway",
        node_uid="gw-conformance-1",
        node_name="gw-conformance-1",
        node_ipv4="10.200.1.10",
    )


async def assert_gateway_transport_port_conformance(
    factory: GatewayTransportFactory,
    *,
    supported_target: GatewayCliTarget | None = None,
    unsupported_target: GatewayCliTarget | None = None,
    failing_factory: GatewayTransportFactory | None = None,
    cancelling_factory: GatewayTransportFactory | None = None,
    identity_error_factory: GatewayTransportFactory | None = None,
) -> None:
    """Verify that a `GatewayTransportPort` implementation satisfies Arodonata's runtime and security contract.

    Checks:
    1. `@runtime_checkable` `GatewayTransportPort` protocol compliance and non-empty `name`.
    2. `supports_target()` behavior for supported (and optional unsupported) targets.
    3. Valid `GatewayCliResult` structure returned by `execute()`.
    4. Fail-closed error behavior via `failing_factory` (never returning `success=True`).
    5. Unmodified propagation of `asyncio.CancelledError` via `cancelling_factory`.
    6. Unmodified propagation of `ServerIdentityError` via `identity_error_factory`.
    7. End-to-end execution compatibility with `GatewayExecutionService`.
    8. Idempotent `await close()`.
    """
    target = supported_target or _default_supported_target()
    transport = await _materialize_transport(factory)
    try:
        if not isinstance(transport.name, str) or not transport.name.strip():
            raise AssertionError(f"GatewayTransportPort.name must be a non-empty str, got {transport.name!r}.")

        if transport.supports_target(target) is not True:
            raise AssertionError(f"Expected supports_target({target.gateway_name!r}) to return True.")
        if unsupported_target is not None and transport.supports_target(unsupported_target) is not False:
            raise AssertionError(
                f"Expected supports_target({unsupported_target.gateway_name!r}) to return False for unsupported_target."
            )

        res = await transport.execute(target, "echo arodonata-conformance-ok", timeout=10.0)
        if not isinstance(res, GatewayCliResult):
            raise AssertionError(f"execute() must return GatewayCliResult, got {type(res).__name__}.")
        if not isinstance(res.success, bool):
            raise AssertionError(f"GatewayCliResult.success must be bool, got {type(res.success).__name__}.")
        if not isinstance(res.stdout, str) or not isinstance(res.stderr, str):
            raise AssertionError("GatewayCliResult.stdout and stderr must be strings.")
        if not isinstance(res.exit_code, int) or isinstance(res.exit_code, bool):
            raise AssertionError(f"GatewayCliResult.exit_code must be int, got {res.exit_code!r}.")
        if not isinstance(res.executor, str) or not res.executor.strip():
            raise AssertionError(f"GatewayCliResult.executor must be non-empty str, got {res.executor!r}.")

        # End-to-end integration with GatewayExecutionService
        raw_target = RawSshTarget(
            host=target.node_ipv4 or target.node_name or target.gateway_name,
            name=target.node_name or target.gateway_name,
            port=target.ssh_port,
        )
        bundle = GatewayCommandBundle(
            name="arodonata-conformance-probe",
            commands={"probe": GatewayCommand(command="echo arodonata-conformance-ok")},
        )
        async with make_replay_client() as client:
            exec_svc = GatewayExecutionService(
                settings=ArodonataSettings(
                    mgmt_names=[target.mgmt_name or "mds"],
                    mgmt_servers=["127.0.0.1"],
                    api_keys=["k"],
                    tls_trust="lab-memory",
                ),
                api=client.api,
                cache=client.cache,
                asset_service=client.asset_service,
                script_service=client.script_service,
            )
            exec_svc.set_gateway_transport(transport)
            raw_probe_cli_target = GatewayCliTarget(
                mgmt_name="",
                domain_name="",
                gateway_uid=f"raw:{raw_target.host}",
                gateway_name=raw_target.name or raw_target.host,
                gateway_type="raw_ssh",
                node_uid=f"raw:{raw_target.host}",
                node_name=raw_target.name or raw_target.host,
                node_ipv4=raw_target.host,
                target_role="raw_ssh",
                is_sic_managed=False,
                ssh_port=raw_target.port,
            )
            if transport.supports_target(raw_probe_cli_target):
                outcome = await exec_svc.collect_gateway_commands(
                    bundle,
                    raw_targets=[raw_target],
                    transports=[transport.name],
                    timeout=10.0,
                )
            else:
                dom_name = target.domain_name or "Branch"
                mgmt = target.mgmt_name or "mds"
                await client.cache.upsert_assets(
                    [
                        Asset(
                            id=f"{mgmt}:{dom_name}:{target.gateway_uid}",
                            mgmt_name=mgmt,
                            domain_name=dom_name,
                            uid=target.gateway_uid,
                            name=target.gateway_name,
                            type=target.gateway_type or "simple-gateway",
                            ipv4_address=target.node_ipv4,
                            is_policy_target=True,
                            is_execution_target=True,
                        )
                    ]
                )
                outcome = await exec_svc.collect_gateway_commands(
                    bundle,
                    mgmt_name=mgmt,
                    domains=[dom_name],
                    gateways=[target.gateway_name],
                    transports=[transport.name],
                    timeout=10.0,
                )
            if not outcome.nodes:
                raise AssertionError(
                    "GatewayExecutionService produced zero NodeExecutionResult items for the conforming transport."
                )
    finally:
        await transport.close()
        # Idempotent close check: second close() must succeed cleanly
        await transport.close()

    if failing_factory is not None:
        fail_tr = await _materialize_transport(failing_factory)
        try:
            try:
                fail_res = await fail_tr.execute(target, "echo should-fail", timeout=10.0)
            except ArodonataError:
                pass
            else:
                if not isinstance(fail_res, GatewayCliResult):
                    raise AssertionError(
                        f"Failing transport must return GatewayCliResult or raise ArodonataError, got {type(fail_res).__name__}."
                    )
                if fail_res.success:
                    raise AssertionError("Failing transport returned success=True instead of failing closed.")
                if fail_res.exit_code == 0 and not (fail_res.error_message or fail_res.stderr):
                    raise AssertionError(
                        "Failed GatewayCliResult must report a non-zero exit_code or non-empty error_message/stderr."
                    )
        finally:
            await fail_tr.close()

    if cancelling_factory is not None:
        cancel_tr = await _materialize_transport(cancelling_factory)
        try:
            caught_cancel = False
            try:
                await cancel_tr.execute(target, "echo cancel", timeout=10.0)
            except asyncio.CancelledError:
                caught_cancel = True
            if not caught_cancel:
                raise AssertionError(
                    "GatewayTransportPort.execute() swallowed asyncio.CancelledError instead of propagating it."
                )
        finally:
            await cancel_tr.close()

    if identity_error_factory is not None:
        id_tr = await _materialize_transport(identity_error_factory)
        try:
            caught_id = False
            try:
                await id_tr.execute(target, "echo identity-error", timeout=10.0)
            except ServerIdentityError:
                caught_id = True
            if not caught_id:
                raise AssertionError(
                    "GatewayTransportPort.execute() swallowed ServerIdentityError instead of propagating it."
                )
        finally:
            await id_tr.close()


def assert_ssh_host_key_verifier_conformance(
    factory: Callable[[SshHostKeyConformanceScenario], SshHostKeyVerifier],
    *,
    mode: Literal["strict", "tofu"] = "strict",
    scenario: SshHostKeyConformanceScenario | None = None,
    check_key_type_binding: bool = True,
) -> None:
    """Verify that an `SshHostKeyVerifier` enforces fail-closed host-key validation in `'strict'` or `'tofu'` mode."""
    if mode not in ("strict", "tofu"):
        raise ValueError(f"Unsupported conformance mode {mode!r}: expected 'strict' or 'tofu'.")
    scn = scenario or SshHostKeyConformanceScenario.default()
    verifier = factory(scn)
    if not isinstance(verifier, SshHostKeyVerifier):
        raise AssertionError(
            f"Verifier factory must return an SshHostKeyVerifier implementation, got {type(verifier).__name__}."
        )

    verify_fn: Any = verifier.verify
    if mode == "strict":
        # 1. Trusted key accepted
        ok_res = verify_fn(
            scn.host,
            scn.port,
            scn.key_type,
            scn.trusted_fingerprint,
            scn.trusted_raw_key,
        )
        if ok_res is not None:
            raise AssertionError(f"SshHostKeyVerifier.verify() must return None on success, got {ok_res!r}.")

        # 2. Mismatched fingerprint/key rejected fail-closed with ServerIdentityError
        try:
            verifier.verify(
                scn.host,
                scn.port,
                scn.key_type,
                scn.mismatched_fingerprint,
                scn.mismatched_raw_key,
            )
        except ServerIdentityError:
            pass
        else:
            raise AssertionError("Strict SshHostKeyVerifier accepted a mismatched host key.")

        # 3. Mismatched key type rejected fail-closed with ServerIdentityError
        if check_key_type_binding:
            try:
                verifier.verify(
                    scn.host,
                    scn.port,
                    scn.other_key_type,
                    scn.trusted_fingerprint,
                    scn.trusted_raw_key,
                )
            except ServerIdentityError:
                pass
            else:
                raise AssertionError("Strict SshHostKeyVerifier accepted a mismatched key_type.")

        # 4. Unknown host rejected fail-closed with ServerIdentityError
        try:
            verifier.verify(
                scn.unknown_host,
                scn.unknown_port,
                scn.key_type,
                scn.trusted_fingerprint,
                scn.trusted_raw_key,
            )
        except ServerIdentityError:
            pass
        else:
            raise AssertionError("Strict SshHostKeyVerifier accepted an unknown host.")
        return

    # mode == "tofu": first contact records key, repeat accepts, drift fails closed with ServerIdentityError
    first_res = verify_fn(
        scn.unknown_host,
        scn.unknown_port,
        scn.key_type,
        scn.trusted_fingerprint,
        scn.trusted_raw_key,
    )
    if first_res is not None:
        raise AssertionError(f"TOFU SshHostKeyVerifier.verify() must return None on first contact, got {first_res!r}.")

    second_res = verify_fn(
        scn.unknown_host,
        scn.unknown_port,
        scn.key_type,
        scn.trusted_fingerprint,
        scn.trusted_raw_key,
    )
    if second_res is not None:
        raise AssertionError(f"TOFU SshHostKeyVerifier.verify() must return None on repeat match, got {second_res!r}.")

    try:
        verifier.verify(
            scn.unknown_host,
            scn.unknown_port,
            scn.key_type,
            scn.mismatched_fingerprint,
            scn.mismatched_raw_key,
        )
    except ServerIdentityError:
        pass
    else:
        raise AssertionError("TOFU SshHostKeyVerifier accepted a drifted/mismatched host key after first contact.")


__all__ = [
    "GatewayTransportFactory",
    "SshHostKeyConformanceScenario",
    "assert_gateway_transport_port_conformance",
    "assert_ssh_host_key_verifier_conformance",
]
