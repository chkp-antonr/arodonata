"""Standalone and embeddable Check Point Management HTTPS mock server (`mock_server.py`).

Allows downstream applications (MMP, FPCR, or custom scripts) to point `ArodonataClient` at
`localhost:443` (or any custom `host:port`) and interact with the full 10-domain, 315-gateway,
2,950+-object, 1,050+-rule enterprise dataset over real HTTPS without hardware appliances,
artificial rate limits, or login throttling delays.

CLI usage:
    python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime
import hmac
import importlib
import ipaddress
import json
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

import arlogi
from aiohttp import web
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    _HAVE_CRYPTOGRAPHY = True
except ImportError:
    _HAVE_CRYPTOGRAPHY = False

from arodonata.adapters.checkpoint.tls import compute_der_fingerprint
from arodonata.core.errors import ValidationError
from arodonata.core.telemetry import span_attrs, traced
from arodonata.testing._extensions import MockExtension, parse_extension_spec, validate_extension
from arodonata.testing._mock_cli_args import build_arg_parser, format_profiles_listing
from arodonata.testing._testing_control import (
    handle_testing_cli_override,
    handle_testing_faults,
    handle_testing_profile,
    handle_testing_seed,
)
from arodonata.testing._testing_control import is_loopback_host as _is_loopback_host
from arodonata.testing._testing_control import rewrite_server_ips as _rewrite_server_ips
from arodonata.testing.dataset_generator import DEFAULT_DATASET_DIR, ensure_enterprise_raw_dataset
from arodonata.testing.profiles import ServerProfile, TransportProfile
from arodonata.testing.replay_mock import FileReplayApiMock, ReplayStateSnapshot

logger = arlogi.get_logger(__name__)


class _InvalidJsonBodyError(Exception):
    """Raised when a request body is undecodable or not a JSON object; mapped to HTTP 400 by the middleware below."""


@web.middleware
async def _invalid_json_body_middleware(
    request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
) -> web.StreamResponse:
    """Fail closed on malformed/non-object JSON bodies before dispatch (REQ-ITEST-008 / SCN-ITEST-008-3).

    Runs after in-handler authorization (so 401s keep precedence) and before any emulator
    mutation. Error text carries parser details only – never the request body content.
    """
    try:
        return await handler(request)
    except _InvalidJsonBodyError as exc:
        return web.json_response({"code": "generic_err_invalid_parameter", "message": str(exc)}, status=400)


def _load_cli_extensions(specs: Sequence[str]) -> tuple[MockExtension, ...]:
    """Load and validate CLI-only `--extension module.path:factory` specs fail-closed before server start."""
    loaded: list[MockExtension] = []
    for raw_spec in specs:
        module_path, attr_name = parse_extension_spec(raw_spec)
        module = importlib.import_module(module_path)
        target = getattr(module, attr_name)
        candidate = (
            target()
            if isinstance(target, type) or (callable(target) and not isinstance(target, MockExtension))
            else target
        )
        loaded.append(validate_extension(candidate, source=f"--extension {raw_spec!r}"))
    return tuple(loaded)


def _generate_self_signed_cert(cert_dir: Path, host: str = "127.0.0.1") -> tuple[Path, Path, str]:
    """Generate a temporary self-signed RSA-2048 TLS certificate and return `(cert_path, key_path, sha256_fp)`."""
    cert_path = cert_dir / "server.crt"
    key_path = cert_dir / "server.key"
    der_path = cert_dir / "server.der"

    if shutil.which("openssl") is not None:
        san = (
            f"DNS:localhost,IP:127.0.0.1,IP:{host}"
            if host not in ("localhost", "127.0.0.1", "0.0.0.0")
            else "DNS:localhost,IP:127.0.0.1"
        )
        try:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "365",
                    "-subj",
                    "/CN=checkpoint-replay-mock.local",
                    "-addext",
                    f"subjectAltName={san}",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(cert_path),
                    "-outform",
                    "DER",
                    "-out",
                    str(der_path),
                ],
                check=True,
                capture_output=True,
            )
            fp = compute_der_fingerprint(der_path.read_bytes())
            return cert_path, key_path, fp
        except (subprocess.CalledProcessError, FileNotFoundError, OSError):
            pass

    if not _HAVE_CRYPTOGRAPHY:
        raise RuntimeError(
            "Neither 'openssl' CLI nor 'cryptography' library is available to generate self-signed TLS certificate."
        )

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "checkpoint-replay-mock.local"),
        ]
    )
    san_names: list[x509.GeneralName] = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
    if host not in ("localhost", "127.0.0.1", "0.0.0.0"):
        try:
            san_names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            san_names.append(x509.DNSName(host))

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    der_path.write_bytes(der_bytes)
    fp = compute_der_fingerprint(der_bytes)
    return cert_path, key_path, fp


class CheckPointReplayHttpServer:
    """Embeddable `aiohttp.web` HTTPS server exposing Check Point `/web_api/<command>` backed by `FileReplayApiMock`."""

    def __init__(
        self,
        *,
        dataset_dir: Path | str = DEFAULT_DATASET_DIR,
        api_mock: FileReplayApiMock | None = None,
        profile: ServerProfile | str | None = None,
        transport_profile: TransportProfile | str | None = None,
        overlay_dirs: Sequence[Path | str] = (),
        extensions: Sequence[MockExtension] = (),
        host: str = "127.0.0.1",
        port: int = 0,
        advertise_host: str | None = None,
        rewrite_domain_ips: bool = True,
        cert_path: Path | str | None = None,
        key_path: Path | str | None = None,
        enable_test_control: bool = False,
        test_control_token: str | None = None,
    ) -> None:
        self._dataset_dir = ensure_enterprise_raw_dataset(dataset_dir)
        self._api_mock = api_mock or FileReplayApiMock(
            self._dataset_dir,
            profile=profile,
            transport_profile=transport_profile,
            overlay_dirs=overlay_dirs,
            extensions=extensions,
        )
        self._host = host
        self._requested_port = port
        self._bound_port: int = port
        self._advertise_host = advertise_host
        self._rewrite_domain_ips = rewrite_domain_ips
        self._cert_path = Path(cert_path) if cert_path else None
        self._key_path = Path(key_path) if key_path else None
        self._enable_test_control = enable_test_control
        self._explicit_test_control_token: bool = isinstance(test_control_token, str) and bool(
            test_control_token.strip()
        )
        self._test_control_token: str = (
            test_control_token.strip()
            if self._explicit_test_control_token and isinstance(test_control_token, str)
            else secrets.token_urlsafe(24)
        )
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._fingerprint: str = ""
        self._named_snapshots: dict[str, ReplayStateSnapshot] = {}

        self._app = web.Application()
        self._app.middlewares.append(_invalid_json_body_middleware)
        self._app.router.add_post("/web_api/{command}", self._handle_web_api)
        if self._enable_test_control:
            self._app.router.add_post("/__testing__/reset", self._handle_testing_reset)
            self._app.router.add_post("/__testing__/snapshot", self._handle_testing_snapshot)
            self._app.router.add_post("/__testing__/restore", self._handle_testing_restore)
            self._app.router.add_get("/__testing__/call-log", self._handle_testing_call_log)
            self._app.router.add_post("/__testing__/profile", self._handle_testing_profile)
            self._app.router.add_post("/__testing__/cli-override", self._handle_testing_cli_override)
            self._app.router.add_post("/__testing__/faults", self._handle_testing_faults)
            self._app.router.add_post("/__testing__/seed", self._handle_testing_seed)
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None

    @property
    def api_mock(self) -> FileReplayApiMock:
        """Underlying `FileReplayApiMock` instance."""
        return self._api_mock

    def snapshot_state(self) -> ReplayStateSnapshot:
        """Capture an in-memory snapshot of underlying emulator state."""
        return self._api_mock.snapshot_state()

    def restore_state(self, snapshot: ReplayStateSnapshot) -> None:
        """Restore underlying emulator state from `snapshot`."""
        self._api_mock.restore_state(snapshot)

    def reset(self) -> None:
        """Reset underlying emulator state back to dataset baseline."""
        self._api_mock.reset()

    @property
    def host(self) -> str:
        """Bound host address."""
        return self._host

    @property
    def port(self) -> int:
        """Bound TCP port (resolved after `start()` when initialized with `port=0`)."""
        return self._bound_port

    @property
    def fingerprint(self) -> str:
        """SHA-256 fingerprint (`SHA256:...` or hex) of the server's TLS certificate."""
        return self._fingerprint

    @property
    def base_url(self) -> str:
        """HTTPS base URL (`https://<host>:<port>/web_api`)."""
        connect_host = "127.0.0.1" if self._host == "0.0.0.0" else self._host
        return f"https://{connect_host}:{self._bound_port}/web_api"

    @property
    def test_control_token(self) -> str:
        """Shared secret token accepted via `X-Arodonata-Test-Token` on `/__testing__/*` endpoints."""
        return self._test_control_token

    async def _read_json_dict(self, request: web.Request) -> dict[str, Any]:
        """Parse the request body as a JSON object; genuinely empty bodies normalize to `{}`.

        Undecodable text, malformed JSON, or non-object payloads raise `_InvalidJsonBodyError`
        (mapped to HTTP 400 by `_invalid_json_body_middleware`) instead of silently dispatching
        `{}` (REQ-ITEST-008 / SCN-ITEST-008-3). Error text never includes the body content.
        """
        raw_text = await request.text()
        if not raw_text.strip():
            return {}
        try:
            payload: Any = json.loads(raw_text)
        except ValueError as exc:
            raise _InvalidJsonBodyError(f"Malformed JSON request body: {exc}") from exc
        if not isinstance(payload, dict):
            raise _InvalidJsonBodyError(f"Request body must be a JSON object, got {type(payload).__name__}")
        return payload

    def _authorize_testing_request(self, request: web.Request) -> web.Response | None:
        token = request.headers.get("X-Arodonata-Test-Token", "").strip()
        if token:
            # aiohttp decodes header values with utf-8/surrogateescape, so a non-ASCII token
            # arrives as a str carrying lone surrogates; compare wire bytes, never raise.
            token_bytes = token.encode("utf-8", "surrogateescape")
            expected_bytes = self._test_control_token.encode("utf-8", "surrogateescape")
            if hmac.compare_digest(token_bytes, expected_bytes):
                return None
            return web.json_response(
                {
                    "code": "generic_err_invalid_credentials",
                    "message": "Invalid X-Arodonata-Test-Token header",
                },
                status=401,
            )
        if not self._explicit_test_control_token:
            sid = request.headers.get("X-chkp-sid", "").strip()
            if sid:
                if self._api_mock.get_active_sid_binding(sid) is not None:
                    return None
                return web.json_response(
                    {
                        "code": "generic_err_invalid_session_id",
                        "message": "Session ID is invalid or expired",
                    },
                    status=401,
                )
        missing_msg = (
            "X-Arodonata-Test-Token header is required"
            if self._explicit_test_control_token
            else "X-Arodonata-Test-Token or active X-chkp-sid header is required"
        )
        return web.json_response(
            {
                "code": "generic_err_missing_required_header",
                "message": missing_msg,
            },
            status=401,
        )

    async def _handle_testing_reset(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        self.reset()
        return web.json_response({"status": "ok"})

    async def _handle_testing_snapshot(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        payload = await self._read_json_dict(request)
        name = str(payload.get("name") or "default").strip() or "default"
        self._named_snapshots[name] = self.snapshot_state()
        return web.json_response({"status": "ok", "name": name})

    async def _handle_testing_restore(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        payload = await self._read_json_dict(request)
        name = str(payload.get("name") or "default").strip() or "default"
        snap = self._named_snapshots.get(name)
        if snap is None:
            return web.json_response(
                {"code": "generic_err_object_not_found", "message": f"Snapshot [{name}] not found"},
                status=404,
            )
        self.restore_state(snap)
        return web.json_response({"status": "ok", "name": name})

    async def _handle_testing_call_log(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        return web.json_response({"calls": self._api_mock.call_log})

    async def _handle_testing_profile(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        status, body = handle_testing_profile(self._api_mock, await self._read_json_dict(request))
        return web.json_response(body, status=status)

    async def _handle_testing_cli_override(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        status, body = handle_testing_cli_override(self._api_mock, await self._read_json_dict(request))
        return web.json_response(body, status=status)

    async def _handle_testing_faults(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        status, body = handle_testing_faults(self._api_mock, await self._read_json_dict(request))
        return web.json_response(body, status=status)

    async def _handle_testing_seed(self, request: web.Request) -> web.Response:
        auth_err = self._authorize_testing_request(request)
        if auth_err is not None:
            return auth_err
        status, body = handle_testing_seed(self._api_mock, await self._read_json_dict(request))
        return web.json_response(body, status=status)

    @traced
    async def _handle_web_api(self, request: web.Request) -> web.Response:
        command = request.match_info.get("command", "").strip()
        sid = request.headers.get("X-chkp-sid", "").strip() or None

        if command == "login":
            payload = await self._read_json_dict(request)
            explicit_domain = payload.get("domain")
            has_key = bool(str(payload.get("api-key") or "").strip())
            has_user_pass = bool(str(payload.get("user") or "").strip() and str(payload.get("password") or "").strip())
            if not (has_key or has_user_pass):
                span_attrs(command=command, status_code=401, error_code="generic_err_invalid_credentials")
                trace.get_current_span().set_status(Status(StatusCode.ERROR, "generic_err_invalid_credentials"))
                return web.json_response(
                    {
                        "code": "generic_err_invalid_credentials",
                        "message": "Authentication credentials (api-key or user/password) are required",
                    },
                    status=401,
                )
            resolved_domain = str(explicit_domain) if explicit_domain else "System Data"
            span_attrs(command=command, domain=resolved_domain, sid_ref="login")
        else:
            if not sid:
                span_attrs(command=command, status_code=401, error_code="generic_err_missing_required_header")
                trace.get_current_span().set_status(Status(StatusCode.ERROR, "generic_err_missing_required_header"))
                return web.json_response(
                    {
                        "code": "generic_err_missing_required_header",
                        "message": "X-chkp-sid header is missing",
                    },
                    status=401,
                )
            binding = self._api_mock.get_active_sid_binding(sid)
            if binding is None:
                span_attrs(command=command, status_code=401, error_code="generic_err_invalid_session_id")
                trace.get_current_span().set_status(Status(StatusCode.ERROR, "generic_err_invalid_session_id"))
                return web.json_response(
                    {
                        "code": "generic_err_invalid_session_id",
                        "message": "Session ID is invalid or expired",
                    },
                    status=401,
                )
            # Parse the body only after session authorization so malformed bodies cannot bypass 401 precedence.
            payload = await self._read_json_dict(request)
            explicit_domain = payload.get("domain")
            if binding.domain != "System Data":
                if explicit_domain is not None and str(explicit_domain).strip():
                    norm_explicit = self._api_mock._normalize_domain(str(explicit_domain))
                    if norm_explicit != binding.domain:
                        span_attrs(
                            command=command,
                            domain=binding.domain,
                            sid_ref=binding.sid_ref,
                            session_uid=binding.session_uid,
                            status_code=400,
                            error_code="err_validation_failed",
                        )
                        trace.get_current_span().set_status(Status(StatusCode.ERROR, "err_validation_failed"))
                        return web.json_response(
                            {
                                "code": "err_validation_failed",
                                "message": (
                                    f"Session bound to domain [{binding.domain}] cannot target domain [{norm_explicit}]"
                                ),
                            },
                            status=400,
                        )
                resolved_domain = binding.domain
            else:
                resolved_domain = str(explicit_domain) if explicit_domain else binding.domain
            span_attrs(
                command=command,
                domain=resolved_domain,
                sid_ref=binding.sid_ref,
                session_uid=binding.session_uid,
            )

        try:
            res = await self._api_mock.api_call(
                "mds",
                command,
                payload,
                domain=resolved_domain,
                sid=sid,
                wait_for_task=False,
            )
        except ValidationError as exc:
            span_attrs(status_code=400, success=False, error_code="err_validation_failed")
            trace.get_current_span().set_status(Status(StatusCode.ERROR, "err_validation_failed"))
            return web.json_response({"code": "err_validation_failed", "message": str(exc)}, status=400)

        resp_data = res.data
        if (
            res.success
            and self._rewrite_domain_ips
            and command in ("show-domains", "show-domain", "show-global-domain", "show-mdss")
            and isinstance(resp_data, dict)
        ):
            adv_host = (
                self._advertise_host or request.url.host or ("127.0.0.1" if self._host == "0.0.0.0" else self._host)
            )
            resp_data = _rewrite_server_ips(resp_data, adv_host)

        span_attrs(status_code=res.status_code, success=res.success, error_code=res.error_code or "")
        if not res.success:
            trace.get_current_span().set_status(Status(StatusCode.ERROR, res.error_code or "api_error"))

        return web.json_response(resp_data, status=res.status_code or (200 if res.success else 400))

    async def start(self) -> None:
        """Start the HTTPS server on `(self.host, self.port)`."""
        if self._enable_test_control and not _is_loopback_host(self._host):
            logger.warning(
                "Binding replay mock server with /__testing__/* endpoints enabled on non-loopback address",
                host=self._host,
            )
        if self._cert_path is None or self._key_path is None:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="arodonata_mock_tls_")
            cert_p, key_p, fp = _generate_self_signed_cert(Path(self._temp_dir.name), host=self._host)
            self._cert_path = cert_p
            self._key_path = key_p
            self._fingerprint = fp
        else:
            der_bytes = ssl.PEM_cert_to_DER_cert(self._cert_path.read_text(encoding="utf-8"))
            self._fingerprint = compute_der_fingerprint(der_bytes)

        ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_ctx.load_cert_chain(certfile=str(self._cert_path), keyfile=str(self._key_path))

        self._runner = web.AppRunner(self._app, access_log=None)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, host=self._host, port=self._requested_port, ssl_context=ssl_ctx)
        await self._site.start()

        # Extract actual bound port when requested_port == 0
        sockets = getattr(self._site._server, "sockets", None) if self._site._server is not None else None
        if sockets:
            sockname = sockets[0].getsockname()
            if isinstance(sockname, tuple) and len(sockname) >= 2:
                self._bound_port = int(sockname[1])

    async def stop(self) -> None:
        """Stop the HTTPS server and clean up any temporary TLS certificate directory."""
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    async def __aenter__(self) -> CheckPointReplayHttpServer:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()


async def _run_cli_server(args: argparse.Namespace, extensions: tuple[MockExtension, ...]) -> None:
    server = CheckPointReplayHttpServer(
        dataset_dir=args.dataset_dir,
        profile=args.profile,
        transport_profile=args.transport,
        overlay_dirs=args.overlay_dirs,
        extensions=extensions,
        host=args.host,
        port=args.port,
        advertise_host=args.advertise_host,
        cert_path=args.cert,
        key_path=args.key,
        enable_test_control=bool(args.enable_test_control),
        test_control_token=args.test_control_token,
    )
    await server.start()
    manifest = server.api_mock.manifest
    counts = manifest.get("counts", {})
    if server._enable_test_control and not _is_loopback_host(server.host):
        print(
            f"WARNING: --enable-test-control exposes /__testing__/* on non-loopback host {server.host!r}; "
            "pass --test-control-token to require a dedicated test-control secret.",
            file=sys.stderr,
        )
    print(f"Check Point Replay HTTPS Mock Server listening on {server.base_url}")
    print(f"TLS Certificate SHA-256 Fingerprint: {server.fingerprint}")
    print(
        f"Dataset loaded: {counts.get('total_domains', 0)} domains, "
        f"{counts.get('policy_enforcing_gateways', 0)} policy gateways ({counts.get('total_assets', 0)} total assets), "
        f"{counts.get('total_network_objects', 0)} network objects, {counts.get('total_access_rules', 0)} access rules."
    )
    print("Press Ctrl+C to stop.")
    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass
    finally:
        await server.stop()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `arodonata-mock` / `python -m arodonata.testing.mock_server`."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.list_profiles:
        print(format_profiles_listing())
        return 0
    extensions = _load_cli_extensions(args.extensions)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run_cli_server(args, extensions))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
