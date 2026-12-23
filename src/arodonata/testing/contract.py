"""Check Point Management API request-contract validation for replay mocks and `ApiPort` doubles (`contract.py`)."""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, cast

from arodonata.api_reference.engine import DEFAULT_API_VERSION, ApiReferenceEngine, normalize_api_version
from arodonata.core.context import AuthContext
from arodonata.core.errors import is_sensitive_key
from arodonata.core.models.common import ApiCallResult, ApiQueryResult
from arodonata.core.ports import ApiPort
from arodonata.testing._emulator_models import cp_error

MOCK_EXTENSION_COMMANDS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "assign-global-policy": (
            "Replay emulator convenience alias for assign-global-assignment documented in "
            "docs/guides/enterprise-replay-mock-server.md and exercised by replay global-policy tests."
        ),
        "delete-unused-objects": (
            "Replay emulator maintenance helper documented in "
            "docs/guides/enterprise-replay-mock-server.md and exercised by unused-object cascade and lock tests."
        ),
    }
)

CONTRACT_WAIVERS: Final[Mapping[tuple[str, str], str]] = MappingProxyType(
    {
        ("login", "user"): (
            "Bundled Check Point API index marks login.user required without grouping it with api-key, "
            "contradicting the api-key schema description ('no need to send user/password parameters') "
            "and real API-key login payloads emitted by build_login_payload()."
        ),
        ("show-global-assignment", "uid"): (
            "Bundled Check Point API index marks show-global-assignment.uid required with empty field_alternatives, "
            "contradicting its own embedded Check Point API example ({'global-domain': 'Global', 'dependent-domain': 'dom1'}) "
            "which omits uid."
        ),
        ("show-https-rule", "uid | rule-number"): (
            "Bundled Check Point API index retains both ['uid', 'rule-number'] (v1.9) and "
            "['uid', 'rule-number', 'name'] (v2+) in field_alternatives simultaneously, falsely rejecting valid "
            "v2+ name-based show-https-rule lookups (v1.9 still rejects name via unsupported_field_version)."
        ),
    }
)

_DEFAULT_SUPPORTED_VERSIONS: Final[tuple[str, ...]] = ("v1.9", "v2", "v2.1", "v2.2")
_UNKNOWN_COMMAND_CODES: Final[frozenset[str]] = frozenset({"unknown_command", "unsupported_command_version"})
_UNKNOWN_FIELD_CODES: Final[frozenset[str]] = frozenset({"unknown_field", "unsupported_field_version"})
_MISSING_REQUIRED_CODES: Final[frozenset[str]] = frozenset({"missing_required_field", "missing_alternative_group"})
_ACTIVE_CONTRACT_PORTS_LOCK = threading.Lock()
_ACTIVE_CONTRACT_PORTS: list[ContractCheckingApiPort] = []


def register_active_contract_port(port: ContractCheckingApiPort) -> None:
    """Track `port` process-wide so teardown guards can audit unacknowledged violations (REQ-ITEST-037).

    The registry holds strong references on purpose: function-local ports are garbage collected
    before fixture teardown runs, and weak references would make swallowed violations on such
    ports invisible to the audit (proven by the SCN-ITEST-037-1 subprocess drill). Entries are
    pruned by the pytest teardown guard right after each test's audit (see
    `prune_active_contract_ports`), so the retained set stays bounded to the ports alive across
    the current test – never the whole session's constructed doubles with their parsed schema
    caches (test infrastructure only – `arodonata.testing` never ships into production runtimes).
    """
    with _ACTIVE_CONTRACT_PORTS_LOCK:
        _ACTIVE_CONTRACT_PORTS.append(port)


def active_contract_ports() -> tuple[ContractCheckingApiPort, ...]:
    """Return all registered `ContractCheckingApiPort` instances in registration order."""
    with _ACTIVE_CONTRACT_PORTS_LOCK:
        return tuple(_ACTIVE_CONTRACT_PORTS)


def prune_active_contract_ports(ports: Sequence[ContractCheckingApiPort]) -> None:
    """Drop `ports` from the registry after their owning test's audit has completed.

    Strong references are required only across a single test: the autouse teardown guard audits
    each test's freshly registered ports and then prunes them, so test-owned doubles (and their
    parsed schema caches) stay collectable for the rest of the session. Ports constructed in
    module/session-scoped fixtures were already registered before the first test and are never
    pruned, keeping long-lived clients auditable for their whole lifetime.
    """
    victims = set(ports)
    if not victims:
        return
    with _ACTIVE_CONTRACT_PORTS_LOCK:
        _ACTIVE_CONTRACT_PORTS[:] = [port for port in _ACTIVE_CONTRACT_PORTS if port not in victims]


def _normalize_command(command: str) -> str:
    return str(command or "").strip().lower().replace("_", "-").replace(" ", "-")


def _strip_version_prefix(version: str) -> str:
    return version[1:] if version.startswith("v") else version


def _validate_registry_justifications(
    extension_commands: Mapping[str, str],
    waivers: Mapping[tuple[str, str], str],
) -> None:
    for cmd, reason in extension_commands.items():
        if not isinstance(cmd, str) or not cmd.strip():
            raise ValueError(f"MOCK_EXTENSION_COMMANDS contains invalid command name: {cmd!r}")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"MOCK_EXTENSION_COMMANDS entry {cmd!r} must have non-empty justification text.")
    for key, reason in waivers.items():
        if (
            not isinstance(key, tuple)
            or len(key) != 2
            or not all(isinstance(part, str) and part.strip() for part in key)
        ):
            raise ValueError(f"CONTRACT_WAIVERS contains invalid (command, field) key: {key!r}")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"CONTRACT_WAIVERS entry {key!r} must have non-empty justification text.")


@dataclass(frozen=True, slots=True)
class ApiContractViolation:
    """Single Check Point Management API request-contract violation."""

    command: str
    field: str | None
    code: str
    message: str
    api_version: str


class ApiContractViolationError(AssertionError):
    """Raised by `ContractCheckingApiPort` when a request violates the Check Point API schema."""

    def __init__(self, violations: Sequence[ApiContractViolation]) -> None:
        self.violations: tuple[ApiContractViolation, ...] = tuple(violations)
        summary = "; ".join(
            f"[{v.api_version}] {v.command}" + (f".{v.field}" if v.field else "") + f" ({v.code}): {v.message}"
            for v in self.violations
        )
        super().__init__(f"API contract violation(s): {summary}")


class ApiContractChecker:
    """Memoized Check Point API request-schema validator shared by replay mocks and `ApiPort` wrappers."""

    def __init__(
        self,
        *,
        api_version: str = DEFAULT_API_VERSION,
        engine: ApiReferenceEngine | None = None,
        extension_commands: Mapping[str, str] | None = None,
        waivers: Mapping[tuple[str, str], str] | None = None,
        max_cache_size: int = 4096,
    ) -> None:
        if max_cache_size < 1:
            raise ValueError(f"max_cache_size must be >= 1 (got {max_cache_size!r}).")
        self._engine = engine or ApiReferenceEngine.default()
        self._api_version = normalize_api_version(api_version, default=DEFAULT_API_VERSION)
        raw_ext = MOCK_EXTENSION_COMMANDS if extension_commands is None else extension_commands
        raw_waivers = CONTRACT_WAIVERS if waivers is None else waivers
        _validate_registry_justifications(raw_ext, raw_waivers)
        self._extension_commands: Mapping[str, str] = MappingProxyType(
            {_normalize_command(k): v.strip() for k, v in raw_ext.items()}
        )
        self._waivers: Mapping[tuple[str, str], str] = MappingProxyType(
            {(_normalize_command(cmd), field.strip()): reason.strip() for (cmd, field), reason in raw_waivers.items()}
        )
        self._max_cache_size = int(max_cache_size)
        self._cache: OrderedDict[tuple[str, str, str], tuple[ApiContractViolation, ...]] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def api_version(self) -> str:
        """Canonical normalized Check Point API version (`v1.9`, `v2`, `v2.1`, `v2.2`)."""
        return self._api_version

    @property
    def engine(self) -> ApiReferenceEngine:
        """Underlying `ApiReferenceEngine` instance."""
        return self._engine

    @property
    def extension_commands(self) -> Mapping[str, str]:
        """Registered mock-only commands exempt from schema presence checks."""
        return self._extension_commands

    @property
    def waivers(self) -> Mapping[tuple[str, str], str]:
        """Registered `(command, field)` schema waivers."""
        return self._waivers

    def _validate_uncached(self, clean_cmd: str, payload: Any) -> tuple[ApiContractViolation, ...]:
        raw_payload: Any = dict(payload) if isinstance(payload, Mapping) else payload
        result = self._engine.validate_payload(clean_cmd, raw_payload, version=self._api_version)
        if result.get("valid"):
            return ()
        violations: list[ApiContractViolation] = []
        for issue in result.get("errors") or []:
            if not isinstance(issue, Mapping):
                continue
            code = str(issue.get("code") or "unknown_error")
            raw_field = issue.get("field")
            field_name = str(raw_field) if raw_field is not None else None
            if field_name is not None and (clean_cmd, field_name) in self._waivers:
                continue
            msg = str(issue.get("message") or f"Schema validation error ({code}) for {clean_cmd!r}.")
            if field_name is not None and is_sensitive_key(field_name):
                msg = f"Invalid parameter {field_name!r} for command {clean_cmd!r} ({code})."
            violations.append(
                ApiContractViolation(
                    command=clean_cmd,
                    field=field_name,
                    code=code,
                    message=msg,
                    api_version=self._api_version,
                )
            )
        return tuple(violations)

    def check(self, command: str, payload: Any = None) -> tuple[ApiContractViolation, ...]:
        """Validate `(command, payload)` against the bundled Check Point API schema."""
        clean_cmd = _normalize_command(command)
        if clean_cmd in self._extension_commands:
            return ()

        payload_norm: Any = dict(payload) if isinstance(payload, Mapping) else payload
        try:
            canonical = json.dumps({} if payload_norm is None else payload_norm, sort_keys=True, separators=(",", ":"))
        except TypeError:
            return self._validate_uncached(clean_cmd, payload_norm)

        cache_key = (clean_cmd, self._api_version, canonical)
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                return cached

        violations = self._validate_uncached(clean_cmd, payload_norm)
        with self._lock:
            self._cache[cache_key] = violations
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._max_cache_size:
                self._cache.popitem(last=False)
        return violations

    def to_mock_error(self, violations: Sequence[ApiContractViolation]) -> ApiCallResult:
        """Convert schema violations into a Check Point-compatible HTTP 400 `ApiCallResult`."""
        if not violations:
            raise ValueError("to_mock_error() requires at least one ApiContractViolation.")

        cmd_errs = [v for v in violations if v.code in _UNKNOWN_COMMAND_CODES]
        if cmd_errs:
            return cp_error("generic_err_command_not_recognized", cmd_errs[0].message, status_code=400)

        field_errs = [v for v in violations if v.code in _UNKNOWN_FIELD_CODES]
        if field_errs:
            named_fields = sorted(v.field for v in field_errs if v.field)
            if named_fields:
                return cp_error(
                    "generic_err_invalid_parameter_name",
                    f"Unrecognized parameter [{named_fields[0]}]",
                    status_code=400,
                )
            return cp_error("generic_err_invalid_parameter_name", field_errs[0].message, status_code=400)

        missing_errs = [v for v in violations if v.code in _MISSING_REQUIRED_CODES]
        if missing_errs:
            return cp_error("generic_err_missing_required_parameters", missing_errs[0].message, status_code=400)

        return cp_error("generic_err_invalid_parameter", violations[0].message, status_code=400)

    def api_versions_payload(self) -> dict[str, Any]:
        """Return a `show-api-versions` payload consistent with `self.api_version`."""
        meta_versions = tuple(str(v) for v in (self._engine.meta.get("versions") or _DEFAULT_SUPPORTED_VERSIONS))
        if self._api_version in meta_versions:
            idx = meta_versions.index(self._api_version)
            supported = meta_versions[: idx + 1]
        else:
            supported = (self._api_version,)
        return {
            "current-version": _strip_version_prefix(self._api_version),
            "supported-versions": [_strip_version_prefix(v) for v in supported],
        }


class ContractCheckingApiPort(ApiPort):
    """Validating `ApiPort` wrapper that records schema violations and fails on invalid requests."""

    def __init__(
        self,
        inner: Any,
        *,
        checker: ApiContractChecker | None = None,
        api_version: str = DEFAULT_API_VERSION,
    ) -> None:
        self._inner = inner
        self._checker = checker or ApiContractChecker(api_version=api_version)
        self.violations: list[ApiContractViolation] = []
        register_active_contract_port(self)

    @property
    def inner(self) -> Any:
        """Wrapped `ApiPort` test double."""
        return self._inner

    @property
    def checker(self) -> ApiContractChecker:
        """Schema checker used by this wrapper."""
        return self._checker

    def acknowledge_violations(self) -> list[ApiContractViolation]:
        """Drain and return recorded violations.

        Escape hatch for the wrapper's own intentional-violation self-tests: acknowledged
        violations no longer trip the process-wide teardown guard (REQ-ITEST-037 /
        SCN-ITEST-037-1), while enforcement for SDK-under-test traffic is unchanged.
        """
        drained = list(self.violations)
        self.violations.clear()
        return drained

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        *args: Any,
        **kwargs: Any,
    ) -> ApiCallResult:
        """Validate `command` and `payload` before delegating `api_call` to the wrapped double."""
        raw_payload = args[0] if args else kwargs.get("payload")
        violations = self._checker.check(command, raw_payload)
        if violations:
            self.violations.extend(violations)
            raise ApiContractViolationError(violations)
        return cast(ApiCallResult, await self._inner.api_call(mgmt_name, command, *args, **kwargs))

    async def api_query(
        self,
        mgmt_name: str,
        command: str,
        *args: Any,
        **kwargs: Any,
    ) -> ApiQueryResult:
        """Validate paginated query command and payload before delegating `api_query`."""
        raw_payload = kwargs.get("payload")
        eff_payload: dict[str, Any] = dict(raw_payload) if isinstance(raw_payload, Mapping) else {}
        details_level = kwargs.get("details_level", "standard")
        if "details-level" not in eff_payload and details_level:
            eff_payload["details-level"] = details_level
        limit = kwargs.get("limit")
        if "limit" not in eff_payload and limit is not None:
            eff_payload["limit"] = limit
        violations = self._checker.check(command, eff_payload)
        if violations:
            self.violations.extend(violations)
            raise ApiContractViolationError(violations)
        return cast(ApiQueryResult, await self._inner.api_query(mgmt_name, command, *args, **kwargs))

    async def create_dedicated_session(
        self,
        mgmt_name: str,
        domain: str | None = None,
        *,
        auth: AuthContext | None = None,
        session_name: str | None = None,
        session_description: str | None = None,
    ) -> tuple[str, str]:
        """Delegate `create_dedicated_session` to the wrapped double."""
        return cast(
            tuple[str, str],
            await self._inner.create_dedicated_session(
                mgmt_name,
                domain,
                auth=auth,
                session_name=session_name,
                session_description=session_description,
            ),
        )

    def logout_sid(
        self,
        mgmt_name: str,
        sid: str,
        *,
        server_ip: str | None = None,
    ) -> Awaitable[bool]:
        """Delegate `logout_sid` to the wrapped double."""
        return cast(Awaitable[bool], self._inner.logout_sid(mgmt_name, sid, server_ip=server_ip))

    async def close(self, *, logout: bool | None = None) -> None:
        """Delegate `close` to the wrapped double."""
        await self._inner.close(logout=logout)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in {"_inner", "_checker", "violations"}:
            object.__setattr__(self, name, value)
        else:
            setattr(self._inner, name, value)


__all__ = [
    "CONTRACT_WAIVERS",
    "MOCK_EXTENSION_COMMANDS",
    "ApiContractChecker",
    "ApiContractViolation",
    "ApiContractViolationError",
    "ContractCheckingApiPort",
    "active_contract_ports",
]
