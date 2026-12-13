"""Declarative gateway command bundle and hierarchical execution outcome models."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator

from arodonata.core.errors import ValidationError, redact_sid
from arodonata.core.primitives import format_composite_id

CommandShell = Literal["bash", "clish", "gclish", "gexec"]
SgmScope = Literal["local", "all_sgms", "global"]
VsScope = Literal["auto", "all", "vs0"]

_SAFE_BUNDLE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_COMMAND_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_VS_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$")


def validate_vs_token(name: str, *, label: str = "vs_name") -> str:
    """Validate that a Virtual System name/token matches the shell-safe ASCII allow-list."""
    cleaned = str(name).strip()
    if not cleaned or not _SAFE_VS_TOKEN_RE.fullmatch(cleaned):
        raise ValidationError(
            f"{label} {name!r} is invalid: must be 1–64 chars of ASCII letters, digits, '_', '.', '-', "
            "and must not start with '-'."
        )
    return cleaned


def _validate_gexec_timeout(value: int | None, *, label: str) -> None:
    if value is None:
        return
    if not (5 <= value <= 600):
        raise ValidationError(f"{label} must be an integer between 5 and 600 seconds (got {value!r}).")


def _validate_vs_scope(vs_scope: VsScope | list[int | str], *, label: str) -> None:
    if isinstance(vs_scope, str):
        return
    if not vs_scope:
        raise ValidationError(f"{label} explicit list must not be empty.")
    for item in vs_scope:
        if isinstance(item, int) and not isinstance(item, bool):
            if item < 0:
                raise ValidationError(f"{label} VSID must be >= 0 (got {item!r}).")
            continue
        validate_vs_token(str(item), label=label)


class GatewayCommand(BaseModel):
    """Single declarative command inside a `GatewayCommandBundle`."""

    model_config = ConfigDict(extra="ignore")

    command: str
    shell: CommandShell = "bash"
    sgm_scope: SgmScope = "local"
    vs_scope: VsScope | list[int | str] = "auto"
    include_down_sgms: bool = True
    gexec_timeout: int | None = None
    description: str = ""

    def __init__(self, **data: Any) -> None:
        super().__init__(**data)
        self._validate_definition()

    @classmethod
    def model_validate(
        cls,
        obj: Any,
        *,
        strict: bool | None = None,
        extra: Literal["allow", "ignore", "forbid"] | None = None,
        from_attributes: bool | None = None,
        context: Any | None = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Self:
        instance = super().model_validate(
            obj,
            strict=strict,
            extra=extra,
            from_attributes=from_attributes,
            context=context,
            by_alias=by_alias,
            by_name=by_name,
        )
        instance._validate_definition()
        return instance

    def _validate_definition(self) -> None:
        if not self.command or not self.command.strip():
            raise ValidationError("GatewayCommand.command must not be blank.")
        if "\x00" in self.command:
            raise ValidationError("GatewayCommand.command must not contain NUL bytes.")
        _validate_gexec_timeout(self.gexec_timeout, label="GatewayCommand.gexec_timeout")
        _validate_vs_scope(self.vs_scope, label="GatewayCommand.vs_scope")


class GatewayCommandBundle(BaseModel):
    """Declarative bundle of named commands compiled into a deterministic zero-argument script."""

    model_config = ConfigDict(extra="ignore")

    name: str
    commands: dict[str, GatewayCommand]
    description: str = ""
    vs_scope: VsScope | list[int | str] = "auto"
    sgm_scope: SgmScope = "local"
    include_down_sgms: bool = True
    gexec_timeout: int | None = None

    @field_validator("commands", mode="before")
    @classmethod
    def _coerce_commands(cls, value: Any) -> Any:
        if not isinstance(value, Mapping):
            return value
        coerced: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(item, str):
                coerced[key] = GatewayCommand(command=item)
            else:
                coerced[key] = item
        return coerced

    def __init__(self, **data: Any) -> None:
        super().__init__(**data)
        self._validate_definition()

    @classmethod
    def model_validate(
        cls,
        obj: Any,
        *,
        strict: bool | None = None,
        extra: Literal["allow", "ignore", "forbid"] | None = None,
        from_attributes: bool | None = None,
        context: Any | None = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Self:
        instance = super().model_validate(
            obj,
            strict=strict,
            extra=extra,
            from_attributes=from_attributes,
            context=context,
            by_alias=by_alias,
            by_name=by_name,
        )
        instance._validate_definition()
        return instance

    def _validate_definition(self) -> None:
        clean_name = self.name.strip() if isinstance(self.name, str) else ""
        if not clean_name or clean_name != self.name or not _SAFE_BUNDLE_NAME_RE.fullmatch(clean_name):
            raise ValidationError(
                f"GatewayCommandBundle.name {self.name!r} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$."
            )
        if not self.commands:
            raise ValidationError("GatewayCommandBundle.commands must contain at least one command.")
        for key, cmd in self.commands.items():
            if not isinstance(key, str) or not _SAFE_COMMAND_KEY_RE.fullmatch(key):
                raise ValidationError(
                    f"GatewayCommandBundle command key {key!r} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ "
                    "without whitespace or control characters."
                )
            cmd._validate_definition()
        _validate_gexec_timeout(self.gexec_timeout, label="GatewayCommandBundle.gexec_timeout")
        _validate_vs_scope(self.vs_scope, label="GatewayCommandBundle.vs_scope")


class CommandExecutionResult(BaseModel):
    """Execution output for one named command key inside a VS or SGM context."""

    model_config = ConfigDict(extra="ignore")

    command_key: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    success: bool = True

    def model_post_init(self, __context: Any) -> None:
        if self.stdout:
            self.stdout = redact_sid(self.stdout)
        if self.stderr:
            self.stderr = redact_sid(self.stderr)


class VsExecutionResult(BaseModel):
    """Per-Virtual-System command execution output slice on one SGM or standalone gateway."""

    model_config = ConfigDict(extra="ignore")

    vsid: int = 0
    vs_name: str = ""
    success: bool = True
    error: str | None = None
    commands: dict[str, CommandExecutionResult] = Field(default_factory=dict)
    raw_stdout: str = ""

    def model_post_init(self, __context: Any) -> None:
        if self.error:
            self.error = redact_sid(self.error)
        if self.raw_stdout:
            self.raw_stdout = redact_sid(self.raw_stdout)


class SgmExecutionResult(BaseModel):
    """Per-SGM (`"local"`, `"global"`, or `"1_01"`) execution output container."""

    model_config = ConfigDict(extra="ignore")

    sgm_id: str = "local"
    matching_sgm_ids: list[str] = Field(default_factory=list)
    success: bool = True
    error: str | None = None
    vs_results: dict[str, VsExecutionResult] = Field(default_factory=dict)
    commands: dict[str, CommandExecutionResult] = Field(default_factory=dict)
    raw_stdout: str = ""

    def model_post_init(self, __context: Any) -> None:
        if not self.matching_sgm_ids:
            self.matching_sgm_ids = [self.sgm_id]
        if self.error:
            self.error = redact_sid(self.error)
        if self.raw_stdout:
            self.raw_stdout = redact_sid(self.raw_stdout)


class NodeExecutionResult(BaseModel):
    """Execution outcome for a single resolved gateway/member/SMO/raw node."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    gateway_id: str = ""
    gateway_asset_id: str = ""
    gateway_uid: str = ""
    gateway_name: str
    gateway_type: str = ""
    node_uid: str = ""
    node_name: str
    node_ipv4: str | None = None
    vsid: int | None = None
    vs_name: str | None = None
    success: bool = True
    executor: str = ""
    exit_code: int = 0
    error_code: str | None = None
    error_message: str | None = None
    stderr: str = ""
    raw_stdout: str = ""
    sgms: dict[str, SgmExecutionResult] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        if not self.gateway_id and self.mgmt_name and self.domain_name and self.gateway_uid:
            self.gateway_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_uid)
        if not self.gateway_asset_id and self.mgmt_name and self.domain_name and self.gateway_name:
            self.gateway_asset_id = format_composite_id(self.mgmt_name, self.domain_name, self.gateway_name)
        if self.error_message:
            self.error_message = redact_sid(self.error_message)
        if self.stderr:
            self.stderr = redact_sid(self.stderr)
        if self.raw_stdout:
            self.raw_stdout = redact_sid(self.raw_stdout)
        if self.warnings:
            self.warnings = [redact_sid(w) for w in self.warnings]


class GatewayExecutionOutcome(BaseModel):
    """Aggregated outcome across all targeted nodes for a bundle or ad-hoc script execution."""

    model_config = ConfigDict(extra="ignore")

    bundle_name: str = ""
    total_targets: int = 0
    succeeded_targets: int = 0
    failed_targets: int = 0
    deduped_sgms: bool = False
    nodes: list[NodeExecutionResult] = Field(default_factory=list)


class RawSshTarget(BaseModel):
    """Explicit unlinked/non-SIC host target for SSH execution (e.g. standalone MHO or management host)."""

    model_config = ConfigDict(extra="ignore")

    host: str
    name: str = ""
    port: int | None = None
    mgmt_name: str = ""
    domain_name: str = ""
    target_role: str = "raw_ssh"

    def __init__(self, **data: Any) -> None:
        super().__init__(**data)
        self._validate_definition()

    @classmethod
    def model_validate(
        cls,
        obj: Any,
        *,
        strict: bool | None = None,
        extra: Literal["allow", "ignore", "forbid"] | None = None,
        from_attributes: bool | None = None,
        context: Any | None = None,
        by_alias: bool | None = None,
        by_name: bool | None = None,
    ) -> Self:
        instance = super().model_validate(
            obj,
            strict=strict,
            extra=extra,
            from_attributes=from_attributes,
            context=context,
            by_alias=by_alias,
            by_name=by_name,
        )
        instance._validate_definition()
        return instance

    def _validate_definition(self) -> None:
        cleaned_host = self.host.strip() if isinstance(self.host, str) else ""
        if not cleaned_host:
            raise ValidationError("RawSshTarget.host must not be blank.")
        self.host = cleaned_host
        if not self.name.strip():
            self.name = cleaned_host
        if self.port is not None and not (1 <= self.port <= 65535):
            raise ValidationError(f"RawSshTarget.port must be between 1 and 65535 (got {self.port!r}).")


__all__ = [
    "CommandExecutionResult",
    "CommandShell",
    "GatewayCommand",
    "GatewayCommandBundle",
    "GatewayExecutionOutcome",
    "NodeExecutionResult",
    "RawSshTarget",
    "SgmExecutionResult",
    "SgmScope",
    "VsExecutionResult",
    "VsScope",
    "validate_vs_token",
]
