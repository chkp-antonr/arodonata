"""Declarative gateway command bundle and hierarchical execution outcome models."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping, Sequence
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
_GLOBAL_WRAPPER_COMMANDS: frozenset[str] = frozenset({"g_cppcap", "g_fw", "g_tcpdump", "g_all", "gexec", "gclish"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SHELL_SEP_RE = re.compile(r"(?:&&|\|\||[;\n|()&])")
_INLINE_SUBSHELL_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")


def _strip_shell_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _split_unquoted_segments(script: str) -> list[str]:
    """Split a shell command string on unquoted `;`, `&&`, `||`, `|`, `(`, `)`, `&`, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if script[i : i + 2] in ("&&", "||"):
                segments.append("".join(buf))
                buf.clear()
                i += 2
                continue
            if ch in (";", "\n", "|", "(", ")", "&"):
                segments.append("".join(buf))
                buf.clear()
                i += 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        segments.append("".join(buf))
    return segments


def _tokenize_segment(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return [_strip_shell_quotes(tok) for tok in segment.split()]


def _skip_timeout_prefix(tokens: Sequence[str], idx: int) -> int:
    idx += 1
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        idx += 1
        if flag in ("-s", "--signal", "-k", "--kill-after") and idx < len(tokens):
            idx += 1
    if idx < len(tokens):
        idx += 1  # duration token
    return idx


def _extract_inline_payloads(tokens: Sequence[str], cmd_name: str, cmd_idx: int) -> list[str]:
    payloads: list[str] = []
    if cmd_name == "eval":
        rest = " ".join(tokens[cmd_idx + 1 :]).strip()
        if rest:
            payloads.append(rest)
    elif cmd_name in ("bash", "sh", "zsh", "dash", "ksh"):
        j = cmd_idx + 1
        while j < len(tokens):
            tok = tokens[j]
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if j + 1 < len(tokens):
                    payloads.append(tokens[j + 1])
                break
            if not tok.startswith("-"):
                break
            j += 1
    elif cmd_name == "xargs":
        j = cmd_idx + 1
        while j < len(tokens) and tokens[j].startswith("-"):
            flag = tokens[j]
            j += 1
            if flag in ("-n", "-P", "-L", "-I", "-d", "-s", "-E") and j < len(tokens):
                j += 1
        if j < len(tokens):
            payloads.append(" ".join(tokens[j:]))
    return payloads


def _detect_nested_global_wrapper(command: str, *, _depth: int = 0) -> str | None:
    """Return the offending global wrapper name if `command` statically invokes one at command position."""
    if _depth > 3 or not command:
        return None
    for match in _INLINE_SUBSHELL_RE.finditer(command):
        inner = match.group(1) if match.group(1) is not None else match.group(2)
        if inner:
            found = _detect_nested_global_wrapper(inner, _depth=_depth + 1)
            if found is not None:
                return found

    for segment in _split_unquoted_segments(command):
        tokens = _tokenize_segment(segment)
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("then", "do", "else", "elif", "if", "while", "until", "!", "{"):
                idx += 1
                continue
            if _ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            base = os.path.basename(tok)
            if base in ("env", "nohup", "time", "exec"):
                idx += 1
                while idx < len(tokens) and (tokens[idx].startswith("-") or _ENV_ASSIGN_RE.match(tokens[idx])):
                    idx += 1
                continue
            if base == "nice":
                idx += 1
                if idx < len(tokens) and tokens[idx] == "-n":
                    idx += 2
                elif idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx][1:].isdigit():
                    idx += 1
                continue
            if base == "sudo":
                idx += 1
                while idx < len(tokens) and tokens[idx].startswith("-"):
                    if tokens[idx] in ("-u", "-g", "-C", "-h", "-p") and idx + 1 < len(tokens):
                        idx += 2
                    else:
                        idx += 1
                continue
            if base == "command":
                j = idx + 1
                is_lookup = False
                while j < len(tokens) and tokens[j].startswith("-"):
                    if "v" in tokens[j] or "V" in tokens[j]:
                        is_lookup = True
                    j += 1
                if is_lookup:
                    break
                idx = j
                continue
            if base == "timeout":
                idx = _skip_timeout_prefix(tokens, idx)
                continue
            if base in _GLOBAL_WRAPPER_COMMANDS:
                return base
            for inline_payload in _extract_inline_payloads(tokens, base, idx):
                found = _detect_nested_global_wrapper(inline_payload, _depth=_depth + 1)
                if found is not None:
                    return found
            break
    return None


def validate_no_nested_global_wrappers(command: str, *, label: str = "GatewayCommand.command") -> None:
    """Reject global cluster wrappers inside `all_sgms`/`gexec` commands to prevent N-squared blade fan-out."""
    found = _detect_nested_global_wrapper(command)
    if found is not None:
        raise ValidationError(
            f"{label} invokes global cluster wrapper {found!r} inside sgm_scope='all_sgms' / shell='gexec', "
            "which causes N-squared fan-out; use sgm_scope='local' or 'global' instead."
        )


def validate_vs_token(name: str, *, label: str = "vs_name") -> str:
    """Validate that a Virtual System name/token matches the shell-safe ASCII allow-list."""
    if not isinstance(name, str):
        raise ValidationError(f"{label} must be a string, got {type(name).__name__} ({name!r}).")
    cleaned = name.strip()
    if not cleaned or not _SAFE_VS_TOKEN_RE.fullmatch(cleaned):
        raise ValidationError(
            f"{label} {name!r} is invalid: must be 1–64 chars of ASCII letters, digits, '_', '.', '-', "
            "and must not start with '-'."
        )
    return cleaned


def _validate_gexec_timeout(value: int | None, *, label: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{label} must be an integer between 5 and 600 seconds (got {value!r}).")
    if not (5 <= value <= 600):
        raise ValidationError(f"{label} must be an integer between 5 and 600 seconds (got {value!r}).")


def _validate_vs_scope(vs_scope: VsScope | list[int | str], *, label: str) -> None:
    if isinstance(vs_scope, str):
        return
    if isinstance(vs_scope, bool) or not isinstance(vs_scope, Sequence):
        raise ValidationError(f"{label} must be 'auto', 'all', 'vs0', or a non-empty list (got {vs_scope!r}).")
    if not vs_scope:
        raise ValidationError(f"{label} explicit list must not be empty.")
    for item in vs_scope:
        if isinstance(item, bool):
            raise ValidationError(f"{label} must not contain boolean values (got {item!r}).")
        if isinstance(item, int):
            if item < 0:
                raise ValidationError(f"{label} VSID must be >= 0 (got {item!r}).")
            continue
        if not isinstance(item, str):
            raise ValidationError(f"{label} items must be int or str, got {type(item).__name__} ({item!r}).")
        validate_vs_token(item, label=label)


def _reject_bool_value(value: Any, *, label: str) -> None:
    if isinstance(value, bool):
        raise ValidationError(f"{label} must not be boolean (got {value!r}).")


def _reject_command_bools(data: Mapping[str, Any]) -> None:
    if "gexec_timeout" in data:
        val = data["gexec_timeout"]
        if isinstance(val, bool) or (val is not None and not isinstance(val, int)):
            raise ValidationError(
                f"GatewayCommand.gexec_timeout must be an integer between 5 and 600 seconds (got {val!r})."
            )
    if "vs_scope" in data:
        vs_val = data["vs_scope"]
        _reject_bool_value(vs_val, label="GatewayCommand.vs_scope")
        if isinstance(vs_val, Sequence) and not isinstance(vs_val, (str, bytes)):
            for item in vs_val:
                _reject_bool_value(item, label="GatewayCommand.vs_scope")


def _reject_bundle_bools(data: Mapping[str, Any]) -> None:
    if "gexec_timeout" in data:
        val = data["gexec_timeout"]
        if isinstance(val, bool) or (val is not None and not isinstance(val, int)):
            raise ValidationError(
                f"GatewayCommandBundle.gexec_timeout must be an integer between 5 and 600 seconds (got {val!r})."
            )
    if "vs_scope" in data:
        vs_val = data["vs_scope"]
        _reject_bool_value(vs_val, label="GatewayCommandBundle.vs_scope")
        if isinstance(vs_val, Sequence) and not isinstance(vs_val, (str, bytes)):
            for item in vs_val:
                _reject_bool_value(item, label="GatewayCommandBundle.vs_scope")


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
        _reject_command_bools(data)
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
        if isinstance(obj, Mapping):
            _reject_command_bools(obj)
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
        if self.sgm_scope == "all_sgms" or self.shell == "gexec":
            validate_no_nested_global_wrappers(self.command, label="GatewayCommand.command")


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
        _reject_bundle_bools(data)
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
        if isinstance(obj, Mapping):
            _reject_bundle_bools(obj)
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
            eff_sgm: SgmScope = cmd.sgm_scope if "sgm_scope" in cmd.model_fields_set else self.sgm_scope
            if cmd.shell == "gexec" or eff_sgm == "all_sgms":
                validate_no_nested_global_wrappers(cmd.command, label=f"GatewayCommandBundle.commands[{key!r}]")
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
    node_domain_name: str = ""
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
        if not self.node_domain_name.strip():
            self.node_domain_name = self.domain_name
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
        if "port" in data:
            port_val = data["port"]
            if isinstance(port_val, bool) or (port_val is not None and not isinstance(port_val, int)):
                raise ValidationError(f"RawSshTarget.port must be between 1 and 65535 (got {port_val!r}).")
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
        if isinstance(obj, Mapping) and "port" in obj:
            port_val = obj["port"]
            if isinstance(port_val, bool) or (port_val is not None and not isinstance(port_val, int)):
                raise ValidationError(f"RawSshTarget.port must be between 1 and 65535 (got {port_val!r}).")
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
        if not isinstance(self.host, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in self.host):
            raise ValidationError(f"RawSshTarget.host {self.host!r} contains forbidden control characters.")
        cleaned_host = self.host.strip()
        if not cleaned_host or any(ch.isspace() for ch in cleaned_host):
            raise ValidationError(f"RawSshTarget.host {self.host!r} must not be blank or contain internal whitespace.")
        self.host = cleaned_host
        if "\x00" in self.name or any(ord(ch) < 32 or ord(ch) == 127 for ch in self.name):
            raise ValidationError("RawSshTarget.name contains forbidden control characters.")
        if not self.name.strip():
            self.name = cleaned_host
        if self.port is not None and (isinstance(self.port, bool) or not (1 <= self.port <= 65535)):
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
    "validate_no_nested_global_wrappers",
    "validate_vs_token",
]
