"""Selectable Check Point server profiles and quirk gates for `FileReplayApiMock` (`profiles.py`).

NOTE: `EA-S1`, `EA-S2`, `EA-S3`, `EA-S4`, and `EA-S5` in `openspec/external-assumptions.yaml` are currently
`unverified` offline models pending live standalone SMS and R82+ capture; see `external-assumptions.yaml` for
the exact status and evidence of each behavior modeled below.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from arodonata.api_reference.engine import DEFAULT_API_VERSION, normalize_api_version
from arodonata.core.domain_target import ServerKind
from arodonata.core.models.common import ApiCallResult

from ._emulator_models import cp_error, cp_ok

if TYPE_CHECKING:
    from .replay_mock import FileReplayApiMock


class ServerQuirk(StrEnum):
    """Named Check Point Management API version or release behavior overrides."""

    NO_UNIVERSAL_SHOW_OBJECTS = "no_universal_show_objects"
    WRAPPED_SHOW_CHANGES = "wrapped_show_changes"
    SMS_SHOW_DOMAINS_NOT_FOUND = "sms_show_domains_not_found"


_VALID_REPO_SCRIPT_MODES: Final[frozenset[str]] = frozenset({"write", "read", "none"})


@dataclass(frozen=True, slots=True)
class TransportProfile:
    """Immutable transport and script-RBAC preset orthogonal to Check Point API quirks."""

    name: str
    fail_all_ssh: bool = False
    fail_ssh_nodes: frozenset[str] | None = None
    allow_one_time_script: bool = True
    allow_repository_script: bool = True
    manage_repository_scripts: str = "write"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("TransportProfile.name must be a non-empty string.")
        if self.manage_repository_scripts not in _VALID_REPO_SCRIPT_MODES:
            raise ValueError(
                f"Invalid manage_repository_scripts={self.manage_repository_scripts!r}: "
                f"expected one of {sorted(_VALID_REPO_SCRIPT_MODES)}."
            )


TRANSPORT_HYBRID = TransportProfile(
    name="hybrid",
    fail_all_ssh=False,
    fail_ssh_nodes=None,
    allow_one_time_script=True,
    allow_repository_script=True,
    manage_repository_scripts="write",
)

TRANSPORT_CPRID_ONLY = TransportProfile(
    name="cprid_only",
    fail_all_ssh=True,
    fail_ssh_nodes=frozenset(),
    allow_one_time_script=True,
    allow_repository_script=True,
    manage_repository_scripts="write",
)

TRANSPORT_CPRID_REPO_ONLY = TransportProfile(
    name="cprid_repo_only",
    fail_all_ssh=True,
    fail_ssh_nodes=frozenset(),
    allow_one_time_script=False,
    allow_repository_script=True,
    manage_repository_scripts="read",
)

TRANSPORT_SSH_ONLY = TransportProfile(
    name="ssh_only",
    fail_all_ssh=False,
    fail_ssh_nodes=frozenset(),
    allow_one_time_script=False,
    allow_repository_script=False,
    manage_repository_scripts="none",
)

TRANSPORT_PROFILE_REGISTRY: Final[Mapping[str, TransportProfile]] = MappingProxyType(
    {
        prof.name: prof
        for prof in (
            TRANSPORT_HYBRID,
            TRANSPORT_CPRID_ONLY,
            TRANSPORT_CPRID_REPO_ONLY,
            TRANSPORT_SSH_ONLY,
        )
    }
)


@dataclass(frozen=True, slots=True)
class ServerProfile:
    """Immutable server profile controlling server kind, schema version, and active quirks."""

    name: str
    kind: ServerKind
    api_version: str = DEFAULT_API_VERSION
    quirks: frozenset[ServerQuirk] = frozenset()
    backing_domain: str = "Branch"
    transport: TransportProfile | None = None


MDSM_DEFAULT = ServerProfile(
    name="mdsm_default",
    kind=ServerKind.MDS,
    api_version=DEFAULT_API_VERSION,
)

STANDALONE_SMS = ServerProfile(
    name="standalone_sms",
    kind=ServerKind.SMS,
    api_version=DEFAULT_API_VERSION,
    backing_domain="Branch",
)

STANDALONE_SMS_NO_SHOW_DOMAINS = ServerProfile(
    name="standalone_sms_no_show_domains",
    kind=ServerKind.SMS,
    api_version=DEFAULT_API_VERSION,
    quirks=frozenset({ServerQuirk.SMS_SHOW_DOMAINS_NOT_FOUND}),
    backing_domain="Branch",
)

MDSM_NO_SHOW_OBJECTS = ServerProfile(
    name="mdsm_no_show_objects",
    kind=ServerKind.MDS,
    api_version="v1.9",
    quirks=frozenset({ServerQuirk.NO_UNIVERSAL_SHOW_OBJECTS}),
)

MDSM_R82_CHANGES = ServerProfile(
    name="mdsm_r82_changes",
    kind=ServerKind.MDS,
    api_version="v2.2",
    quirks=frozenset({ServerQuirk.WRAPPED_SHOW_CHANGES}),
)

ALL_PROFILES: tuple[ServerProfile, ...] = (
    MDSM_DEFAULT,
    STANDALONE_SMS,
    STANDALONE_SMS_NO_SHOW_DOMAINS,
    MDSM_NO_SHOW_OBJECTS,
    MDSM_R82_CHANGES,
)

MDSM_HYBRID = ServerProfile(
    name="mdsm_hybrid",
    kind=ServerKind.MDS,
    api_version=DEFAULT_API_VERSION,
    transport=TRANSPORT_HYBRID,
)

MDSM_CPRID_ONLY = ServerProfile(
    name="mdsm_cprid_only",
    kind=ServerKind.MDS,
    api_version=DEFAULT_API_VERSION,
    transport=TRANSPORT_CPRID_ONLY,
)

MDSM_CPRID_REPO_ONLY = ServerProfile(
    name="mdsm_cprid_repo_only",
    kind=ServerKind.MDS,
    api_version=DEFAULT_API_VERSION,
    transport=TRANSPORT_CPRID_REPO_ONLY,
)

PROFILE_REGISTRY: Final[Mapping[str, ServerProfile]] = MappingProxyType(
    {
        prof.name: prof
        for prof in (
            *ALL_PROFILES,
            MDSM_HYBRID,
            MDSM_CPRID_ONLY,
            MDSM_CPRID_REPO_ONLY,
        )
    }
)


def list_profiles() -> tuple[str, ...]:
    """Return all registered server profile names (base and composite presets)."""
    return tuple(PROFILE_REGISTRY.keys())


def get_profile(name: str) -> ServerProfile:
    """Resolve a named `ServerProfile` from the registry or raise `ValueError`."""
    clean = str(name or "").strip()
    if clean in PROFILE_REGISTRY:
        return PROFILE_REGISTRY[clean]
    raise ValueError(f"Unknown server profile {name!r}. Available profiles: {', '.join(list_profiles())}.")


def list_transport_profiles() -> tuple[str, ...]:
    """Return all registered `TransportProfile` preset names."""
    return tuple(TRANSPORT_PROFILE_REGISTRY.keys())


def get_transport_profile(name: str) -> TransportProfile:
    """Resolve a named `TransportProfile` from the registry or raise `ValueError`."""
    clean = str(name or "").strip()
    if clean in TRANSPORT_PROFILE_REGISTRY:
        return TRANSPORT_PROFILE_REGISTRY[clean]
    raise ValueError(
        f"Unknown transport profile {name!r}. Available transport profiles: {', '.join(list_transport_profiles())}."
    )


_SMS_UNSUPPORTED_MDS_COMMANDS: frozenset[str] = frozenset(
    {
        "show-global-domain",
        "show-mdss",
        "show-global-assignments",
        "show-global-assignment",
        "assign-global-assignment",
        "assign-global-policy",
    }
)


def resolve_mock_profile(
    profile: ServerProfile | str | None,
    api_version: str | None,
) -> ServerProfile:
    """Resolve effective `ServerProfile` from optional `profile` (instance or name) and `api_version`."""
    if isinstance(profile, str):
        profile = get_profile(profile)
    if profile is None:
        if api_version is None:
            return MDSM_DEFAULT
        norm_ver = normalize_api_version(api_version)
        if norm_ver == MDSM_DEFAULT.api_version:
            return MDSM_DEFAULT
        return ServerProfile(
            name=f"mdsm_{norm_ver}",
            kind=MDSM_DEFAULT.kind,
            api_version=norm_ver,
            quirks=MDSM_DEFAULT.quirks,
            backing_domain=MDSM_DEFAULT.backing_domain,
        )

    if api_version is not None:
        norm_arg = normalize_api_version(api_version)
        norm_prof = normalize_api_version(profile.api_version)
        if norm_arg != norm_prof:
            raise ValueError(
                f"Conflicting api_version={api_version!r} and profile.api_version={profile.api_version!r} "
                f"for profile {profile.name!r}."
            )
    return profile


def resolve_transport_profile(
    transport_profile: TransportProfile | str | None,
    resolved_profile: ServerProfile,
) -> TransportProfile | None:
    """Resolve effective `TransportProfile` with explicit override taking precedence over `resolved_profile.transport`."""
    if transport_profile is None:
        return resolved_profile.transport
    if isinstance(transport_profile, str):
        return get_transport_profile(transport_profile)
    if not isinstance(transport_profile, TransportProfile):
        raise TypeError(
            f"transport_profile must be a TransportProfile, str, or None, got {type(transport_profile).__name__}."
        )
    return transport_profile


def apply_profile_gate(
    mock: FileReplayApiMock,
    clean_cmd: str,
    req: dict[str, Any],
) -> ApiCallResult | None:
    """Apply early profile-based command restrictions or synthetic standalone responses."""
    prof = mock.profile
    if ServerQuirk.NO_UNIVERSAL_SHOW_OBJECTS in prof.quirks and clean_cmd == "show-objects":
        return cp_error(
            "generic_err_command_not_recognized",
            f"Command {clean_cmd!r} is not supported under profile {prof.name!r}",
            status_code=400,
        )

    if prof.kind == ServerKind.SMS:
        if clean_cmd == "show-global-domain":
            target = str(req.get("name") or req.get("uid") or "Global")
            return cp_error(
                "generic_err_object_not_found",
                f"Requested object [{target}] not found",
                status_code=404,
            )
        if clean_cmd in _SMS_UNSUPPORTED_MDS_COMMANDS:
            return cp_error(
                "generic_err_command_not_found",
                "This command can work only on environments of type: MDS. Cannot execute it in the current environment.",
                status_code=404,
            )
        if clean_cmd == "show-domains":
            if ServerQuirk.SMS_SHOW_DOMAINS_NOT_FOUND in prof.quirks:
                return cp_error(
                    "generic_err_command_not_found",
                    "Requested command [show-domains] not found on standalone SMS",
                    status_code=404,
                )
            return cp_ok(mock._paginate_list([], req, collection_key="objects"))

    return None


def wrap_r82_show_changes_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Wrap object and rule change entries in `new-object` / `old-object` per R82+ (`EA-S5`)."""
    out: list[dict[str, Any]] = []
    for entry in entries:
        wrapped: dict[str, Any] = {}
        for key, val in entry.items():
            if key in ("added-objects", "added-rules") and isinstance(val, list):
                wrapped[key] = [
                    item if isinstance(item, Mapping) and "new-object" in item else {"new-object": item} for item in val
                ]
            elif key in ("deleted-objects", "deleted-rules") and isinstance(val, list):
                wrapped[key] = [
                    item if isinstance(item, Mapping) and "old-object" in item else {"old-object": item} for item in val
                ]
            elif key in ("modified-objects", "modified-rules") and isinstance(val, list):
                mod_wrapped: list[dict[str, Any]] = []
                for item in val:
                    if isinstance(item, Mapping) and ("old-object" in item or "new-object" in item):
                        mod_entry: dict[str, Any] = {}
                        if "old-object" in item:
                            mod_entry["old-object"] = item["old-object"]
                        if "new-object" in item:
                            mod_entry["new-object"] = item["new-object"]
                        mod_wrapped.append(mod_entry)
                    else:
                        mod_wrapped.append({"new-object": item})
                wrapped[key] = mod_wrapped
            else:
                wrapped[key] = val
        out.append(wrapped)
    return out


__all__ = [
    "ALL_PROFILES",
    "MDSM_CPRID_ONLY",
    "MDSM_CPRID_REPO_ONLY",
    "MDSM_DEFAULT",
    "MDSM_HYBRID",
    "MDSM_NO_SHOW_OBJECTS",
    "MDSM_R82_CHANGES",
    "PROFILE_REGISTRY",
    "STANDALONE_SMS",
    "STANDALONE_SMS_NO_SHOW_DOMAINS",
    "TRANSPORT_CPRID_ONLY",
    "TRANSPORT_CPRID_REPO_ONLY",
    "TRANSPORT_HYBRID",
    "TRANSPORT_PROFILE_REGISTRY",
    "TRANSPORT_SSH_ONLY",
    "ServerKind",
    "ServerProfile",
    "ServerQuirk",
    "TransportProfile",
    "apply_profile_gate",
    "get_profile",
    "get_transport_profile",
    "list_profiles",
    "list_transport_profiles",
    "resolve_mock_profile",
    "resolve_transport_profile",
    "wrap_r82_show_changes_entries",
]
