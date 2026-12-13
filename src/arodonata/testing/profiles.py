"""Selectable Check Point server profiles and quirk gates for `FileReplayApiMock` (`profiles.py`).

NOTE: `EA-S1`, `EA-S2`, `EA-S3`, `EA-S4`, and `EA-S5` in `openspec/external-assumptions.yaml` are currently
`unverified` offline models pending live standalone SMS and R82+ capture; see `external-assumptions.yaml` for
the exact status and evidence of each behavior modeled below.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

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


@dataclass(frozen=True, slots=True)
class ServerProfile:
    """Immutable server profile controlling server kind, schema version, and active quirks."""

    name: str
    kind: ServerKind
    api_version: str = DEFAULT_API_VERSION
    quirks: frozenset[ServerQuirk] = frozenset()
    backing_domain: str = "Branch"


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
    profile: ServerProfile | None,
    api_version: str | None,
) -> ServerProfile:
    """Resolve effective `ServerProfile` from optional `profile` and `api_version` shorthand."""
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
    "MDSM_DEFAULT",
    "MDSM_NO_SHOW_OBJECTS",
    "MDSM_R82_CHANGES",
    "STANDALONE_SMS",
    "STANDALONE_SMS_NO_SHOW_DOMAINS",
    "ServerKind",
    "ServerProfile",
    "ServerQuirk",
    "apply_profile_gate",
    "resolve_mock_profile",
    "wrap_r82_show_changes_entries",
]
