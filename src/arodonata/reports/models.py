"""Domain models for auditable session change reports (`arodonata.reports.models`)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from arodonata.core.errors import (
    REDACTED_PLACEHOLDER,
    ChangeReportInputError,
    is_sensitive_key,
    redact_sid,
    sanitize_mapping,
)
from arodonata.core.models.common import to_naive_utc, utc_now
from arodonata.core.models.rulebase import RulebaseType


def _sanitize_report_value(val: Any) -> Any:
    """Recursively redact SIDs and sensitive keys in arbitrary report field values."""
    if isinstance(val, str):
        return redact_sid(val)
    if isinstance(val, bytes):
        return redact_sid(val.decode("utf-8", errors="replace"))
    if isinstance(val, Mapping):
        return sanitize_mapping(val)
    if isinstance(val, (list, tuple, set, frozenset)):
        return [_sanitize_report_value(item) for item in val]
    return val


def _normalize_known_sids(known_sids: Sequence[str] | None) -> tuple[str, ...]:
    """Strip, deduplicate longest-first, and drop empty or short (< 4 char) SID tokens."""
    if not known_sids:
        return ()
    cleaned = {s.strip() for s in known_sids if isinstance(s, str) and len(s.strip()) >= 4}
    return tuple(sorted(cleaned, key=len, reverse=True))


CURRENT_FORMAT_VERSION = 1


class ChangeOp(StrEnum):
    """Closed enumeration of change report entry operations."""

    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    MOVED = "moved"


class ReportFormatKind(StrEnum):
    """Closed enumeration of supported offline report output formats."""

    HTML = "html"
    JSON = "json"
    MARKDOWN = "markdown"
    PDF = "pdf"


class NumberingSource(StrEnum):
    """Closed enumeration of SmartConsole rulebase numbering provenance."""

    OWNED_SESSION = "owned_session"
    LIVE_PUBLISHED = "live_published"
    CACHE = "cache"
    UNNUMBERED = "unnumbered"
    NOT_APPLICABLE = "not_applicable"


class ReportWarningCode(StrEnum):
    """Closed enumeration of structured `ReportWarning` codes."""

    SESSION_FETCH_FAILED = "session_fetch_failed"
    CHANGES_FETCH_FAILED = "changes_fetch_failed"
    RANGE_SESSION_NOT_FOUND = "range_session_not_found"
    RANGE_SESSION_TIMESTAMP_MISSING = "range_session_timestamp_missing"
    RANGE_BOUNDS_INVERTED = "range_bounds_inverted"
    NAMES_UNRESOLVED = "names_unresolved"
    OWNED_SESSION_NOT_USED = "owned_session_not_used"
    OWNED_SESSION_ERROR = "owned_session_error"
    RULEBASE_NUMBERING_WARNING = "rulebase_numbering_warning"
    RULEBASE_REFRESH_FAILED = "rulebase_refresh_failed"
    RULEBASE_FALLBACK_FAILED = "rulebase_fallback_failed"
    SYSTEM_OBJECTS_FILTERED = "system_objects_filtered"
    PARTIAL_FAILURE = "partial_failure"


ChangeOperation = Literal["added", "modified", "deleted", "moved"]
ReportFormat = Literal["html", "json", "markdown", "pdf"]
WarningCode = Literal[
    "session_fetch_failed",
    "changes_fetch_failed",
    "range_session_not_found",
    "range_session_timestamp_missing",
    "range_bounds_inverted",
    "names_unresolved",
    "owned_session_not_used",
    "owned_session_error",
    "rulebase_numbering_warning",
    "rulebase_refresh_failed",
    "rulebase_fallback_failed",
    "system_objects_filtered",
    "partial_failure",
]


class OwnedSession(BaseModel):
    """Caller-supplied live unpublished write session (`sid`, `server_ip`) for live rulebase numbering.

    Strictly redacts `sid` from `repr()`, `str()`, and JSON serialization (`exclude=True`).
    """

    model_config = ConfigDict(extra="ignore")

    sid: str = Field(repr=False, exclude=True)
    server_ip: str = ""
    session_uid: str | None = None
    mgmt_name: str | None = None
    domain: str | None = None

    @model_validator(mode="after")
    def _validate_sid(self) -> OwnedSession:
        if not self.sid or not self.sid.strip():
            raise ChangeReportInputError("OwnedSession.sid must be a non-empty string.")
        return self

    def __repr__(self) -> str:
        return (
            f"OwnedSession(server_ip={self.server_ip!r}, session_uid={self.session_uid!r}, "
            f"mgmt_name={self.mgmt_name!r}, domain={self.domain!r}, sid={REDACTED_PLACEHOLDER!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


class SessionScope(BaseModel):
    """Explicit Check Point session UID collection scope."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain: str | None = None
    session_uids: list[str] = Field(default_factory=list)
    owned_sessions: dict[str, OwnedSession] | list[OwnedSession] | OwnedSession | None = Field(
        default=None,
        repr=False,
        exclude=True,
    )

    @model_validator(mode="after")
    def _validate_scope(self) -> SessionScope:
        if not self.mgmt_name or not self.mgmt_name.strip():
            raise ChangeReportInputError("SessionScope.mgmt_name must not be empty.")
        cleaned = [u.strip() for u in self.session_uids if isinstance(u, str) and u.strip()]
        if not cleaned:
            raise ChangeReportInputError("SessionScope.session_uids must contain at least one session UID.")
        self.session_uids = cleaned
        return self

    def resolve_owned_session(self, session_uid: str) -> OwnedSession | None:
        """Return an `OwnedSession` matching `session_uid` if supplied on this scope."""
        if self.owned_sessions is None:
            return None

        def _matches_scope(candidate: OwnedSession) -> bool:
            if candidate.mgmt_name and candidate.mgmt_name.strip() != self.mgmt_name.strip():
                return False
            return not (
                candidate.domain is not None
                and self.domain is not None
                and candidate.domain.strip().lower() != self.domain.strip().lower()
            )

        if isinstance(self.owned_sessions, OwnedSession):
            if not _matches_scope(self.owned_sessions):
                return None
            if self.owned_sessions.session_uid == session_uid:
                return self.owned_sessions
            if self.owned_sessions.session_uid in (None, "") and len(self.session_uids) == 1:
                return self.owned_sessions
            return None
        if isinstance(self.owned_sessions, dict):
            if session_uid in self.owned_sessions:
                cand = self.owned_sessions[session_uid]
                return cand if _matches_scope(cand) else None
            if "*" in self.owned_sessions and len(self.session_uids) == 1:
                cand = self.owned_sessions["*"]
                return cand if _matches_scope(cand) else None
            return None
        if isinstance(self.owned_sessions, list):
            for item in self.owned_sessions:
                if item.session_uid == session_uid and _matches_scope(item):
                    return item
            if len(self.owned_sessions) == 1 and len(self.session_uids) == 1:
                only = self.owned_sessions[0]
                if only.session_uid in (None, "", session_uid) and _matches_scope(only):
                    return only
        return None


def _require_timezone_aware(dt: datetime | None, field_name: str) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        raise ChangeReportInputError(
            f"RangeScope.{field_name} must be timezone-aware (got naive datetime {dt.isoformat()!r})."
        )
    return dt.astimezone(UTC)


class RangeScope(BaseModel):
    """Published session and/or date range collection scope."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain: str | None = None
    from_date: datetime | None = None
    to_date: datetime | None = None
    from_session: str | None = None
    to_session: str | None = None

    @model_validator(mode="after")
    def _validate_range(self) -> RangeScope:
        if not self.mgmt_name or not self.mgmt_name.strip():
            raise ChangeReportInputError("RangeScope.mgmt_name must not be empty.")
        self.from_date = _require_timezone_aware(self.from_date, "from_date")
        self.to_date = _require_timezone_aware(self.to_date, "to_date")
        if self.from_session is not None:
            self.from_session = self.from_session.strip() or None
        if self.to_session is not None:
            self.to_session = self.to_session.strip() or None

        has_any_bound = any(b is not None for b in (self.from_date, self.to_date, self.from_session, self.to_session))
        if not has_any_bound:
            raise ChangeReportInputError(
                "RangeScope requires at least one bound (from_date, to_date, from_session, or to_session)."
            )
        if self.from_date is not None and self.to_date is not None and self.from_date > self.to_date:
            raise ChangeReportInputError(
                f"RangeScope.from_date ({self.from_date.isoformat()}) must not be after "
                f"to_date ({self.to_date.isoformat()})."
            )
        return self


ReportScope = SessionScope | RangeScope


class FieldDiff(BaseModel):
    """Per-field before/after diff for a modified rule or object."""

    model_config = ConfigDict(extra="ignore")

    field_name: str
    old_value: Any = None
    new_value: Any = None
    added_items: list[str] = Field(default_factory=list)
    removed_items: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sanitize(self) -> FieldDiff:
        if is_sensitive_key(self.field_name):
            self.old_value = REDACTED_PLACEHOLDER if self.old_value is not None else None
            self.new_value = REDACTED_PLACEHOLDER if self.new_value is not None else None
            if self.added_items:
                self.added_items = [REDACTED_PLACEHOLDER for _ in self.added_items]
            if self.removed_items:
                self.removed_items = [REDACTED_PLACEHOLDER for _ in self.removed_items]
            return self
        self.old_value = _sanitize_report_value(self.old_value)
        self.new_value = _sanitize_report_value(self.new_value)
        if self.added_items:
            self.added_items = [redact_sid(x) for x in self.added_items]
        if self.removed_items:
            self.removed_items = [redact_sid(x) for x in self.removed_items]
        return self


class RuleChangeEntry(BaseModel):
    """A single added, modified, moved, or deleted rule within a session."""

    model_config = ConfigDict(extra="ignore")

    uid: str
    name: str = ""
    operation: ChangeOperation | ChangeOp = ChangeOp.MODIFIED
    rulebase_type: RulebaseType = "access"
    package_uid: str | None = None
    package_name: str | None = None
    layer_uid: str = ""
    layer_name: str = ""
    section_uid: str | None = None
    section_name: str | None = None
    section_range: str | None = None
    rule_number: str | None = None
    old_rule_number: str | None = None
    moved: bool = False
    enabled: bool = True
    action: str | None = None
    method: str | None = None
    source: list[str] = Field(default_factory=list)
    destination: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    source_negate: bool = False
    destination_negate: bool = False
    service_negate: bool = False
    original_source: str | None = None
    original_destination: str | None = None
    original_service: str | None = None
    translated_source: str | None = None
    translated_destination: str | None = None
    translated_service: str | None = None
    track: str | None = None
    install_on: list[str] = Field(default_factory=list)
    comments: str = ""
    field_diffs: list[FieldDiff] = Field(default_factory=list)
    raw_data: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sanitize(self) -> RuleChangeEntry:
        self.name = redact_sid(self.name)
        self.comments = redact_sid(self.comments)
        for attr in (
            "package_name",
            "layer_name",
            "section_name",
            "action",
            "track",
            "original_source",
            "original_destination",
            "original_service",
            "translated_source",
            "translated_destination",
            "translated_service",
        ):
            val = getattr(self, attr)
            if isinstance(val, str) and val:
                setattr(self, attr, redact_sid(val))
        for list_attr in ("source", "destination", "service", "install_on"):
            items = getattr(self, list_attr)
            if items:
                setattr(self, list_attr, [redact_sid(x) for x in items])
        if self.raw_data:
            self.raw_data = sanitize_mapping(self.raw_data)
        return self


class ObjectChangeEntry(BaseModel):
    """A single added, modified, or deleted network/service/policy object in a session."""

    model_config = ConfigDict(extra="ignore")

    uid: str
    name: str = ""
    object_type: str = "object"
    operation: ChangeOperation | ChangeOp = ChangeOp.MODIFIED
    summary: str = ""
    summary_fields: dict[str, Any] = Field(default_factory=dict)
    field_diffs: list[FieldDiff] = Field(default_factory=list)
    raw_data: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sanitize(self) -> ObjectChangeEntry:
        self.name = redact_sid(self.name)
        self.summary = redact_sid(self.summary)
        if self.summary_fields:
            self.summary_fields = sanitize_mapping(self.summary_fields)
        if self.raw_data:
            self.raw_data = sanitize_mapping(self.raw_data)
        return self


class ReportWarning(BaseModel):
    """Structured warning recorded when a partial failure, fallback, or lookup cap occurs."""

    model_config = ConfigDict(extra="ignore")

    code: ReportWarningCode | WarningCode | str
    message: str
    mgmt_name: str | None = None
    domain: str | None = None
    session_uid: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sanitize(self) -> ReportWarning:
        self.message = redact_sid(self.message)
        self.details = sanitize_mapping(self.details)
        return self


class RawResponse(BaseModel):
    """Sanitized raw API response preserved in `ChangeReport` for auditability (never contains SIDs)."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain: str | None = None
    session_uid: str | None = None
    command: str
    payload: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sanitize(self) -> RawResponse:
        self.payload = sanitize_mapping(self.payload)
        self.response = sanitize_mapping(self.response)
        return self


class SessionChangeReport(BaseModel):
    """Auditable change evidence for a single Check Point management session."""

    model_config = ConfigDict(extra="ignore")

    mgmt_name: str
    domain_name: str
    session_uid: str
    session_name: str = ""
    description: str = ""
    user_name: str = ""
    state: str = "published"
    published_at: datetime | None = None
    last_modify_time: datetime | None = None
    locks: int = 0
    changes_count: int = 0
    numbering_basis: str = "Numbering from cached rulebase snapshot"
    numbering_source: (
        NumberingSource | Literal["owned_session", "live_published", "cache", "unnumbered", "not_applicable"]
    ) = NumberingSource.CACHE
    rule_changes: list[RuleChangeEntry] = Field(default_factory=list)
    object_changes: list[ObjectChangeEntry] = Field(default_factory=list)
    resolved_names: dict[str, str] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        self.published_at = to_naive_utc(self.published_at)
        self.last_modify_time = to_naive_utc(self.last_modify_time)
        self.session_name = redact_sid(self.session_name)
        self.description = redact_sid(self.description)
        self.user_name = redact_sid(self.user_name)
        if self.resolved_names:
            self.resolved_names = {redact_sid(str(k)): redact_sid(str(v)) for k, v in self.resolved_names.items()}


class RenderOptions(BaseModel):
    """Formatting options for `render_change_report` and `build_change_report`."""

    model_config = ConfigDict(extra="ignore")

    title: str = "Check Point Policy Change Report"
    header_fields: dict[str, str] = Field(default_factory=dict)
    include_object_changes: bool = True
    include_field_diffs: bool = True
    include_warnings: bool = True
    include_system_objects: bool = False

    @model_validator(mode="after")
    def _sanitize_options(self) -> RenderOptions:
        self.title = redact_sid(self.title)
        if self.header_fields:
            self.header_fields = {
                redact_sid(str(k)): str(v) if isinstance(v, str) else str(v)
                for k, v in sanitize_mapping(self.header_fields).items()
            }
        return self


class ChangeReport(BaseModel):
    """Top-level auditable session change report model supporting round-trip JSON serialization."""

    model_config = ConfigDict(extra="ignore")

    format_version: int = CURRENT_FORMAT_VERSION
    generated_at: datetime = Field(default_factory=utc_now)
    title: str = "Check Point Policy Change Report"
    header_fields: dict[str, str] = Field(default_factory=dict)
    sessions: list[SessionChangeReport] = Field(default_factory=list)
    warnings: list[ReportWarning] = Field(default_factory=list)
    raw_responses: list[RawResponse] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_format_version(self) -> ChangeReport:
        self.generated_at = to_naive_utc(self.generated_at) or utc_now()
        if self.format_version > CURRENT_FORMAT_VERSION or self.format_version < 1:
            raise ChangeReportInputError(
                f"Unsupported ChangeReport format_version={self.format_version} "
                f"(installed library supports up to format_version={CURRENT_FORMAT_VERSION})."
            )
        self.title = redact_sid(self.title)
        if self.header_fields:
            self.header_fields = sanitize_mapping(self.header_fields)
        return self


class RenderedReportBundle(BaseModel):
    """Container returned by `render_change_report` and `build_change_report`."""

    model_config = ConfigDict(extra="ignore")

    report: ChangeReport
    html: bytes | None = None
    markdown: str | None = None
    json_text: str | None = None
    pdf: bytes | None = None

    def __getitem__(self, key: str) -> bytes | str:
        norm = key.strip().lower()
        if norm == "html" and self.html is not None:
            return self.html
        if norm in ("markdown", "md") and self.markdown is not None:
            return self.markdown
        if norm == "json" and self.json_text is not None:
            return self.json_text
        if norm == "pdf" and self.pdf is not None:
            return self.pdf
        raise KeyError(key)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return False
        norm = key.strip().lower()
        if norm == "html":
            return self.html is not None
        if norm in ("markdown", "md"):
            return self.markdown is not None
        if norm == "json":
            return self.json_text is not None
        if norm == "pdf":
            return self.pdf is not None
        return False


__all__ = [
    "CURRENT_FORMAT_VERSION",
    "ChangeOp",
    "ChangeOperation",
    "ChangeReport",
    "FieldDiff",
    "NumberingSource",
    "ObjectChangeEntry",
    "OwnedSession",
    "RangeScope",
    "RawResponse",
    "RenderOptions",
    "RenderedReportBundle",
    "ReportFormat",
    "ReportFormatKind",
    "ReportScope",
    "ReportWarning",
    "ReportWarningCode",
    "RuleChangeEntry",
    "SessionChangeReport",
    "SessionScope",
    "WarningCode",
]
