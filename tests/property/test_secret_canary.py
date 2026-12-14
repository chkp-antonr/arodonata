"""Registry-driven Secret Canary discovery and leak tests (`REQ-ITEST-046`, `SCN-ITEST-046-1..3`)."""

from __future__ import annotations

import importlib
import inspect
import logging
import pkgutil
import re
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

import arlogi
import pytest
from pydantic import BaseModel, Field, SecretBytes, SecretStr

import arodonata
from arodonata.adapters.ssh.asyncssh_adapter import AsyncSshGatewayCliAdapter
from arodonata.adapters.storage.tables import SIDCacheRecord
from arodonata.core.config import ArodonataSettings, ServerEndpointConfig
from arodonata.core.context import AuthContext, WriteSession
from arodonata.core.events import CPCRUDCompletedEvent, StagedSessionEvent
from arodonata.core.models.domains import SIDCacheEntry
from arodonata.cpcrud.models import ApplyReport, DomainStamp, Outcome, PlannedAction, StagedSessionInfo
from arodonata.mcp.config import ArodonataMCPSettings
from arodonata.reports.models import OwnedSession, SessionScope
from arodonata.testing import ReplayCallContext

CANARY_SECRET = "canary-secret-9f4e2a7c1b8d"
_CANARY_LOG = arlogi.get_logger("arodonata.property.test_secret_canary")

SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:password|passwd|secret|api_key|token|tokens|private_key|passphrase|sid|encryption_key)(?:_|$)",
    re.IGNORECASE,
)

# Explicit skip list for optional-extra modules if ever absent in a minimal install.
OPTIONAL_IMPORT_SKIP_PREFIXES: tuple[str, ...] = ()


def _annotation_has_secret_type(annotation: Any) -> bool:
    text = str(annotation)
    return "SecretStr" in text or "SecretBytes" in text


def _discover_flagged_fields(models: set[type[BaseModel]]) -> dict[tuple[type[BaseModel], str], list[str]]:
    flagged: dict[tuple[type[BaseModel], str], list[str]] = {}
    for cls in sorted(models, key=lambda c: (c.__module__, c.__qualname__)):
        for field_name, field_info in cls.model_fields.items():
            reasons: list[str] = []
            if field_info.repr is False:
                reasons.append("repr=False")
            if field_info.exclude is True:
                reasons.append("exclude=True")
            if _annotation_has_secret_type(field_info.annotation):
                reasons.append("SecretType")
            if SECRET_NAME_RE.search(field_name):
                reasons.append("name")
            if reasons:
                flagged[(cls, field_name)] = reasons
    return flagged


def _walk_arodonata_models() -> set[type[BaseModel]]:
    models: set[type[BaseModel]] = set()
    for modinfo in pkgutil.walk_packages(arodonata.__path__, prefix="arodonata."):
        if modinfo.name.startswith("arodonata.testing"):
            continue
        try:
            mod = importlib.import_module(modinfo.name)
        except ImportError:
            if modinfo.name.startswith(OPTIONAL_IMPORT_SKIP_PREFIXES):
                continue
            raise
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if issubclass(obj, BaseModel) and obj is not BaseModel and obj.__module__.startswith("arodonata."):
                models.add(obj)
    return models


def _build_write_session(canary: str) -> WriteSession:
    return WriteSession(
        mgmt_name="mds1",
        domain_name="Corp",
        sid=canary,
        server_ip="10.0.0.1",
        auth=AuthContext(username="admin", password=canary, api_key=canary),
    )


SECRET_CARRIERS: dict[type[Any], Callable[[str], object]] = {
    AuthContext: lambda c: AuthContext(username="admin", password=c, api_key=c),
    WriteSession: _build_write_session,
    SIDCacheEntry: lambda c: SIDCacheEntry(
        id="mds1:Corp:static",
        mgmt_name="mds1",
        domain_name="Corp",
        sid=c,
        server_ip="10.0.0.1",
    ),
    SIDCacheRecord: lambda c: SIDCacheRecord(
        id="mds1:Corp:static",
        mgmt_name="mds1",
        domain_name="Corp",
        sid=c,
        server_ip="10.0.0.1",
        created_at=datetime(2026, 12, 13, 0, 0, 0),
        last_used_at=datetime(2026, 12, 13, 0, 0, 0),
    ),
    ServerEndpointConfig: lambda c: ServerEndpointConfig(
        name="mds1",
        host="10.0.0.1",
        api_key=c,
    ),
    ArodonataSettings: lambda c: ArodonataSettings(
        mgmt_name="mds1",
        mgmt_ip="10.0.0.1",
        api_key=c,
        password=c,
        api_keys=[c],
        sid_cache_encryption_key=SecretStr(c),
        gateway_ssh_password=SecretStr(c),
        gateway_ssh_passphrase=SecretStr(c),
    ),
    ArodonataMCPSettings: lambda c: ArodonataMCPSettings(
        tokens=[f"client1={c}"],
    ),
    StagedSessionEvent: lambda c: StagedSessionEvent(
        stage="apply",
        mgmt_name="mds1",
        domain="Corp",
        sid=c,
        server_ip="10.0.0.1",
    ),
    StagedSessionInfo: lambda c: StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        session_uid="sess-uid-1",
        sid=c,
        server_ip="10.0.0.1",
    ),
    ApplyReport: lambda c: ApplyReport(
        staged_sessions=[
            StagedSessionInfo(
                mgmt_name="mds1",
                domain_name="Corp",
                session_uid="sess-uid-1",
                sid=c,
                server_ip="10.0.0.1",
            )
        ],
        warnings=[f"warning with sid={c}"],
    ),
    PlannedAction: lambda c: PlannedAction(
        action_id="act-1",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="present",
        object_type="host",
        name="h1",
        outcome=Outcome.ERROR,
        message=f"failed sid={c}",
        error=f"error sid={c}",
    ),
    DomainStamp: lambda c: DomainStamp(
        mgmt_name="mds1",
        domain_name="Corp",
        readable=False,
        error=f"head lookup failed sid={c}",
    ),
    OwnedSession: lambda c: OwnedSession(
        mgmt_name="mds1",
        domain="Corp",
        sid=c,
        server_ip="10.0.0.1",
    ),
    SessionScope: lambda c: SessionScope(
        mgmt_name="mds1",
        session_uids=["uid-1"],
        owned_sessions=[
            OwnedSession(
                mgmt_name="mds1",
                domain="Corp",
                sid=c,
                server_ip="10.0.0.1",
            )
        ],
    ),
    ReplayCallContext: lambda c: ReplayCallContext(
        mgmt_name="mds1",
        command="login",
        payload={"user": "admin", "password": c, "api-key": c},
        domain="Corp",
        sid=c,
    ),
    AsyncSshGatewayCliAdapter: lambda c: AsyncSshGatewayCliAdapter(
        username="admin",
        password=c,
        passphrase=c,
        connect_fn=lambda *a, **kw: None,  # type: ignore[arg-type, return-value]
    ),
}

SECRET_EXEMPTIONS: dict[tuple[type[Any], str], str] = {
    (ArodonataSettings, "api_key_vars"): "Maps management names to environment variable names, not secret values.",
    (ArodonataSettings, "persist_sid_cache"): "Boolean feature flag controlling SID cache persistence, not a SID.",
    (ArodonataMCPSettings, "token_vars"): "Lists environment variable names holding bearer tokens, not token values.",
    (
        CPCRUDCompletedEvent,
        "report",
    ): "Excluded from repr/dump for payload size; ApplyReport embeds StagedSessionInfo (PrivateAttr _sid) and redacts warnings via redact_sid.",
    (StagedSessionInfo, "owner_key"): "Internal principal scoping label excluded from dumps, not a secret credential.",
}


def _value_contains_canary(value: Any, canary: str) -> bool:
    """Recursively check whether `value` contains `canary`, unwrapping SecretStr/SecretBytes/models/collections."""
    if isinstance(value, SecretStr):
        return canary in value.get_secret_value()
    if isinstance(value, SecretBytes):
        return canary.encode() in value.get_secret_value()
    if isinstance(value, str):
        return canary in value
    if isinstance(value, (bytes, bytearray)):
        return canary.encode() in value
    if isinstance(value, BaseModel):
        return any(_value_contains_canary(getattr(value, name, None), canary) for name in type(value).model_fields)
    if isinstance(value, Mapping):
        return any(_value_contains_canary(k, canary) or _value_contains_canary(v, canary) for k, v in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_value_contains_canary(item, canary) for item in value)
    return False


def _find_unregistered(
    models: set[type[BaseModel]],
    *,
    carriers: Mapping[type[Any], Callable[[str], object]] = SECRET_CARRIERS,
) -> list[str]:
    flagged = _discover_flagged_fields(models)
    built_instances: dict[type[Any], object] = {}
    missing: list[str] = []
    for (cls, field_name), reasons in sorted(flagged.items(), key=lambda kv: (kv[0][0].__qualname__, kv[0][1])):
        if (cls, field_name) in SECRET_EXEMPTIONS:
            continue
        if cls not in carriers:
            missing.append(f"{cls.__module__}.{cls.__qualname__}.{field_name} ({', '.join(reasons)})")
            continue
        if cls not in built_instances:
            built_instances[cls] = carriers[cls](CANARY_SECRET)
        if not _value_contains_canary(getattr(built_instances[cls], field_name, None), CANARY_SECRET):
            missing.append(
                f"{cls.__module__}.{cls.__qualname__}.{field_name} "
                "(registered carrier factory does not populate canary)"
            )
    return missing


@pytest.mark.spec("SCN-ITEST-046-1")
@pytest.mark.invariant("INV-LOGIN-002")
@pytest.mark.parametrize("carrier_cls", list(SECRET_CARRIERS), ids=lambda c: c.__name__)
def test_secret_carrier_does_not_render_canary_in_repr_or_str(carrier_cls: type[Any]) -> None:
    """SCN-ITEST-046-1: repr() and str() of every registered secret carrier never expose the canary."""
    obj = SECRET_CARRIERS[carrier_cls](CANARY_SECRET)
    assert CANARY_SECRET not in repr(obj), f"{carrier_cls.__name__}.__repr__ leaked canary"
    assert CANARY_SECRET not in str(obj), f"{carrier_cls.__name__}.__str__ leaked canary"


@pytest.mark.spec("SCN-ITEST-046-2")
@pytest.mark.parametrize("carrier_cls", list(SECRET_CARRIERS), ids=lambda c: c.__name__)
def test_secret_carrier_does_not_leak_canary_in_logs_or_tracebacks(
    carrier_cls: type[Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SCN-ITEST-046-2: logging a carrier via %s or inside exc_info=True never leaks the canary."""
    obj = SECRET_CARRIERS[carrier_cls](CANARY_SECRET)
    py_logger = logging.getLogger("arodonata.property.test_secret_canary.stdlib")
    with caplog.at_level(logging.INFO):
        py_logger.info("carrier=%s", obj)
        _CANARY_LOG.info("arlogi carrier probe", carrier=str(obj), raw_carrier=obj)
        try:
            raise RuntimeError(obj)
        except RuntimeError:
            py_logger.exception("carrier failure")

    assert CANARY_SECRET not in caplog.text, f"{carrier_cls.__name__} leaked canary into caplog.text"
    for record in caplog.records:
        assert CANARY_SECRET not in record.getMessage(), f"{carrier_cls.__name__} leaked canary in log message"
        if record.exc_text:
            assert CANARY_SECRET not in record.exc_text, f"{carrier_cls.__name__} leaked canary in exc_text"


@pytest.mark.spec("SCN-ITEST-046-3")
def test_secret_model_discovery_catches_unregistered_models() -> None:
    """SCN-ITEST-046-3: every flagged arodonata model is registered or exempted; unmarked password models fail."""
    discovered = _walk_arodonata_models()
    assert _find_unregistered(discovered) == []

    class _DummyUnmarkedModel(BaseModel):
        username: str = "admin"
        password: str = Field(default="secret")

    missing = _find_unregistered({*discovered, _DummyUnmarkedModel})
    assert any("_DummyUnmarkedModel.password" in item for item in missing)

    class _DummyRegisteredMissingField(BaseModel):
        password: str = Field(default="", repr=False)
        api_key: str = Field(default="", repr=False)

    partial_carriers = {
        **SECRET_CARRIERS,
        _DummyRegisteredMissingField: lambda c: _DummyRegisteredMissingField(password=c),
    }
    missing_field = _find_unregistered({*discovered, _DummyRegisteredMissingField}, carriers=partial_carriers)
    assert any("_DummyRegisteredMissingField.api_key" in item for item in missing_field)


@pytest.mark.spec("SCN-CPCRUD-036-2")
@pytest.mark.invariant("INV-CPCRUD-005")
def test_cpcrud_secret_canary_models_never_leak_sid(caplog: pytest.LogCaptureFixture) -> None:
    """SCN-CPCRUD-036-2 / INV-CPCRUD-005: CPCRUD carriers redact SIDs across repr, str, dump, and logs."""
    staged = StagedSessionInfo(
        mgmt_name="mds1",
        domain_name="Corp",
        session_uid="sess-uid-canary",
        sid=CANARY_SECRET,
        server_ip="10.0.0.1",
    )
    report = ApplyReport(staged_sessions=[staged], warnings=[f"discard failed for sid={CANARY_SECRET}"])
    action = PlannedAction(
        action_id="act-canary",
        mgmt_name="mds1",
        domain_name="Corp",
        operation="present",
        object_type="host",
        name="h-canary",
        outcome=Outcome.ERROR,
        message=f"error with sid={CANARY_SECRET}",
        error=f"trace with sid={CANARY_SECRET}",
    )
    stamp = DomainStamp(mgmt_name="mds1", domain_name="Corp", readable=False, error=f"sid={CANARY_SECRET}")
    ws = _build_write_session(CANARY_SECRET)

    py_logger = logging.getLogger("arodonata.property.test_secret_canary.cpcrud")
    with caplog.at_level(logging.INFO):
        for carrier in (staged, report, action, stamp, ws):
            assert CANARY_SECRET not in repr(carrier)
            assert CANARY_SECRET not in str(carrier)
            if isinstance(carrier, BaseModel):
                assert CANARY_SECRET not in carrier.model_dump_json()
            py_logger.info("carrier=%s", carrier)

    assert CANARY_SECRET not in caplog.text
    assert all(CANARY_SECRET not in w for w in report.warnings)
    assert CANARY_SECRET not in (action.message or "")
    assert CANARY_SECRET not in (action.error or "")
    assert CANARY_SECRET not in (stamp.error or "")
