"""Shared pytest fixtures for unit and spec test suites."""

from __future__ import annotations

import logging
import os
import traceback
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from hypothesis import HealthCheck, settings

from arodonata.api_reference.engine import DEFAULT_API_VERSION
from arodonata.testing.contract import ApiContractChecker, ContractCheckingApiPort

SID_CANARY_PREFIXES: tuple[str, ...] = ("mock-sid-",)

_STANDARD_LOG_RECORD_FIELDS: frozenset[str] = frozenset(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys()
) | {"message", "asctime"}

DEFAULT_HYPOTHESIS_EXAMPLES = 30
THOROUGH_HYPOTHESIS_EXAMPLES = 300

settings.register_profile(
    "default",
    deadline=None,
    max_examples=DEFAULT_HYPOTHESIS_EXAMPLES,
    print_blob=True,
)
settings.register_profile(
    "ci",
    parent=settings.get_profile("ci"),
    deadline=None,
    database=None,
    derandomize=True,
    max_examples=DEFAULT_HYPOTHESIS_EXAMPLES,
    print_blob=True,
    suppress_health_check=(HealthCheck.too_slow,),
)
settings.register_profile(
    "thorough",
    deadline=None,
    max_examples=THOROUGH_HYPOTHESIS_EXAMPLES,
    print_blob=True,
)

_requested_profile = os.environ.get("HYPOTHESIS_PROFILE", "").strip()
if _requested_profile:
    settings.load_profile(_requested_profile)
elif os.environ.get("CI"):
    settings.load_profile("ci")
else:
    settings.load_profile("default")


@pytest.fixture
def contract_checked() -> Iterator[Callable[..., ContractCheckingApiPort]]:
    """Wrap hand-written `ApiPort` test doubles and fail at teardown on any contract violation."""
    wrapped: list[ContractCheckingApiPort] = []

    def _wrap(
        double: Any,
        *,
        api_version: str = DEFAULT_API_VERSION,
        checker: ApiContractChecker | None = None,
    ) -> ContractCheckingApiPort:
        port = ContractCheckingApiPort(double, checker=checker, api_version=api_version)
        wrapped.append(port)
        return port

    yield _wrap

    all_violations = [v for port in wrapped for v in port.violations]
    if all_violations:
        formatted = "\n".join(
            f"- [{v.api_version}] {v.command}" + (f".{v.field}" if v.field else "") + f" ({v.code}): {v.message}"
            for v in all_violations
        )
        pytest.fail(f"API contract violation(s) recorded during test:\n{formatted}")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Reject any `@pytest.mark.sid_visible` marker lacking an explicit non-empty reason string."""
    for item in items:
        mark = item.get_closest_marker("sid_visible")
        if mark is None:
            continue
        reason: Any = mark.args[0] if mark.args else mark.kwargs.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise pytest.UsageError(f"{item.nodeid}: @pytest.mark.sid_visible(...) requires a non-empty reason string.")


def _iter_record_canary_hits(record: logging.LogRecord) -> list[str]:
    """Return offending canary substrings found in a log record's message, exc info, or structured extras."""
    texts: list[str] = [record.getMessage()]
    if record.exc_text:
        texts.append(record.exc_text)
    elif record.exc_info:
        texts.append("".join(traceback.format_exception(*record.exc_info)))
    for key, val in record.__dict__.items():
        if key not in _STANDARD_LOG_RECORD_FIELDS and val is not None:
            texts.append(f"{key}={val!r}")

    hits: list[str] = []
    for text in texts:
        for prefix in SID_CANARY_PREFIXES:
            if prefix in text:
                hits.append(f"{prefix} in {record.name} ({record.levelname}): {text}")
    return hits


@pytest.fixture(autouse=True)
def sid_leak_guard(
    request: pytest.FixtureRequest,
    caplog: pytest.LogCaptureFixture,
) -> Iterator[None]:
    """Fail any test whose captured logs contain a `SID_CANARY_PREFIXES` token unless marked `sid_visible`.

    Verified propagation (Task 5.1): `arlogi.get_logger("arodonata.*")` returns `TraceLogger`
    instances (subclass of `logging.Logger`) with `propagate=True` and empty local `handlers`,
    so all records emitted through `arodonata.*` propagate directly to the root logger observed by
    pytest's `caplog`. Note that `TraceLogger` places unknown keyword arguments in `LogRecord` extra
    attributes, so this guard scans `getMessage()`, formatted `exc_info`/`exc_text`, and extra fields.
    """
    yield
    if request.node.get_closest_marker("sid_visible") is not None:
        return

    all_records: list[logging.LogRecord] = []
    for phase in ("setup", "call", "teardown"):
        all_records.extend(caplog.get_records(phase))

    offenses = [hit for record in all_records for hit in _iter_record_canary_hits(record)]
    if offenses:
        pytest.fail(
            "Session identifier canary leaked in captured log output "
            "(exempt intentionally with @pytest.mark.sid_visible('reason')):\n" + "\n".join(f"- {h}" for h in offenses)
        )
