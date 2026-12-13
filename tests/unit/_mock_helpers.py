"""Shared test helpers for schema-valid `FileReplayApiMock` calls and failure injection."""

from __future__ import annotations

from collections import deque
from typing import Any

from arodonata.core.models.common import ApiCallResult
from arodonata.testing.contract import ContractCheckingApiPort
from arodonata.testing.replay_mock import FileReplayApiMock


class FailureInjectingApiPort:
    """Test harness wrapper injecting one-shot failed `ApiCallResult` responses for named commands."""

    def __init__(self, inner: Any, *, wrap_contract: bool = True) -> None:
        self._raw = inner
        self._inner = (
            ContractCheckingApiPort(inner)
            if wrap_contract and not isinstance(inner, ContractCheckingApiPort)
            else inner
        )
        self._pending: dict[str, deque[ApiCallResult]] = {}
        self.injected_calls: list[tuple[str, str | None]] = []

    def fail_next(
        self,
        command: str,
        *,
        status_code: int = 500,
        error_code: str = "err_injected_failure",
        error_message: str = "Injected test failure",
    ) -> None:
        """Schedule a single failed `ApiCallResult` for the next call to `command`."""
        self._pending.setdefault(command, deque()).append(
            ApiCallResult(
                success=False,
                status_code=status_code,
                error_code=error_code,
                error_message=error_message,
            )
        )

    async def api_call(
        self,
        mgmt_name: str,
        command: str,
        payload: dict[str, Any] | None = None,
        *,
        domain: str | None = None,
        sid: str | None = None,
        server_ip: str | None = None,
        wait_for_task: bool = True,
        timeout: float | None = None,
        task_timeout: float | None = None,
    ) -> ApiCallResult:
        queue = self._pending.get(command)
        if queue:
            self.injected_calls.append((command, sid))
            result = queue.popleft()
            if not queue:
                del self._pending[command]
            return result
        return await self._inner.api_call(
            mgmt_name,
            command,
            payload,
            domain=domain,
            sid=sid,
            server_ip=server_ip,
            wait_for_task=wait_for_task,
            timeout=timeout,
            task_timeout=task_timeout,
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def mock_login(
    mock: FileReplayApiMock,
    mgmt_name: str = "mds",
    *,
    domain: str | None = "Branch",
    user: str = "admin",
    password: str = "mock-password",
    api_key: str | None = None,
    read_only: bool = False,
    continue_last_session: bool = False,
    **extra: Any,
) -> ApiCallResult:
    """Execute a schema-valid `login` call against `FileReplayApiMock`."""
    payload: dict[str, Any] = dict(extra)
    if domain is not None:
        payload.setdefault("domain", domain)
    if api_key is not None:
        payload["api-key"] = api_key
    else:
        payload.setdefault("user", user)
        payload.setdefault("password", password)
    if read_only:
        payload["read-only"] = True
    if continue_last_session:
        payload["continue-last-session"] = True
    return await mock.api_call(mgmt_name, "login", payload, domain=domain)
