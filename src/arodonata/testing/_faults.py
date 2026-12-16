"""Thread-safe structured API and CPRID fault injection state for `FileReplayApiMock`."""

from __future__ import annotations

import base64
import threading
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from arodonata.core.models.common import ApiCallResult
from arodonata.core.primitives import validate_command_name

from ._emulator_models import cp_error


@dataclass(frozen=True, slots=True)
class ApiFaultRule:
    """Declarative API fault injection rule matching command, domain, and/or target node."""

    command: str | None = None
    domain: str | None = None
    node: str | None = None
    status_code: int = 500
    error_code: str = "generic_err_internal_error"
    message: str = "Injected replay mock fault"
    times: int | None = None

    def __post_init__(self) -> None:
        if self.command is not None:
            validate_command_name(self.command)
        if not isinstance(self.status_code, int) or self.status_code < 100 or self.status_code > 599:
            raise ValueError(f"Invalid ApiFaultRule.status_code={self.status_code!r}.")
        if not isinstance(self.error_code, str) or not self.error_code.strip():
            raise ValueError("ApiFaultRule.error_code must be a non-empty string.")
        if self.times is not None and (
            not isinstance(self.times, int) or isinstance(self.times, bool) or self.times < 1
        ):
            raise ValueError(f"ApiFaultRule.times must be a positive int or None, got {self.times!r}.")


@dataclass(frozen=True, slots=True)
class CpridNodeFault:
    """Declarative CPRID/SIC failure fault for a gateway node."""

    node: str
    message: str = "SIC communication failed with gateway"
    count: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.node, str) or not self.node.strip():
            raise ValueError("CpridNodeFault.node must be a non-empty string.")
        if self.count is not None and (
            not isinstance(self.count, int) or isinstance(self.count, bool) or self.count < 1
        ):
            raise ValueError(f"CpridNodeFault.count must be a positive int or None, got {self.count!r}.")


@dataclass
class _MutableApiFault:
    rule: ApiFaultRule
    remaining: int | None


@dataclass
class _MutableCpridFault:
    node: str
    message: str
    remaining: int | None


def _extract_payload_nodes(
    payload: Mapping[str, Any],
    node_uid_to_name: Mapping[str, str],
) -> set[str]:
    nodes: set[str] = set()
    raw_targets = payload.get("targets")
    if isinstance(raw_targets, str) and raw_targets.strip():
        nodes.add(raw_targets.strip())
    elif isinstance(raw_targets, Sequence) and not isinstance(raw_targets, (str, bytes)):
        for item in raw_targets:
            if isinstance(item, str) and item.strip():
                nodes.add(item.strip())
    for key in ("name", "uid", "gateway-name", "target"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            nodes.add(val.strip())
    for tok in list(nodes):
        mapped = node_uid_to_name.get(tok)
        if mapped:
            nodes.add(mapped)
    return nodes


class MockFaultState:
    """Thread-safe container for active API and CPRID fault rules with one-shot countdowns."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._api_rules: list[_MutableApiFault] = []
        self._cprid_faults: dict[str, _MutableCpridFault] = {}

    def add_api_fault(self, rule: ApiFaultRule) -> None:
        """Append a single `ApiFaultRule`."""
        with self._lock:
            self._api_rules.append(_MutableApiFault(rule=rule, remaining=rule.times))

    def set_api_faults(self, rules: Sequence[ApiFaultRule]) -> None:
        """Replace all active API fault rules."""
        with self._lock:
            self._api_rules = [_MutableApiFault(rule=r, remaining=r.times) for r in rules]

    def set_cprid_fault(
        self,
        node: str,
        *,
        message: str = "SIC communication failed with gateway",
        count: int | None = None,
    ) -> None:
        """Configure a persistent or one-shot CPRID/SIC failure for `node`."""
        fault = CpridNodeFault(node=node, message=message, count=count)
        with self._lock:
            self._cprid_faults[fault.node] = _MutableCpridFault(
                node=fault.node,
                message=fault.message,
                remaining=fault.count,
            )

    def clear_cprid_fault(self, node: str | None = None) -> None:
        """Clear a single node's CPRID fault or all CPRID faults."""
        with self._lock:
            if node is None:
                self._cprid_faults.clear()
            else:
                self._cprid_faults.pop(node, None)

    def clear(self) -> None:
        """Clear all active API and CPRID faults."""
        with self._lock:
            self._api_rules.clear()
            self._cprid_faults.clear()

    def consume_api_fault(
        self,
        command: str,
        domain: str,
        payload: Mapping[str, Any],
        node_uid_to_name: Mapping[str, str],
    ) -> ApiCallResult | None:
        """Return and decrement the first matching active `ApiFaultRule`, or `None`."""
        with self._lock:
            if not self._api_rules:
                return None
            payload_nodes: set[str] | None = None
            for idx, entry in enumerate(self._api_rules):
                rule = entry.rule
                if rule.command is not None and rule.command != command:
                    continue
                if rule.domain is not None and rule.domain.lower() != domain.lower():
                    continue
                if rule.node is not None:
                    if payload_nodes is None:
                        payload_nodes = _extract_payload_nodes(payload, node_uid_to_name)
                    if rule.node not in payload_nodes:
                        continue
                if entry.remaining is not None:
                    entry.remaining -= 1
                    if entry.remaining <= 0:
                        self._api_rules.pop(idx)
                return cp_error(rule.error_code, rule.message, status_code=rule.status_code)
            return None

    def consume_cprid_fault(self, node_name: str, target_ref: str) -> str | None:
        """Return and decrement a matching CPRID/SIC fault for `node_name` or `target_ref`, or `None`."""
        with self._lock:
            if not self._cprid_faults:
                return None
            for key in (node_name, target_ref):
                entry = self._cprid_faults.get(key)
                if entry is not None:
                    msg = entry.message
                    if entry.remaining is not None:
                        entry.remaining -= 1
                        if entry.remaining <= 0:
                            self._cprid_faults.pop(key, None)
                    return msg
            return None

    def copy(self) -> MockFaultState:
        """Return an independent deep copy preserving exact remaining countdowns."""
        cloned = MockFaultState()
        with self._lock:
            cloned._api_rules = [_MutableApiFault(rule=e.rule, remaining=e.remaining) for e in self._api_rules]
            cloned._cprid_faults = {
                k: _MutableCpridFault(node=v.node, message=v.message, remaining=v.remaining)
                for k, v in self._cprid_faults.items()
            }
        return cloned

    def describe(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of active faults."""
        with self._lock:
            return {
                "api_faults": [
                    {
                        "command": e.rule.command,
                        "domain": e.rule.domain,
                        "node": e.rule.node,
                        "status_code": e.rule.status_code,
                        "error_code": e.rule.error_code,
                        "message": e.rule.message,
                        "remaining": e.remaining,
                    }
                    for e in self._api_rules
                ],
                "cprid_faults": {
                    k: {"message": v.message, "remaining": v.remaining} for k, v in self._cprid_faults.items()
                },
            }


def build_cprid_failed_task(
    *,
    task_id: str,
    task_name: str,
    target_ref: str,
    node_name: str,
    error_message: str,
) -> dict[str, Any]:
    """Build a realistic Check Point failed SIC/CPRID `run-script` task payload (`EA-037`)."""
    b64_err = base64.b64encode((error_message.rstrip("\n") + "\n").encode("utf-8")).decode("ascii")
    return {
        "uid": task_id,
        "task-id": task_id,
        "task-name": task_name,
        "status": "failed",
        "progress-percentage": 100,
        "suppressed": False,
        "task-details": [
            {
                "uid": f"td-{task_id}",
                "gatewayId": target_ref,
                "gatewayName": node_name,
                "statusCode": "failed",
                "statusDescription": error_message,
                "responseMessage": "",
                "responseError": b64_err,
            }
        ],
    }


def parse_cprid_fault_specs(
    fail_cprid_nodes: Mapping[str, Any] | Iterable[str],
) -> list[CpridNodeFault]:
    """Parse and validate `fail_cprid_nodes` mapping or iterable into `CpridNodeFault` instances."""
    if isinstance(fail_cprid_nodes, (str, bytes)):
        raise TypeError("fail_cprid_nodes must be a mapping or iterable of node names, not a string.")
    parsed: list[CpridNodeFault] = []
    if isinstance(fail_cprid_nodes, Mapping):
        for node, spec in fail_cprid_nodes.items():
            if isinstance(spec, Mapping):
                parsed.append(
                    CpridNodeFault(
                        node=str(node),
                        message=str(spec.get("message") or "SIC communication failed with gateway"),
                        count=spec.get("count"),
                    )
                )
            elif isinstance(spec, str):
                parsed.append(CpridNodeFault(node=str(node), message=spec))
            else:
                parsed.append(CpridNodeFault(node=str(node)))
    else:
        for node in fail_cprid_nodes:
            parsed.append(CpridNodeFault(node=str(node)))
    return parsed


def parse_api_fault_rules(api_faults: Sequence[ApiFaultRule | Mapping[str, Any]]) -> list[ApiFaultRule]:
    """Parse and validate `api_faults` sequence into `ApiFaultRule` instances."""
    parsed: list[ApiFaultRule] = []
    for item in api_faults:
        if isinstance(item, ApiFaultRule):
            parsed.append(item)
        elif isinstance(item, Mapping):
            parsed.append(
                ApiFaultRule(
                    command=str(item["command"]) if item.get("command") is not None else None,
                    domain=str(item["domain"]) if item.get("domain") is not None else None,
                    node=str(item["node"]) if item.get("node") is not None else None,
                    status_code=int(item.get("status_code", 500)),
                    error_code=str(item.get("error_code", "generic_err_internal_error")),
                    message=str(item.get("message", "Injected replay mock fault")),
                    times=item.get("times"),
                )
            )
        else:
            raise TypeError(f"api_faults entries must be ApiFaultRule or Mapping, got {type(item).__name__}.")
    return parsed


__all__ = [
    "ApiFaultRule",
    "CpridNodeFault",
    "MockFaultState",
    "build_cprid_failed_task",
    "parse_api_fault_rules",
    "parse_cprid_fault_specs",
]
