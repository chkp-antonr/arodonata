# Proposal

## Why

Audit and property-testing of Arodonata v2's HTTPS transport, TLS verification, connection pooling, and task-polling layers identified unrepresentable flag combinations (`TransportPhase` plus independent booleans, raw `TaskWaiter` status sets, raw 4-tuple pool keys, and unvalidated TLS decision strings), `asyncio.CancelledError` socket leaks, residual PR #152 `PeerAddressPolicy` edge cases, silent `success=True` on non-JSON HTTP `2xx` responses, `TaskWaiter` `404` / partial-failure / SID-redaction gaps, and a nondeterministic flake in `tests/property/test_persist_sid_cache_parity.py`. Following the four-layer hardening pattern established for `DomainTarget` + `LoginCoordinator`, this change replaces contradictory flag states with closed algebraic types, enforces fail-closed socket/SSRF/JSON/polling invariants, formalizes `ApiTransport` and `TaskWaiter` class contracts, and backs them with Hypothesis fault-injection suites.

## What Changes

- **Closed algebraic types and strict enums:**
  - Introduce a closed `TransportFailure` union (`PreConnectFailure | PostSendAmbiguous | ReadTruncatedRetryable | RedirectRejected | ResponseOversized`) in `src/arodonata/core/errors.py` with exhaustive `match` + `assert_never` mapping to `TransportError` / `ApiTimeoutError` while preserving 100% backward compatibility of `phase`, `request_sent`, and `retryable_readonly_read` attributes and rejecting contradictory flag combinations in `TransportError.__init__` via `ValueError`.
  - Introduce `TaskStatusKind` (`StrEnum`: `SUCCEEDED`, `FAILED`, `IN_PROGRESS`, `UNKNOWN`) and `classify_task_status()` in `src/arodonata/adapters/checkpoint/task_waiter.py` with exhaustive `match` + `assert_never`, preserving `TASK_*_STATUSES` exports and keeping non-`bool` `0 <= progress-percentage < 100` fallback into `IN_PROGRESS` for unknown/blank statuses.
  - Replace raw 4-tuple keys in `VerifiedConnectionPool` (`connection_pool.py`) with frozen `PoolKey(host, port, scope, tls_sni_host)` and replace raw string literals for `tls_decision` / `KnownHostEntry.source` in `tls.py` with closed `TlsDecision(StrEnum)` and `KnownHostSource(StrEnum)` (normalizing unknown legacy on-disk `source` strings to `KnownHostSource.STORED`).
- **Security and correctness hardening:**
  - Close raw transports and pooled sockets in `except BaseException:` handlers across `connector.py` (`verify_transport_peer_certificate_async`, `_create_direct_connection`, pooled `verify_fingerprint_async` plus `close_host` on `ServerIdentityError`) and `transport.py` (`_execute_with_custom_sender` `BaseException` cleanup and `close_host` on `ServerIdentityError`).
  - Resolve PR #152 follow-ups: fail closed with `PeerAddressBlockedError` when a pooled socket lacks `peername` under active `PeerAddressPolicy` (`connector.py`, removing the URL `host` fallback); use `getattr(trust_policy, "peer_address_policy", None)` in `transport.py` for duck-typed test doubles; fail closed with `PeerAddressBlockedError` in `_execute_with_custom_sender` for unpinned hostnames whenever `PeerAddressPolicy.has_ip_checks` is `True`; document `PeerIpValidator` `None`-as-allow contract in `peer_policy.py`.
  - Treat non-empty non-JSON HTTP `2xx` responses (e.g., proxy/firewall HTML pages or truncated JSON) fail-closed as `ApiCallResult(success=False, status_code=status_code, data={"raw_text": redacted_text}, error_code="invalid_json_response", error_message=...)` with `known_sids` redacted in both `error_message` and `raw_text`, while keeping empty/whitespace `2xx` bodies as `ApiCallResult(success=True, data={})`; close `response` before raising `ConfigurationError` when a response lacks a streaming reader.
  - Harden `TaskWaiter`: fail fast with `TaskPollError` on the first `404` / `is_not_found_error` response; return `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate")` with `data["pending_task_ids"]` on multi-task partial failure when at least one task is `FAILED` (or `UNKNOWN`), no returned peer task is `IN_PROGRESS`, and other task IDs are absent, while still waiting when a peer task is `IN_PROGRESS`; redact `known_sids` in `_extract_task_error_summary()`; cover `CancelledError`, `in-progress -> failed`, `stall_overshoot`, and malformed `tasks` payloads.
  - Fix `tests/property/test_persist_sid_cache_parity.py` determinism by calling `login_coordinator.logout_all(include_cached_readonly=True)` instead of nonexistent `cleanup_all_sessions(logout=True)` and eliminating the background `schedule_startup_cleanup()` race.
- **Class contracts and Hypothesis fault-injection suites:**
  - Add `openspec/contracts/ApiTransport.yaml` (`INV-TRANS-001..004`, referencing `ADR-001`, `ADR-005`) and `openspec/contracts/TaskWaiter.yaml` (`INV-TASK-001..002`).
  - Add `tests/property/test_transport_invariants.py` and `tests/property/test_task_waiter_invariants.py` exercising randomized command/fault/HTTP-status sequences and linking `@pytest.mark.invariant(...)` + `@pytest.mark.spec(...)`.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `transport-and-tls`: Add algebraic failure/status/TLS/pool-key type invariants (`REQ-TRANS-017`), fail-closed `2xx` non-JSON handling, `CancelledError` socket cleanup, and PR #152 `PeerAddressPolicy` hardening (`REQ-TRANS-018`), and `TaskWaiter` fast-fail `404`, multi-task partial failure, SID redaction, and class contract enforcement (`REQ-TRANS-019`).

## Impact

- **Affected modules:** `src/arodonata/core/errors.py`, `src/arodonata/adapters/checkpoint/{transport,connector,connection_pool,tls,peer_policy,task_waiter}.py`.
- **Contracts, ADR, & tests:** `docs/adr/ADR-006-algebraic-transport-errors-and-strict-2xx-json.md`, `openspec/contracts/{ApiTransport,TaskWaiter}.yaml`, `tests/property/{test_transport_invariants,test_task_waiter_invariants,test_persist_sid_cache_parity}.py`, `tests/unit/test_{transport,task_waiter,tls,peer_address_policy,sessions}.py`.
- **External assumptions:** `EA-002`, `EA-011`, `EA-T1`, `EA-T2`, `EA-T3`.
