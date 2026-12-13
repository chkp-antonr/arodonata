# Design

## Context

See [proposal.md](proposal.md) for motivation and affected files. Arodonata's Check Point HTTPS transport (`ApiTransport`), `FingerprintTCPConnector`, `VerifiedConnectionPool`, `TrustPolicy`, `PeerAddressPolicy`, and `TaskWaiter` currently combine orthogonal string/boolean flags (`TransportPhase` + `request_sent` + `retryable_readonly_read`, raw 4-tuple pool keys, `TASK_*_STATUSES` frozensets, string `tls_decision`/`source`), omit `BaseException` cleanup on `asyncio.CancelledError` in three async verification/sender paths, fall back on URL `host` or silent `success=True` in edge cases, and lack declarative `openspec/contracts/*.yaml` coverage paired with Hypothesis fault-injection suites.

## Goals / Non-Goals

**Goals:**

- Make illegal transport failure, task status, pool key, and TLS decision states unrepresentable using closed algebraic types and `StrEnum`s with exhaustive `match` + `assert_never`.
- Preserve 100% backward compatibility of `TransportError` / `ApiTimeoutError` public attributes (`phase`, `request_sent`, `retryable_readonly_read`), `TASK_*_STATUSES` exports, and legacy `tls_known_hosts.json` files while failing closed on contradictory constructor flags.
- Eliminate `CancelledError` socket leaks, residual PR #152 `PeerAddressPolicy` gaps, silent `2xx` non-JSON false positives, `TaskWaiter` 404 retry waste, partial multi-task hangs, unredacted task error summaries, and the `test_persist_sid_cache_parity.py` flake.
- Codify `ApiTransport` and `TaskWaiter` invariants in `openspec/contracts/` verified by Hypothesis property/fault-injection tests.

**Non-Goals:**

- **Non-Goals:** Altering Check Point retry semantics (`ADR-001`, `REQ-TRANS-007`, `REQ-TRANS-012`), breaking `PeerIpValidator` `None`-as-allow compatibility used by `MMP_v2`, or changing `4xx`/`5xx` non-JSON `raw_text` handling relied upon by `tests/integration/lab_ready.py` and `test_integration_harness.py`.
- Public constructor validation and `2xx` non-JSON fail-closed semantics are recorded in `docs/adr/ADR-006-algebraic-transport-errors-and-strict-2xx-json.md` alongside existing `ADR-001` and `ADR-005`.

## Decisions

### 1. Closed Algebraic `TransportFailure` Classifier (`src/arodonata/core/errors.py`)

- **Model:** Define five `@dataclass(frozen=True, slots=True)` variants in `src/arodonata/core/errors.py` and bind them in `TransportFailure = PreConnectFailure | PostSendAmbiguous | ReadTruncatedRetryable | RedirectRejected | ResponseOversized`:
  - `PreConnectFailure(is_timeout: bool = False)` -> `("connect", False, False)`
  - `PostSendAmbiguous(phase: Literal["post-send", "read"] = "post-send", is_timeout: bool = False)` -> `(phase, True, False)`
  - `ReadTruncatedRetryable(phase: Literal["read", "post-send"] = "read")` -> `(phase, True, True)`
  - `RedirectRejected(status_code: int)` -> `("post-send", True, False)`
  - `ResponseOversized(limit_bytes: int, observed_bytes: int | None = None)` -> `("read", True, False)`
- **Exhaustive projection:** `resolve_transport_failure_flags(failure: TransportFailure) -> tuple[TransportPhase, bool, bool]` uses Python `match failure:` + `typing.assert_never(failure)` (verified by `mypy` and runtime).
- **Backward-compatible `TransportError.__init__` with `_UNSET` sentinel and invariant enforcement:**
  - Define a private `_UNSET = object()` sentinel used as the default for `phase`, `request_sent`, and `retryable_readonly_read` across `TransportError.__init__`, `ApiTimeoutError.__init__`, and `RateLimitTimeoutError.__init__` (never defaulting `phase` to `"post-send"` or `"read"` ahead of checking `failure`).
  - Add optional keyword `failure: TransportFailure | None = None` to `TransportError.__init__`, `ApiTimeoutError.__init__`, and `RateLimitTimeoutError.__init__`.
  - When `failure` is provided: derive `(eff_phase, eff_request_sent, eff_retryable)` via `resolve_transport_failure_flags(failure)`. Only if a legacy kwarg is not `_UNSET` and disagrees with the derived value, raise `ValueError`.
  - When `failure` is `None` (legacy callers): resolve legacy defaults (`phase="post-send"` on `TransportError`, `phase="read"` on `ApiTimeoutError`, `phase="connect"` and `request_sent=False` on `RateLimitTimeoutError`, `request_sent=(eff_phase != "connect")`, `retryable_readonly_read=False`), then validate consistency directly in `TransportError.__init__`: raise `ValueError` if `(eff_phase == "connect" and eff_request_sent)` or `(eff_phase in ("read", "post-send") and not eff_request_sent)` or `(eff_retryable and (not eff_request_sent or eff_phase == "connect"))`. Synthesize the matching `self.failure` variant (`PreConnectFailure`, `ReadTruncatedRetryable`, or `PostSendAmbiguous`) so `exc.failure` is always populated.
  - **Alternative considered:** Keeping `TransportError.__init__` permissive and checking consistency only via `failure` – rejected because direct legacy `TransportError(phase="connect", request_sent=True)` calls could still construct contradictory states. No existing test or caller in the repository passes contradictory flags.

### 2. `TaskStatusKind` & `TaskWaiter` Hardening (`src/arodonata/adapters/checkpoint/task_waiter.py`)

- **Closed status classifier:** Introduce `TaskStatusKind(StrEnum)` (`SUCCEEDED`, `FAILED`, `IN_PROGRESS`, `UNKNOWN`) and `classify_task_status(task: Mapping[str, Any]) -> TaskStatusKind`.
  - Normalize `status_str = str(task.get("status") or "").strip().lower()`.
  - If `status_str in TASK_SUCCESS_STATUSES` -> `SUCCEEDED`.
  - Elif `status_str in TASK_FAILURE_STATUSES` -> `FAILED`.
  - Elif `status_str in TASK_IN_PROGRESS_STATUSES` -> `IN_PROGRESS`.
  - Else check `progress = task.get("progress-percentage")`: if `not isinstance(progress, bool) and isinstance(progress, (int, float)) and 0 <= progress < 100` -> `IN_PROGRESS` (preserving fallback for unrecognized Check Point interim status strings while fixing Python's `isinstance(True, int)` bug); otherwise -> `UNKNOWN`.
  - Preserve `TASK_SUCCESS_STATUSES`, `TASK_FAILURE_STATUSES`, and `TASK_IN_PROGRESS_STATUSES` module exports and package re-exports for downstream compatibility.
- **Exhaustive dispatch & multi-task partial failure:**
  - Classify every dict in `task_dicts` via `classify_task_status`, driving counters/decisions with `match kind:` + `assert_never(kind)`.
  - If `any_in_progress`: continue polling with exponential backoff (even if another task in the batch already failed, so multi-task polling returns the complete final result when the peer finishes).
  - Else if `any_failed or any_unknown`:
    - If `len(task_dicts) < len(ids)`: compute `returned_ids = {str(t.get("task-id") or "").strip() for t in task_dicts}` and `missing_ids = [tid for tid in ids if tid not in returned_ids]`. Return a shallow copy of `poll_res.data` with `"pending_task_ids": missing_ids` and `ApiCallResult(success=False, error_code="task_partial_failure_indeterminate", ...)` immediately – preventing multi-task partial failures from hanging until `task_timeout` while explicitly warning callers not to resend mutations while `pending_task_ids` is non-empty.
    - Otherwise (all requested IDs are present and terminal with at least one `FAILED`/`UNKNOWN`): return `ApiCallResult(success=False, ...)` with `error_code=f"task_{failed_status.replace(' ', '_')}"`.
  - Else if `len(task_dicts) < len(ids)`: continue polling until all expected tasks appear and succeed.
  - Else: return `ApiCallResult(success=True, ...)`.
- **Fast-fail `404` / not-found & SID redaction:**
  - When `not poll_res.success` and `is_not_found_error(poll_res.status_code, poll_res.error_code, poll_res.error_message)`: raise `TaskPollError(..., known_sids=known_sids)` immediately on attempt 1 instead of burning `max_consecutive_errors` retries.
  - Pass `_extract_task_error_summary(task_dicts)` through `redact_sid(..., known_sids=known_sids)` before constructing `ApiCallResult(success=False, ...)`, and ensure `TaskPollError` messages redact `known_sids`.

### 3. Typed `PoolKey` (`connection_pool.py`) and TLS Enums (`tls.py`)

- **`PoolKey` (`connection_pool.py`):** Define `@dataclass(frozen=True, slots=True) class PoolKey` with `host: str`, `port: int`, `scope: str = ""`, `tls_sni_host: str = ""`, plus `PoolKey.canonical(host, port, scope="", tls_sni_host="") -> PoolKey`. Replace `dict[tuple[str, int, str, str], deque[PooledSocketEntry]]` in `VerifiedConnectionPool` with `dict[PoolKey, deque[PooledSocketEntry]]`, eliminating index-based `key[0]`/`key[2]` lookups across `evict_expired`, `acquire_for_command`, `release_after_command`, `close_scope`, `close_session_scope`, `close_host`, and `pooled_count`.
- **`TlsDecision` & `KnownHostSource` (`tls.py`):**
  - `TlsDecision(StrEnum)` covering all 10 span attribute values (`pinned_match`, `tofu_match`, `stored_match`, `tofu_first_contact`, `lab_memory_first_contact`, `known_identity_match`, `lab_memory_match`, `mismatch`, `unpinned_rejected`, `missing_cert`).
  - `KnownHostSource(StrEnum)` covering `tofu`, `stored`, `lab-memory`, `known-identity`, `pinned`. Because `StrEnum` compares equal to plain strings (`KnownHostSource.TOFU == "tofu"`), all existing tests and JSON serialization remain 100% compatible.
  - In `KnownHostEntry`, coerce `source` via a Pydantic `@field_validator("source", mode="before")` normalizing any unrecognized string (whether loaded from disk in `TrustStore._read_entries_from_disk()` or instantiated in memory) to `KnownHostSource.STORED` rather than crashing existing `tls_known_hosts.json` files or test doubles.
  - Replace `decision_by_source` dict lookup in `TrustPolicy.verify_fingerprint` with exhaustive `match entry.source:` + `assert_never` wrapped with an explicit `TrustStoreError` fallback (never a bare `assert` that vanishes under `python -O`).

### 4. Socket-Leak Hygiene, PR #152 Follow-Ups, and Non-JSON `2xx` Fail-Closed Parsing

- **`connector.py`:**
  - In `verify_transport_peer_certificate_async`: catch `except BaseException:` (closing `transport` before re-raising `ServerIdentityError` / `asyncio.CancelledError`, while wrapping non-`BaseException` unexpected errors in `TrustStoreError` after closing `transport` – specifically catch `ServerIdentityError`, `except BaseException:` for `CancelledError`/abort without wrapping `CancelledError` into `TrustStoreError`!). Implementation pattern:

    ```python
    try:
        return await trust_policy.verify_der_async(...)
    except ServerIdentityError:
        if transport is not None:
            transport.close()
        raise
    except Exception as exc:
        if transport is not None:
            transport.close()
        raise TrustStoreError(...) from exc
    except BaseException:
        if transport is not None:
            transport.close()
        raise
    ```

  - In `_create_direct_connection`: wrap `verify_transport_peer_certificate_async(...)` in `try ... except BaseException: transp.close(); raise` (defense-in-depth if cancellation hits around the `await`). Note: `CancelledError` closes ONLY the active transport or `pooled_entry` involved, never calling `close_host`.
  - In `connect()` (pooled reuse path):
    - Remove URL `host` fallback at lines 283–287 when `peername` is missing/invalid; set `peer_ip` strictly from `peername[0]` and raise `PeerAddressBlockedError` fail-closed if missing (closing `pooled`), matching `_create_direct_connection`.
    - Wrap `await self._trust_policy.verify_fingerprint_async(...)` in `except BaseException:` closing `pooled`, and call `self._connection_pool.close_host(host, port)` on `ServerIdentityError`. `close_host(host, port)` closes ONLY idle entries in `VerifiedConnectionPool._pool` matching canonical target `PoolKey.host` + `PoolKey.port` across all `scope` and `tls_sni_host` values (using the same canonical target host passed at `acquire_for_command`, never aborting already-leased in-flight connections).
- **`transport.py` & `peer_policy.py`:**
  - Add read-only property `PeerAddressPolicy.has_ip_checks -> bool` (`self._peer_ip_validator is not None or self._require_pinned_ips`) in `peer_policy.py` so every IP-level policy rule is checked uniformly.
  - Line 165 (`transport.py`): replace `trust_policy.peer_address_policy` with `getattr(trust_policy, "peer_address_policy", None)` so duck-typed test doubles lacking that attribute work consistently with `client/_base.py`.
  - `_execute_with_custom_sender` (lines 310–332): when `self._peer_address_policy is not None` and `pinned is None` and `not is_normalized_ip_literal(host)` and `self._peer_address_policy.has_ip_checks`, fail closed with `PeerAddressBlockedError` (because a custom `request_sender` bypasses OS `_resolve_host` / `peername` validation and would otherwise silently skip IP-level checks). Also wrap pooled `verify_fingerprint_async` and `_request_sender` calls with `except BaseException:` to close `pooled_entry` on `CancelledError`, and call `self._pool.close_host(host, port)` (evicting idle entries for that target across all scopes/SNIs) on `ServerIdentityError`.
  - Lines 689–692: close `response` (`close_resp = getattr(response, "close", None); if callable(close_resp): close_resp()`) before raising `ConfigurationError` when `response.content` lacks a streaming `.read()` reader.
  - `_parse_cp_json_response` (lines 84–132):
    - Decode `text = raw_body.decode("utf-8", errors="replace").strip()`.
    - On JSON decode failure (`json.JSONDecodeError`): redact `safe_raw = redact_sid(text, known_sids=known_sids)`.
      - If `200 <= status_code < 300`: return `ApiCallResult(success=False, status_code=status_code, data={"raw_text": safe_raw}, error_code="invalid_json_response", error_message=redact_sid(f"HTTP {status_code} response body was not valid JSON: {safe_raw[:200]}", known_sids=known_sids))`. Add a `LoginCoordinator` unit test confirming `invalid_json_response` on `login` fails fast with `AuthenticationError` without looping.
      - If non-`2xx`: preserve existing `error_code` / `error_message` behavior (`data={"raw_text": safe_raw}`) while ensuring `raw_text` is also redacted for `known_sids`.
    - Empty/whitespace `2xx` body (`not text`) continues returning `ApiCallResult(success=True, status_code=status_code, data={})`.
- **`peer_policy.py` docstring:** Document explicitly in `PeerIpValidator` / `PeerAddressPolicy.validate_peer_ip` docstrings that returning `None` is treated as allow (supporting raise-on-deny validators in `MMP_v2`) while returning `False` or raising any `Exception` fails closed with `PeerAddressBlockedError`.

### 5. Deterministic Fix for `tests/property/test_persist_sid_cache_parity.py`

- Replace `await client._amgmt.login_coordinator.cleanup_all_sessions(logout=True)` (which raises `AttributeError` silently swallowed by `except Exception:`) with `await client._amgmt.login_coordinator.logout_all(include_cached_readonly=True)`.
- Prevent the background `schedule_startup_cleanup()` task race using the existing public lifecycle API (`client = ArodonataClient(...); try: await client.initialize(run_startup_cleanup=False) ... finally: await client.close()` instead of `async with client:` which always schedules startup cleanup), avoiding private monkeypatching and ensuring `persist_sid_cache=True` and `False` run identical sequences across all Hypothesis seeds.

### 6. Class Contracts & Hypothesis Fault-Injection Suites

- **`openspec/contracts/ApiTransport.yaml`:**
  - `symbol: arodonata.adapters.checkpoint.transport.ApiTransport`
  - `adr: [ADR-001, ADR-005]`
  - `boundaries.forbidden_imports`: `[arodonata.cpcrud, arodonata.mcp, arodonata.reports, arodonata.adapters.storage, sqlalchemy]`
  - `public_contracts`: `execute` (`fail_mode: raise`), `close` (`fail_mode: best_effort`)
  - `invariants`:
    - `INV-TRANS-001` (`property`): No non-login request is ever sent more than once after bytes leave the socket (`5xx`, read timeouts, disconnects, `3xx`, oversized responses, non-JSON `2xx`).
    - `INV-TRANS-002` (`property`): All HTTP `3xx` redirects fail closed (`Retryable=False`) without following `Location` or leaking `X-chkp-sid`.
    - `INV-TRANS-003` (`property`): Active `PeerAddressPolicy` enforces pre/pooled/post-connect IP checks and `VerifiedConnectionPool` isolates keep-alive entries strictly by `PoolKey(..., tls_sni_host)`.
    - `INV-TRANS-004` (`property`): `asyncio.CancelledError`, `ServerIdentityError`, and `raw_text` / exception paths leak zero sockets and zero `known_sids`.
  - `assumptions: [EA-002, EA-T1, EA-T3]`
- **`openspec/contracts/TaskWaiter.yaml`:**
  - `symbol: arodonata.adapters.checkpoint.task_waiter.TaskWaiter`
  - `boundaries.forbidden_imports`: `[aiohttp, arodonata.cpcrud, arodonata.mcp, arodonata.reports, arodonata.adapters.storage, sqlalchemy]`
  - `public_contracts`: `wait_for_tasks` (`fail_mode: raise`)
  - `invariants`:
    - `INV-TASK-001` (`property`): `ServerIdentityError` and `404` / `is_not_found_error` fail fast on attempt 1 without retries; transient poll errors are strictly bounded by `max_consecutive_errors`; multi-task partial failures never hang until `task_timeout`.
    - `INV-TASK-002` (`property`): `asyncio.CancelledError` propagates unmodified, unknown task statuses never yield `success=True`, and `known_sids` never appear in `ApiCallResult.error_message` or `TaskPollError`.
  - `assumptions: [EA-011, EA-T2]`
- **Hypothesis suites:** `tests/property/test_transport_invariants.py` and `tests/property/test_task_waiter_invariants.py` tagged with `@pytest.mark.property`, `@pytest.mark.invariant(...)`, and `@pytest.mark.spec(...)`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-002 | Non-login `/web_api/<command>` calls must never auto-resend after request bytes leave the socket, while login inside LoginCoordinator allows bounded retry alongside cooldown backoff. | unverified | `none` – Transport idempotency invariant verified offline by `test_transport_invariants.py`; live double-mutation injection intentionally avoided on shared lab. |
| EA-011 | Task-based query commands such as show-changes, show-logs, and show-gateways-and-servers-task return a task-id that must be polled via show-task across offsets. | schema-verified | `ApiReferenceEngine.default()` confirms `show-task` accepts `task-id` and `details-level` across v1.9..v2.2. |
| EA-T1 | When PeerAddressPolicy is active, Check Point Management API HTTPS servers and front-end proxies accept hostname TLS SNI (server_hostname) on pinned-IP connections and serve the certificate expected by TrustPolicy. | unverified | `none` – Local TLS SNI & pool isolation verified by `test_peer_address_policy.py` and `test_transport_invariants.py`; live reverse-proxy SNI verification awaits lab run. |
| EA-T2 | Check Point show-task HTTP 404 / generic_err_object_not_found responses for a task-id returned by the same server and domain are permanent rather than transient replication delays. | unverified | `none` – `TaskWaiter` fails fast on attempt 1 (`TaskPollError`); live multi-domain replication-lag verification awaits lab run. |
| EA-T3 | Check Point Management Web API (`/web_api/<command>`) HTTP 2xx responses carry either a valid JSON body or an empty body, never legitimate non-JSON text or HTML. | unverified | `none` – Non-empty non-JSON `2xx` bodies indicate proxy/firewall HTML and fail closed (`invalid_json_response`); live check awaits lab run. |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Non-empty non-JSON `2xx` returns `success=False` (`invalid_json_response`); contradictory `TransportError` flags raise `ValueError`; unknown `TaskStatusKind` without `0 <= progress < 100` fails closed; missing pooled `peername`, unpinned custom-sender hostnames under `peer_ip_validator`/`require_pinned_ips`, `404` `show-task` polls, and `asyncio.CancelledError` all close sockets/streams and fail closed immediately. |
| Trust / Secret / Auth Boundary | `known_sids` are redacted in `2xx` non-JSON `raw_text` + `error_message`, `_extract_task_error_summary()`, and `TaskPollError`; `PoolKey` stores only hashed `scope` (`derive_session_pool_scope`) and canonical SNI host; legacy unknown `KnownHostEntry.source` values degrade safely to `KnownHostSource.STORED`; `PeerAddressPolicy` enforces fail-closed SSRF checks on pooled/custom-sender paths. |
| Concurrency / Cleanup / Idempotency | `except BaseException:` closes raw transports and `PooledSocketEntry` objects on `asyncio.CancelledError`; `ServerIdentityError` evicts host pool entries via `close_host`; unreadable `aiohttp` responses close before `ConfigurationError`; `test_persist_sid_cache_parity.py` eliminates the `schedule_startup_cleanup()` background race and uses real `logout_all()`. |
| Real Seam Verification | Exercises real `ApiTransport` (both `aiohttp` loopback TLS server / `FingerprintTCPConnector` and `request_sender` fault injection), real `VerifiedConnectionPool`, real `TrustPolicy` / `TrustStore`, real `TaskWaiter`, real `ArodonataClient` + `FileReplayApiMock` (`sqlite+aiosqlite:///:memory:`), and `scripts/check_contracts.py` (`INV-TRANS-001..004`, `INV-TASK-001..002`). |
| ADR Trigger | ADR-006 (create `docs/adr/ADR-006-algebraic-transport-errors-and-strict-2xx-json.md` as Proposed during planning, promote to Accepted during apply, and cite `ADR-001` / `ADR-005` in class contracts). |

## Risks / Trade-offs

- **[Strict `TransportError.__init__` flag validation]** Raising `ValueError` on contradictory `phase` / `request_sent` / `retryable_readonly_read` combinations could break external callers passing invalid test doubles (e.g., `phase="connect", request_sent=True`). → Mitigation: Existing repo tests and code pass consistent arguments; error message clearly states which flags conflict and recommends `failure=...`.
- **[Custom-sender fail-closed on unpinned hostnames]** Blocking unpinned DNS hostnames in `_execute_with_custom_sender` when `peer_ip_validator` or `require_pinned_ips=True` is configured prevents mock senders from skipping IP checks. → Mitigation: Callers testing custom senders with hostnames under `PeerAddressPolicy` pass `pinned_ips={host: [...]}` (matching `test_peer_address_policy.py`).
- **[Non-JSON `2xx` returning `ApiCallResult(success=False)`]** Downstream callers checking `result.success` on `2xx` HTML captive-portal/proxy responses now see `success=False` (`error_code="invalid_json_response"`) instead of silent `success=True` with `{}`. → Mitigation: Empty/whitespace `2xx` continues returning `success=True, data={}`, and non-JSON `raw_text` diagnostics remain populated (redacted).
