# Design

## Context

`arodonata.testing` enforces strict Wave 6 and Wave M1/M2 architectural invariants (`ADR-017`, `ADR-002`):

1. **Module LOC ceiling (`MAX_MODULE_LOC = 650`) & near-ceiling headroom:** `replay_mock.py` (642/650), `_replay_state.py` (637/650), and `_testing_control.py` (636/650) have tight headroom, while `_emulator_projection.py` (648/650), `_replay_cli.py` (644/650), and `_replay_sessions.py` (643/650) MUST NOT be modified.
2. **Option 3 extraction-ready AST boundary (`SCN-ITEST-052-3`) & outbound boundary (`REQ-ITEST-050`):** Protocol-pure modules under `src/arodonata/testing/*.py` (all except `kit.py` and `conformance.py`) must never import `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`, and must never import `aiohttp` or dynamic-import primitives outside `mock_server.py`.
3. **Contract-first schema enforcement (`ADR-002`) & dataset parity (`SCN-ITEST-006-1`, `SCN-ITEST-059-1`):** `ApiContractChecker` validates top-level `show-logs` parameters (`new-query | query-id`, `ignore-warnings`) across `v1.9`..`v2.2`, while nested `NewQueryRequest` and `TopRequest` sub-fields require explicit validation inside the emulator. Dataset generation must preserve all 9 legacy counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`) and all 10 Wave M2 counts with byte-for-byte determinism.

## Goals / Non-Goals

**Goals:**

- Implement a stateful, contract-compliant synchronous `show-logs` emulator (`new-query` + `query-id` cursor pagination + safe SmartConsole filter parser + `top` aggregation) across `v1.9`..`v2.2`.
- Extend `enterprise_raw_dataset` to `v1.5.0` with ~156 deterministic, gateway- and rule-referenced log fixtures (`logs/<domain>.json`) using `relative_age_seconds` offsets covering HTTPS Inspection PQC dual-leg postures plus Firewall, VPN, IPS, Application Control, and Audit logs.
- Wire Wave M1's `mock.logs_dirs` overlay seam, programmatic `seed_logs()` / `set_log_reference_time()`, and authenticated `POST /__testing__/seed` log seeding with 100% in-memory `snapshot_state()` / `restore_state()` / `reset()` isolation.

**Non-Goals:**

- Modifying `src/arodonata/adapters/checkpoint/pager.py`, `TASK_QUERY_COMMANDS`, `EA-011`, or `SCN-TRANS-006-3` (`api_call("show-logs", ...)` executes synchronously against the Management Web API).
- Editing `_emulator_projection.py`, `_replay_cli.py`, or `_replay_sessions.py`.
- Expanding `scripts/check_outbound_boundary.py` allowlists, changing `replay_mock.__all__` or `dataset_generator.__all__`, or bumping `pyproject.toml` version / publishing to PyPI.

## Decisions

### 1. Acyclic 3-Module Decomposition & Surgical Wiring (`MAX_MODULE_LOC = 650`)

- **Decision:** Introduce three pure-Python leaf modules under `src/arodonata/testing/` (zero `aiohttp`, zero dynamic imports, zero Option 3 forbidden imports, each comfortably `<= 450 LOC`):
  1. `src/arodonata/testing/_dataset_logs.py` – imports only stdlib and `_dataset_common` (`USER_DOMAINS`, `POLICY_GW_TYPES`, `DatasetBuildContext`); exposes `populate_logs_dataset(ctx) -> dict[str, int]`.
  2. `src/arodonata/testing/_replay_log_filter.py` – pure stdlib leaf module; exposes `LogFilterSyntaxError`, `compile_log_filter(expr)`, and `matches_log_filter(entry, compiled)`.
  3. `src/arodonata/testing/_replay_logs.py` – imports only stdlib, `arodonata.core.models.common.ApiCallResult`, `_emulator_models` (`cp_ok`, `cp_error`), `_overlays` (`validate_safe_token`), and `_replay_log_filter`; owns `LogEmulatorState`, `LogCursor`, `MAX_LOG_CURSORS = 256`, `init_log_state()`, `snapshot_log_state()`, `restore_log_state()`, `reset_log_state()`, `handle_show_logs()`, `seed_logs()`, `set_log_reference_time()`, and `handle_testing_seed_logs()`.
- **Surgical edits in near-ceiling files:**
  - `replay_mock.py` (642/650 LOC): tighten multi-line import (`dataset_generator`, lines 35–38) and `span_attrs(...)` (lines 552–558) to reclaim ~8 LOC of headroom, then add immutable class-level default `_log_state: Any = None` (preserving `REQ-ITEST-047` / `SCN-ITEST-047-4` compatibility for legacy subclasses skipping `super().__init__()`) and thin delegates `seed_logs(domain, entries, *, replace=False)` and `set_log_reference_time(reference_time)`. Exact 4-item `replay_mock.__all__` remains unchanged.
  - `_emulator_models.py` (562/650 LOC): add `log_state: Any = None` to `ReplayStateSnapshot`.
  - `_replay_state.py` (637/650 LOC, +5 LOC -> 642/650): call `init_log_state(mock)` in `initialize_dataset_state()`, `snapshot_log_state(mock)` in `capture_snapshot()`, `restore_log_state(mock, getattr(snapshot, "log_state", None))` in `apply_snapshot()`, and `reset_log_state(mock)` in `reset_mock_state()` **before** `for ext in getattr(mock, "_extensions", ()): ext.apply(mock)` so extension-seeded logs survive `reset()`.
  - `_replay_dispatch.py` (584/650 LOC): route `clean_cmd == "show-logs"` right after `apply_profile_gate` / `sid` checks and **before** `if dom_name == "System Data":` so CMA domains, `System Data`, and `standalone_sms` (already mapped to `backing_domain` by `_normalize_domain`) execute uniformly while invalid/expired SIDs still return HTTP 401 and `ApiContractChecker`, runtime faults, hooks, and overrides run first.
  - `_testing_control.py` (636/650 LOC, +3 LOC -> 639/650): delegate payloads containing `"logs"` or `"reference_time"` in `handle_testing_seed()` to `_replay_logs.handle_testing_seed_logs(mock, payload)`.

### 2. Strict `NewQueryRequest` / `TopRequest` Validation & Cursor Pagination (`_replay_logs.py`)

- **Decision:** Validate every nested `new-query` field explicitly against `mock.api_version` (`v1.9`, `v2`, `v2.1`, `v2.2`) because `ApiContractChecker` validates top-level `new-query | query-id` alternatives only:
  - Reject non-mapping `new-query` (HTTP 400 `generic_err_invalid_parameter`).
  - Allowed `new-query` keys: `{"filter", "time-frame", "custom-start", "custom-end", "max-logs-per-request", "top", "type", "log-servers"}` across all versions, plus `{"returned-fields", "show-total-record-count", "group", "sort"}` on `v2.1`/`v2.2` only. Any unknown or unsupported-version key returns HTTP 400 `generic_err_invalid_parameter_name` (`Unrecognized parameter [<key>]`).
  - `time-frame` (default `"last-24-hours"`): accept only official `TimeFrameEnum` values (`last-hour`, `today`, `last-24-hours`, `yesterday`, `this-week`, `last-7-days`, `this-month`, `last-30-days`, `all-time`, `custom`); reject `"all"` or unknown strings with HTTP 400.
  - `custom-start` / `custom-end`: parse ISO-8601 UTC/offset timestamps; reject malformed values whenever provided, and when `time-frame == "custom"` require both and enforce `custom-start <= custom-end` (HTTP 400 on failure).
  - `max-logs-per-request` (default `100`): accept `int` (excluding `bool`) or numeric `str` in `1..100`; fail closed with HTTP 400 otherwise.
  - `type` (default `"logs"`): accept `"logs"` or `"audit"` on `v1.9`/`v2`, plus `"all"` on `v2.1`/`v2.2` only. `"logs"` matches all non-audit entries (including `"Log"` and `"Control"` so `blade:"HTTPS Inspection" AND NOT type:Control` filters `Control` entries); `"audit"` matches `type == "Audit"`; `"all"` matches both.
  - `log-servers`: optional `list[str]`; `"all"` (case-insensitive) acts as wildcard only when it is the sole element (reject mixed `["all", "<other>"]` with HTTP 400); otherwise filter matching `orig`, `log_server`, or owning domain (case-insensitive).
  - `top` (`TopRequest`): require `field` in schema `FieldEnum2`/`FieldEnum3` (`sources`, `destinations`, `services`, `actions`, `blades`, `origins`, `users`, `applications`, `access_rules`, `log_types`) and optional `count` as `int` (excluding `bool`) or numeric `str` in `1..50` (default `10`); return deterministic `{"top-results": [{"value": ..., "count": ...}], "total": total_matches}` sorted by `(-count, value)`.
  - `returned-fields` (`v2.1+`): optional `list[str]`; when non-empty, project returned log entries to requested keys while preserving `id` (empty list `[]` returns full entries without projection). Validate `show-total-record-count` (`bool`), `sort` (`list[{field, order?}]`), and `group` (`Mapping`) strictly.
- **Two-phase cursor pagination & freezing:**
  - `LogCursor` freezes the ordered, already-materialized list of matching entries and normalized session domain (`dom_name` after `_normalize_domain`) at `new-query` time; subsequent `query-id` calls strictly slice that frozen snapshot (unaffected by later `seed_logs()` or clock advances).
  - Store `OrderedDict[str, LogCursor]` capped at `MAX_LOG_CURSORS = 256` with LRU eviction (`move_to_end` / `popitem(last=False)`).
  - Return synchronous `ShowLogsReply`: `{"from": start_1based, "to": end_1based, "total": total, "logs-count": len(page), "query-id": qid, "logs": page}` (and `from=0, to=0, logs-count=0, logs=[]` when exhausted).
  - Unknown, evicted, or cross-domain `query-id` (exact match on normalized `cursor.domain == dom_name`, including `System Data` vs CMA in both directions) fails closed with HTTP 404 `generic_err_object_not_found`; blank/non-string `query-id` fails closed with HTTP 400 `generic_err_invalid_parameter`.
  - Domain scoping: CMA domain returns that domain's logs; `System Data` aggregates all user domains; `standalone_sms` maps to `backing_domain` (`Branch`); unknown domain returns HTTP 404.
  - Ordering: deterministic reverse-chronological `(-posix_ms, id)` (unless overridden by `v2.1+` `sort`).
  - **Intentional scope boundary vs `pager.py` (`EA-011`):** Callers invoke `api_call("show-logs", ...)` directly using synchronous `new-query` / `query-id` pagination; `pager.py` (`TASK_QUERY_COMMANDS`, `EA-011`) is explicitly out of scope for Wave M3 and left untouched.

### 3. Safe Recursive-Descent Filter Parser (`_replay_log_filter.py`)

- **Decision:** Implement a hand-written tokenizer + recursive-descent AST parser with zero `eval`/`exec`/regex backtracking:
  - Hard bounds: `MAX_FILTER_LENGTH = 4096`, `MAX_FILTER_TOKENS = 256`, `MAX_FILTER_DEPTH = 16`.
  - Precedence: `()` > `NOT` > explicit `AND` / implicit adjacency `AND` > `OR` (case-insensitive unquoted operators; quoted strings are always literal terms).
  - Supports `field:value`, `field:"quoted value"`, linear-time two-pointer `*` wildcard matching (case-insensitive), and free-text terms matching across core string fields (`orig`, `blade`, `action`, `type`, `src`, `dst`, `service`, `proto`, `resource`, `rule_name`, `HTTPS_inspection_rule_name`, `https_inspection_action`, `message`, `bypass_reason`, `failure_details`, `proxied_server_ip`, `client_to_gateway_*`, `gateway_to_server_*`).
  - Fail closed with `LogFilterSyntaxError` (mapped to HTTP 400 `generic_err_invalid_parameter`) on unbalanced parens, empty `()`, unterminated quotes, dangling `AND`/`OR`/`NOT`, or empty `field:`.

### 4. Dataset v1.5.0 Rolling-Window Logs & `logs/` Overlays (`_dataset_logs.py`, `_replay_logs.py`)

- **Decision:** Bump `DATASET_VERSION` to `"1.5.0"` and run `populate_logs_dataset(ctx)` after `populate_pqc_and_https_policy(ctx)` so the RNG stream and all 9 legacy + 10 Wave M2 counts remain untouched. Add `"logs"` to `_dataset_writer.py` cleanup and write `logs/<domain>.json` (`{"logs": [...]}`).
- **Deterministic entries (~156 total):**
  - 4 PQC-active domains (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) × 24 entries = 96 entries (12 HTTPS Inspection: 2× `both_legs_pqc`, 2× `gw_upgrades_to_pqc`, 2× `gw_downgrades_from_pqc`, 2× `both_legs_classical` [TLSv1.3 + TLSv1.2], 2× `Bypass`, 1× TLS failure alert, 1× `type: "Control"`; plus 4× Firewall, 2× VPN, 2× IPS, 2× Application Control, 2× Audit).
  - 5 remaining user domains (`Regional`, `WAN_Core`, `Transit`, `DC_Spine`, `DB_Seg`) × 12 entries = 60 entries (4× Firewall, 2× VPN, 2× IPS, 2× Application Control, 2× Audit).
  - Cross-reference only real policy-enforcing gateways from `ctx.gateways_by_domain[dom]` (`POLICY_GW_TYPES` excluding `isBridge=True`, never `dc-pod-vsw207`), exact Wave M2 HTTPS rules (`<dom>_HTTPS_Inspect_Outbound`, `<dom>_HTTPS_Bypass_Financial`), and exact access rules (`uid-arule-<slug>-0001`, `uid-arule-<slug>-0105`).
  - Spread `relative_age_seconds` deterministically across all rolling-window buckets (`20s`, `480s`, `1800s`, `7200s`, `21600s`, `43200s`, `95000s`, `125000s`, `220000s`, `380000s`, `850000s`, `1400000s`) so rolling windows are always non-empty; calendar-aligned unit tests pin `reference_time` (e.g. `2026-12-16T15:00:00Z`) for UTC-midnight determinism.
  - Materialize `relative_age_seconds` at query time into `"time": {"iso-8601": "<YYYY-MM-DDTHH:MM:SSZ>", "posix": <epoch_ms>}` stripping `relative_age_seconds`; preserve explicit `"time"` fields from overlays/`seed_logs()` verbatim.
- **`logs/` Overlay loading, shared entry validation, & zero-disk reset:**
  - A shared validator enforces on all overlay, `seed_logs()`, and `POST /__testing__/seed` entries: mapping entry, non-blank `str` `id` (or deterministic generated `id` if omitted on `seed_logs()`), valid non-bool `int` `relative_age_seconds >= 0` or parseable `time` (`posix` or ISO-8601), and tz-aware ISO-8601 `reference_time` (or `None` to clear). Invalid inputs fail closed atomically (`ValueError` / HTTP 400) without mutating state.
  - At `init_log_state(mock)`, load ordered `mock.logs_dirs` (`<domain>.json` and optional `all.json`) into immutable `base_logs_by_domain`, supporting list append/upsert by `id` and `{"logs": [...], "__replace__": true}` while rejecting unsafe path tokens (`validate_safe_token` / `is_relative_to`).
  - `restore_log_state(mock, snapshot.log_state)`: if `snapshot.log_state is None`, treat as a no-op when `mock._log_state is None` (legacy subclass skipping `super().__init__()`) and otherwise reset to `base_logs_by_domain` with cursors and `reference_time` cleared.
  - `reset_log_state(mock)` restores from cached `base_logs_by_domain` in memory with **zero disk I/O**, clears active cursors/sequence/`reference_time`, and runs before `ext.apply(mock)`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-044 | Check Point Management API `show-logs` executes synchronously returning `ShowLogsReply` (`from`, `to`, `total`, `logs-count`, `query-id`, `logs`; and `from=0, to=0, logs-count=0, logs=[]` when exhausted) with cursor pagination via `query-id`, and HTTPS Inspection logs expose dual-leg TLS/PQC posture fields (`client_to_gateway_*` / `gateway_to_server_*`, `https_inspection_action`, `HTTPS_inspection_rule_name`, `bypass_reason`, `failure_details`, `resource`, `proxied_server_ip`) plus `type="Control"` records alongside `type="Log"`. | unverified | Open live-lab verification task (`7.1`) in `tasks.md`; modeled offline for Wave M3 (`REQ-ITEST-060..062`). |
| EA-045 | Check Point Management API `show-logs` defines top-level parameters `new-query`, `query-id`, and `ignore-warnings` across `v1.9`, `v2`, `v2.1`, and `v2.2`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Unknown/unsupported-version `new-query` keys, invalid `time-frame`/`custom-start`/`custom-end`/`max-logs-per-request`/`type`/`top`, malformed filter syntax (or >256 tokens / >16 depth), and blank `query-id` fail closed with HTTP `400`; unknown/evicted/cross-domain `query-id` and unknown domains fail closed with HTTP `404`; unsafe `logs/` overlay tokens fail closed with `ValueError`. |
| Trust / Secret / Auth Boundary | `POST /__testing__/seed` log/reference_time seeding stays strictly gated behind `enable_test_control=True` and `_authorize_testing_request` (`X-Arodonata-Test-Token`, HTTP `401` on unauthorized calls), rejects `System Data` (HTTP `400`) and mixed ambiguous payloads; filter parser uses zero `eval`/regex backtracking; zero secrets or raw SIDs appear in log fixtures or `call_log`; Option 3 AST boundary and `check_outbound_boundary.py` remain untouched. |
| Concurrency / Cleanup / Idempotency | Dataset `v1.5.0` generation uses `relative_age_seconds` (zero wall-clock nondeterminism); active `query-id` cursors are bounded by a 256-entry LRU preventing memory leaks in long-running `arodonata-mock` servers; `snapshot_state()`, `restore_state()`, and `reset()` isolate all log state, replace flags, cursors, and `reference_time` strictly in memory with zero disk I/O. |
| Real Seam Verification | Verified through real `FileReplayApiMock(enforce_api_contract=True)` across `v1.9`..`v2.2`, `STANDALONE_SMS`, `System Data`, and real HTTPS `CheckPointReplayHttpServer` seam tests exercising `/web_api/login`, `/web_api/show-logs` (`new-query` -> `query-id`), and authenticated `/__testing__/seed`. |
| ADR Trigger | Not required – covered by `ADR-017` (which already ratified the Option 3 mock boundary and `logs/` overlay seam for Wave M3) and `ADR-002` (contract-first validation); preserves all legacy/Wave M2 manifest counts and public `__all__` exports. |

## Risks / Trade-offs

- **Near-ceiling LOC headroom (`replay_mock.py` 642/650, `_replay_state.py` 637/650, `_testing_control.py` 636/650):** Keep all log emulation, filter parsing, and dataset generation in the 3 new leaf modules and limit existing-file edits to thin 1–6 line delegations.
- **UTC midnight edge cases for calendar-aligned `time-frame` (`today`, `yesterday`, `this-week`, `this-month`):** Include very fresh offsets (`20s`) in dataset buckets and pin `reference_time` in calendar-window tests so CI never flakes near UTC midnight or month boundaries.
- **Live-lab `show-logs` field parity (`EA-044`):** Synchronous `ShowLogsReply` cursor pagination and HTTPS Inspection dual-leg PQC field names are tracked as `unverified` in `EA-044` with an open live-lab verification task (`7.1`).
