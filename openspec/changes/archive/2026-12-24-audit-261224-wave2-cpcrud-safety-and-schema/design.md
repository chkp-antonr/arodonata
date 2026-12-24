# Design

## Context

See `proposal.md` – Why. Deep audit `2612241938` identified six confirmed CPCRUD findings (`DA-004`, `DA-009`, `DA-019`, `DA-023`, `DA-025`, `DA-030`) including compound chain `CHAIN-02` (`DA-009` + `DA-023`). All `src/arodonata/cpcrud/*.py` modules are dynamically governed by the `<= 700` LOC Wave-5 ceiling (`REQ-CPCRUD-037`, enforced by `tests/unit/test_wave5_domain_engines.py`), and `_planner_entity_steps.py` currently stands at 689/700 LOC while `_executor_lifecycle.py` stands at 604/700 LOC.

## Goals / Non-Goals

- **Goals**:
  - Decompose `_planner_entity_steps.py` first (`DA-030`) so every `src/arodonata/cpcrud/*.py` module stays comfortably `<= 700` LOC.
  - Eliminate unnamed cleanup-rule hijacking/deletion in `match_rule()` (`DA-004`).
  - Close `CHAIN-02` (`DA-009` + `DA-023`) by aligning JSON schema and semantic validation with `REQ-CPCRUD-038` auto-naming while enforcing fail-closed empty-name guards, `pattern: "\\S"` on `name`, and auto-name conflict + `REQ-CPCRUD-025` Global read-only checks.
  - Preserve ADR-001 indeterminate publish classification and domain cache invalidation on `publish_staged_session()` / `stream_publish_staged_session()`, including `asyncio.CancelledError` (`DA-025`).
  - Fold retry-pass warnings into cumulative `ApplyReport.warnings` (`DA-019`).
- **Non-Goals**:
  - Wave 3 (`reports/placement.py`, `rulebase/collector.py`, `pager.py`, `lock_adapter.py`, `search/`) or Wave 4 (`topology/`, `gateway_exec/`, `scripts/check_contracts.py`, `testing/_replay_log_filter.py`) findings.
  - Changing `NamingPrefixes` defaults, `ConflictPolicy` defaults, or public method signatures of `CPCRUDService` / `Executor` / `Planner`.

## Decisions

### 1. Rule Identity Cleanup-Rule Guard (`DA-004`)

In `src/arodonata/cpcrud/rule_identity.py:match_rule()`:

- **Explicit traffic cell requirement**: Change `has_traffic_fields` for access/HTTPS/threat rules to `any(k in spec for k in ("source", "destination", "service"))`. Carrying `action` or `rule_action` alone (without any explicit traffic cell) MUST NOT activate traffic-tuple fallback. (The NAT matching branch at `rule_identity.py:378-396` already gates strictly on `original-*`/`translated-*`/`method` fields and ignores `action`/`rule_action`.)
- **Canonical Any/Any/Any guard**: Fix line 421 from `des_acc[:3] == (("any",), ("any",), ("any",))` to `des_acc[:3] == (("Any",), ("Any",), ("Any",))` (matching `normalize_traffic_list()`'s canonical `("Any",)` output).
- **Alternative considered**: Checking case-insensitively on every element (`tuple(tuple(x.lower() for x in c) for c in des_acc[:3]) == ...`). Canonical `normalize_traffic_list()` always produces `("Any",)` for any case variant of `"any"`, so comparing against `(("Any",), ("Any",), ("Any",))` is exact and O(1); even if `source=["any"]` is passed, `normalize_traffic_list()` returns `("Any",)`.

### 2. Planner Decomposition & Shared Auto-Name Resolution (`DA-030`, `DA-023`)

- **Extract `_planner_where_used.py`**: Move `_find_active_where_used_refs()`, `_plan_delete_with_where_used()`, and a focused rulebase-type inference helper `_infer_where_used_rulebase_type()` into `src/arodonata/cpcrud/_planner_where_used.py`. Re-export `_find_active_where_used_refs` and `_plan_delete_with_where_used` from `_planner_entity_steps.py` so any existing internal imports or unit tests continue working seamlessly.
- **Shared helper for Global-prefix + auto-name conflict + empty-name fail-closed guard**:
  - Extract `_apply_global_auto_name_prefix(auto_name, domain_name, prefixes)` and `_resolve_auto_name_conflict_or_empty(...)` in `_planner_entity_steps.py` used by both `plan_object_step()` and `plan_service_step()` (and an empty-name guard in `plan_group_step()`).
  - Flow after value-conflict resolution (when no value conflict already returned an action):
    1. Apply `_apply_global_auto_name_prefix(auto_name, domain_name, prefixes)` FIRST so `auto_name` carries the final Global prefix before any name calculation or lookup.
    2. Compute `target_create_name = (auto_name or req_name) if (has_value_match and policy.on_ip_conflict == "create_new" and (auto_name or obj_type == "application-site")) else (req_name or auto_name or "")`.
    3. If `not target_create_name`, immediately return `_make_error_action(..., error=f"Cannot create {entity_type}: 'name' is required when auto-naming is unavailable.")`.
    4. When `not req_uid and existing is None and auto_name` and either `(not req_name)` (unnamed spec whose computed `auto_name` was never checked by initial `get_*_by_name`) OR `(has_value_match and policy.on_ip_conflict == "create_new")` (named or unnamed spec falling back to `auto_name` on IP/port conflict): look up `existing_by_auto = await get_by_name(mgmt_name, domain_name, entity_type, auto_name)` (which consults both cache/live state and the `HybridStateReader` virtual overlay, catching intra-template duplicates as well as existing local/inherited Global entities). If found, route through `_plan_existing_object_diff()` / `_plan_existing_service_diff()` so `on_name_conflict` (`error`/`reuse`/`update`) and `REQ-CPCRUD-025` inherited Global read-only protection apply uniformly. Never write an empty key into `res_map` when `not req_name`.
  - In `plan_group_step()`, if `not req_name` (when `existing is None` and `verb != "set"`/`"delete"`), fail closed with `Outcome.ERROR`.

### 3. Schema Relaxation & Semantic Auto-Naming Validation (`DA-009`, `DA-023`)

- **Whitespace-only name rejection**: Add `"pattern": "\\S"` to `"name"` in `ObjectOperation`, `ServiceOperation`, and `GroupOperation` inside `src/arodonata/cpcrud/checkpoint_ops_schema.json`.
- **JSON Schema relaxation (`ObjectOperation` & `ServiceOperation`)**:
  - Replace the rigid `anyOf: [{"required": ["name"]}, {"required": ["uid"]}]` on `ObjectOperation` with an `anyOf` allowing either `name`, `uid`, OR an auto-namable entity type with its canonical value field(s):
    - `host` with `ipv4-address` / `ipv4_address` / `ipv6-address` / `ipv6_address` / `ip-address` / `ip_address`
    - `network` with (`subnet4` / `subnet6` / `subnet`) and (`mask-length4` / `mask_length4` / `mask-length6` / `mask_length6` / `mask-length` / `mask_length` / `subnet-mask` / `subnet_mask`)
    - `address-range` with (`ipv4-address-first` + `ipv4-address-last`) or (`ipv4_address_first` + `ipv4_address_last`) or (`ipv6-address-first` + `ipv6-address-last`) or (`ipv6_address_first` + `ipv6_address_last`) or (`ip-address-first` + `ip-address-last`) or (`ip_address_first` + `ip_address_last`)
  - Similarly on `ServiceOperation`, allow `name`, `uid`, OR:
    - `service-tcp` / `service-udp` with `port`
    - `service-icmp` / `service-icmp6` with `icmp-type` / `icmp_type`
  - Keep `GroupOperation` strictly requiring `name` or `uid`.
- **Semantic validation in `src/arodonata/cpcrud/validator.py`**:
  - Add `_validate_unnamed_entity_identity(item, item_type, verb, path_prefix, idx)` (invoked inside `_validate_semantic_rules()`, which runs on every `validate_template()`, `CPCRUDService.plan(validate_schema=True)`, and MCP `cpcrud_plan` call) using a fail-closed allowlist:
    - Whenever an object/service/group operation omits both `name` and `uid`:
      - Allow ONLY `verb in ("present", "add")`; reject all other verbs (`delete`, `absent`, `set`, `update`, or any future alias) with a clear error.
      - Allow ONLY auto-namable types (`host`, `network`, `address-range`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`); reject `dns-domain`, `group`, `application-site`, `service-other`, `service-group`, and unknown types.
      - Verify canonical value fields are non-blank (e.g., non-whitespace IP/port/subnet/range, matching IP family pairs for network/range) so whitespace-only value fields cannot slip past Draft-07 `minLength: 1`.
  - Add a schema/planner parity unit test verifying every alias accepted by `checkpoint_ops_schema.json` for unnamed auto-namable types produces a non-empty `auto_name` in the planner.
  - **Alternative considered**: Encoding verb negation (`not: {properties: {action: {enum: [...]}}}`) and every cross-field combination purely in Draft-07 JSON Schema. That produces fragile, unreadable error messages from `jsonschema` (`is not valid under any of the given schemas`). Combining clean structural `anyOf` branches in `checkpoint_ops_schema.json` with explicit semantic checks in `validator.py` keeps Draft-07 schema accurate while delivering deterministic, human-readable validation errors.

### 4. Staged Session Publish ADR-001 Indeterminate Classification (`DA-025`)

- In `src/arodonata/core/context.py`:
  - Add `"publish_indeterminate"` to `_INDETERMINATE_PUBLISH_ERROR_CODES` so `classify_publish_outcome(ApiCallResult(success=False, error_code="publish_indeterminate", ...))` returns `PublishOutcomeKind.INDETERMINATE`.
- In `src/arodonata/cpcrud/_executor_lifecycle.py`:
  - Extend `run_on_adopted_staged_session()` with optional keyword arguments `classify_publish: bool = False`, `domain: str | None = None`, and `invalidate_domain: Callable[[str, str | None], None] | None = None` (defaulting to `False`/`None` so `discard_staged_session()` behavior is unchanged).
  - When `classify_publish=True`:
    - Catch `ServerIdentityError`: re-raise unchanged.
    - Catch `Exception as exc`: call `outcome_kind = classify_publish_outcome(exc)`. If `outcome_kind in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)`: call `invalidate_domain(mgmt_name, domain)` immediately (wrapped defensively so an invalidation error cannot mask the error result) and return `ApiCallResult(success=False, status_code=500, error_message=safe_err, error_code="publish_indeterminate")`; otherwise return `error_code=error_code` (`"publish_failed"`). (Note: `PARTIAL_FAILURE` arrives as an `ApiCallResult` through `finalize_staged_publish_outcome()`.)
    - Catch `BaseException as exc` (e.g. `asyncio.CancelledError`): if `classify_publish_outcome(exc) in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)` and `invalidate_domain is not None`: invoke `invalidate_domain(mgmt_name, domain)` inside `try ... except Exception:` (logging a SID-redacted warning on failure so `CancelledError` is never masked), then bare `raise`.
  - Update `Executor._run_on_adopted_staged_session()` (`src/arodonata/cpcrud/executor.py`) to accept and forward `classify_publish`, `domain`, and `invalidate_domain` (defaulting to `False`/`None` so `discard_staged_session()` stays unchanged), and update `Executor._stream_publish_staged_session_with_box()` to pass `classify_publish=True, domain=domain, invalidate_domain=self._invalidate_domain`.
  - **Staged registry ADR-001 safety**: In `Executor._stream_publish_staged_session_with_box()`, pop the `_staged_sessions` entry (`pop_entry=True`) whenever `pub_succeeded` is `True`, `classify_publish_outcome(final_pub_res) in (PublishOutcomeKind.INDETERMINATE, PublishOutcomeKind.PARTIAL_FAILURE)`, or a `BaseException` unwinds after publish dispatch (`publish_dispatched=True`), preventing a subsequent `discard_staged_session()` or duplicate `publish_staged_session()` from targeting a tracked session in an indeterminate commit state.

### 5. Fold Retry Warnings (`DA-019`)

- In `src/arodonata/cpcrud/_executor_helpers.py:_fold_retry_report()`:
  - Append each warning `w` from `retry_rep.warnings` into `cumulative.warnings` if `w not in cumulative.warnings` (preserving insertion order and existing SID redaction on `retry_rep.warnings`).

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| `EA-032` | In Check Point Management Web API, `publish` executes asynchronously so post-send transport errors, task timeouts/poll failures, `task_unknown`/`invalid_json_response`, or partially succeeded tasks leave remote commit state indeterminate; Arodonata prohibits discard races or mutation replay and mandates domain cache invalidation in those outcomes. | `policy` | `ADR-001`, `ADR-011` |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Empty/whitespace `name` fails at schema (`pattern: "\\S"`) and planner (`Outcome.ERROR`); unnamed `set`/`delete` and non-auto-namable types fail validation; action-only or `Any/Any/Any` rule specs never match unnamed cleanup rules; `CancelledError` during staged publish invalidates domain cache before propagating. |
| Trust / Secret / Auth Boundary | Staged publish exceptions redact `known_sids` via `redact_sid()` before building `ApiCallResult`; `ServerIdentityError` is never swallowed; folded retry warnings preserve SID redaction; unnamed auto-name collisions honor `REQ-CPCRUD-025` inherited Global read-only protection. |
| Concurrency / Cleanup / Idempotency | Staged publish `finally` still runs `run_cancel_resilient_cleanup` for active/caller SID logout and `notify_logged_out`; `invalidate_domain()` is idempotent across exception and finalization paths; retry warning folding deduplicates in order. |
| Real Seam Verification | Verified via real `CPCRUDService.plan()` + `FileReplayApiMock` (`test_global_prefix_planner.py`, `test_global_prefix_env.py`, `test_cpcrud_planner.py`), real `validate_template()` (`test_cpcrud_validator.py`), real `Executor.publish_staged_session()` / `stream_publish_staged_session()` / `stream_apply()` (`test_cpcrud_executor.py`), and dynamic LOC gate (`test_wave5_domain_engines.py`). |
| ADR Trigger | Not required – enforces existing `ADR-001` (no resend / indeterminate publish safety) and `ADR-003` (domain classification) without altering public contracts or isolation boundaries. |

## Risks / Trade-offs

- [Risk] Existing unit tests or callers might import `_find_active_where_used_refs` or `_plan_delete_with_where_used` directly from `_planner_entity_steps.py`. → Mitigation: Re-export both helpers from `_planner_entity_steps.py` alongside their canonical home in `_planner_where_used.py`.
- [Risk] Relaxing `anyOf` in `checkpoint_ops_schema.json` could accidentally accept malformed unnamed objects (e.g., `network` with only `subnet4` and no mask, or `address-range` with only `first`). → Mitigation: Require complete canonical value pairs in both JSON Schema `anyOf` branches and `validator.py` semantic checks, and add negative unit tests for incomplete unnamed specs.
- [Risk] `invalidate_domain()` may be invoked both inside `run_on_adopted_staged_session()` on an indeterminate `Exception` and again in `finalize_staged_publish_outcome()`. → Mitigation: `run_on_adopted_staged_session()` invalidates immediately on indeterminate `Exception` and `BaseException` (catching any invalidation error on `BaseException` so `CancelledError` is never masked), and `invalidate_domain()` is idempotent so the follow-up call in `finalize_staged_publish_outcome()` is safe.

## Migration Plan

No database schema or public API migration is required. All changes are backward-compatible safety and schema-parity fixes; existing `validate_schema=False` workarounds in tests are removed to prove default schema compatibility.
