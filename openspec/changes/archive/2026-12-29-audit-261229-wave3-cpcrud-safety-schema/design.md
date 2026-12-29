# Design: Audit Remediation Wave 3 – CPCRUD Staged Safety, NAT Matching & Schema Guards

## Context

Wave 1 (MCP/TLS/sessions) and Wave 2 (discovery/rulebase/cache) sealed their audit slices. Wave 3 targets the five remaining confirmed CPCRUD findings from audit `2612291520`: `DA-009`, `DA-004`, `DA-022`, `DA-026`, and `DA-029`. All five live in `src/arodonata/cpcrud/` under the `REQ-CPCRUD-037` per-module 700-LOC gate, so every edit must also keep the LOC gate green (dynamically discovered by `tests/unit/test_wave5_domain_engines.py`).

## Goals / Non-Goals

**Goals**

- Make staged-session cleanup cancel-resilient end to end: evicted SIDs are always logged out and redacted, failed registrations never double-discard, and aborted registrations leave zero ghost registry entries.
- Close the NAT traffic-tuple hijacking hole without breaking legitimate unnamed hide-NAT matching (`SCN-CPCRUD-023-2`).
- Extend the `REQ-CPCRUD-034` fail-closed envelope to `url-list` deltas, parent `groups`, and bool-as-int `port`/`protocol` across validator, planner, differ, and JSON schema, closing all three sibling bypasses.
- Collapse the duplicated entity planning skeleton into one `_plan_non_group_entity_step()` coordinator and deduplicate the four drifted JSON schema cell blocks via `$defs`.
- Make intra-plan synthetic `planned:` UIDs collision-free while keeping every existing non-colliding UID byte-identical.

**Non-Goals**

- Wave 4/5 findings, public SDK signature changes, dataset fixture or version edits, `CHANGELOG.md` updates.

## Decisions

### D1 – Cancel-resilient staged cleanup (`DA-009`)

`_discard_and_logout_staged_info()` becomes a two-step `run_cancel_resilient_cleanup()` run (discard step logs redacted failure warnings internally; logout step calls `api.logout_sid`) with `info.clear_sid()` in a `finally` block. `run_cancel_resilient_cleanup()` already shields each step, records the first `ServerIdentityError`/`CancelledError`, runs all remaining steps, and re-raises after completion, which gives exactly the "attempt everything, then propagate" semantics required. Alternative considered: nesting `asyncio.shield()` per call; rejected because it re-introduces the detached-task semantics that `run_cancel_resilient_cleanup()` exists to eliminate.

The `overflow_rejected` and missing-`session_uid` paths set `cleaned_up_ref[0] = True` in `finally` (the shielded cleanup has provably completed both attempts by the time any exception escapes), and `cleanup_executor_write_session()` clears `ws.clear_sid()` when staged cleanup already completed so no caller can re-discard the same server session. `StagedRegistryGuard.register_and_evict()` and the unguarded `_register_staged_session()` fallback collect evicted entries first, clean them up under cancel-resilient semantics, and on any escaping `BaseException` pop the freshly registered key from the registry (and `staged_sessions`) under lock and call `staged_info.clear_sid()` before re-raising. `cleanup_executor_write_session()` then still discards/logs out the live write session exactly once because `registration_ok` remains `False`.

### D2 – NAT catch-all guard (`DA-004`)

Remove `"method"` from `has_nat_traffic_fields` so NAT traffic-tuple fallback requires at least one explicit `original-*`/`translated-*` field, and skip unnamed `NatRuleEntry` rules whenever `des_nat[:6] == ("Any", "Any", "Any", "Original", "Original", "Original")`, mirroring the access/HTTPS/threat guard. Unnamed hide-NAT rules with an explicit non-`Original` translated target keep matching (unchanged tuple equality), preserving `SCN-CPCRUD-023-2`.

### D3 – Sibling fail-closed guards (`DA-022`)

- `_compute_url_list_diff()`: reject blank entries in list, `add`, and `remove` inputs with `DiffSafetyError`, and call `check_no_contradictory_delta("url-list", add_keys, rem_keys)` with keys normalized via `normalize_app_site_url_key()` so case/regex-equivalent overlaps fail closed (fixes the silent add-over-remove resolution even with `validate_schema=True`).
- `validator.py`: run `_validate_incremental_add_guards()` for `application-site` items too (it now rejects `add` with `url-list.remove`), so `validate_template()` rejects contradictory deltas before planning.
- `_append_common_create_metadata()`: route CREATE `groups` through `validate_member_items("groups", …)` (matching the `members` pattern), rejecting blank entries even with `validate_schema=False`.
- `compute_service_diff()`, `_build_add_service_payload()`, and `plan_service_step()`: raise `ValidationError` for `isinstance(val, bool)` `port` and `protocol`/`ip_protocol`/`ip-protocol` values, closing the direct-call and `validate_schema=False` bypasses.

### D4 – Shared skeleton and schema `$defs` (`DA-026`)

`_plan_non_group_entity_step()` owns the shared skeleton (verb normalization, lookup, delete routing, existing-diff routing, missing-set routing, auto-name collision resolution, missing-name error, create assembly), parameterized by: `lookup_existing`, `plan_existing_diff`, `find_value_matches` (returns `(has_match, auto_name)`), `resolve_value_conflict` (returns optional early-return action plus create-target override and extra flags), `build_add_payload`, and an optional `pre_create_check` (used by `application-site` for the URL/signature requirement). `plan_object_step()`/`plan_service_step()` keep their public signatures and only supply callbacks, dropping the file well below 700 LOC. `checkpoint_ops_schema.json` gains `NonBlankString`, `MembersCell`, `UrlListCell`, and `GroupRefList` definitions referenced via `$ref` from `ObjectOperation`, `ServiceOperation`, `GroupOperation`, and `RuleOperation`; `uid` and `RuleListCell` items consistently enforce `"\\S"`. Alternative considered: keeping inline copies and only patching the four gaps; rejected because the audit shows the copies have already drifted three times.

### D5 – Collision-free synthetic UIDs (`DA-029`)

`HybridStateReader.allocate_entity_uid()` / `allocate_rule_uid()` return the base UID unless `uid:<candidate>` is present in the local/`Global` virtual or deleted overlay stores, appending deterministic `#2`, `#3`, … suffixes only on collision. Non-colliding UIDs stay byte-identical (e.g. `planned:access-rule:LayerB:SharedName`), so existing overlay/position/depends-on behavior and test expectations are preserved. `_plan_create_entity()` and `_plan_rule_create()` allocate via these helpers, record the virtual entity/rule under the allocated UID, and store it in the `CREATE` action `target_uid`; `_record_action_outcome()` then registers `("uid", act.target_uid)` (already implemented for updates) and the `f"planned:{type}:{name}"` reconstruction block is deleted, so subsequent operations on renamed virtual entities resolve dependencies against the exact owning CREATE action. The `planned:`-prefix sanitizers in `_executor_pass.py`, `inverse.py`, and report builders already filter synthetic UIDs from outbound payloads and rollback templates.

## Risks / Trade-offs

- **`target_uid` populated on `CREATE` actions**: the executor (`_executor_pass.py:242,320`) and inverse (`inverse.py:144`) already treat `planned:`-prefixed `target_uid` as non-outbound; plan digests change (plan/apply remain self-consistent within one process).
- **Schema `\S` tightening on `uid`/`url-list`/`groups`**: whitespace-only values were already rejected at the API/diff boundary or produced corrupt payloads; fail-closed now moves rejection to `validate_template()`.
- **Two-phase eviction (collect then discard)**: evicted entries are popped before their cleanup starts; a crash between phases is identical to today's mid-loop abort (sessions remain open server-side and are reclaimed by the Check Point session timeout), and the registry rollback keeps the local state authoritative.

## External Assumptions

None.

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | Staged-cleanup failures propagate after all cleanup steps have been attempted (no silent swallow); method-only and default catch-all NAT specs resolve to no-match instead of hijacking unnamed rules; contradictory/blank `url-list` deltas, blank `groups`, and bool `port`/`protocol` raise `DiffSafetyError`/`ValidationError` before any API mutation across validator, differ, planner, and JSON schema. |
| Trust / Secret / Auth Boundary | Discard/logout failure logging stays SID-redacted (`redact_sid()` with the evicted SID as `known_sids`); `clear_sid()` runs in `finally` on every staged cleanup path so no dead raw SID survives in registry or `repr()`; synthetic `planned:` UIDs remain filtered from outbound payloads, inverse templates, and reports. |
| Concurrency / Cleanup / Idempotency | Eviction cleanup runs outside the staged lock with rollback under lock (no reentrancy); aborted registrations pop the fresh key/list entry under lock leaving zero ghosts; `staged_cleanup_done` short-circuit guarantees exactly one `discard` per server session on overflow, missing-`session_uid`, and eviction abort paths. |
| Real Seam Verification | Tests drive the real `_register_staged_session`/`cleanup_executor_write_session` seams with API doubles injecting `CancelledError`/`ServerIdentityError`, the real `Planner.decide()`/`SqlCacheAdapter` for rename-recreation UID chains, and real `validate_template()`/`compute_object_diff()`/`compute_service_diff()` for the fail-closed guards. |
| ADR Trigger | Not required – this change remediizes confirmed audit defects inside existing `REQ-CPCRUD` capability boundaries without altering public SDK signatures or hexagonal ports. |

## Migration Plan

Purely additive internal behavior; no data migrations. Rollback = revert the commit. Existing signed plans remain valid because plan HMAC covers the action set of the creating process.

## Open Questions

None.
