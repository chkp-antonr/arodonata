# Spec Delta

## ADDED Requirements

### Requirement: Enforced Staged Owner Keys and Safe Chained Virtual Rule Overlays

**ID**: REQ-CPCRUD-020\
**Intent**: Prevent cross-caller staged SID reuse and eliminate virtual-rule position leaks, broken rename chains, and anti-Any bypasses.\
**Non-goals**: Altering template JSON schema keywords (`REQ-CPCRUD-001`).

`Executor` staged-session adoption, publish, and discard MUST verify `owner_key` (`AuthContext` + `UserContext`) and refuse mismatched owners when `allow_foreign=False`. Virtual rule overlays MUST strip `'Any'` on `protected-scope`, `site-category`, and `install-on` list patches, MUST resolve rule positions without leaking `planned:` UIDs (with `depends_on` edges), and MUST preserve `resolved_name`/`target_uid` on rule renames.

#### Scenario: SCN-CPCRUD-020-1 — Staged session adoption refuses cross-caller SID reuse when owner_key differs

- **GIVEN** Caller A stages a session (`no_publish=True, keep_session=True`) in a shared `Executor`
- **WHEN** Caller B with a different `AuthContext` or `UserContext` calls `publish_staged_session` or `discard_staged_session` with `session_uid` and `allow_foreign=False`
- **THEN** the operation SHALL refuse with `foreign_session_refused` without reusing Caller A's SID or bypassing `known_creator_mismatch`

#### Scenario: SCN-CPCRUD-020-2 — Virtual list patches strip Any, positions avoid planned: UIDs, and renames chain cleanly

- **GIVEN** a CPCRUD plan chaining rule creation above a planned cleanup rule, a rule rename followed by an update, or narrowing `protected-scope`/`site-category`/`install-on` from `["Any"]`
- **WHEN** `Planner.decide()` builds the execution plan
- **THEN** resolved rule positions SHALL NOT emit `planned:` placeholder UIDs and SHALL record `depends_on` to the anchor rule
- **AND** rule renames SHALL populate `resolved_name` and preserve planned `target_uid` for `depends_on` / failure-skipping, while chained `{add, remove: ["Any"]}` patches on non-traffic cells SHALL strip `"Any"` from virtual state
