# Spec Delta

## ADDED Requirements

### Requirement: Strict Unscoped Staged Owner Isolation and Pre-Takeover Staleness Validation

**ID**: REQ-CPCRUD-021\
**Intent**: Prevent scoped callers from adopting unscoped empty-owner_key staged sessions and prevent failed stale-plan checks from disconnecting or hijacking active Check Point sessions.\
**Non-goals**: Changing explicit `allow_foreign=True` administrative override behavior (`REQ-CPCRUD-017`).

Staged-session ownership verification MUST compare `staged_entry.owner_key == caller_owner_key` unconditionally so scoped callers cannot adopt unscoped (`""`) staged entries when `allow_foreign=False`, and direct-SID verification MUST enforce `known_creator_mismatch`. `publish_staged_session(allow_stale=False)` MUST verify baseline presence and domain-head staleness after provenance checks and BEFORE `take-over-session` or `disconnect-active-session` runs.

#### Scenario: SCN-CPCRUD-021-1 — Scoped caller cannot adopt unscoped staged session without allow_foreign=True

- **GIVEN** Caller A stages a session (`no_publish=True, keep_session=True`) without `AuthContext`/`UserContext` (`owner_key=""`)
- **WHEN** Caller B with a non-empty `AuthContext` or `UserContext` calls `publish_staged_session` or `discard_staged_session` with `allow_foreign=False`
- **THEN** `Executor` SHALL refuse with `foreign_session_refused` (or `known_creator_mismatch` on direct-SID mismatch) without reusing Caller A's live SID or baseline

#### Scenario: SCN-CPCRUD-021-2 — Stale-plan rejection executes before take-over-session and force_disconnect

- **GIVEN** a staged session whose baseline is missing or whose domain head drifted since staging
- **WHEN** `publish_staged_session(..., allow_stale=False, force_disconnect=True)` is invoked
- **THEN** `Executor` SHALL verify provenance first, reject with `stale_plan` before invoking `take-over-session` or disconnecting an active holder, and leave any direct SID intact

### Requirement: Rule Namespace Isolation, Section-Scoped Virtual Rules, Parent-Group Dependencies, and Exact ICMP Matching

**ID**: REQ-CPCRUD-022\
**Intent**: Eliminate cross-namespace rule/object pollution, intra-plan virtual rule section/layer collisions, missing parent-group dependencies on CREATE, and lossy ICMP code matching.\
**Non-goals**: Changing Check Point template JSON schema keywords (`REQ-CPCRUD-001`).

CPCRUD MUST isolate rule renames and failures from object/service `name_resolutions` and failed object-name sets. Virtual rules MUST carry `target_key`-scoped UIDs, `section_name`/`section_uid` (with `'top'` anchor support), and scoped `DELETE` keys. CREATE steps MUST resolve `groups` via `name_resolutions` with `depends_on` tracking, and `find_icmp_service()` MUST require exact `(icmp_type, icmp_code)` equality when `icmp_code` is `None`.

#### Scenario: SCN-CPCRUD-022-1 — Rule renames and failures stay isolated from objects and across policy layers

- **GIVEN** a plan with same-named rules across `LayerA` and `LayerB` alongside a network object sharing that name
- **WHEN** a rule in `LayerB` is renamed or fails while `LayerA` rules and object-referencing rules/groups are planned
- **THEN** `LayerB`'s rule rename or failure SHALL NOT rewrite or skip object references or cross-layer rule actions, while within-layer `DELETE -> CREATE` retains `depends_on`

#### Scenario: SCN-CPCRUD-022-2 — Section-scoped virtual rules anchor cleanup ordering and CREATE resolves parent groups

- **GIVEN** a plan creating a section cleanup rule and allow rule at `{"bottom": "DMZ"}` (plus `{"top": "DMZ"}`), and a host with `groups=["OldParent"]` after renaming `"OldParent"`
- **WHEN** `Planner.decide()` generates the execution plan
- **THEN** the allow rule SHALL anchor `{"above": "<cleanup_rule>"}` and `'top'` virtual rules SHALL stay at the top of `"DMZ"`
- **AND** CREATE `groups` payloads SHALL resolve `"OldParent"` to its new name and emit `depends_on` / failure propagation for parent groups

#### Scenario: SCN-CPCRUD-022-3 — All-codes ICMP service lookup does not match code-specific ICMP services

- **GIVEN** a domain containing a code-specific ICMP service (e.g., type `3`, code `1`) and no all-codes type `3` service (`icmp_code=None`)
- **WHEN** a plan declares all-codes `icmp/3` under `on_ip_conflict="reuse"`
- **THEN** `CPCRUD` SHALL NOT reuse the code-specific service and SHALL plan creation of the all-codes ICMP service
