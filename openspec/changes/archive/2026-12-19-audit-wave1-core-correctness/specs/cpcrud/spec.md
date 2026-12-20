# Spec Delta: Audit Wave 1 – CPCRUD Planner res_map Empty-Key Pollution Guard

## MODIFIED Requirements

### Requirement: Rule Namespace Isolation, Section-Scoped Virtual Rules, Parent-Group Dependencies, and Exact ICMP Matching

**ID**: REQ-CPCRUD-022\
**Intent**: Eliminate cross-namespace rule/object pollution, intra-plan virtual rule section/layer collisions, missing parent-group dependencies on CREATE, and lossy ICMP code matching.\
**Non-goals**: Changing Check Point template JSON schema keywords (`REQ-CPCRUD-001`).

CPCRUD MUST isolate rule renames and failures from `name_resolutions` and failed object-name sets. Virtual rules MUST carry `target_key`-scoped UIDs, `section_name`/`section_uid` (`'top'` anchor), and scoped `DELETE` keys. CREATE steps MUST resolve `groups` via `name_resolutions` with `depends_on` tracking; `find_icmp_service()` MUST require exact `(icmp_type, icmp_code)` equality. Planner `res_map` registrations MUST skip empty requested names so unnamed entities never pollute resolutions.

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

#### Scenario: SCN-CPCRUD-022-4 — Unnamed conflict specs never pollute res_map/name_resolutions with an empty key

- **GIVEN** a plan with unnamed conflicting specs (value conflicts resolved through the auto-name reuse branches) alongside named conflict specs
- **WHEN** `_plan_value_conflict_action()` or `Planner.decide()` registers resolutions for those specs
- **THEN** the reuse branches SHALL register `res_map[req_name]` only for non-empty `req_name` values, so no `""` key is ever added to `res_map`/`name_resolutions`
- **AND** named conflict specs SHALL register their resolved names exactly as before, leaving the plan's `name_resolutions` free of empty keys
