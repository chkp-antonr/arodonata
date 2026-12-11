# Spec Delta

## ADDED Requirements

### Requirement: MCP Cache Refresh Type Quota, Rulebase Quota Retention, and Non-UUID Generic-Object Lookup

**ID**: REQ-MCP-024\
**Intent**: Prevent unbounded `types` fan-out in `cache_control(action="refresh")`, prevent `show_rulebase` from refunding quota after executing live `show-domains` or DB queries, and fix non-UUID `generic-object` live lookups.\
**Non-goals**: Changing `cache_control` default implicit-type `type_count=1` batching when `types=None` (`REQ-MCP-014`).

`cache_control(action="refresh")` SHALL normalize/deduplicate explicit `types`, enforce `types` fan-out caps before execution, and charge `type_count=len(normalized_types)` proportional live quota; `show_rulebase` SHALL retain `general` quota on DB reads and `live` quota whenever `live_domain_refresh` executed; and `live_show_object()` SHALL route non-UUID `obj_type="generic-object"` queries through `show-generic-objects(name=...)`.

#### Scenario: SCN-MCP-024-1 — cache_control(action="refresh") enforces explicit types caps and type_count live quota

- **GIVEN** an MCP caller invoking `cache_control(action="refresh", scope="objects", types=[...])` with more than 20 explicit types or multiple normalized object types
- **WHEN** `cache_control` validates inputs and accounts live quota
- **THEN** exceeding the explicit `types` cap SHALL be rejected upfront before remote API calls
- **AND** valid explicit `types` lists SHALL be charged proportionally by `type_count=len(normalized_types)` (while `types=None` preserves `type_count=1`)

#### Scenario: SCN-MCP-024-2 — show_rulebase preserves live quota on live domain refresh and general quota on DB queries

- **GIVEN** an MCP caller invoking `show_rulebase` where `live_domain_refresh` runs `show-domains` or local DB rulebase queries execute
- **WHEN** `show_rulebase` reaches its quota accounting exit paths
- **THEN** `show_rulebase` SHALL NOT call full `rollback_active_quota_if_needed()` and SHALL only refund `live_only=True` when `not live_domain_refresh`

#### Scenario: SCN-MCP-024-3 — live_show_object routes non-UUID generic-object lookups via show-generic-objects

- **GIVEN** an MCP caller invoking `show_object(name="my_generic_obj", obj_type="generic-object")` (or `live_show_object` with non-UUID identifier and `obj_type="generic-object"`)
- **WHEN** `live_show_object()` queries Check Point Management API
- **THEN** it SHALL call `show-generic-objects` with `filter`/`name` lookup instead of `show-generic-object(name=...)` while keeping `show-generic-object(uid=...)` for UUID queries
