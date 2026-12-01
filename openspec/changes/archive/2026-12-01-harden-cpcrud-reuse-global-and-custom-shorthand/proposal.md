# Proposal

## Why

Downstream CPCRUD callers (such as object updaters and rule creators) fail during planning when referencing existing `dns-domain` objects, inherited `Global` objects in local MDSM domains, or existing objects with differing attributes that should be reused non-destructively before `set-group` or rule updates. Additionally, shorthand object, service, and group expressions in `arodonata.cpcrud.expressions` always auto-name parsed values via `NamingPrefixes` and lack a collision-safe way to assign an explicit custom name inline (such as `MyRange:192.168.1.1-3`).

## What Changes

- Guard `dns-domain` diff computation so an unknown cached `existing.is_sub_domain is None` never produces a false `is-sub-domain` diff or cascades `SKIPPED_DEPENDENCY` to dependent steps.
- Extend `NameConflictPolicy` (models, JSON Schema `checkpoint_ops_schema.json`, and planner diffing) with `"reuse"` (`Literal["update", "reuse", "error"]`) so `operation: "present"` reuses differing existing entities as `Outcome.REUSE` without overwriting attributes, while explicit `operation: "set"` / `"update"` continues to apply updates and `"update"` / `"error"` remain 100% backward compatible.
- Add a read-only inherited `Global` entity guard so local-domain planning (`domain_name != "Global"`) never emits illegal `set-<type>` commands against entities with `original_domain == "Global"`, reusing cleanly under `on_name_conflict="reuse"` and failing closed with a clear read-only error under `"update"` or explicit `"set"`.
- Enhance `HybridStateReader` name (and UID) lookups so fresh local MDSM domain caches fall back to inherited `"Global"` entities (via fresh `"Global"` cache with memoized Global stamp verification, or live domain lookup when `"Global"` cache is absent/stale) rather than missing inherited objects and planning duplicate `add-*` actions.
- Add explicit `<CustomName>:<Value>` shorthand parsing across `parse_object_expression`, `parse_service_expression`, and `expand_group_expression` / `parse_group_expression` (for hosts, networks, address ranges, wildcard application-sites, TCP/UDP/ICMP services, and mixed group members) with strict collision guards preserving IPv6 literals, `tcp:443` / `udp:53` / `icmp:8:0` protocol shorthands, URLs, and colon-containing existing object names.

## Capabilities

### New Capabilities

<!-- None -->

### Modified Capabilities

- `cpcrud`: Add requirements for null-safe `dns-domain` diffing and `on_name_conflict="reuse"` non-destructive reuse, inherited `Global` entity lookup fallback and read-only local-domain mutation protection, and `<CustomName>:<Value>` shorthand expression parsing with collision guards.

## Impact

- **CPCRUD schema & models**: `src/arodonata/cpcrud/checkpoint_ops_schema.json`, `src/arodonata/cpcrud/models.py`.
- **CPCRUD differ & planner**: `src/arodonata/cpcrud/differ.py`, `src/arodonata/cpcrud/_planner_diff.py`, `src/arodonata/cpcrud/_planner_rule_steps.py`.
- **CPCRUD state reader**: `src/arodonata/cpcrud/_state_reader_common.py`, `src/arodonata/cpcrud/_state_reader_objects.py`, `src/arodonata/cpcrud/_state_reader_services.py`.
- **CPCRUD shorthand parser**: `src/arodonata/cpcrud/expressions.py`.
- **MCP / public facade compatibility**: `CPCRUDService.plan()`, `Planner.decide()`, and `cpcrud_plan` MCP tool automatically accept `on_name_conflict="reuse"` via the shared `NameConflictPolicy` type alias without signature breaking changes.
- **Tests & documentation**: Unit tests across `tests/unit/test_cpcrud_differ.py`, `tests/unit/test_cpcrud_planner.py`, `tests/unit/test_cpcrud_state_reader.py`, `tests/unit/test_cpcrud_validator.py`, `tests/unit/test_cpcrud_expressions.py`, plus NotebookLM / plugin reference rebuild (`docs/scripts/build_notebooklm_docs.py`).
