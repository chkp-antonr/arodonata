# Design

## Context

See `proposal.md` for motivation and `specs/cpcrud/spec.md` for behavioral contracts (`REQ-CPCRUD-024`, `REQ-CPCRUD-025`, `REQ-CPCRUD-026`).

In the current CPCRUD implementation:

- `src/arodonata/cpcrud/differ.py` (`compute_object_diff`) compares `req_sub_dom != bool(existing.is_sub_domain)` for `dns-domain`, coercing `None` (produced by standard-level `show-dns-domains` cache rows that omit `is-sub-domain`) to `False`.
- `src/arodonata/cpcrud/models.py` defines `NameConflictPolicy = Literal["update", "error"]` (mirrored in `checkpoint_ops_schema.json`), and `_planner_diff.py` / `_planner_rule_steps.py` handle only `"error"` vs `"update"`. There is no non-destructive `"reuse"` option and no guard against mutating inherited `Global` objects (`original_domain == "Global"`) from a local MDSM domain.
- `src/arodonata/cpcrud/_state_reader_common.py` (`_get_entity_by_name`, `_get_entity_by_uid`) returns `None` immediately on a fresh local domain cache miss without consulting `"Global"`, causing local-domain planning to miss inherited `Global` objects and emit duplicate `add-*` actions.
- `src/arodonata/cpcrud/expressions.py` parses shorthand values exclusively into `NamingPrefixes`-formatted names and checks `TCP_`/`UDP_`/`ICMP_` prefixes case-sensitively, without `<CustomName>:<Value>` support.

## Goals / Non-Goals

**Goals:**

- Eliminate false `is-sub-domain` diffs when `existing.is_sub_domain` is unknown (`None`).
- Support `on_name_conflict="reuse"` across JSON Schema, models, entity diff planning, and rule diff planning without breaking explicit `operation: "set"` / `"update"` steps or existing `"update"` / `"error"` semantics.
- Resolve inherited `"Global"` entities from local MDSM domain lookups even when the local cache slice is fresh, and block illegal local-domain `set-<type>` (and `delete-<type>`) mutations against read-only inherited `Global` entities.
- Support `<CustomName>:<Value>` shorthand across object, service, and inline group parsers while guaranteeing zero regressions on IPv6 literals, protocol shorthands (`tcp:443`, `udp:53`, `icmp:8`, `icmp:8:0`), URLs, and existing colon-containing object references.

**Non-Goals:**

- Changing default `ConflictPolicy.on_name_conflict` (remains `"update"`).
- Hydrating standard-level cache rows with live `show-dns-domain` calls during planning (avoiding N+1 API calls on fresh caches).
- Mutating `Plan.domain_stamps` to add `"Global"` when the template only targets local domains (preserves existing `Executor` staleness checks and `Plan.domain_stamps` shape).
- Allowing custom names on `dns-domain` shorthand (Check Point requires `dns-domain` names to start with `.`).
- Modifying cold-cache `show-objects` value-conflict lookups (`REQ-CPCRUD-004`).

## Decisions

### 1. Null-Safe `dns-domain` `is-sub-domain` Diffing (`differ.py`)

**Decision:** In `compute_object_diff()` (`obj_type == "dns-domain"`), resolve `existing_sub_dom = existing.is_sub_domain` (falling back to a boolean `"is-sub-domain"` / `"is_sub_domain"` in `existing.raw_data` if `existing.is_sub_domain is None`). Emit an `is-sub-domain` diff only when `isinstance(req_sub_dom, bool) and existing_sub_dom is not None and req_sub_dom != existing_sub_dom`.

**Alternatives considered:**

- *Live `show-dns-domain` hydration when `is_sub_domain is None`*: Rejected because it breaks fresh-cache zero-API-call guarantees and adds latency to every `dns-domain` operation.
- *Coercing `None` to `True`*: Rejected because `existing.is_sub_domain is None` means unknown, not `True`; skipping the diff when unknown is symmetric and safe for both `req_sub_dom=True` and `req_sub_dom=False`.

### 2. `NameConflictPolicy = Literal["update", "reuse", "error"]` and Explicit `set` Preservation

**Decision:**

- Expand `NameConflictPolicy` in `models.py` and `definitions.NameConflictPolicy` in `checkpoint_ops_schema.json` to `["update", "reuse", "error"]`. Because root, `ConflictPolicy`, `TargetSpec`, `ObjectOperation`, `ServiceOperation`, `GroupOperation`, and `RuleOperation` all reference `#/definitions/NameConflictPolicy`, this enables `"reuse"` uniformly at every level.
- In `_planner_diff.py` (`_plan_existing_entity_diff`) and `_planner_rule_steps.py` (`_plan_existing_rule_update`):
  - When `diffs` is empty -> return `Outcome.UNCHANGED` (existing behavior).
  - When `diffs` is non-empty and `verb != "set"` (`present` / `add`) and `policy.on_name_conflict == "reuse"` -> return `Outcome.REUSE` with `command=None`, `payload={}`, `diffs=diffs`, `prior_state=...`, `resolved_name=existing.name`, `target_uid=existing.uid`, and no virtual overlay mutation.
  - When `verb == "set"`, explicit `set` / `update` operations MUST NOT be silently downgraded to `Outcome.REUSE` when a template sets `on_name_conflict: "reuse"` at root or target level (for example, a template with `on_name_conflict: "reuse"` containing a `present` `.baidu.com` step followed by an explicit `set` `group` step).
  - Keep `policy.on_name_conflict == "error"` unchanged for full backward compatibility.

**Alternatives considered:**

- *Applying `"reuse"` to `verb == "set"` as well*: Rejected because root-level `on_name_conflict: "reuse"` would silently turn explicit `set-group` / `set-access-rule` steps into no-op `Outcome.REUSE` actions.

### 3. Read-Only Inherited `Global` Entity Guard (`_planner_diff.py`)

**Decision:** Identify an inherited read-only `Global` entity via:

```python
is_inherited_global = bool(
    domain_name
    and domain_name != "Global"
    and (existing.original_domain == "Global" or existing.domain_name == "Global")
)
```

Evaluation order in `_plan_existing_entity_diff()` when `diffs` is non-empty:

1. If `verb != "set"` and `policy.on_name_conflict == "reuse"` -> emit `Outcome.REUSE` (works identically for both local and inherited `Global` entities, mentioning `"inherited from Global"` when `is_inherited_global` is `True`).
2. If `policy.on_name_conflict == "error"` -> emit existing `Outcome.ERROR` (`Name conflict ... and on_name_conflict='error'`).
3. If `is_inherited_global` (reached under `on_name_conflict="update"` or explicit `verb == "set"`) -> emit `Outcome.ERROR` with a clear message explaining that the inherited `Global` entity is read-only from local domain `domain_name` and cannot be modified via `set-<type>` (suggesting targeting `"Global"` or using `on_name_conflict="reuse"`).
4. Otherwise -> emit `Outcome.UPDATE` (`set-<type>`) and update the virtual overlay as before.

In `_plan_entity_delete()`, also guard `is_inherited_global` so local-domain `delete` on an inherited `Global` entity fails closed with a clear read-only `Outcome.ERROR` instead of emitting an illegal `delete-<type>`.

**Alternatives considered:**

- *Silently emitting `Outcome.REUSE` under `on_name_conflict="update"` for inherited Global objects*: Rejected because callers explicitly requesting `"update"` or `operation: "set"` expect either their attribute mutation to be applied or an explicit error—silently dropping requested updates violates fail-closed planning.

### 4. Inherited `Global` Lookup Fallback in `HybridStateReader`

**Decision:** Extend `_HybridStateReaderBase._get_entity_by_name()` and `_get_entity_by_uid()` with optional `global_cache_fetch_by_names` / `global_cache_fetch_by_uid` callbacks (wired in `_state_reader_objects.py` and `_state_reader_services.py` while remaining optional for backward compatibility with direct unit tests).

When `domain_name` is a local MDSM domain (`bool(domain_name) and domain_name != "Global"`) and the local cache slice is fresh, on a local cache miss:

1. Check the `"Global"` intra-plan virtual overlay (`(mgmt_name, "Global")`) so multi-target plans touching `"Global"` then `"Corp"` remain coherent.
2. Check whether the `"Global"` cache slice is fresh via a helper `_is_global_slice_cache_fresh(mgmt_name, scope, item_type)`:
   - First inspect `self._cache.get_sync_state(mgmt_name, "Global", scope, item_type)`. If missing or `status != "ok"`, immediately return `False` without issuing any API call.
   - If `sync_state.status == "ok"` and `f"{mgmt_name}:Global"` is not yet in `self._stamps`, lazily probe `show-last-published-session` for `(mgmt_name, "Global")` once per reader run and memoize the resulting `DomainStamp` in `self._stamps` (internal to the reader, without mutating `Plan.domain_stamps`). If that probe fails (e.g., non-MDSM server), memoize `readable=False` and return `False`.
   - Compare `sync_state` against the `"Global"` `DomainStamp` using `_sync_state_matches_stamp`.
3. If `"Global"` cache slice is fresh: query `global_cache_fetch_by_names(lookup_names)` (or `global_cache_fetch_by_uid()`). Return the matched entity (applying `"Global"` overlay) or `None` if absent—zero live `show-*` API calls.
4. If `"Global"` cache slice is not fresh: fall through to `_live_single_lookup(mgmt_name, domain_name, ...)` in the local domain, where Check Point Management API natively returns inherited `Global` entities with `domain.name == "Global"` (parsed into `original_domain="Global"`) or 404 (`None`).

**Alternatives considered:**

- *Querying `"Global"` cache unconditionally without freshness verification*: Rejected because stale `"Global"` cache rows could return deleted/outdated objects or miss newly published Global objects, violating `SCN-CPCRUD-003-4`.
- *Eagerly capturing `"Global"` `DomainStamp` in `Planner.decide()` into `Plan.domain_stamps`*: Rejected because it would issue an extra API call even on local cache hits or SMS servers and pollute `Plan.domain_stamps` with domains not targeted by the plan.

### 5. `<CustomName>:<Value>` Shorthand Syntax (`expressions.py`)

**Decision:** Introduce a shared `_validate_custom_name(raw_name: str, *, raw_expr: str) -> str` helper and non-recursive `<CustomName>:<Value>` parsing in `parse_object_expression()` and `parse_service_expression()`.

Validation rules for `<CustomName>`:

- Must be non-empty (no stripping of inner/edge whitespace—any whitespace character fails).
- Must not start with `.`.
- Must not contain `/`, `*`, `(`, `)`, or `:`.
- Must not be a reserved protocol keyword (`raw_name.lower() in {"tcp", "udp", "icmp"}`).

Disambiguation order:

- **`parse_object_expression(expr, prefixes=None)`**:
  1. Wildcard `*domain` / `*.domain` (leading `*`).
  2. Parenthesized expressions (`(` or `)` in `clean` -> app-site or group).
  3. Leading-dot DNS domain (`.example.com`).
  4. Bare or `Host_`-prefixed IPv6 literal check (`ipaddress.ip_address(...)`) BEFORE any `:` split so `2001:db8::1`, `::1`, `fe80::1`, and `Host_2001:db8::1` always remain standard auto-named IPv6 hosts.
  5. `<CustomName>:<Value>` check when `_allow_custom_name=True`, `":" in clean`, and `"://" not in clean`:
     - Split `custom_name, raw_value = clean.split(":", 1)`.
     - Validate `custom_name` via `_validate_custom_name`.
     - Parse `raw_value` via `_parse_object_expression_inner(raw_value, eff=eff, allow_custom_name=False)` (rejecting `dns-domain` and `group` outputs so only `host`, `network`, `address-range`, and wildcard `application-site` can take custom names).
     - Return `{**parsed, "name": custom_name}`.
  6. Standard CIDR, prefixed network, address range, and IPv4/IPv6 host parsing (unchanged).
- **`parse_service_expression(expr, prefixes=None)`**:
  1. Attempt standard service value parsing first (`tcp/443`, `tcp:443`, `udp:53`, `icmp:8`, `icmp:8:0`, `443/tcp`, `TCP_443`, `tcp_8443`, `UDP_53`, `udp_53`, `ICMP_8`, `icmp_8`, `icmp_8_0`, and custom prefixes—making built-in `tcp_`/`udp_`/`icmp_` matching case-insensitive while preserving `eff.format_*` output names).
  2. If standard parsing fails and `":" in clean` and `"://" not in clean`:
     - Split `custom_name, raw_value = clean.split(":", 1)`.
     - Validate `custom_name` via `_validate_custom_name`.
     - Parse `raw_value` via standard service value parser (`allow_custom_name=False`).
     - Return `{**parsed, "name": custom_name}`.
- **`expand_group_expression()` / `parse_group_expression()`**:
  - No structural change needed beyond relying on updated `parse_object_expression()`: valid `<CustomName>:<Value>` tokens expand into custom-named member object specs, while non-shorthand colon-containing tokens (e.g., `Legacy:Obj`) raise `ValidationError` in `parse_object_expression` and cleanly fall back as existing object name references.

## Risks / Trade-offs

- **[Risk] Extra live `show-<type>` lookup on fresh local cache miss when `"Global"` cache is unsynced** → Mitigation: Only triggers for non-empty local MDSM domains when the entity is absent from local cache AND `"Global"` cache is not synced/fresh; single-domain SMS (`domain_name == ""`), `"Global"` target lookups, local cache hits, and environments with fresh `"Global"` cache perform zero live API calls.
- **[Risk] Case-insensitive `tcp_`/`udp_`/`icmp_` in `parse_service_expression`** → Mitigation: Strictly validates numeric port (`1..65535` or range) or ICMP type/code (`0..255`) suffix, so arbitrary strings starting with `tcp_` (e.g., `tcp_custom_app`) still raise `ValidationError`.
- **[Risk] Colon-containing existing object name whose RHS happens to be a valid IP/CIDR inside `expand_group_expression`** → Mitigation: Intentional and documented syntax contract (`<CustomName>:<Value>`); tokens whose RHS is not a valid object expression (e.g., `Legacy:WebServer`) still fall back cleanly as existing references.
- **[Risk] NotebookLM/plugin reference drift after public `NameConflictPolicy` / `expressions` changes** → Mitigation: Include `uv run python docs/scripts/build_notebooklm_docs.py` in `tasks.md` verification.
