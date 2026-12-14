# Spec Delta

## ADDED Requirements

### Requirement: Targeted BFS Object Loading Across Topology Operations

**ID**: REQ-TOPO-042\
**Intent**: Bound topology refresh, diagnostics, fallback extraction, and policy-rule matching memory to `O(referenced)` objects on large MDSMs.\
**Non-goals**: Database schema migration or cross-CMA `Global` deduplication (deferred to Wave 4B).

`TopologyService` SHALL NEVER execute unfiltered whole-domain object cache reads during topology refresh, diagnostics, fallback extraction, or policy-rule matching (`find_affected_gateways` / `reconcile_gateway_topology`). It MUST load only referenced seed objects and transitive members via chunked (`<= 500`) case-insensitive cache+`WriteSession` lookups, and bypass `arodonata_objects` on `mode="force"`.

#### Scenario: SCN-TOPO-042-1 — All five topology entry points enforce filtered cache queries and force refresh skips object cache

- **GIVEN** a multi-domain cache with an assertion spy wrapping `get_objects()` that raises `AssertionError` on any call lacking a non-empty `uids` or `names` filter
- **WHEN** `stream_refresh_topology(mode="force")`, `stream_refresh_topology(mode="smart")`, targeted `refresh_topology(gateways=...)`, `get_topology_diagnostics()`, policy-rule matching in `find_affected_gateways()`, and cold-topology fallback execute
- **THEN** zero unfiltered `get_objects()` calls SHALL occur across all five entry points
- **AND** `mode="force"` topology refresh SHALL execute zero `get_objects()` reads against `arodonata_objects`
- **AND** passing `objects=None` with `force_object_refresh=True` and `allow_live_detail=False` SHALL fail closed with `ValidationError`

#### Scenario: SCN-TOPO-042-2 — Scale test bounds hydrated objects and peak memory on domains with 20000+ hosts

- **GIVEN** a domain cache holding `20,000+` unrelated `host` objects and gateways referencing ~20 `"specific"` and `vpn-domain` objects
- **WHEN** topology extraction or `get_topology_diagnostics()` executes
- **THEN** the count of hydrated `CPObject` instances SHALL stay `O(referenced)` rather than `O(domain_size)`
- **AND** peak `tracemalloc` allocation during the operation SHALL remain strictly below `25 MB`

#### Scenario: SCN-TOPO-042-3 — Targeted cache BFS handles case-insensitive refs, WriteSession overlays, composite IDs, and 500-item SQLite chunking

- **GIVEN** cached local and `"Global"` objects referenced by mixed-case names, UIDs, composite `id`/`object_id` strings, active `WriteSession` upserts/deletions, and groups expanding past `500` referenced objects on SQLite
- **WHEN** targeted topology resolution expands transitive `members` and `group-with-exclusion` `include`/`except` references
- **THEN** case-insensitive matches, local-over-Global precedence, and uncommitted `WriteSession` creations/edits/deletions SHALL apply before treating any reference as missing
- **AND** queries exceeding `500` items SHALL chunk into batches of `<= 500` without hitting SQLite's `999` bind-parameter limit

#### Scenario: SCN-TOPO-042-4 — Policy rulebase matching hydrates only referenced rule objects and incrementally loads new endpoint seeds

- **GIVEN** a domain rulebase snapshot containing `Any`/`Original` sentinels, inline IP/CIDR literals, named network/group rule targets, and `install_on` object references
- **WHEN** policy-rule matching loads the domain object index and later receives additional endpoint `seed_terms`
- **THEN** only non-`Any`/non-`Original`/non-IP rule references and unresolved `seed_terms` SHALL be queried from cache
- **AND** repeated index lookups with new `seed_terms` SHALL incrementally hydrate only the newly requested terms

### Requirement: Singular-First Typed Name Lookup and Bounded show-objects Fallback

**ID**: REQ-TOPO-043\
**Intent**: Prevent substring `show-objects` queries from triggering multi-page full-object downloads during on-demand topology name resolution on large domains.\
**Non-goals**: UID-based `show-object` lookup ordering (`REQ-TOPO-004`) or CPCRUD cold-cache fallback (`REQ-CPCRUD-004`).

When resolving a topology object reference by name via the Management API, `TopologyService` SHALL first query exact typed commands (`show-group`, `show-network`, `show-address-range`, `show-host`, `show-group-with-exclusion`) with `details-level="full"`. Universal `show-objects` SHALL run strictly as a last-resort fallback with `details-level="standard"`, early stop on exact match, and a `5`-page cap, followed by one `show-object(uid=..., details-level="full")` fetch.

#### Scenario: SCN-TOPO-043-1 — Name resolution hits exact typed singular commands before universal show-objects

- **GIVEN** a gateway referencing a named network, host, range, or group that is absent from cache
- **WHEN** `TopologyService` resolves that name on demand against `FileReplayApiMock`
- **THEN** it SHALL query `show-group`, `show-network`, `show-address-range`, `show-host`, and `show-group-with-exclusion` with `details-level="full"` before calling `show-objects`
- **AND** universal `show-objects` SHALL NOT be called when an exact typed command succeeds

#### Scenario: SCN-TOPO-043-2 — Rare-type or case-mismatched name falls back to bounded standard show-objects with early stop and single full show-object

- **GIVEN** a topology reference matching a rare object type or case-mismatched name not returned by exact typed singular commands across multiple `show-objects` pages
- **WHEN** `TopologyService` falls back to `show-objects`
- **THEN** `show-objects` SHALL run with `details-level="standard"`, stop early as soon as an exact name match is found, and never exceed `5` pages
- **AND** the matched object's UID SHALL then be fetched once via `show-object(uid=..., details-level="full")`
- **AND** hitting the `5`-page cap without a match (`paging_limit_exceeded`) SHALL emit a structured warning without negative caching, while `ServerIdentityError`, auth, session, and transport errors SHALL propagate
