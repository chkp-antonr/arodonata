# Rulebase Introspection, Caching, and Numbering Specification

## Purpose

Defines multi-domain rulebase snapshot caching (`RulebaseRefreshService`, `DomainSyncCoordinator`), continuity-verified rulebase pagination (`fetch_paged_rulebase`), SmartConsole-accurate hierarchical rule numbering (`CachedRulebaseSource`, `number_package_rulebase`, `number_layer_rulebase`), and package/layer introspection APIs (`get_policy_packages`, `get_package_rulebase`, `get_layer_rulebase`, `locate_rules`, `filter_rulebase`).

## Requirements

### Requirement: Session-Aware Atomic Rulebase Snapshot Refresh

**ID**: REQ-RULE-001\
**Intent**: Keep cached domain rulebases internally consistent and protected against dirty-session reads or partial writes.\
**Non-goals**: Lightweight package-only or single-package synchronization slices (`REQ-RULE-002`, `REQ-RULE-003`).

`RulebaseRefreshService` (`refresh_rulebases`, `stream_refresh_rulebases`) SHALL refresh a domain's `arodonata_rulebase_*` snapshot and `arodonata_domain_sync_state` (`scope="rulebase"`) in one atomic transaction under a per-domain distributed lock with heartbeat renewal, tracking freshness via the last published session UID and preserving `last_published_at=None` for never-published domains.

#### Scenario: SCN-RULE-001-1 — Refusal to refresh when shared session is dirty

- **GIVEN** a domain whose shared API session holds unpublished changes or locks (`number-of-published-changes` / `locks` non-zero) or where `show-session` fails
- **WHEN** `refresh_rulebases` runs for that domain
- **THEN** the refresh SHALL refuse to proceed (failing closed on `show-session` error) and preserve any existing cached rulebase snapshot
- **AND** `arodonata_domain_sync_state.status` (`scope="rulebase"`) SHALL be recorded as `"failed"` with `sid`-redacted `last_error`

#### Scenario: SCN-RULE-001-2 — Complete traversal of packages, ordered layers, inline layers, and global placeholders

- **GIVEN** a clean domain session under a renewed per-domain distributed lock
- **WHEN** `refresh_rulebases` fetches the domain's rulebases
- **THEN** it SHALL fetch `show-packages`, the NAT rulebase of every package with `nat-policy`, and every access, HTTPS, and threat layer reachable from packages, layer listings, or inline-layer references
- **AND** for any global layer containing a domain `place-holder`, it SHALL query the global layer with `package` context to resolve the parent rule and nested domain layer
- **AND** it SHALL replace the domain's rows across `arodonata_rulebase_*` and update `arodonata_domain_sync_state` in a single atomic transaction

#### Scenario: SCN-RULE-001-3 — Rulebase pager merges split sections across page boundaries

- **GIVEN** Check Point `show-*-rulebase` pagination in chunks of up to 100 rules where a `rulebase-section` header repeats across consecutive pages
- **WHEN** `fetch_paged_rulebase()` fetches the rulebase
- **THEN** it SHALL merge the split section into a single section entry containing all of its rules in order
- **AND** it SHALL recover empty trailing sections

### Requirement: Lightweight Policy Package Catalog Synchronization

**ID**: REQ-RULE-002\
**Intent**: Allow fast listing of policy packages without downloading full domain rulebases.\
**Non-goals**: Synchronizing rulebase layers or rules (`REQ-RULE-001`, `REQ-RULE-003`).

The rulebase service SHALL synchronize and return policy package metadata (`get_policy_packages`, `refresh_policy_packages`) using a package-only synchronization slice (`scope="rulebase"`, `item_type="packages"`) when the full domain rulebase snapshot (`item_type="*"`) is not yet fresh, querying `show-packages` without downloading NAT, HTTPS, threat-prevention, or access rulebases.

#### Scenario: SCN-RULE-002-1 — Cold-cache get_policy_packages queries show-packages without fetching rulebases

- **GIVEN** a domain whose `scope="rulebase"` cache has neither a fresh `"*"` snapshot nor a fresh `"packages"` slice
- **WHEN** `get_policy_packages(mgmt_name, domain_name, cache_mode="smart")` runs
- **THEN** the system SHALL verify the shared session is clean under the domain lock and fetch `show-packages`
- **AND** it SHALL atomically replace package-catalog metadata and update `item_type="packages"` sync state without stamping `item_type="*"`
- **AND** it SHALL execute zero `show-access-rulebase`, `show-nat-rulebase`, `show-https-rulebase`, or `show-threat-rulebase` calls

#### Scenario: SCN-RULE-002-2 — Fresh full rulebase snapshot satisfies get_policy_packages from cache

- **GIVEN** a domain whose full `scope="rulebase"`, `item_type="*"` snapshot already matches the domain's published session head
- **WHEN** `get_policy_packages(mgmt_name, domain_name, cache_mode="smart")` runs
- **THEN** the system SHALL return the cached `PolicyPackageInfo` list without issuing `show-packages` again

#### Scenario: SCN-RULE-002-3 — Full-fresh policy package fast paths remain event-bracketed and surface recorded System Data discovery failures

- **GIVEN** servers whose System Data `domains` sync state is `status="failed"` (recorded by domain discovery) while every (or some) resolved target domains already carry a fresh full rulebase snapshot
- **WHEN** `stream_refresh_policy_packages(..., mode="smart")` takes the all-fresh or the mixed fresh/remaining fast path
- **THEN** the event stream SHALL be bracketed by exactly one outer `SyncStartedEvent` followed by the `DomainSyncSkippedEvent` items and a final `SyncCompletedEvent`
- **AND** `collect_discovery_failures()` evaluated against the original `(mgmt_name, domains, target_domains, mode)` arguments SHALL emit the `DomainSyncFailedEvent` for `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` and merge it into `details["failed_domains"]` while the fresh domains stay reported as skipped or refreshed

### Requirement: Targeted Single-Package Rulebase Synchronization

**ID**: REQ-RULE-003\
**Intent**: Avoid downloading unrelated policy packages and rulebases when inspecting one target package.\
**Non-goals**: Cross-package full-domain `locate_rules` indexing (`REQ-RULE-001`, `REQ-RULE-004`).

When `get_package_rulebase` or `refresh_package_rulebase` runs with `cache_mode != "cache"` without a fresh `item_type="*"` snapshot, it SHALL evaluate slice-scoped invalidation (`scope="rulebase"`, `item_type="package:<rulebase_type>:<package_uid>"`, `synced_at`), honor `cache_ttl` once synced, and sync only the target package catalog and reachable layers.

#### Scenario: SCN-RULE-003-1 — Cold-cache access rulebase read for one package skips NAT, HTTPS, Threat, and sibling packages

- **GIVEN** a domain containing multiple policy packages, NAT policies, HTTPS layers, threat layers, and standalone layers
- **WHEN** `get_package_rulebase(mgmt_name, domain_name, package="Branch_Pkg", rulebase_type="access", cache_mode="smart")` runs
- **THEN** the system SHALL fetch only package metadata, the ordered access layers of `"Branch_Pkg"`, any Global placeholder expansion in `"Branch_Pkg"` context, and referenced inline access sub-layers
- **AND** it SHALL persist those layers and record `item_type="package:access:<package_uid>"` without stamping `item_type="*"`
- **AND** it SHALL return SmartConsole-numbered sections and rules identical to a full domain snapshot

#### Scenario: SCN-RULE-003-2 — Locate rules still requires or triggers full domain rulebase snapshot

- **GIVEN** a domain where only a targeted `item_type="package:access:<package_uid>"` slice is cached
- **WHEN** `locate_rules(mgmt_name, domain_name, ...)` or `refresh_rulebases(...)` runs
- **THEN** the system SHALL treat `item_type="*"` as unsynced until a full domain rulebase snapshot completes so cross-package rule location never omits sibling packages

#### Scenario: SCN-RULE-003-3 — Single-package rulebase refresh honors cache_ttl once domain invalidation is satisfied

- **GIVEN** a domain previously marked invalidated via `invalidate_domain(mgmt_name, domain)` followed by a completed `refresh_package_rulebase(..., package="Branch_Pkg", rulebase_type="access")`
- **WHEN** a subsequent `refresh_package_rulebase` runs within `cache_ttl` in `"smart"` or `"smart-fast"` mode for that same package slice
- **THEN** invalidation checking SHALL compare the target `(scope="rulebase", item_type="package:access:<package_uid>")` `synced_at` timestamp instead of treating domain invalidation as permanent
- **AND** the refresh SHALL honor `cache_ttl` and skip remote rulebase probes until `cache_ttl` expires or a newer invalidation occurs

### Requirement: SmartConsole-Identical Hierarchical Rule Numbering

**ID**: REQ-RULE-004\
**Intent**: Produce SmartConsole-exact rule numbers and cross-package positions from cached snapshots.\
**Non-goals**: Fetching rulebases from Check Point (`REQ-RULE-001`..`REQ-RULE-003`) or filtering rules (`REQ-RULE-005`).

`arodonata.rulebase` (`CachedRulebaseSource`, `number_package_rulebase`, `number_layer_rulebase`) SHALL compute hierarchical rule and section numbers (`1`, `2`, `2.1`, `2.2.1`, section ranges `2.1-2.2`, or `No Rules`) dynamically from the domain's cached rulebase snapshot so that numbers match SmartConsole display both in package context (`get_package_rulebase`) and standalone layer context (`get_layer_rulebase`).

#### Scenario: SCN-RULE-004-1 — Package rulebase numbering expands global placeholders and inline layers

- **GIVEN** a policy package whose rulebase includes a Global layer with a `place-holder` and rules calling inline layers
- **WHEN** `get_package_rulebase(mgmt_name, domain_name, package, rulebase_type="access")` is called
- **THEN** the returned `PackageRulebase` SHALL number top-level rules sequentially (`1`, `2`, ...)
- **AND** it SHALL expand the domain layer under the global placeholder's parent rule with dotted numbers (`2.1`, `2.2`, ...)
- **AND** it SHALL expand inline layers beneath their calling rule (`2.2.1`, ...)

#### Scenario: SCN-RULE-004-2 — Locate rules across all packages and layers of a domain

- **WHEN** `locate_rules(mgmt_name, domain_name, rule_uids=[...], layer_uids=[...])` is called
- **THEN** it SHALL return `RuleLocations` mapping each rule UID to all of its SmartConsole positions across packages and layers
- **AND** it SHALL map each layer UID to its numbering prefixes (`""`, `"2."`, `"2.2."`) along with `snapshot_session_uid`, `snapshot_published_at`, and sync status

#### Scenario: SCN-RULE-004-3 — Automatic domain resolution and ambiguity error for domainless calls

- **WHEN** `get_package_rulebase` or `get_layer_rulebase` is called with `domain_name=None` or `""`
- **THEN** the client SHALL resolve the unique cached domain containing that package or layer (or the sole cached domain on an SMS)
- **AND** if multiple cached domains contain a matching name or UID, it SHALL raise `AmbiguousLayerName` listing all `(domain, uid)` candidates

### Requirement: Local Rulebase Filtering and CPCRUD Rule Export

**ID**: REQ-RULE-005\
**Intent**: Search cached rulebases offline with transitive group expansion and export matched rules directly into CPCRUD templates.\
**Non-goals**: Planning or applying CPCRUD rule mutations against Check Point (`REQ-CPCRUD-008`, `REQ-CPCRUD-009`).

`filter_rulebase()` and `rule_to_cpcrud_operation()` SHALL evaluate search/filter queries locally against cached rulebases (`PackageRulebase` or `NumberedLayerRulebase`) with transitive object/service group expansion and convert matched access, NAT, HTTPS, and threat-prevention rules into schema-valid `cpcrud` operation dictionaries (`output_format="cpcrud"`).

#### Scenario: SCN-RULE-005-1 — Convert matched access and NAT rules into valid CPCRUD operations

- **WHEN** `rule_to_cpcrud_operation(rule)` or `filter_rulebase(..., output_format="cpcrud")` is called on a cached `AccessRuleEntry`, `NatRuleEntry`, `HttpsRuleEntry`, or `ThreatRuleEntry`
- **THEN** it SHALL return a flat operation dictionary (`operation`, `type`, `layer` or `package`, `uid`, `name`, `source`/`destination`/`service` or NAT `original-*`/`translated-*` keys) compatible with `CPCRUDService.validate({"operations": [...]})`
- **AND** it SHALL normalize Check Point NAT `"Original"` and `"Any"` sentinel UIDs

### Requirement: Public Rulebase Numbering and Formatting Helper Exports

**ID**: REQ-RULE-006\
**Intent**: Export pure rulebase filtering, SmartConsole formatting, policy-package extraction, and standalone snapshot helpers cleanly under `arodonata.rulebase`.\
**Non-goals**: Coordinator-synchronized database persistence (`REQ-RULE-002`, `REQ-RULE-003`).

`arodonata.rulebase` SHALL export `filter_numbered_rulebase`, `format_rules_markdown`, `format_rules_model_friendly`, `extract_policy_packages`, and `collect_domain_rulebase_snapshot` alongside model and numbering primitives so downstream tools and custom adapters can format and inspect snapshots offline.

#### Scenario: SCN-RULE-006-1 — Public rulebase formatting and package extraction helpers work standalone on snapshot objects

- **WHEN** callers invoke `extract_policy_packages()`, `filter_numbered_rulebase()`, `format_rules_markdown()`, `format_rules_model_friendly()`, or `collect_domain_rulebase_snapshot()` from `arodonata.rulebase`
- **THEN** `extract_policy_packages` SHALL extract `PolicyPackageInfo` entries from a domain snapshot
- **AND** `filter_numbered_rulebase`, `format_rules_markdown`, and `format_rules_model_friendly` SHALL render filtered rules deterministically offline

### Requirement: Complete Layer Pagination, Advancing Zero-Rule Pages, and Prefix Continuity

**ID**: REQ-RULE-007\
**Intent**: Prevent silent rulebase snapshot truncation from unpaginated layer listings, zero-rule advancing pages, or missing post-fetch completeness checks.\
**Non-goals**: Base SmartConsole hierarchical numbering (`REQ-RULE-004`) or local filtering (`REQ-RULE-005`).

Rulebase synchronization SHALL paginate `show-access-layers`, `show-https-layers`, and `show-threat-layers` via `api_query`, continue rulebase paging across zero-rule advancing pages (`to > offset`), fail closed if collected rule count is less than `total_reported` before committing `status="ok"`, unify synthetic fallback UIDs, and record layer prefixes for empty or name-keyed layers.

#### Scenario: SCN-RULE-007-1 — Paginated layer discovery and zero-rule advancing pages never truncate snapshots

- **GIVEN** a domain with more than 50 standalone layers OR a rulebase page where `data["to"] > offset` returns zero rules (e.g., empty sections) before `total_reported`
- **WHEN** `refresh_rulebases()` or `fetch_paged_rulebase()` executes
- **THEN** layer discovery SHALL paginate all layers via `api_query` and rulebase paging SHALL continue across zero-rule advancing pages without the `' blade'` typo or diverging fallback UIDs
- **AND** if upstream pagination stops short of `total_reported`, rulebase refresh SHALL raise an error and record `status="failed"` rather than committing a truncated snapshot as `"ok"`

#### Scenario: SCN-RULE-007-2 — Empty inline/placeholder layers and layer-name lookups preserve prefix locations

- **GIVEN** an inline layer or Global-placeholder-embedded domain layer with zero child rules, OR a `show-changes` entry keyed by layer name instead of UID
- **WHEN** SmartConsole rulebase numbering and placement resolve layer prefixes
- **THEN** `LayerPrefixLocation` entries SHALL still be recorded for empty inline/placeholder layers and indexed under requested layer-name keys

### Requirement: Precomputed Group and Pattern Index for Rulebase Filtering

**ID**: REQ-RULE-008\
**Intent**: Eliminate quadratic `O(R * T * (|O| + |S|))` group-graph rebuilding and IP/CIDR re-parsing on the event loop during local rulebase filtering.\
**Non-goals**: Remote Check Point server-side rulebase search or SmartConsole rule numbering rules (`REQ-RULE-004`).

`filter_numbered_rulebase` SHALL precompute query IP/CIDR tokens, object and service `reverse_parents` membership graphs, and per-token matching identifier sets once per invocation and reuse them across all evaluated rules while preserving identical match results for both `filter_numbered_rulebase` and direct `rule_matches_filter` callers.

#### Scenario: SCN-RULE-008-1 — Precomputed rulebase filter index preserves exact match parity in linear group-graph time

- **GIVEN** a numbered rulebase with nested object/service groups and IP/CIDR or name filter tokens
- **WHEN** `filter_numbered_rulebase()` evaluates all rules alongside direct `rule_matches_filter()` calls on individual rules
- **THEN** `filter_numbered_rulebase()` SHALL build the object and service membership graphs at most once rather than per rule
- **AND** matched rule UIDs and ordering SHALL match direct `rule_matches_filter()` evaluation identically across nested group, IP, CIDR, range, and wildcard tokens

### Requirement: Fail-Closed Rulebase Snapshot Collection, Bounded Drift-Safe Paging, and Empty Embedded Layer Prefix Continuity

**ID**: REQ-RULE-009\
**Intent**: Prevent rulebase collection from committing truncated 50-item fallbacks as `"ok"`, bound pagination against infinite loops and `total` drift, unify fallback UIDs, and preserve package prefixes for empty embedded layers.\
**Non-goals**: Hierarchical SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase snapshot collection SHALL fail closed on `paging_inconsistent` and non-RBAC errors without 50-item unpaginated fallbacks (recording RBAC-denied listing commands visibly while treating RBAC-denied listings as authoritative empty slices for the read identity), bound `fetch_paged_rulebase` against infinite loops and `total` drift, emit consistent synthetic fallback UIDs, and preserve package prefixes for empty embedded layers.

#### Scenario: SCN-RULE-009-1 — Fail-closed paging_inconsistent handling, bounded pagination, and total drift detection

- **GIVEN** a domain with >50 packages/layers encountering `paging_inconsistent` or API errors, or a layer page stream with omitted `total`, repeated UIDs, or mid-fetch `total` growth
- **WHEN** `collect_domain_rulebase_snapshot()` or `fetch_paged_rulebase()` executes
- **THEN** `collect_domain_rulebase_snapshot()` SHALL raise rather than committing truncated/empty 50-item fallback caches as `status="ok"`
- **AND** `fetch_paged_rulebase()` SHALL enforce `max_pages` and zero-new-rule bounds and fail or restart on mid-fetch `total` discontinuities

#### Scenario: SCN-RULE-009-2 — Unified synthetic fallback rule UIDs and empty Global-placeholder / inline layer prefixes

- **GIVEN** a section mixing real-UID and missing-UID rules or a package referencing an empty Global-placeholder domain layer or unnamed empty inline layer
- **WHEN** `fetch_paged_rulebase()` parses rules/sections or `locate_rules_in_snapshot()` indexes layer prefixes
- **THEN** `sec.rule_uids` SHALL match parsed rule UIDs identically across rulebase types, and `locate_rules_in_snapshot()` SHALL emit the package prefix (`"2."`) without duplicate standalone `prefix=""` entries

### Requirement: Case-Consistent Rulebase Lookup, Placeholder Precedence, and Decomposed Pagination

**ID**: REQ-RULE-010\
**Intent**: Eliminate empty rulebase loads caused by case mismatches, misattributed empty Global-placeholder layers, and monolithic pagination state bugs.\
**Non-goals**: Altering Check Point SmartConsole hierarchical numbering syntax or rulebase cache table schemas.

Rulebase loading and numbering MUST apply exact-match-first with case-insensitive fallback consistently across package and layer names. Global-placeholder domain layer attribution MUST take precedence over inline layer attribution on placeholder rules, and `fetch_paged_rulebase()` MUST isolate page accumulation and rule materialization into cohesive helpers.

#### Scenario: SCN-RULE-010-1 — Case-insensitive package/layer fallback, placeholder precedence, and pagination helpers

- **GIVEN** a mixed-case package or layer query matching cached rulebase data, a multi-package domain with an empty Global-placeholder domain layer, or a multi-page rulebase fetch experiencing mid-fetch `total` drift
- **WHEN** `get_package_rulebase()`, `get_layer_rulebase()`, prefix tracking, or `fetch_paged_rulebase()` executes
- **THEN** package and layer lookups SHALL resolve case-insensitively when exact case does not match, and empty Global-placeholder domain layers SHALL resolve via `placeholder_domain_layer_uid` before `inline_layer_uid`
- **AND** `fetch_paged_rulebase()` SHALL manage accumulator resets and typed rule materialization through dedicated internal helpers

### Requirement: UID-Guarded Layer/Package Matching, Paged Tracing, and Canonical IP Filtering

**ID**: REQ-RULE-011\
**Intent**: Prevent cross-layer contamination on empty/colliding names, restore top-level rulebase paging telemetry, and align IP/CIDR filtering.\
**Non-goals**: Changing SmartConsole rule numbering syntax (`REQ-RULE-004`).

Rulebase and section matching MUST fall back to name comparisons ONLY when the target name is non-empty and no conflicting UID exists (isolating Global vs. Local `'Network'` and unnamed layers). Top-level rulebase pagination MUST emit its own sanitized tracing span, and rulebase IP/CIDR filtering MUST honor `subnet_mask` and reversed range bounds identically to core IPv4 bounds.

#### Scenario: SCN-RULE-011-1 — Empty and colliding layer/package names do not contaminate numbered rulebases

- **GIVEN** two layers with colliding names (Global vs. Local `"Network"`) or empty names (`""`) and distinct UIDs
- **WHEN** `number_layer_rulebase()` or `number_package_rulebase()` numbers one layer or package
- **THEN** rules and sections from the sibling layer or package with a conflicting UID SHALL NOT be included
- **AND** package lookup resolution SHALL behave uniformly with exact-first then case-insensitive fallback across numbering, source loading, and refresh

#### Scenario: SCN-RULE-011-2 — Paged rulebase fetch emits sanitized span and filters subnet_mask/reversed ranges

- **GIVEN** a paged rulebase fetch or a rulebase IP filter query against cached network (`subnet_mask` with `mask_length4=None`) or reversed address-range objects
- **WHEN** `fetch_paged_rulebase()` or `RulebaseSource.filter_rulebase()` runs
- **THEN** `fetch_paged_rulebase()` SHALL create its own traced span with exception SID sanitization rather than mutating parent spans per page
- **AND** IP/CIDR filtering SHALL match objects using canonical `subnet_mask` and normalized range bounds

### Requirement: UID-Strict Single-Package Layer Resolution and Explicit Global Layer Classification

**ID**: REQ-RULE-012\
**Intent**: Prevent Global/Local layer name collisions, compact package stubs, and `Global*`-prefixed local layer names from corrupting rulebase sync, placeholder parenting, and SmartConsole numbering.\
**Non-goals**: Altering placeholder expansion offsets (`REQ-RULE-003`) or rule pagination limits (`REQ-RULE-005`).

Rulebase collection MUST match package layer metadata by UID precedence, enrich compact `show-packages` stubs with `show-*-layers` metadata before `pkg_domain_layers` classification, merge non-empty `raw_meta` on duplicate layer keys, honor explicit `is-global`/`domain` metadata over name heuristics, and never self-assign or self-parent a layer on placeholders.

#### Scenario: SCN-RULE-012-1 — Single-package sync distinguishes Local and Global layers sharing the same name

- **GIVEN** a policy package containing both a Global layer and a Local layer named `"Network"` with distinct UIDs
- **WHEN** `get_package_rulebase(..., cache_mode="smart")` triggers single-package slice collection
- **THEN** resolving the Local `"Network"` layer SHALL match its own UID metadata rather than the Global `"Network"` dict
- **AND** `number_package_rulebase()` SHALL preserve the Local `"Network"` layer as a candidate local domain layer for placeholder expansion

#### Scenario: SCN-RULE-012-2 — Explicit local domain or is-global=False overrides name-prefix heuristic

- **GIVEN** a local layer named `"Global_Internet"` carrying `domain={"name": "Corp", "domain-type": "domain"}` or `is-global=False`
- **WHEN** rulebase collection classifies the layer
- **THEN** the layer SHALL be classified as local (`is_global=False`) and included in local package rulebase numbering

#### Scenario: SCN-RULE-012-3 — Domain snapshot collection enriches compact package stubs with show-*-layers metadata and prevents placeholder self-parenting

- **GIVEN** a domain where `show-packages` embeds compact layer stubs (`uid`, `name="Network"`, `position`) for both Global and Local layers while `show-access-layers`/`show-https-layers`/`show-threat-layers` carry full `domain`, `is-global`, `shared`, and `implicit-cleanup-action` metadata
- **WHEN** `collect_domain_rulebase_snapshot()` collects the domain and `number_layer_rulebase()` expands the Global placeholder
- **THEN** package-attached layers SHALL retain `is_global`, `shared`, and `implicit_cleanup_action` from `show-*-layers` without discarding `raw_meta` on duplicate keys
- **AND** placeholder fallback resolution SHALL exclude `eff_uid`, never self-parent `parent_layer_uid = eff_uid`, and accurately expand the Local `"Network"` layer
- **AND** inline-layer traversal SHALL skip self-referencing references (`inline_layer_uid == eff_uid`) and attribute an already-materialized shared inline layer exclusively through the guarded first-parent attribution of `_enqueue_layer()`, never re-stamping the parent on every referencing rule

#### Scenario: SCN-RULE-012-4 — Single-package slice collection enriches compact EA-052 stubs via one show-layers fetch before Global classification

- **GIVEN** a `PolicyPackageInfo` whose compact `show-packages` layer stubs omit `domain`, `is-global`, `shared`, and `implicit-cleanup-action` (`EA-052`), covering a name-heuristic Global layer (`Global_Internet`), a hidden Global layer whose stub name does not start with `Global`, and a domain-owned `"Network"` layer
- **WHEN** `collect_package_rulebase_slice()` builds `pkg_domain_layers` and BFS-fetches the layers for one `(package, rulebase_type)`
- **THEN** the slice path SHALL fetch `show-<rulebase_type>-layers` exactly once via the non-strict listing fallback, index the raw dicts by UID, and merge them into each layer's stub metadata before `_is_global_layer()` classification
- **AND** the classified snapshot SHALL carry `is_global`, `shared`, and `implicit_cleanup_action` from the full layer metadata, and `pkg_domain_layers` SHALL list only domain-owned layers so the Global place-holder resolves to the domain `"Network"` layer

### Requirement: Indexed Rulebase Location, Total-Less Advancing Paging, and Missing-Package Handling

**ID**: REQ-RULE-013\
**Intent**: Eliminate quadratic/cubic snapshot rescans during rulebase location, prevent silent truncation on total-less zero-rule advancing pages, and prevent nonexistent package refreshes from stamping `status="ok"` rows keyed by raw user input.\
**Non-goals**: Base SmartConsole hierarchical numbering rules (`REQ-RULE-004`) or rulebase filtering index (`REQ-RULE-008`).

`locate_rules_in_snapshot()` SHALL build a single-pass per-call snapshot index and number only relevant packages/layers while preserving SmartConsole numbering parity. Rulebase paging SHALL continue across zero-rule advancing pages (`to > offset`) even when `total` is omitted, bounded by empty-page and page caps. `refresh_package_rulebase()` SHALL NOT stamp `status="ok"` rows keyed by raw user strings when the target package does not exist.

#### Scenario: SCN-RULE-013-1 — Indexed rulebase location preserves SmartConsole numbering without nested full-snapshot rescans

- **GIVEN** a multi-package domain rulebase snapshot containing access, HTTPS, threat, NAT, inline, and placeholder-embedded layers
- **WHEN** `locate_rules_in_snapshot()` resolves target rule UIDs
- **THEN** it SHALL pre-index layers, placeholder references, and per-layer rule lists in a single pass and return identical hierarchical `RuleLocation` results as full package numbering

#### Scenario: SCN-RULE-013-2 — Total-less rulebase pagination continues across zero-rule advancing pages within bounds

- **GIVEN** a Check Point rulebase API response sequence that omits `"total"` and returns a zero-rule page with integer `"to" > offset` followed by populated rules
- **WHEN** `fetch_paged_rulebase()` collects the layer
- **THEN** it SHALL advance to `next_offset = to` and collect subsequent rules instead of stopping early on `rules_seen_in_page < page_limit`
- **AND** consecutive empty advancing pages SHALL still terminate cleanly at `MAX_CONSECUTIVE_EMPTY_RULE_PAGES`

#### Scenario: SCN-RULE-013-3 — Nonexistent package refresh does not stamp status=ok raw-input sync state

- **GIVEN** a caller requesting `refresh_package_rulebase()` for a package name or UID absent from the domain's policy packages
- **WHEN** package resolution yields no matching `PolicyPackageInfo`
- **THEN** refresh SHALL NOT upsert a `status="ok"` row keyed by the raw user string into `arodonata_domain_sync_state`
- **AND** it SHALL report the missing package outcome clearly without masking typos as a fresh empty slice

### Requirement: IPv6 and ICMPv6 Local Rulebase Filtering

**ID**: REQ-RULE-014\
**Intent**: Allow operators to filter cached access, NAT, HTTPS, and threat rulebases locally by IPv6 addresses, IPv6 CIDRs, and ICMP/ICMPv6 protocols and types.\
**Non-goals**: Remote Check Point server-side rulebase search or SmartConsole rule numbering syntax (`REQ-RULE-004`).

Local rulebase filtering (`filter_rulebase`, `filter_numbered_rulebase`, `rule_matches_filter`) SHALL parse IPv6 addresses and IPv6 CIDRs (both unqualified and with `src:`/`source:`/`dst:`/`destination:` qualifiers), match IPv6 and dual-stack `CPObject` entries and transitive parent groups strictly within the same address family via RFC-5952 normalization, and match `service-icmp` and `service-icmp6` rules by protocol (`icmp`, `icmp6`, `icmpv6`) and type (`icmp/<type>`, `icmp6/<type>`).

#### Scenario: SCN-RULE-014-1 — Local rulebase filter matches IPv6 hosts, subnets, ranges, and dual-stack parent groups with strict AF isolation

- **GIVEN** cached access and NAT rules referencing IPv6 and dual-stack hosts, networks, address-ranges, and transitive groups alongside IPv4 rules
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` evaluates `src:2001:db8::1`, `dst:2001:db8::/32`, expanded `2001:0db8:0000::1`, or unqualified `2001:db8::5`
- **THEN** matching IPv6, dual-stack, and ancestor-group rules (including NAT `original-*`/`translated-*` cells) SHALL be returned in SmartConsole order
- **AND** IPv4 queries (such as `10.0.0.1`) SHALL NEVER match IPv6 `::/96` objects and IPv6 queries SHALL NEVER match IPv4 objects

#### Scenario: SCN-RULE-014-2 — Local rulebase filter matches service-icmp and service-icmp6 rules by protocol and ICMP type tokens

- **GIVEN** cached rules using `service-icmp` (`icmp-type=8`), `service-icmp6` (`icmp-type=128`), and `service-group` wrappers
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` evaluates `svc:icmp6`, `svc:icmpv6`, `svc:icmp6/128`, and `svc:icmp/8`
- **THEN** each filter SHALL match the corresponding direct and `service-group`-wrapped rules accurately without cross-matching `service-icmp` vs. `service-icmp6`

### Requirement: Same-Name Multi-Layer Indexing Parity and Pager SID Redaction

**ID**: REQ-RULE-015\
**Intent**: Prevent silent rule loss across same-named distinct-UID layers and eliminate bare-SID leaks from rulebase paging exceptions.\
**Non-goals**: Altering SmartConsole numbering rules or changing Check Point rulebase API payloads.

Rulebase snapshot indexing and pruning SHALL preserve every distinct-UID layer sharing a name across `layer_uids` lookups and synthetic layer registration, and rulebase paging helpers SHALL redact owned session SIDs from API error messages before raising `RuntimeError`.

#### Scenario: SCN-RULE-015-1 — Layer-name pruning and synthetic layer registration preserve all distinct-UID layers sharing a name

- **GIVEN** a rulebase snapshot with two distinct-UID layers sharing the same name (e.g., Global and Local `Network`, or two inline layers)
- **WHEN** `locate_rules_in_snapshot(layer_uids=["Network"])` or synthetic layer registration runs
- **THEN** every distinct-UID layer matching that name SHALL be indexed and retained in numbering and location outputs

#### Scenario: SCN-RULE-015-2 — Rulebase pager and collection fallback redact owned session SIDs before raising RuntimeError

- **GIVEN** a Check Point API error message echoing a bare session SID without a `sid=` prefix during `fetch_paged_rulebase()` or `list_collection_with_fallback()`
- **WHEN** the paging call raises `RuntimeError`
- **THEN** the error message SHALL have the owned session SID redacted prior to exception propagation and OpenTelemetry span recording

### Requirement: Strict Paginated Collection Without Unpaginated Fallback, Observable RBAC Denials, and Strict CPCRUD Rule Export

**ID**: REQ-RULE-016\
**Intent**: Eliminate the forbidden unpaginated `api_call` fallback in `list_collection_with_fallback()`, surface RBAC-denied rulebase listings in sync state, and prevent unsafe `"Standard"` or `access-rule` defaults during rule-to-CPCRUD export.\
**Non-goals**: Changing SmartConsole hierarchical numbering (`REQ-RULE-004`) or rulebase filter matching (`REQ-RULE-008`).

`list_collection_with_fallback()` SHALL NOT fall back to unpaginated total-unchecked `api_call` results, RBAC-denied package/layer listings SHALL record observable degraded metadata in rulebase sync state, `rule_to_cpcrud_operation()` SHALL reject/omit unknown NAT packages and `place-holder` rules, and numbering SHALL share placeholder/inline helpers.

#### Scenario: SCN-RULE-016-1 — Unpaginated api_call fallback removed and RBAC-denied listings surfaced in sync state

- **GIVEN** `api_query()` failing with `"not supported"` / `"unknown command"` during `list_collection_with_fallback()`, OR `show-https-layers` returning an RBAC permission denial during rulebase sync
- **WHEN** `list_collection_with_fallback()` or rulebase coordinator sync executes
- **THEN** `list_collection_with_fallback()` SHALL fail closed rather than returning an unpaginated first-page `api_call` slice without `total` verification
- **AND** RBAC-denied listings under `strict=False` SHALL treat the denied collection as an authoritative empty slice while recording the denied listing command in sync-state metadata

#### Scenario: SCN-RULE-016-2 — rule_to_cpcrud_operation avoids 'Standard' NAT fallback and placeholder collapse with shared numbering helpers

- **GIVEN** a NAT rule lacking package metadata or a `place-holder` access rule passed to `rule_to_cpcrud_operation()`, alongside package/layer placeholder numbering
- **WHEN** `rule_to_cpcrud_operation()` exports the rule or `numbering.py` resolves placeholder/inline layers
- **THEN** `rule_to_cpcrud_operation()` SHALL raise `ValidationError` (or omit `"package"` when absent rather than defaulting to `"Standard"`) and SHALL reject `place-holder` rules explicitly rather than emitting plain `"access-rule"`
- **AND** package and layer numbering SHALL share one placeholder domain-layer resolution helper and one inline-layer recursion helper with consistent results

### Requirement: Placeholder Expansion Opt-Out Fidelity, Non-NAT Layer Validation, and NAT UID Reference Filtering

**ID**: REQ-RULE-017\
**Intent**: Ensure `expand_placeholders=False` is never bypassed by `inline_layer_uid`, fail closed instead of guessing `"Network"` for missing non-NAT layers, and support UID-based filtering across NAT `original-*`/`translated-*` references.\
**Non-goals**: Altering default `expand_placeholders=True` numbering behavior (`REQ-RULE-003`) or requiring an external object catalog for NAT UID matching (`REQ-RULE-014`).

`number_layer_rulebase()` SHALL preserve Global `place-holder` rules unexpanded whenever `expand_placeholders=False` regardless of `inline_layer_uid`; `rule_to_cpcrud_operation()` SHALL raise `ValidationError` when a non-NAT rule lacks non-empty layer metadata; and `_rule_ref_values()` SHALL inspect `original-*` and `translated-*` NAT raw keys for UID filtering.

#### Scenario: SCN-RULE-017-1 — number_layer_rulebase respects expand_placeholders=False even with inline_layer_uid

- **GIVEN** a domain rulebase with a Global `place-holder` rule carrying `inline_layer_uid`
- **WHEN** `number_layer_rulebase(..., expand_placeholders=False)` executes
- **THEN** the `place-holder` row SHALL remain unexpanded instead of recursively expanding domain inline-layer rules

#### Scenario: SCN-RULE-017-2 — rule_to_cpcrud_operation fails closed on blank non-NAT layer metadata

- **GIVEN** an access, HTTPS, or threat rule with blank or missing `layer` / `layer_name` / `layer_uid` metadata
- **WHEN** `rule_to_cpcrud_operation()` exports the rule
- **THEN** it SHALL raise `ValidationError` rather than defaulting to `"Network"`

#### Scenario: SCN-RULE-017-3 — _rule_ref_values extracts NAT original and translated UIDs without a catalog

- **GIVEN** a NAT rule whose `raw_data` stores object UIDs or `{uid, name}` dicts under `original-source`, `original-destination`, `original-service`, `translated-source`, `translated-destination`, or `translated-service`
- **WHEN** `filter_rulebase()` filters by object/service UID without an object catalog
- **THEN** `_rule_ref_values()` SHALL match the NAT rule against the target UID across both original and translated fields

### Requirement: Algebraic Rulebase Enums, IP Filter Query Union, and Clean Context Typing

**ID**: REQ-RULE-018\
**Intent**: Eliminate unconstrained rulebase string literals, `# type: ignore` context overrides, and tuple-based IP filter dispatch while keeping full `str` / `Literal` compatibility.\
**Non-goals**: Changing Check Point API wire payloads or SmartConsole hierarchical numbering syntax (`REQ-RULE-004`).

Rulebase kinds (`RulebaseKind`), output formats (`RuleFormatKind`), location contexts (`LocationContext`), and IP filter queries (`IpFilterQuery`) SHALL be modeled as closed `StrEnum`s or algebraic unions dispatched via exhaustive `match` + `assert_never`, preserving 100% `str` / `Literal` backward compatibility and eliminating `type: ignore` context overrides.

#### Scenario: SCN-RULE-018-1 — RulebaseKind, RuleFormatKind, and LocationContext preserve str/Literal compatibility without type-ignore overrides

- **GIVEN** `RulebaseKind`, `RuleFormatKind`, and `LocationContext` exported alongside `RulebaseType` and `RuleFormat`
- **WHEN** SDK callers or Pydantic models accept either enum members or legacy string literals (`"access"`, `"model_friendly"`, `"package"`, `"layer"`)
- **THEN** enum members SHALL compare equal to their string values, serialize identically to JSON, and type-check cleanly in `locate_rules_in_snapshot()` without `# type: ignore[arg-type]` overrides
- **AND** invalid format or kind strings SHALL fail Pydantic / enum validation rather than silently passing through

#### Scenario: SCN-RULE-018-2 — Closed IpFilterQuery union parses IPv4/IPv6 addresses, bracketed IPv6 CIDRs, and ranges with strict AF isolation

- **GIVEN** IP filter query terms including IPv4/IPv6 addresses, unbracketed or bracketed IPv6 CIDRs (`[2001:db8::]/32`, `[2001:db8::/32]`), and `first-last` IPv4/IPv6 ranges (including reversed bounds or mixed-AF inputs)
- **WHEN** `filter_numbered_rulebase()` or `rule_matches_filter()` parses and evaluates IP queries via `IpFilterQuery` (`IpAddressQuery | IpCidrQuery | IpRangeQuery`)
- **THEN** single addresses, CIDRs (including bracketed IPv6 forms), and same-family ranges (normalizing reversed bounds) SHALL match overlapping `CPObject` intervals via exhaustive `match` + `assert_never`
- **AND** mixed-family ranges (`10.0.0.1-2001:db8::1`) SHALL fail to parse as `IpFilterQuery`, and IPv4 queries SHALL never cross-match IPv6 objects or vice versa

### Requirement: Fail-Closed Rulebase Paging, Strict Metadata Normalization, and Precise Local Filter Semantics

**ID**: REQ-RULE-019\
**Intent**: Close confirmed bug classes across pagination, collector metadata parsing, synthetic Global-layer attribution, and local rulebase filtering.\
**Non-goals**: Changing `RulebaseRefreshService` dirty-session abort semantics (`REQ-RULE-001`) or `rule_to_cpcrud_operation()` validation rules (`REQ-RULE-016`, `REQ-RULE-017`).

`fetch_paged_rulebase()`, rulebase metadata parsers, and local rulebase filtering SHALL fail closed on boolean pagination limits, non-`dict` HTTP `2xx` responses, and cross-section `rule_uid` drift, merge split sections (by `uid` or positive contiguous split signals) and `objects-dictionary` non-destructively, normalize `nat-policy` / `position` / `is-global`, and eliminate IP substring false positives while normalizing `Any` and rendering negated model-friendly fields.

#### Scenario: SCN-RULE-019-1 — Pager rejects bool limits, non-dict 2xx payloads, and cross-section rule drift while preserving trailing empty sections, split sections, and richer dictionary entries

- **GIVEN** `fetch_paged_rulebase()` invoked with `limit=True`/`False`, a `2xx` response whose `res.data` is not a `dict`, a trailing-probe page (`offset >= total`) returning empty sections with `total: 0`, a duplicate `rule_uid` appearing under a second distinct section, split sections (including unnamed sections carrying `uid` or positive contiguous `from`/`to` split spans) crossing page boundaries, or sparse `objects-dictionary` stubs arriving after richer entries
- **WHEN** `fetch_paged_rulebase()` accumulates and materializes pages
- **THEN** `bool` `limit` values SHALL raise `ValidationError`, non-`dict` `2xx` `res.data` and cross-section `rule_uid` drift SHALL raise a SID-redacted `RuntimeError`, and `bool` `from` / `to` / `to_index` values SHALL be ignored
- **AND** trailing-probe pages at `offset >= total` with empty section nodes and `total: 0` SHALL preserve those trailing section headers without false `total` drift, split sections matching by `uid` or positive split signals SHALL merge into one section without merging distinct adjacent unnamed sections, and sparse `objects-dictionary` stubs SHALL NOT erase richer cached attributes

#### Scenario: SCN-RULE-019-2 — Collector and numbering normalize nat-policy, layer positions, and global-layer metadata consistently across package and synthetic layers

- **GIVEN** raw `show-packages` entries with `nat-policy` set to `"false"` or `{"enabled": false}`, non-numeric or `bool` `position` fields, or `RulebasePackageLayerEntry` rows carrying `is-global` / `domain` metadata inside `raw_data` (or `"Global*"` names)
- **WHEN** collector helpers extract package/layer entries or `_SnapshotNumberingIndex` / `number_package_rulebase()` indexes synthetic package layers
- **THEN** `_has_nat_policy()` SHALL return `False` for `"false"` and `{"enabled": false}`, and layer `position` parsing SHALL ignore `bool` / non-numeric strings without raising `ValueError`
- **AND** `_is_global_layer()` SHALL classify explicit `is-global` / `domain` metadata consistently across collector extraction, synthetic snapshot layers, and package numbering while preserving `"global*"` name-prefix fallback when metadata is absent

#### Scenario: SCN-RULE-019-3 — Local rulebase filtering eliminates IP substring false positives, normalizes explicit Any queries, preserves SmartConsole reference semantics, and renders negated model-friendly output

- **GIVEN** cached rules referencing `Host_10.0.0.10`, `10.0.0.10`, rules with `name="Allow 10.0.0.10"`, rules with empty `source=[]` or `ANY_UID`, and rules with `source_negate`/`destination_negate`/`service_negate=True`
- **WHEN** `filter_numbered_rulebase()`, `rule_matches_filter()`, or `format_rules_model_friendly()` runs for `10.0.0.1`, `src:10.0.0.1`, `src:Any`, or negated rules
- **THEN** IP queries (`10.0.0.1`, `src:10.0.0.1`, `dst:10.0.0.1`) SHALL NOT false-match `Host_10.0.0.10`, `10.0.0.10`, or rule name/comment substrings
- **AND** explicit `Any` / `ANY_UID` queries SHALL match empty `[]` / `ANY_UID` traffic cells without matching `Any` rules on arbitrary IP queries or inverting `*_negate` reference matches, and `format_rules_model_friendly()` SHALL render `NOT (...)` for negated fields

### Requirement: Fail-Closed CachedRulebaseSource Error Policy, Class Contracts, and Property Oracles

**ID**: REQ-RULE-020\
**Intent**: Prevent silent empty/stale rulebases when refresh fails under `force` or cold-cache `smart` modes, and lock down `rulebase` module boundaries and correctness with class contracts and Hypothesis oracles.\
**Non-goals**: Changing `ObjectService` / `ServiceCacheService` refresh error handling (`REQ-CACHE-005`, `REQ-CACHE-007`).

`CachedRulebaseSource` SHALL fail closed with a SID-redacted `RuntimeError` when `cache_mode="force"` or a cold cache receives `RefreshOutcome.failed_domains` and mark warm-cache fallbacks with `sync_status="failed"`, while `CachedRulebaseSource` and `RulebaseRefreshService` SHALL enforce hexagonal class contracts (`INV-RULE-001..003`, `INV-RREF-001..003`), Wave-5 LOC bounds (`<= 700 LOC`), and Hypothesis oracle suites.

#### Scenario: SCN-RULE-020-1 — CachedRulebaseSource fails closed on force and cold-cache smart refresh errors while marking warm-cache fallback as failed

- **GIVEN** `CachedRulebaseSource` invoking `RulebaseRefreshService` where `RefreshOutcome.failed_domains` is non-empty (e.g., dirty session, missing package, HTTP 500, or incomplete pagination) or a persisted `status="failed"` sync state exists for the read's own scope across `cache_mode="force"` or `cache_mode="smart"` / `"smart-fast"` on cold vs. warm caches
- **WHEN** `get_policy_packages()`, `get_package_rulebase()`, `get_layer_rulebase()`, `locate_rules()`, `filter_rulebase()`, or `ensure_and_load_snapshot()` completes
- **THEN** `cache_mode="force"` and cold-cache `"smart"` / `"smart-fast"` calls SHALL raise a SID-redacted `RuntimeError` rather than returning an empty or stale rulebase
- **AND** warm-cache `"smart"` / `"smart-fast"` calls SHALL fall back to the previously synced local cache while surfacing `sync_status="failed"`
- **AND** a domainless `get_policy_packages()` SHALL inspect post-refresh `item_type="packages"` sync states of every resolved target domain, and `_ensure_and_load_package_snapshot()` SHALL rank an explicit `failed` targeted `package:<type>:<uid>` slice above a newer warm `item_type="*"` row on `force` and cold-cache paths, so a concurrent lock-holder's persisted failure fails closed even when the caller's own `RefreshOutcome` reports only skipped domains

#### Scenario: SCN-RULE-020-2 — CachedRulebaseSource and RulebaseRefreshService satisfy hexagonal class contracts, Wave-5 LOC limits, and Hypothesis oracle suites

- **GIVEN** `openspec/contracts/CachedRulebaseSource.yaml`, `openspec/contracts/RulebaseRefreshService.yaml`, `src/arodonata/rulebase/collector.py`, `src/arodonata/rulebase/refresh.py`, and Hypothesis property oracle suites for `pager`, `numbering`, and `filter`
- **WHEN** `scripts/check_contracts.py`, Wave-5 LOC assertions, and the Hypothesis oracle suites execute
- **THEN** `CachedRulebaseSource` (`INV-RULE-001..003`) and `RulebaseRefreshService` (`INV-RREF-001..003`) SHALL satisfy all forbidden-import boundaries and invariant tests, and `collector.py` / `refresh.py` SHALL remain `<= 700 LOC`
- **AND** randomized `page_size` pagination, hierarchical numbering / `locate_rules_in_snapshot` parity, and `filter_numbered_rulebase` / `rule_matches_filter` / IPv4-vs-IPv6 isolation properties SHALL hold across generated snapshots and object graphs
