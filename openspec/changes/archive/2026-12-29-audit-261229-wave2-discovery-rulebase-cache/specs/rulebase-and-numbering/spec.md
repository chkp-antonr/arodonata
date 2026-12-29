# Spec Delta: rulebase-and-numbering

## MODIFIED Requirements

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
