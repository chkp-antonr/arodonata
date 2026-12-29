# Spec Delta: cache-and-sync

## MODIFIED Requirements

### Requirement: ElasticXL Platform, Virtual Switch and Log Server Roles, CPVersion Normalization, and `vs_slot_obj` Linking

**ID**: REQ-CACHE-029\
**Intent**: Align asset role/platform classification, nested MDS version parsing, and cross-domain VSX slot linking with observed R81.20–R82.20 Check Point API payloads.\
**Non-goals**: Live gateway SSH/CPRID route collection target selection (`REQ-TOPO-033`).

`Asset` classification SHALL map `hardware="ElasticXL"` to `elasticxl`, Domain Log Servers (`logging-and-status=True`, `network-policy-management=False`) to `log_server`, unwrap `CPVersion` dicts, correlate `vs_slot_obj` across domains, and classify empty-IP `CpmiVsClusterNetobj`/`CpmiVsNetobj` payloads (`ipv4/ipv6-address`, `ipaddr/6`) with `isBridge=True` or `firewall="NOT_MINUS_INSTALLED"` and no active blades as `virtual_switch` (keeping Bridge VS and stubs as `virtual_system`).

#### Scenario: SCN-CACHE-029-1 — ElasticXL Platform, Domain Log Server Role, and CPVersion Dict Extraction

- **GIVEN** raw Check Point responses containing an ElasticXL gateway (`hardware="ElasticXL"`), a Domain Log Server (`logging-and-status=True`, `secondary=True`, `network-policy-management=False`), and an MDS object whose `version` field is a nested `CPVersion` dict (`{"name": "R82.20", "display-name": "R82.20", "type": "CPVersion"}`)
- **WHEN** `Asset.from_cp_dict()` normalizes and classifies those objects
- **THEN** the ElasticXL asset SHALL receive `platform_family="elasticxl"`
- **AND** the Domain Log Server SHALL receive `asset_role="log_server"` (not `"management_server"`), and the MDS `version` SHALL normalize to `"R82.20"`

#### Scenario: SCN-CACHE-029-2 — Virtual Switch Non-Policy-Target Classification

- **GIVEN** a Legacy VSX Virtual Switch (`CpmiVsClusterNetobj` or `CpmiVsNetobj`) with `ipv4-address=None`, `ipv6-address=None`, and empty `network-security-blades={}`
- **WHEN** `Asset` classification runs
- **THEN** the asset SHALL receive `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`

#### Scenario: SCN-CACHE-029-3 — Cross-Domain `vs_slot_obj` Asset Correlation

- **GIVEN** a cross-domain Virtual System (`CpmiVsClusterNetobj` with `parent_asset_id=None` in `Dom-App`) and a corresponding standalone `vs_slot_obj` asset linked to the parent VSX chassis in `Dom-Core`
- **WHEN** `VSXRelationshipManager.reconcile_cross_domain()` reconciles cached assets across domains for that management server
- **THEN** the cross-domain Virtual System SHALL receive the parent VSX chassis's `parent_uid`, `parent_name`, `parent_id`, and `parent_asset_id`
- **AND** the `vs_slot_obj` stub SHALL remain excluded from `is_policy_target=True`

#### Scenario: SCN-CACHE-029-4 — CPMI show-generic-objects L2 Virtual Switch classification guards Bridge-mode L2 Firewall VS and minimal stubs

- **GIVEN** CPMI `show-generic-objects` payloads for (1) an L2 Virtual Switch (`isBridge=True`, `firewall="NOT_MINUS_INSTALLED"`, `ipaddr=""`, absent `network-security-blades`), (2) a Bridge-mode L2 Firewall VS (`isBridge=True` with `firewall="INSTALLED"`, `firewall=True`, unrecognized `firewall`, active `network-security-blades`, or non-empty `ipaddr`), and (3) a minimal L3 VS stub lacking IP, `isBridge`, `firewall`, and `network-security-blades`, plus pre-existing cached VS rows
- **WHEN** `Asset` classification, `VSXRelationshipManager` generic-object merging, or cache read hydration runs
- **THEN** the CPMI L2 Virtual Switch SHALL classify (and reclassify upon generic-object merge or cache read) as `asset_role="virtual_switch"`, `is_policy_target=False`, and `is_execution_target=False`
- **AND** both the Bridge-mode L2 Firewall VS (including unrecognized `firewall` values) and the minimal L3 VS stub SHALL classify as `asset_role="virtual_system"` (`is_policy_target=True`)
- **AND** `get_assets(roles=["virtual_switch"])` and `get_assets(is_policy_target=False)` SHALL admit pre-upgrade VS child rows persisted with `asset_role="virtual_system"` as SQL candidates so read hydration self-heals them, while healed rows SHALL be excluded from `roles=["virtual_system"]` and `is_policy_target=True` results by post-hydration filtering

### Requirement: Discovery Failure Visibility, SQL-Pushed Inventory Filters, SQLite Listener Cleanup, and Lossless CPObject Mapping

**ID**: REQ-CACHE-030\
**Intent**: Prevent partial/cached domain rows from hiding `show-domains` failures, ensure `limit` applies after SQL filtering and `WriteSession` overlay merges, avoid mutating SQLAlchemy listeners on external SQLite engines, and preserve `CPObject` application-site/metadata fields on direct cache writes.\
**Non-goals**: Altering `DomainSyncCoordinator` smart TTL calculations (`REQ-CACHE-004`).

`collect_discovery_failures()` SHALL surface failed System Data discovery unless all requested domains resolved cleanly; inventory getters SHALL push filters into SQL and apply `limit` after overlay merges; `DatabaseManager` SHALL NEVER attach or remove SQLAlchemy `connect` or `checkout` listeners on external SQLite engines; and `_cp_object_to_row()` SHALL preserve `CPObject` fields in `raw_data`.

#### Scenario: SCN-CACHE-030-1 — collect_discovery_failures reports failed show-domains even with preserved cached domains

- **GIVEN** an MDS server whose System Data `domains` sync state is `status="failed"` while previously cached or partial page-1 domains remain in `arodonata_domains`
- **WHEN** a non-`"cache"` sync calls `collect_discovery_failures()` without an all-satisfied explicit domain subset
- **THEN** `collect_discovery_failures()` SHALL include `f"{mgmt_name}:{SYSTEM_DOMAIN_KEY}"` in `failed_domains` and emit `DomainSyncFailedEvent` while still allowing sync over preserved domains
- **AND** `resolve_target_domains()` SHALL synthesize lightweight placeholder `DomainInfo` rows only under `mode="cache"`, so live-sync modes (`smart`, `smart-fast`, `force`) resolve zero domains after a cold discovery failure
- **AND** synthesized `domain:{mgmt_name}:{name}` placeholder rows SHALL never count as cleanly resolved explicit domains when evaluating the all-satisfied early return

#### Scenario: SCN-CACHE-030-2 — Inventory getters push filters into SQL and defer limit until after WriteSession overlay merge

- **GIVEN** cached assets/objects/services across multiple roles, platforms, and `"Global"` alongside an active `WriteSession` overlay
- **WHEN** `get_assets(roles=..., platforms=..., limit=...)` or `get_objects(include_global=False, limit=...)` / `get_services(...)` runs
- **THEN** `roles`, `platforms`, and `exclude_global` SHALL be evaluated in SQL before `LIMIT` and final `limit` truncation SHALL happen after merging active `WriteSession` overlay entries

#### Scenario: SCN-CACHE-030-3 — DatabaseManager detaches SQLite connect listener on close and CPObject round-trips losslessly

- **GIVEN** an external SQLite `AsyncEngine` shared across multiple `DatabaseManager` lifecycles with a sibling `connect` listener, or a `CPObject` constructed directly with `primary_category`/`url_list`/`description`/`groups` without `raw_data`
- **WHEN** `DatabaseManager` initializes, executes queries, and closes, or `_cp_object_to_row()` / `_row_to_cp_object()` round-trips the object
- **THEN** `DatabaseManager` SHALL attach and remove zero `connect`/`checkout` listeners on `external_engine.sync_engine` before, during, and after its lifecycle without disturbing sibling listeners
- **AND** `_cp_object_to_row()` SHALL populate canonical Check Point `raw_data` keys so all application-site and metadata fields survive cache round-trips
