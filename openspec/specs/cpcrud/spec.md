# CPCRUD Declarative Policy-as-Code Engine Specification

## Purpose

Defines the declarative, idempotent Check Point Policy-as-Code CRUD service (`CPCRUDService`, `ArodonataClient.cpcrud`) and shorthand expression helpers for offline template validation, conflict-aware planning (`Plan`), dedicated-session execution and session staging (`ApplyReport`), and compensating rollback template generation across Security Management and MDSM domains.

## Requirements

### Requirement: Offline Template Schema Validation

**ID**: REQ-CPCRUD-001\
**Intent**: Reject malformed templates on the client before opening sessions or touching cache.\
**Non-goals**: Semantic or state-level conflicts (handled during planning, not schema validation).

`CPCRUDService.validate()` SHALL validate YAML/JSON templates against `checkpoint_ops_schema.json` (or `cpcrud_schema_path`) without making network or database calls.

#### Scenario: SCN-CPCRUD-001-1 — Invalid template returns errors offline

- **GIVEN** a template violating `checkpoint_ops_schema.json`
- **WHEN** `validate(template)` is called
- **THEN** it SHALL return a non-empty list of human-readable validation error strings
- **AND** perform zero API or database calls

### Requirement: Shorthand Object, Range, Domain, and Wildcard Application Expression Parsing

**ID**: REQ-CPCRUD-002\
**Intent**: Allow concise IP, address-range, DNS-domain, service, group, and wildcard-domain expressions with configurable naming conventions.\
**Non-goals**: Resolving live Check Point object conflicts or server-side existence (handled during planning).

`arodonata.cpcrud` SHALL parse shorthand host, network, full or compressed-octet address-range, DNS-domain, service, inline group, and wildcard application expressions (`*domain` and `*.domain`) into canonical CPCRUD specifications using `NamingPrefixes` for newly created object names while preserving legacy defaults.

#### Scenario: SCN-CPCRUD-002-1 — Compressed same-subnet IPv4 address-range naming and shorthand range input

- **GIVEN** `NamingPrefixes` configured with `address_range="Range_"`, `range_separator="_"`, and `compress_range_same_subnet=True`
- **WHEN** an expression or range object specifies `10.1.1.1` through `10.1.1.9` (including shorthand `10.1.1.1-9`) or a cross-`/24` range `10.1.1.1` through `10.1.2.9`
- **THEN** range parsing SHALL resolve bounds `("10.1.1.1", "10.1.1.9")` for `10.1.1.1-9`
- **AND** `format_address_range("10.1.1.1", "10.1.1.9")` SHALL return `"Range_10.1.1.1_9"`
- **AND** `format_address_range("10.1.1.1", "10.1.2.9")` across distinct `/24` prefixes SHALL return `"Range_10.1.1.1_10.1.2.9"`

#### Scenario: SCN-CPCRUD-002-2 — Legacy default NamingPrefixes behavior remains backward compatible

- **GIVEN** `NamingPrefixes()` instantiated with default arguments
- **WHEN** default object names are formatted
- **THEN** `format_host("10.1.1.1")` SHALL return `"Host_10.1.1.1"`
- **AND** `format_network("10.1.1.0", 24)` SHALL return `"Net_10.1.1.0_24"`
- **AND** `format_address_range("10.1.1.1", "10.1.1.9")` SHALL return `"IPR_10.1.1.1-10.1.1.9"`
- **AND** `format_group("WebServers")` SHALL return `"grpWebServers"`

#### Scenario: SCN-CPCRUD-002-3 — Wildcard application expressions normalize both leading-star and star-dot syntax

- **GIVEN** `NamingPrefixes(app_site="Site_", app_site_wildcard_marker="_")`
- **WHEN** an operator supplies `*chinacloudapi.cn` or `*.chinacloudapi.cn`
- **THEN** `format_app_site("chinacloudapi.cn", is_wildcard=True)` SHALL return `"Site__chinacloudapi.cn"` containing no `*` character
- **AND** the parsed `application-site` specification SHALL emit `primary-category: "Custom_Application_Site"`, `urls-defined-as-regular-expression: true`, and `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]`

#### Scenario: SCN-CPCRUD-002-4 — Group suffix and DNS domain shorthand expressions

- **GIVEN** `NamingPrefixes(group="", group_suffix="_Grp")`
- **WHEN** `format_group("AppAccess")` formats a group name or `.abc.com` is parsed as an object expression
- **THEN** `format_group("AppAccess")` SHALL return `"AppAccess_Grp"` without duplicating the suffix if already ending in `"_Grp"`
- **AND** `.abc.com` SHALL parse as `type: "dns-domain"`, `name: ".abc.com"`, and `is_sub_domain: true`

### Requirement: Two-Axis Conflict Resolution and Idempotent Planning

**ID**: REQ-CPCRUD-003\
**Intent**: Produce deterministic, side-effect-free execution plans that resolve name and value conflicts safely and fail closed on state-read errors.\
**Non-goals**: Opening write sessions or mutating Check Point state (handled during plan execution).

`CPCRUDService.plan()` SHALL record a `sid`-redacted `DomainStamp` per domain before state lookups, inspect domain state via an isolated per-run cache-first view gated by domain head freshness while maintaining intra-plan virtual overlay coherency across creations, updates, renames, and deletions, enforce the CPCRUD `type` allowlist and unique operation `id`s, evaluate `NameConflictPolicy` and `IpConflictPolicy`, compute `FieldChange` diffs, and return a deterministic `Plan`.

#### Scenario: SCN-CPCRUD-003-1 — Re-planning an already-applied template yields UNCHANGED or REUSE

- **GIVEN** a target domain where all desired objects, services, and rules already exist with matching attributes
- **WHEN** `CPCRUDService.plan(template)` runs against that domain
- **THEN** every `PlannedAction` SHALL have `Outcome.UNCHANGED` or `Outcome.REUSE`
- **AND** executing the resulting `Plan` in `apply()` SHALL require zero API write operations

#### Scenario: SCN-CPCRUD-003-2 — Value conflict with create_new auto-names object using NamingPrefixes

- **GIVEN** `on_ip_conflict="create_new"` is active
- **WHEN** a host, network, address-range, or service operation encounters an IP, subnet, range, or port/protocol match under a different name
- **THEN** `CPCRUDService.plan()` SHALL generate a convention-compliant name using `NamingPrefixes` (`Host_`, `Net_`, `IPR_`, `TCP_`, `UDP_`, `ICMP_` by default)

#### Scenario: SCN-CPCRUD-003-3 — Failed state lookup produces ERROR action rather than false CREATE

- **GIVEN** a domain where `show-last-published-session` fails, or a cache or API lookup (`dns-domain` leading-dot retry, name/IP lookup, service listing, rulebase read, or `where-used`) fails or returns `paging_inconsistent`
- **WHEN** `CPCRUDService.plan(template)` evaluates operations in that domain
- **THEN** it SHALL NOT treat the failure as "not found"
- **AND** it SHALL plan an `Outcome.ERROR` action (`lookup failed, nothing planned (re-plan to retry): ...`) with `sid`-redacted details
- **AND** it SHALL execute zero writes for that action and mark dependent actions as `skipped_dependency`

#### Scenario: SCN-CPCRUD-003-4 — Cache-first object and service lookups gated by exact domain head stamp

- **GIVEN** a target domain whose head `DomainStamp` (`last_published_at` and `last_session_uid`) was read at the start of `CPCRUDService.plan()`
- **WHEN** `plan()` looks up a `host`, `network`, `address-range`, `dns-domain`, `group`, or service
- **THEN** it SHALL read from the cached object or service store ONLY while the domain's stored sync state for that specific `(scope, item_type)` matches `DomainStamp.last_published_at` and `DomainStamp.last_session_uid`
- **AND** it SHALL fall back to live API queries otherwise

#### Scenario: SCN-CPCRUD-003-5 — Duplicate template operation IDs or unknown object types rejected

- **GIVEN** a template containing two operations with the same `id` or an `object_type` outside the canonical CPCRUD allowlist
- **WHEN** `CPCRUDService.plan(template)` runs
- **THEN** it SHALL raise `ValidationError` (or record a validation failure) rather than silently overwriting action results or constructing arbitrary `show-<type>` / `add-<type>` commands

#### Scenario: SCN-CPCRUD-003-6 — Intra-plan virtual overlay coherency across same-template updates, renames, and deletions

- **GIVEN** a template containing multiple sequential operations targeting the same `group`, `service-group`, network object (`host`, `network`, `application-site`, `dns-domain`), or service (`service-tcp`, `service-icmp`)
- **WHEN** an earlier step updates attributes, members, or name (`new-name`) or deletes an entity, and a subsequent step in the same `plan()` run looks up, modifies, deletes, or checks value conflicts against that entity or its prior/new values
- **THEN** `Planner` and `HybridStateReader` SHALL reflect the post-update model (including `group` and `service-group` members/metadata, object/service values, and renamed names) or deletion tombstone in the virtual overlay
- **AND** same-template updates or deletions of an earlier `CREATE` SHALL emit valid wire `"name"` identifiers instead of synthetic `"planned:"` UIDs
- **AND** a `set` targeting a virtually deleted entity SHALL fail closed with `Outcome.ERROR`, while a repeat identical update SHALL yield `Outcome.UNCHANGED`

#### Scenario: SCN-CPCRUD-003-7 — Collision-Disambiguated Synthetic UIDs Keep Rename-Recreation Overlays Coherent

- **GIVEN** a template that creates a rule `R1` in a layer, renames it to `R2`, creates a second rule named `R1` in the same plan, and then updates `R2` (or the entity equivalent `add H1` -> `rename H1->H2` -> `add H1` -> `set H2`)
- **WHEN** `Planner.decide()` allocates synthetic `planned:` UIDs and merges the intra-plan virtual overlay
- **THEN** the second creation SHALL receive a deterministic `#N`-suffixed synthetic UID that collides with no recorded virtual or deleted overlay UID, and non-colliding synthetic UIDs SHALL remain byte-identical
- **AND** both the renamed `R2`/`H2` and the recreated `R1`/`H1` SHALL stay visible in overlays and `depends_on` SHALL reference the exact owning `CREATE` action registered from the actually created virtual UID instead of a reconstructed `planned:<type>:<name>` key

### Requirement: Targeted Cold-Cache Value Conflict Lookups via show-objects

**ID**: REQ-CPCRUD-004\
**Intent**: Avoid expensive full-domain object and service pagination when planning against empty or stale domain caches.\
**Non-goals**: Cold-cache ICMP service value lookups (`REQ-CPCRUD-005`) or background cache synchronization.

When a domain's object or service cache slice is absent or stale during `CPCRUDService.plan()`, value-conflict lookups for `host`, `network`, `address-range`, `service-tcp`, and `service-udp` operations SHALL query `show-objects` (`type`, `filter`, `ip-only`) with exact attribute verification and intra-plan overlays instead of paginating `show-hosts`, `show-networks`, `show-services-tcp`, or `show-services-udp`.

#### Scenario: SCN-CPCRUD-004-1 — Cold-cache host and TCP service conflict checks avoid full domain listing

- **GIVEN** a target domain whose object and service cache slices are empty
- **WHEN** `CPCRUDService.plan()` evaluates `add` or `present` operations for a `host` (`10.20.30.40`) and a `service-tcp` (`port: "8443"`)
- **THEN** it SHALL query `show-objects` (`type="host"`, `filter="10.20.30.40"`, `ip-only=True`) and `show-objects` (`type="service-tcp"`, `filter="8443"`)
- **AND** it SHALL filter returned candidates by exact IP/port/protocol equality while merging intra-plan virtual additions and deletions
- **AND** it SHALL execute zero full-domain `show-hosts` or `show-services-tcp` queries

#### Scenario: SCN-CPCRUD-004-2 — Substring filter candidates are verified by exact value match

- **GIVEN** `show-objects` (`type="service-tcp"`, `filter="80"`) returns both `TCP_80` (`port="80"`) and `TCP_8080` (`port="8080"`)
- **AND** `show-objects` (`type="network"`, `filter="10.10.0.0"`, `ip-only=True`) returns both `10.10.0.0/24` and `10.10.0.0/16`
- **WHEN** `CPCRUDService.plan()` evaluates a value-conflict lookup for TCP port `"80"` or subnet `10.10.0.0/24`
- **THEN** it SHALL match only the candidate with exact `(port="80", protocol)` or exact `(subnet4="10.10.0.0", mask_length4=24)` equality

#### Scenario: SCN-CPCRUD-004-3 — Graceful fallback when custom ApiPort adapter does not implement show-objects

- **GIVEN** a cold-cache value lookup during `CPCRUDService.plan()`
- **WHEN** a custom or legacy `ApiPort` adapter returns `generic_err_command_not_recognized` for `show-objects`, or returns `paging_inconsistent` or a transport/API failure
- **THEN** `generic_err_command_not_recognized` SHALL fall back to type-scoped `show-hosts` / `show-networks` / `show-address-ranges` / `show-services-*` listing
- **AND** genuine API failures or `paging_inconsistent` errors SHALL still fail closed as `Outcome.ERROR` (`StateLookupError`)

### Requirement: Single-Page Cold-Cache ICMP Service Value Lookups

**ID**: REQ-CPCRUD-005\
**Intent**: Match built-in and custom ICMP services reliably on cold cache where `show-objects` text filters miss non-numeric names such as `echo-request`.\
**Non-goals**: Host, network, address-range, TCP, or UDP cold-cache lookups via `show-objects` (`REQ-CPCRUD-004`).

When a domain's service cache slice is absent or stale during `CPCRUDService.plan()`, ICMP value-conflict lookups SHALL query single-page `show-services-icmp` and `show-services-icmp6` listings (memoized per domain) instead of numeric text filtering on `show-objects`.

#### Scenario: SCN-CPCRUD-005-1 — Cold-cache ICMP lookup matches built-in services without numeric text filter

- **GIVEN** a target domain on cold cache where built-in `echo-request` does not contain `"8"` in its name
- **WHEN** `CPCRUDService.plan()` evaluates `add` or `present` for a `service-icmp` (`icmp-type: 8`, `icmp-code: 0`)
- **THEN** it SHALL query `show-services-icmp` (memoized per domain within the `plan()` run)
- **AND** it SHALL match `echo-request` by exact `(icmp_type, icmp_code)` equality

### Requirement: Declarative Lifecycle Support for Check Point Application-Site Objects

**ID**: REQ-CPCRUD-006\
**Intent**: Manage custom Check Point `application-site` objects end-to-end across validation, planning, rule references, and rollback.\
**Non-goals**: Incremental `url-list` add/remove patching and cross-name URL-list reuse (`REQ-CPCRUD-007`).

`CPCRUDService` SHALL validate, read, diff, plan (`add-application-site`, `set-application-site`, `delete-application-site`), and generate compensating `inverse()` rollback operations for Check Point `application-site` objects declared in `objects`, `services`, or `operations` sections, including `url-list` and `urls-defined-as-regular-expression` fields.

#### Scenario: SCN-CPCRUD-006-1 — Schema and semantic validation of application-site operations

- **GIVEN** an `application-site` operation in `objects`, `services`, or `operations` with `name`, `primary-category` (or `primary_category`), `url-list` (or `url_list`), and `urls-defined-as-regular-expression` (or `urls_defined_as_regular_expression`)
- **WHEN** `CPCRUDService.validate()` or `CPCRUDService.plan()` evaluates `application-site` operations
- **THEN** static validation SHALL succeed when `url-list` or `application-signature` is present, and reject `action="add"` operations omitting both
- **AND** static validation SHALL allow `present` metadata updates through, while `CPCRUDService.plan()` SHALL reject absent `present` targets that omit both `url-list` and `application-signature`

#### Scenario: SCN-CPCRUD-006-2 — Planning creation of a new regex application-site object

- **GIVEN** an absent `application-site` (`name: "Site_baidu.com"`, `primary-category: "Custom_Application_Site"`, `url-list: ["\\/baidu\\.com", "\\.baidu\\.com"]`, `urls-defined-as-regular-expression: true`)
- **WHEN** `CPCRUDService.plan()` evaluates a `present` or `add` operation for that object
- **THEN** it SHALL produce a `PlannedAction` with `Outcome.CREATE` and command `"add-application-site"`
- **AND** the action payload SHALL contain `"name"`, `"primary-category"`, `"url-list"`, and `"urls-defined-as-regular-expression": true`
- **AND** it SHALL register the resolved name for downstream `access-rule` `service` references

#### Scenario: SCN-CPCRUD-006-3 — Existing application-site with identical URL list and regex flag is planned as UNCHANGED

- **GIVEN** an `application-site` whose target name already exists in the domain with the same `primary-category`, the same set of URLs in `url-list`, and the same `urls-defined-as-regular-expression` boolean
- **WHEN** `CPCRUDService.plan()` evaluates the operation
- **THEN** it SHALL produce `Outcome.UNCHANGED` requiring zero write calls during `apply()`

#### Scenario: SCN-CPCRUD-006-4 — Existing application-site with different URL list respects NameConflictPolicy

- **GIVEN** an `application-site` whose target name already exists in the domain with a different `url-list` or `urls-defined-as-regular-expression` value
- **WHEN** `CPCRUDService.plan()` evaluates the operation under `on_name_conflict="error"` or `on_name_conflict="update"`
- **THEN** it SHALL produce `Outcome.ERROR` reporting `differs on [url-list]` when `on_name_conflict="error"`
- **AND** it SHALL produce `Outcome.UPDATE` with command `"set-application-site"` when `on_name_conflict="update"`

#### Scenario: SCN-CPCRUD-006-5 — Inverse rollback template restores or deletes application-site objects

- **GIVEN** a `Plan` (and optional `ApplyReport`) containing `CREATE`, `UPDATE`, or `DELETE` actions on `application-site` objects
- **WHEN** `CPCRUDService.inverse()` is called
- **THEN** it SHALL generate the corresponding compensating `delete`, `set`, or `add` `application-site` operation preserving `primary-category`, `url-list`, `urls-defined-as-regular-expression`, and `description`
- **AND** it SHALL order those operations after any dependent `access-rule` rollbacks

### Requirement: Incremental URL-List Updates and Value Reuse for Application-Site Objects

**ID**: REQ-CPCRUD-007\
**Intent**: Support safe partial `url-list` updates without clobbering concurrent entries and reuse existing `application-site` objects matching by URL set.\
**Non-goals**: Full-object creation, replacement, and deletion lifecycles for `application-site` (`REQ-CPCRUD-006`).

`CPCRUDService.plan()` SHALL accept `{"add": [...], "remove": [...]}` deltas on `application-site` `url-list` fields, compute idempotent `set-application-site` diffs, reject removals that leave `url-list` empty without `application-signature` (`DiffSafetyError` / `Outcome.ERROR`), and reuse pre-existing `application-site` objects matching by normalized URL list regardless of name.

#### Scenario: SCN-CPCRUD-007-1 — Adding and removing regex entries on an existing application-site

- **GIVEN** an existing `application-site` `"Site__chinacloudapi.cn"` containing `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]`
- **WHEN** `CPCRUDService.plan()` evaluates an update with `url-list: {"add": ["\\.partner\\.cn"], "remove": ["\\/chinacloudapi\\.cn"]}`
- **THEN** it SHALL produce `Outcome.UPDATE` (`set-application-site`) carrying the merged post-delta `url-list` (`["\\.chinacloudapi\\.cn", "\\.partner\\.cn"]`)
- **AND** it SHALL record a `FieldChange` capturing the prior and updated URL lists

#### Scenario: SCN-CPCRUD-007-2 — Removing the last URL from an application-site without an application signature fails closed

- **GIVEN** an existing `application-site` that lacks `application-signature`
- **WHEN** `CPCRUDService.plan()` evaluates a `url-list: {"remove": [...]}` delta that removes every remaining URL entry
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) explaining that an `application-site` cannot have an empty `url-list` without an `application-signature`

#### Scenario: SCN-CPCRUD-007-3 — Legacy-named application-site with identical URL list is reused on value conflict

- **GIVEN** `on_ip_conflict="reuse"` is active and an existing `application-site` `"Custom_ChinaCloud"` already holds `url-list: ["\\/chinacloudapi\\.cn", "\\.chinacloudapi\\.cn"]` with matching regex flag
- **WHEN** `CPCRUDService.plan()` evaluates `"Site__chinacloudapi.cn"` with that identical `url-list` and regex flag
- **THEN** it SHALL produce `Outcome.REUSE` resolving `"Site__chinacloudapi.cn"` to `"Custom_ChinaCloud"` without renaming or duplicating the existing object

### Requirement: Rule Identity Matching, Cleanup-Aware Positioning, and NAT Sentinels

**ID**: REQ-CPCRUD-008\
**Intent**: Match existing policy and NAT rules idempotently and prevent `"bottom"` insertions from landing below terminal cleanup rules.\
**Non-goals**: Incremental list-cell `add`/`remove` patching and anti-`"Any"`-widening guards (`REQ-CPCRUD-009`).

`CPCRUDService.plan()` SHALL resolve access, HTTPS, threat-prevention, and NAT rules by explicit key (`uid`, `name`, `rule_number`) or by traffic tuple, support cleanup-rule-aware `"bottom"` positioning, and normalize Check Point NAT `"Original"` and `"Any"` sentinel UIDs (`NAT_ORIGINAL_OBJECT_UID`, `NAT_ANY_OBJECT_UID`).

#### Scenario: SCN-CPCRUD-008-1 — Cleanup-aware bottom rule placement

- **GIVEN** a rulebase layer or section whose last rule is an `Any / Any / Any` cleanup rule
- **WHEN** `CPCRUDService.plan()` evaluates a new rule with `position="bottom"` or `position={"bottom": "<section>"}`
- **THEN** it SHALL anchor the new rule at `{"above": "<cleanup_rule_uid>"}` instead of placing it after the cleanup rule

#### Scenario: SCN-CPCRUD-008-2 — NAT rule traffic matching with Original sentinel normalization

- **GIVEN** a live NAT rulebase where Check Point dereferences untranslated fields to the `"Original"` sentinel UID (`NAT_ORIGINAL_OBJECT_UID`)
- **WHEN** a NAT rule with empty or `"Original"` `translated-*` fields is planned against that rulebase
- **THEN** `CPCRUDService.plan()` SHALL match `NAT_ORIGINAL_OBJECT_UID` as equivalent to no translation so re-applying the template reports `Outcome.UNCHANGED` rather than creating a duplicate rule

### Requirement: Incremental List-Cell Patching and Anti-Any-Widening Guards for Policy Rules

**ID**: REQ-CPCRUD-009\
**Intent**: Enable targeted member additions and removals on policy rule cells while preventing accidental rule widening to `"Any"` or silent rule creation.\
**Non-goals**: Rule position anchoring and NAT `"Original"` sentinel normalization (`REQ-CPCRUD-008`).

`CPCRUDService` SHALL support `{"add": [...], "remove": [...]}` deltas on list-valued policy rule fields (`source`, `destination`, `service`, `protected-scope`, `site-category`, `install-on`), enforce target existence on `set`/`update` and delta operations, block unsafe `"Any"` widening or collision (`DiffSafetyError` / `Outcome.ERROR`), generate `inverse()` rollbacks, and replicate these behaviors in `FileReplayApiMock`.

#### Scenario: SCN-CPCRUD-009-1 — Adding and removing sources, destinations, and services in an existing access rule

- **GIVEN** `"Host_10.1.1.1"` is created earlier in the same template and an `access-rule` exists in the target layer
- **WHEN** `CPCRUDService.plan()` evaluates `operation: "set"` with `uid` (or `name`/`rule_number`), `source: {"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}`, and `service: {"add": ["TCP_8443"]}`
- **THEN** it SHALL plan `Outcome.UPDATE` (`set-access-rule`) with `depends_on` referencing the `"Host_10.1.1.1"` create action
- **AND** the wire payload SHALL carry incremental `{"add": ["Host_10.1.1.1"], "remove": ["Host_10.0.0.5"]}` on `source` and `{"add": ["TCP_8443"]}` on `service`
- **AND** `CPCRUDService.inverse()` (`build_inverse_template()`) SHALL generate a compensating `set-access-rule` restoring the dereferenced `prior_state`

#### Scenario: SCN-CPCRUD-009-2 — Removing all remaining objects from a rule traffic or install cell is rejected to prevent Any widening

- **GIVEN** an existing policy rule with members in `source`, `destination`, `service`, `protected-scope`, `site-category`, or `install-on`
- **WHEN** `CPCRUDService.plan()` evaluates an incremental `{"remove": [...]}` patch that would leave that cell empty
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) refusing to empty the cell so Check Point cannot implicitly widen the rule to `"Any"`

#### Scenario: SCN-CPCRUD-009-3 — Adding specific objects to a rule cell currently set to Any requires explicit removal of Any

- **GIVEN** an existing policy rule with `source: ["Any"]`
- **WHEN** `CPCRUDService.plan()` evaluates `source: {"add": ["Host_10.1.1.1"]}` without `"Any"` in `remove`
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) requiring `"Any"` to be removed explicitly when narrowing a rule cell
- **AND** when `"Any"` IS explicitly listed in `remove`, `FieldChange.removed_items` SHALL record `["Any"]` while stripping `"Any"` from the Check Point wire `remove` array

#### Scenario: SCN-CPCRUD-009-4 — Adding Any via an incremental rule delta is rejected

- **GIVEN** an existing policy rule
- **WHEN** `CPCRUDService.plan()` evaluates an incremental `{"add": ["Any"]}` delta on a list-valued policy rule cell
- **THEN** it SHALL emit `Outcome.ERROR` (`DiffSafetyError`) refusing to add `"Any"` incrementally

#### Scenario: SCN-CPCRUD-009-5 — Unmatched rule with incremental cell deltas fails closed under any verb

- **GIVEN** no existing rule matches the target selector in the domain layer
- **WHEN** `CPCRUDService.plan()` evaluates a policy rule carrying `{"add": ...}` or `{"remove": ...}` cell deltas under `operation: "present"`, omitted `operation`, or `operation: "set"`
- **THEN** it SHALL emit `Outcome.ERROR` instead of falling back to `Outcome.CREATE` with `"Any"` traffic cells

#### Scenario: SCN-CPCRUD-009-6 — Explicit set or update operation targeting a missing rule, group, object, or service fails closed

- **GIVEN** a target rule, group, service, or object that does not exist in the domain
- **WHEN** `CPCRUDService.plan()` evaluates an operation with `operation: "set"` or `operation: "update"`
- **THEN** it SHALL emit `Outcome.ERROR` reporting that the target does not exist rather than creating a new rule or object

#### Scenario: SCN-CPCRUD-009-7 — FileReplayApiMock applies incremental url-list and rule cell updates faithfully

- **GIVEN** an active work session in `FileReplayApiMock`
- **WHEN** `FileReplayApiMock` processes `set-application-site` or `set-*-rule` with `{"add": [...], "remove": [...]}` patches or list replacements
- **THEN** subsequent reads and `show-changes` inside the emulator SHALL reflect the updated URL list or dereferenced rule traffic members accurately

### Requirement: Dedicated-Session Plan Execution and Stale-Plan Safeguards

**ID**: REQ-CPCRUD-010\
**Intent**: Execute planned writes atomically per domain only while the domain head matches the planned snapshot and guarantee session cleanup on failure.\
**Non-goals**: Retaining unpublished sessions for external approval or adopting staged sessions (`REQ-CPCRUD-011`).

`CPCRUDService.apply()` and `stream_apply()` SHALL execute only allowlisted `(object_type, operation)` commands in an isolated `WriteSession` per domain (defaulting omitted session names to `arodonata-cpcrud*`), re-verify the `DomainStamp` head before each pass and pre-`publish`, shield `discard` before `logout` on any `BaseException`, and invalidate domain caches post-`publish`.

#### Scenario: SCN-CPCRUD-010-1 — Stale plan abort when domain published after planning

- **GIVEN** a `Plan` recording a `DomainStamp` for a target domain
- **WHEN** `apply(plan, force=False)` or `stream_apply(plan, force=False)` runs on the initial pass, on any `retry_remaining` pass, or pre-`publish`
- **AND** the domain's `show-last-published-session` UID or `last_published_at` differs from `DomainStamp` (including `None -> published` or unreadable head)
- **THEN** `CPCRUDService` SHALL mark all remaining actions in that domain as `Outcome.PLAN_STALE`
- **AND** it SHALL discard any uncommitted write session if staleness is detected pre-`publish`
- **AND** it SHALL publish zero writes in that domain

#### Scenario: SCN-CPCRUD-010-2 — Forged or unlisted action command rejected before execution

- **GIVEN** a `Plan` containing a `PlannedAction` whose `(object_type, operation)` is outside the canonical CPCRUD command allowlist or whose `command` field disagrees with that allowlist
- **WHEN** `apply(plan)` or `stream_apply(plan)` is called
- **THEN** `CPCRUDService` SHALL raise `ValidationError` before opening a session or sending any Web API call

#### Scenario: SCN-CPCRUD-010-3 — Unhandled exception, cancellation, or publish failure discards uncommitted session before logout

- **GIVEN** an open domain write session during `apply()` or `stream_apply()` (unless `no_publish=True` and `keep_session=True` completed cleanly or recorded the staged session prior to error)
- **WHEN** an unhandled exception, `asyncio.CancelledError`, or `publish` transport/task failure occurs
- **THEN** `CPCRUDService` SHALL shield `discard` followed by `logout_sid` in `finally` so no uncommitted changes or object locks remain orphaned on the management server
- **AND** when `keep_session=True` is active, any opened staged session SHALL be recorded as soon as the session is created

#### Scenario: SCN-CPCRUD-010-4 — Post-publish domain cache invalidation and retry_remaining folding

- **GIVEN** `apply()` publishes changes in a domain or runs additional passes when `retry_remaining > 0`
- **WHEN** a domain `publish` succeeds or retry passes execute remaining failed actions
- **THEN** `client.invalidate_domain(mgmt_name, domain_name)` SHALL be called after `publish` so subsequent reads re-synchronize the domain
- **AND** each `retry_remaining` pass SHALL re-verify domain head freshness (never forcing `force=True` automatically) and fold its `ApplyReport` into the cumulative `ApplyReport`

### Requirement: Non-Disruptive Staged Session Retention, Adoption, Publish, and Discard

**ID**: REQ-CPCRUD-011\
**Intent**: Support external review and delayed commit/rollback of staged Web API sessions without disrupting SmartConsole or foreign administrator sessions.\
**Non-goals**: Immediate single-pass `apply()` publication (`REQ-CPCRUD-010`) or compensating template generation (`REQ-CPCRUD-012`).

`CPCRUDService` and `ArodonataClient` SHALL support `no_publish=True, keep_session=True` session staging (`arodonata-cpcrud-staged`) and `publish_staged_session`, `stream_publish_staged_session`, and `discard_staged_session` adoption only after `show-session` provenance verification, defaulting to non-disruptive `take-over-session` and disconnecting active sessions only under explicit `force_disconnect=True`.

#### Scenario: SCN-CPCRUD-011-1 — Keep-session staging mode preserves unpublished session for external workflow

- **GIVEN** an executable `Plan`
- **WHEN** `apply(plan, no_publish=True, keep_session=True)` or `stream_apply(plan, no_publish=True, keep_session=True)` is called
- **THEN** `CPCRUDService` SHALL assign a default `arodonata-cpcrud-staged` session name when none was supplied
- **AND** it SHALL leave the dedicated write session open without publishing
- **AND** it SHALL record `StagedSessionInfo` (`sid`, `server_ip`, `session_uid`, `session_name`, `sid` redacted in `repr()`/logs) in `ApplyReport.staged_sessions` and the internal `Executor._staged_sessions` LRU registry (256 entries) upon creation
- **AND** `stream_apply()` SHALL emit a `StagedSessionEvent`

#### Scenario: SCN-CPCRUD-011-2 — Staged session publication adopts ownership via take-over-session and invalidates domain cache

- **GIVEN** a previously staged open Web API session identified by `session_uid`
- **WHEN** `await client.publish_staged_session(mgmt_name, domain, session_uid=session_uid, ...)` or `client.stream_publish_staged_session(...)` is called
- **THEN** the service SHALL reuse a caller-supplied `sid` directly when `show-session {}` confirms `uid == session_uid` in an open state
- **AND** otherwise it SHALL open a dedicated `arodonata-cpcrud-adopt` helper session and read `show-session {}` (`initial_uid`, `current_user`)
- **AND** it SHALL verify via `show-session {"uid": session_uid}` that the target session is open and eligible (`keep_session=True` registry, `arodonata*` name, `expected_session_name`, or same-user `WEB_API` when `allow_foreign=False`)
- **AND** when adopting via helper session, it SHALL issue `take-over-session` (`{"uid": session_uid}`) omitting `disconnect-active-session` unless `force_disconnect=True`
- **AND** it SHALL fall back to `switch-session` only after provenance verification passes, reporting both errors if both fail
- **AND** it SHALL immediately discard the detached helper session via `discard {"uid": initial_uid}` so no empty helper session remains open
- **AND** it SHALL execute `publish` while polling task progress, log out cleanly, and call `client.invalidate_domain(mgmt_name, domain)`

#### Scenario: SCN-CPCRUD-011-3 — Staged session discard adopts ownership via take-over-session before discarding

- **GIVEN** an open or orphaned staged session identified by `session_uid`
- **WHEN** `await client.discard_staged_session(mgmt_name, domain, session_uid=session_uid, ...)` is called
- **THEN** the service SHALL reuse an active matching `sid` when `show-session {}` confirms `uid == session_uid`, or verify open Web API / Arodonata provenance via an `arodonata-cpcrud-adopt` helper session
- **AND** when adopting via helper session, it SHALL issue non-disruptive `take-over-session` (`disconnect-active-session` omitted/`False` unless `force_disconnect=True`)
- **AND** it SHALL fall back to `switch-session` only after provenance verification passes, reporting both errors if both fail
- **AND** it SHALL discard the detached `arodonata-cpcrud-adopt` helper session via `discard {"uid": initial_uid}`
- **AND** it SHALL execute `discard` on the adopted session and log out cleanly

#### Scenario: SCN-CPCRUD-011-4 — Foreign, active SmartConsole, or already-finalized session UID refused during staged adoption

- **GIVEN** a `session_uid` belonging to a SmartConsole session, another user's Web API session (`allow_foreign=False`), a mismatched `expected_session_name`, an already published/discarded session, or an active session when `force_disconnect=False`
- **WHEN** `publish_staged_session`, `stream_publish_staged_session`, or `discard_staged_session` is called
- **THEN** the service SHALL refuse foreign, SmartConsole (`application` outside `""`/`"web_api"`/`"arodonata"`), or finalized sessions before issuing `take-over-session` or `switch-session`
- **AND** when `force_disconnect=False`, `take-over-session` SHALL omit `disconnect-active-session` so an active holder is never forcibly disconnected
- **AND** it SHALL log out any fresh helper session cleanly and return a failed `ApiCallResult` (or failure event)

### Requirement: Compensating Rollback Template Generation

**ID**: REQ-CPCRUD-012\
**Intent**: Build safe, schema-valid rollback templates that invert only confirmed mutations using concrete server UIDs and captured prior state.\
**Non-goals**: Executing the generated rollback template against Check Point (performed via a separate `plan()` and `apply()` run).

`CPCRUDService.inverse(plan, report)` (and `build_inverse_template()`) SHALL build a schema-valid compensating template from `Plan` and `ApplyReport`, inverting only actions that actually succeeded when `report` is supplied, targeting created objects by the concrete `uid` returned in `ApplyReport` (refusing unsafe delete-by-name for unexecuted `planned:` UIDs), and restoring all mutated fields present in `PlannedAction.prior_state`.

#### Scenario: SCN-CPCRUD-012-1 — Inverse template restores deleted and updated objects and removes created ones

- **GIVEN** a `Plan` and an `ApplyReport` from an apply pass where some actions succeeded and others failed or were skipped/stale
- **WHEN** `CPCRUDService.inverse(plan, report)` is called
- **THEN** it SHALL return a dictionary valid against `checkpoint_ops_schema.json` containing compensating operations ONLY for actions that succeeded in `report`
- **AND** it SHALL delete `CREATE` actions strictly by the concrete `uid` recorded in `report` (skipping any `CREATE` that lacks a real created UID)
- **AND** it SHALL restore all prior field values from `prior_state` for `UPDATE` actions and re-create `DELETE` actions from `prior_state`

### Requirement: Public CPCRUDService Options and Package Helper Exports

**ID**: REQ-CPCRUD-013\
**Intent**: Expose configurable conflict policies, naming overrides, schema path overrides, and pure helper primitives cleanly across `CPCRUDService` and `arodonata.cpcrud`.\
**Non-goals**: Internal multi-action plan execution semantics (`REQ-CPCRUD-010`, `REQ-CPCRUD-011`).

`CPCRUDService` SHALL support `schema_path=` on `validate()` and `on_name_conflict=`, `on_ip_conflict=`, `naming_prefixes=`, and `validate_schema=` on `plan()`, while `arodonata.cpcrud` SHALL export typed models (`Plan`, `PlannedAction`, `ApplyReport`, `ActionResult`, `StagedSessionInfo`, `NamingPrefixes`), enums (`Outcome`, conflict policies), and pure helper primitives.

#### Scenario: SCN-CPCRUD-013-1 — CPCRUDService.validate and plan accept explicit schema, policy, and naming overrides

- **WHEN** callers invoke `CPCRUDService.validate(template, schema_path=...)` and `CPCRUDService.plan(template, on_name_conflict=..., on_ip_conflict=..., naming_prefixes=..., validate_schema=False)`
- **THEN** `validate()` SHALL validate against the explicit `schema_path` offline
- **AND** `plan()` SHALL honor the per-call conflict policies, naming prefixes, and `validate_schema` toggle

### Requirement: Per-Rulebase Track Wire Encoding, Fail-Closed Defaults, and Validation Parity

**ID**: REQ-CPCRUD-014\
**Intent**: Ensure CPCRUD schema validation, planning, and rollback match Check Point Web API wire formats, fail-closed rule defaults, and anti-widening invariants across all rulebase types.\
**Non-goals**: Base shorthand expression parsing (`REQ-CPCRUD-002`) or rule list-cell patch syntax (`REQ-CPCRUD-009`).

`CPCRUDService` SHALL encode `track` as a settings object (`{"type": ...}`) for `access` rules and a plain string for `https`/`threat` rules, default omitted rule actions fail-closed (`"Drop"` for `access`, `"Inspect"` for `https`, `"Optimized"` for `threat`), reject empty list replacements (`[]`, `""`, `[""]`) and `default_any` coercion on `install-on`, and infer omitted `type` with `operation > state > action` precedence and `check_where_used` schema support during `validate()`.

#### Scenario: SCN-CPCRUD-014-1 — Access vs HTTPS/Threat track wire encoding and sub-field diffs

- **GIVEN** an existing `access`, `https`, or `threat` rule in Check Point
- **WHEN** `CPCRUDService.plan()` and `execute()` create, update, or roll back rules with `track` settings (including `accounting`, `per-session`, `per-connection`, `alert`, or `enable-firewall-session` on `access` rules)
- **THEN** `access` rule payloads SHALL encode `track` as a `TrackSettingsForRequest` object and detect sub-field diffs while `https` and `threat` payloads SHALL encode `track` as a plain string
- **AND** compensating rollback templates SHALL preserve the prior `track` object or string wire representation

#### Scenario: SCN-CPCRUD-014-2 — Fail-closed rule defaults, install-on anti-Any guard, and empty-list rejection

- **GIVEN** a CPCRUD rule operation omitting `rule_action`/`action`, omitting `install-on`, or attempting an empty list replacement (`[]`, `""`, `[""]`)
- **WHEN** `CPCRUDService.validate()` or `plan()` evaluates the rule operation
- **THEN** omitted rule actions SHALL resolve fail-closed to `"Drop"` (`access`), `"Inspect"` (`https`), or `"Optimized"` (`threat`) identically across planning and unnamed-rule traffic matching
- **AND** `install-on` SHALL NOT default to `"Any"`, empty list replacements SHALL fail with `ValidationError` / `DiffSafetyError`, and `is_cleanup_rule` SHALL require `Any`/`Any`/`Any` traffic even when `"cleanup"` appears in the rule name

#### Scenario: SCN-CPCRUD-014-3 — Offline validation parity, multi-target state continuity, and NAT/resolved-object parity

- **GIVEN** a multi-target CPCRUD template with omitted `type` on rules/groups, `check_where_used: true`, or NAT/access rules carrying `_resolved_objects`
- **WHEN** `CPCRUDService.validate()` and `plan()` execute across multiple targets referencing the same domain
- **THEN** `validate()` SHALL infer default types, apply `operation > state > action` precedence, and accept `check_where_used`
- **AND** `plan()` SHALL preserve failure propagation, name resolutions, and `depends_on` edges across targets on the same domain while passing resolved object dictionaries to NAT and traffic-tuple helpers

### Requirement: Hardened Staged Session Lifecycle, Provenance, and Placeholder-Free Rollback

**ID**: REQ-CPCRUD-015\
**Intent**: Prevent dedicated session leaks, stale staged publishes, synthetic UID leaks in rollback templates, and dead provenance checks in staged CPCRUD workflows.\
**Non-goals**: Base staged session registry persistence (`REQ-CPCRUD-011`) or compensating rollback ordering (`REQ-CPCRUD-012`).

`CPCRUDService` SHALL shield staged-session `logout_sid` cleanup under cancellation and `ServerIdentityError`, verify domain-head freshness before publishing staged sessions, align `arodonata*` session provenance checks with `REQ-CPCRUD-011`, strip synthetic `planned:` UIDs from rollback `UPDATE` operations, and restore parent-group memberships and `service-group` rollbacks accurately.

#### Scenario: SCN-CPCRUD-015-1 — Staged session cleanup shields cancellation and verifies head staleness before publish

- **GIVEN** an active or adopted staged `CPCRUDService` session (`publish_staged_session`, `discard_staged_session`, or `execute(..., keep_session=True)`)
- **WHEN** `asyncio.CancelledError` or `ServerIdentityError` interrupts registration, adoption, publish, or discard, OR the domain published head changed since staging
- **THEN** temporary/owned sessions SHALL be logged out via shielded `logout_sid` cleanup without leaking open Check Point sessions
- **AND** `publish_staged_session` SHALL reject stale domain heads when `allow_stale=False` and enforce consistent `arodonata*` provenance rules

#### Scenario: SCN-CPCRUD-015-2 — Rollback templates strip synthetic planned UIDs and invert group/service-group mutations

- **GIVEN** a CPCRUD plan that creates and subsequently updates an entity in the same run (`planned:<type>:<name>`), modifies group memberships, or modifies a `service-group`
- **WHEN** `CPCRUDService.inverse()` generates a compensating rollback template
- **THEN** rollback `UPDATE` operations SHALL omit synthetic `planned:` UIDs rather than emitting placeholder identifiers
- **AND** group and `service-group` rollbacks SHALL restore prior parent-group memberships and route `service-group` inversions to the group inverter

#### Scenario: SCN-CPCRUD-015-3 — Evicted staged cleanup is cancel-resilient, failed registrations discard once, and aborted registrations leave no ghost entries

- **GIVEN** capacity eviction, `overflow_rejected`, or missing-`session_uid` staged registration where `asyncio.CancelledError` or `ServerIdentityError` fires during the evicted-entry `discard`
- **WHEN** `StagedRegistryGuard.register_and_evict()` or the unguarded `_register_staged_session()` fallback finalizes the registration
- **THEN** `discard` (with SID-redacted failure warnings logged inside the step) and `logout_sid` SHALL run via `run_cancel_resilient_cleanup()` and `clear_sid()` SHALL always execute afterwards
- **AND** the overflow and missing-`session_uid` paths SHALL mark staged cleanup completed in a `finally` block and clear the write-session SID so `cleanup_executor_write_session()` never issues a second `discard`
- **AND** an aborted registration SHALL pop the fresh key from the registry and `staged_sessions` under the staged lock and clear the new entry's SID, leaving zero ghost entries holding dead SIDs

### Requirement: Unified CPCRUD State-Reader Lookups, Single-Pass Planning, and Split Differ/Executor/Inverse Helpers

**ID**: REQ-CPCRUD-016\
**Intent**: Eliminate behavioral drift across mirrored CPCRUD object/service lookup mixins, duplicated staged-session finalizers, repeated inverse helpers, duplicated step collection, and high-branching diff functions.\
**Non-goals**: Base CPCRUD expression evaluation (`REQ-CPCRUD-002`) or staged session registry persistence (`REQ-CPCRUD-011`).

`HybridStateReader` SHALL consolidate cache/overlay/live lookup helpers in `_HybridStateReaderBase` (with exact service-name checks), `Planner.decide` SHALL cache target steps in `_DomainPlanState`, `differ.py` SHALL delegate to per-type diff helpers, and `Executor`/`inverse.py` SHALL share staged-session and prior-field helpers.

#### Scenario: SCN-CPCRUD-016-1 — Unified state reader enforces exact service name match and shared staged/inverse helpers preserve semantics

- **GIVEN** a `HybridStateReader` service lookup where cache returns a mismatched service name, an adopted staged session interrupted by error or cancellation, or an inverse rollback over prior fields
- **WHEN** `get_service_by_name()`, `stream_publish_staged_session()`, `discard_staged_session()`, or `CPCRUDService.inverse()` executes
- **THEN** `get_service_by_name()` SHALL reject mismatched service names identically to `get_object_by_name()`
- **AND** adopted staged operations SHALL shield `logout_sid` cleanup through one shared runner, and `inverse()` SHALL copy prior fields uniformly via shared helpers

#### Scenario: SCN-CPCRUD-016-2 — Single-pass planner step collection and split object/rule differs maintain exact plan parity

- **GIVEN** a multi-target CPCRUD template modifying hosts, networks, ranges, application sites, NAT rules, and policy rules
- **WHEN** `Planner.decide()`, `compute_object_diff()`, and `compute_rule_diff()` compute actions
- **THEN** `_collect_ordered_steps` SHALL be evaluated at most once per target during `Planner.decide()` with per-domain state stored in `_DomainPlanState`
- **AND** per-type object and rule diff helpers SHALL produce identical actions and field diffs across every entity and rulebase type

### Requirement: Fail-Closed Staged Publishing, Active Where-Used Enforcement, Empty-List Inverse Rollback, and Unified Entity Planning

**ID**: REQ-CPCRUD-017\
**Intent**: Prevent stale staged publishes after LRU eviction or restart, enforce `check_where_used` across all entity deletions, restore newly added groups/tags on rollback, and honor `check_domain_head` consistently.\
**Non-goals**: Base CPCRUD shorthand parsing (`REQ-CPCRUD-002`) or HMAC MCP plan signing (`REQ-MCP-009`).

`Executor` SHALL fail closed on `publish_staged_session(..., allow_stale=False)` when no verified baseline stamp is present, honor `check_domain_head` across all passes, enforce non-empty `check_where_used` usage across objects, services, and groups via unified entity planning, and emit `groups: []` / `tags: []` in `inverse()` when newly added.

#### Scenario: SCN-CPCRUD-017-1 — Fail-closed allow_stale=False staged publishing and consistent check_domain_head dispatch

- **GIVEN** a staged session whose entry was evicted from `Executor._staged_sessions` or adopted post-restart, or an `Executor(check_domain_head=custom_cb)` instance
- **WHEN** `stream_publish_staged_session(..., allow_stale=False)` runs without an explicit baseline stamp, or `apply()` / `stream_apply()` runs retry passes
- **THEN** `stream_publish_staged_session` SHALL fail closed when no verified baseline stamp is available (while accepting explicit baseline stamps forwarded from `stored_staged`)
- **AND** `apply()` and `stream_apply()` SHALL invoke `check_domain_head` consistently across all domain-head verification paths

#### Scenario: SCN-CPCRUD-017-2 — check_where_used blocks referenced objects, services, and groups via unified entity planner

- **GIVEN** a CPCRUD `delete` step with `check_where_used: true` on an object (`host`), service (`service-tcp`), `group`, or `service-group` that has active `used-directly`/`used-indirectly` references outside deleted plan entities
- **WHEN** `CPCRUDService.plan()` executes via the consolidated entity planner
- **THEN** `plan()` SHALL emit `Outcome.ERROR` and block deletion rather than discarding `where-used` usage data

#### Scenario: SCN-CPCRUD-017-3 — inverse() restores empty groups and tags on previously ungrouped/untagged entities

- **GIVEN** an existing host, service, `group`, or `service-group` with `groups=[]` and `tags=[]` that was updated to add parent `groups` or `tags`
- **WHEN** `CPCRUDService.inverse(plan, report)` generates a compensating rollback template
- **THEN** the rollback `set-*` operations SHALL emit `groups: []` and `tags: []` whenever those fields were mutated from empty prior state

### Requirement: Strict Operation IDs, Virtual Rule Overlay Integrity, Protocol Zero Fidelity, and Concurrent/Owner-Fair Execution

**ID**: REQ-CPCRUD-018\
**Intent**: Reject blank or duplicate template IDs via unified verb normalization, prevent intra-plan virtual rule traffic collisions, preserve `ip_protocol=0` and access inline layers, restore empty description/additional-categories fields, and make concurrent executor/registry state race-free and owner-fair.\
**Non-goals**: Staged baseline verification (`REQ-CPCRUD-017`) or schema path settings (`REQ-CONFIG-009`).

CPCRUD SHALL reject blank/duplicate IDs via shared verb parsing, preserve `ip_protocol=0`, dereference `AccessRuleEntry` inline layers, isolate planned virtual rule traffic matching, restore empty `description`/`additional-categories` on rolling back `UPDATE`s, return per-call `ApplyReport`s, and evict staged sessions owner-fairly.

#### Scenario: SCN-CPCRUD-018-1 — Non-blank unique operation IDs, intra-plan virtual rule overlays, IP protocol zero, inline-layer deref, and empty-field inverse rollback

- **GIVEN** templates with blank or duplicate `id` fields, virtual rules created then chained in one plan (`explicit id` or distinct-named bottom rules), a service with `ip_protocol=0` (`HOPOPT`), an `AccessRuleEntry` with `inline-layer`, or an `UPDATE` adding `description`/`additional-categories` from empty prior state
- **WHEN** validation, planning, diffing, or `inverse()` runs
- **THEN** validator and planner SHALL reject blank/duplicate IDs via shared verb normalization, planner SHALL update virtual rule overlays without colliding differently named rules across traffic tuples, differ SHALL preserve `0` protocols and access inline layers, and inverse SHALL emit empty `""`/`[]` restoration values

#### Scenario: SCN-CPCRUD-018-2 — Race-free concurrent Executor.apply reports and owner-fair staged session registry eviction

- **GIVEN** concurrent `Executor.apply()` coroutines on one `Executor` instance, or a full 256-entry staged session registry holding single-session peers alongside a greedy multi-session owner
- **WHEN** concurrent applies execute or a new owner stages a 257th session
- **THEN** each `Executor.apply()` call SHALL return its own isolated `ApplyReport` from the completion event without shared-attribute races, and staged registry eviction SHALL discard the new or greedy multi-session owner's oldest SID while preserving single-session peers

### Requirement: Virtual Rule Cleanup Anchoring, Full Delta Overlays, and Context-Aware Staged Isolation

**ID**: REQ-CPCRUD-019\
**Intent**: Prevent intra-plan rules from landing below cleanup rules, bypassing anti-`Any`-widening guards, failing `where-used` checks, or evicting peer MCP callers' staged sessions.\
**Non-goals**: Altering CPCRUD YAML/JSON template schema syntax (`REQ-CPCRUD-001`).

Virtual rule overlays MUST preserve renamed indices, anchor created rules before trailing cleanup rules, apply incremental `{add, remove}` cell deltas and rule attributes, and fail closed on unnamed virtual rule updates/deletes. Virtual `where-used` filtering MUST recognize virtually deleted rules and active renamed entities, and `Executor` staged session tracking MUST isolate distinct `UserContext` callers without single-peer eviction.

#### Scenario: SCN-CPCRUD-019-1 — Cleanup-safe virtual rule placement, delta overlays, and where-used accuracy

- **GIVEN** a plan that renames or creates rules before adding `position="bottom"` rules, patches list cells via `{add, remove}` deltas, deletes or renames referenced entities, or targets an unnamed planned rule
- **WHEN** the CPCRUD planner resolves rule positions, updates virtual overlays, checks `where-used`, or validates intra-plan targets
- **THEN** renamed rules SHALL stay above trailing cleanup rules, virtual updates SHALL preserve `{add, remove}` deltas and rule fields for anti-`Any`-widening checks, and unnamed virtual rule mutations SHALL fail closed at plan time
- **AND** `where-used` checks SHALL ignore virtually deleted rules and keep active renamed referencing entities

#### Scenario: SCN-CPCRUD-019-2 — UserContext isolation and peer-safe eviction in Executor staged sessions

- **GIVEN** distinct authenticated `UserContext` callers sharing one `ArodonataClient` / `Executor` without separate `AuthContext` credentials at full 256-entry capacity
- **WHEN** `Executor` registers a newly staged Check Point session
- **THEN** `owner_key` SHALL incorporate `UserContext` caller identity alongside `AuthContext`
- **AND** eviction SHALL never discard a distinct single-session peer's uncommitted session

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

### Requirement: Fail-Closed Staged UID Recovery, Real-Rule Traffic-Tuple Isolation, and Per-Domain Plan Resolutions

**ID**: REQ-CPCRUD-023\
**Intent**: Prevent untrackable orphaned staged sessions, prevent named `present` rule specs from hijacking differently-named published rules via traffic-tuple fallback, and prevent cross-domain name-resolution collisions in multi-domain plans.\
**Non-goals**: Staged session owner isolation (`REQ-CPCRUD-021`) or virtual rule overlay namespacing (`REQ-CPCRUD-022`).

CPCRUD staging SHALL fail closed by discarding and logging out any staged session whose `session_uid` cannot be recovered, and SHALL emit `StagedSessionEvent` before propagating mid-batch aborts on registered staged sessions. Traffic-tuple rule matching for explicitly-named `present` specs SHALL skip existing real rules carrying a different non-empty name. Multi-domain `Plan` instances SHALL retain per-domain name resolutions and apply canonical domain-key normalization consistently.

#### Scenario: SCN-CPCRUD-023-1 — Unrecoverable staged session_uid fails closed and mid-batch abort surfaces StagedSessionEvent

- **GIVEN** a staged CPCRUD execution (`no_publish=True, keep_session=True`) where `ws.session_uid` is absent and `show-session` fails or omits `"uid"`, OR where a mid-batch `BaseException` unwinds after staged registration succeeded
- **WHEN** the domain execution pass handles registration or unwinds
- **THEN** an unrecoverable `session_uid` SHALL trigger shielded discard and logout and report an explicit failure instead of returning an untrackable `session_uid=None` entry
- **AND** a mid-batch abort after registration SHALL still emit `StagedSessionEvent` carrying the registered `session_uid` before re-raising

#### Scenario: SCN-CPCRUD-023-2 — Named present rule spec does not hijack a differently-named published real rule via traffic tuple

- **GIVEN** a published real access or NAT rule named `"Legacy Allow"` matching a traffic tuple and a `present` rule spec named `"New App Allow"` with the same traffic tuple
- **WHEN** `CPCRUDService.plan()` matches rules in the layer
- **THEN** traffic-tuple fallback SHALL skip `"Legacy Allow"` because it carries a different non-empty name and plan a new rule instead of emitting `set-*` with `new-name`
- **AND** unnamed real rules (`name == ""`) SHALL still match by traffic tuple to preserve `SCN-CPCRUD-003-1` idempotency

#### Scenario: SCN-CPCRUD-023-3 — Multi-domain plans isolate per-domain name resolutions and canonicalize domain keys

- **GIVEN** a multi-domain CPCRUD plan where the same `requested_name` resolves to different existing objects across two domains under conflict policy `"reuse"`
- **WHEN** `CPCRUDService.plan()` builds the `Plan` and `build_change_report_from_plan()` renders per-domain dry-run sections
- **THEN** each domain section SHALL display only its own domain's resolved name mapping without last-writer-wins cross-domain overwrite
- **AND** planner domain bucketing and domain stamps SHALL normalize blank/`None` domains consistently via `normalize_domain_key()` without aliasing `"Top"` to `""`

### Requirement: Null-Safe DNS-Domain Diffing and Non-Destructive Name Reuse

**ID**: REQ-CPCRUD-024\
**Intent**: Prevent spurious `is-sub-domain` conflicts on standard-level cached `dns-domain` rows and enable safe non-destructive reuse of existing objects during `present` planning.\
**Non-goals**: Changing existing `on_name_conflict="update"` or `on_name_conflict="error"` semantics (`REQ-CPCRUD-003`, `REQ-CPCRUD-006`) or `IpConflictPolicy` value-conflict matching.

`CPCRUDService` SHALL treat an unknown (`None`) cached `is_sub_domain` value on an existing `dns-domain` as non-differing rather than `False`, and SHALL support `NameConflictPolicy` value `"reuse"` across schema validation (`validate_template`) and planning (`CPCRUDService.plan()`) so `present` operations reuse differing existing entities as `Outcome.REUSE` without overwriting attributes while explicit `set` operations proceed normally.

#### Scenario: SCN-CPCRUD-024-1 — Unknown cached is_sub_domain produces no spurious dns-domain diff

- **GIVEN** an existing `dns-domain` object (such as `.baidu.com`) cached with `is_sub_domain=None`
- **WHEN** `compute_object_diff()` or `CPCRUDService.plan()` evaluates a `present` operation specifying `is_sub_domain: true` under `on_name_conflict="error"` or `"update"`
- **THEN** no `is-sub-domain` field diff SHALL be emitted
- **AND** planning SHALL yield `Outcome.UNCHANGED` without cascading `Outcome.SKIPPED_DEPENDENCY` to dependent `set-group` or rule steps

#### Scenario: SCN-CPCRUD-024-2 — on_name_conflict="reuse" reuses differing existing entities on present while explicit set proceeds

- **GIVEN** an existing `dns-domain` `.baidu.com` with `is_sub_domain=False` and an existing network group `"AllowedDomains"`
- **WHEN** `CPCRUDService.plan()` evaluates a template under `on_name_conflict="reuse"` with a `present` step for `.baidu.com` (`is_sub_domain: true`) followed by an explicit `set` step adding `.baidu.com` to `"AllowedDomains"`
- **THEN** the `dns-domain` step SHALL produce `Outcome.REUSE` with zero write payload and without mutating existing attributes
- **AND** the dependent `set` group step SHALL proceed as `Outcome.UPDATE` (`set-group`) adding `.baidu.com`

#### Scenario: SCN-CPCRUD-024-3 — Schema validation accepts on_name_conflict="reuse" at root, target, and operation levels

- **GIVEN** CPCRUD templates setting `on_name_conflict: "reuse"` at root level (or inside `conflict_policy`), target level, and individual object, service, group, or rule operation levels
- **WHEN** `validate_template()` (`CPCRUDService.validate()`) validates each template offline
- **THEN** schema validation SHALL return zero errors while continuing to reject invalid policy strings

### Requirement: Inherited Global Entity Lookup and Read-Only Local-Domain Protection

**ID**: REQ-CPCRUD-025\
**Intent**: Ensure MDSM local-domain planning recognizes inherited `Global` entities under fresh local caches and never emits illegal duplicate creations or local `set-*` mutations against read-only `Global` objects.\
**Non-goals**: Modifying objects directly inside the `"Global"` domain (`domain_name == "Global"`) or altering single-domain SMS (`domain_name == ""`) lookups.

When planning against a local MDSM domain (`domain_name` non-empty and not `"Global"`), `CPCRUDService.plan()` SHALL resolve inherited `Global` entities even when the local domain cache slice is fresh (via fresh `Global` cache or live lookup fallback) and SHALL prohibit mutating read-only inherited `Global` entities from local domains, reusing them cleanly under `on_name_conflict="reuse"` and failing closed under `"update"` or explicit `set`.

#### Scenario: SCN-CPCRUD-025-1 — Fresh local domain cache falls back to fresh Global cache or live lookup for inherited Global entities

- **GIVEN** a local MDSM domain `"Corp"` whose cache slice is fresh and omits an inherited `Global` `dns-domain` `.baidu.com`
- **WHEN** `HybridStateReader.get_object_by_name()` or `CPCRUDService.plan()` resolves `.baidu.com` in `"Corp"`
- **THEN** the reader SHALL check local `"Corp"` first and fall back to the `"Global"` cache when the `"Global"` slice is fresh (or fall back to live lookup in `"Corp"` when `"Global"` cache is absent or stale)
- **AND** the planner SHALL recognize the inherited `Global` object instead of planning a duplicate `add-dns-domain`

#### Scenario: SCN-CPCRUD-025-2 — Inherited Global entities cannot be mutated from local domains and reuse cleanly under reuse policy

- **GIVEN** an existing inherited `Global` object (`original_domain == "Global"`) resolved during planning for local domain `"Corp"` with differing desired attributes
- **WHEN** `CPCRUDService.plan()` evaluates `operation: "present"` under `on_name_conflict="reuse"` versus `on_name_conflict="update"` or explicit `operation: "set"`
- **THEN** `operation: "present"` under `on_name_conflict="reuse"` SHALL emit `Outcome.REUSE` with zero writes so dependent group or rule steps proceed
- **AND** `on_name_conflict="update"` or explicit `operation: "set"` SHALL emit `Outcome.ERROR` explaining that the inherited `Global` entity is read-only in the local domain and SHALL NOT emit `set-<type>`

### Requirement: Explicit Custom-Name Shorthand Expressions

**ID**: REQ-CPCRUD-026\
**Intent**: Allow operators and downstream tools to assign explicit Check Point object and service names inline using `<CustomName>:<Value>` shorthand without breaking IPv6, protocol shorthand, or existing reference names.\
**Non-goals**: Changing auto-naming `NamingPrefixes` defaults (`REQ-CPCRUD-002`) or renaming `dns-domain` objects whose Check Point names must begin with a dot.

`arodonata.cpcrud` shorthand parsers (`parse_object_expression`, `parse_service_expression`, `expand_group_expression`, and `parse_group_expression`) SHALL support `<CustomName>:<Value>` syntax to assign explicit object or service names while enforcing strict collision guards for IPv6 literals, protocol shorthands, URLs, existing colon-containing names, and invalid custom names.

#### Scenario: SCN-CPCRUD-026-1 — Custom-named shorthand parses hosts, networks, address ranges, wildcard application-sites, and services

- **GIVEN** `<CustomName>:<Value>` expressions including `MyHost:10.1.1.1`, `MyRange:192.168.1.1-3`, `MyRange:192.168.1.1-192.168.1.3`, `MyNet:10.1.1.0/24`, `MySite:*example.com`, `MySite:*.example.com`, `MyHTTPS:tcp/8443`, `MyHTTPS:tcp_8443`, `MyDNS:udp/53`, `MyPing:icmp/8`, and `MyPing:icmp/8/0`
- **WHEN** `parse_object_expression()` or `parse_service_expression()` parses each expression
- **THEN** each parser SHALL return the corresponding canonical schema-valid CPCRUD specification carrying `"name": "<CustomName>"` instead of a `NamingPrefixes` auto-generated name

#### Scenario: SCN-CPCRUD-026-2 — Inline group expressions combine custom-named shorthand, standard shorthand, and existing references

- **GIVEN** an inline group expression `AppGrp(MyRange:192.168.1.1-3, Existing_Host, 10.1.1.1)`
- **WHEN** `expand_group_expression()` and `parse_group_expression()` parse the expression
- **THEN** `expand_group_expression()` SHALL emit member object specs for `MyRange` (`address-range` `192.168.1.1`..`192.168.1.3`) and `Host_10.1.1.1` (`host` `10.1.1.1`) without creating a spec for `Existing_Host`
- **AND** the group spec SHALL list `members: ["MyRange", "Existing_Host", "Host_10.1.1.1"]`

#### Scenario: SCN-CPCRUD-026-3 — Collision guards preserve IPv6, protocol shorthand, and colon-containing references while rejecting invalid custom names

- **GIVEN** IPv6 literals (`2001:db8::1`, `::1`, `fe80::1`), protocol shorthands (`tcp:443`, `udp:53`, `icmp:8`, `icmp:8:0`), URLs (`https://example.com`), colon-containing existing references (`Legacy:Obj`), and invalid custom names (empty, whitespace, leading `.`, `/`, `*`, `(`, `)`, or reserved keywords `tcp`, `udp`, `icmp`)
- **WHEN** `parse_object_expression()`, `parse_service_expression()`, and `expand_group_expression()` evaluate them
- **THEN** IPv6 literals SHALL remain auto-named IPv6 `host` objects and `tcp:443` / `udp:53` / `icmp:8` / `icmp:8:0` SHALL remain standard auto-named services
- **AND** invalid custom names and URLs SHALL raise `ValidationError` in direct parsers while colon-containing non-shorthand tokens inside `expand_group_expression()` SHALL fall back cleanly as existing member references

### Requirement: IPv6 and Dual-Stack Object Lifecycle and Conflict Upgrade

**ID**: REQ-CPCRUD-027\
**Intent**: Support declarative IPv6 and dual-stack object CRUD, RFC-5952 diffing, dual-stack upgrades on value conflicts, and IPv6/NAT64 policy rule references.\
**Non-goals**: Changing existing IPv4-only conflict semantics (`REQ-CPCRUD-003`) or IPv6 gateway topology prediction (`REQ-TOPO-*`).

`CPCRUDService` SHALL validate, plan, diff, overlay, and invert IPv6 and dual-stack `host`, `network`, and `address-range` objects (routing generic `ip-address`/`subnet` by IP version and comparing IPv6 via RFC-5952) and Access/NAT rules (including `nat64`/`nat46`) referencing them or `service-icmp6`. Under `on_ip_conflict="reuse"`, a dual-stack spec matching an existing object with an empty complementary IP family SHALL plan `UPDATE` rather than dropping the new IP family.

#### Scenario: SCN-CPCRUD-027-1 — Offline validation, planning, virtual overlay, and inverse rollback of IPv6 and dual-stack objects

- **GIVEN** templates declaring IPv6 and dual-stack `host`, `network` (`subnet6`, `mask-length6`), and `address-range` (`ipv6-address-first`, `ipv6-address-last`) objects, including generic `ip-address` and `subnet` fields
- **WHEN** `validate()`, `plan()`, intra-plan same-template updates, and `inverse()` run
- **THEN** offline validation SHALL accept IPv6 and dual-stack fields and reject invalid prefix lengths (`> 128`)
- **AND** `plan()` SHALL route generic `ip-address`/`subnet` to IPv4 or IPv6 wire fields by IP version, maintain IPv6 fields across the intra-plan virtual overlay, and `inverse()` SHALL preserve IPv6 fields on rollback

#### Scenario: SCN-CPCRUD-027-2 — RFC-5952 canonicalization prevents false IPv6 diffs and matches expanded/compressed addresses in value lookups

- **GIVEN** an existing IPv6 `host`, `network`, or `address-range` stored in RFC-5952 compressed form (`2001:db8::1`, `2001:db8::/32`) and a desired spec using expanded notation (`2001:0db8:0000:0000:0000:0000:0000:0001`)
- **WHEN** `CPCRUDService.plan()` compares attributes by name or performs cold/warm value-conflict lookup
- **THEN** name-matched planning SHALL produce `Outcome.UNCHANGED` without spurious field diffs
- **AND** value-conflict lookups SHALL match regardless of expanded vs. compressed notation

#### Scenario: SCN-CPCRUD-027-3 — Dual-stack value match upgrades empty complementary IP family via UPDATE and fails closed on conflicting AF

- **GIVEN** `on_ip_conflict="reuse"` and a dual-stack `host`, `network`, or `address-range` spec matching an existing local object on one IP family (`IPv4` or `IPv6`)
- **WHEN** the existing object has an empty complementary IP family (`IPv6` or `IPv4`), OR already holds a conflicting non-empty complementary value, OR matches two distinct objects across families
- **THEN** an empty complementary IP family SHALL plan `Outcome.UPDATE` (`set-<type>`) adding the missing family and any other supplied metadata (`comments`, `color`, `new-name`) while respecting `NameConflictPolicy` and Global read-only protection
- **AND** a conflicting non-empty complementary IP value or split match across two objects SHALL fail closed with `Outcome.ERROR`

#### Scenario: SCN-CPCRUD-027-4 — Access and NAT rules (including nat64 and nat46) reference IPv6/dual-stack objects and service-icmp6 end-to-end

- **GIVEN** a template creating or reusing IPv6/dual-stack objects and `service-icmp6` followed by `access-rule` and `nat-rule` (`method="nat64"` / `"nat46"`) operations referencing them
- **WHEN** `CPCRUDService.plan()`, `apply()` against `FileReplayApiMock`, and `inverse()` execute
- **THEN** rule actions SHALL depend on and resolve object/service names properly and succeed cleanly in `FileReplayApiMock`
- **AND** `inverse()` SHALL emit schema-valid compensating rule and object rollback operations in reverse dependency order

### Requirement: IPv6 Network, Address-Range, and ICMPv6 Shorthand Expressions and Naming

**ID**: REQ-CPCRUD-028\
**Intent**: Parse concise IPv6 CIDR, IPv6 range, and ICMPv6 shorthand strings into schema-valid CPCRUD objects and services without breaking custom-name syntax.\
**Non-goals**: Changing default IPv4 `Host_`, `Net_`, `IPR_` prefixes (`REQ-CPCRUD-002`) or introducing separate IPv6-only object prefixes.

`arodonata.cpcrud` shorthand parsers (`parse_object_expression`, `parse_range_token`, `parse_service_expression`, `expand_group_expression`) SHALL parse IPv6 CIDRs, IPv6 ranges, `<CustomName>:<Value>` IPv6 variants, and `icmp6`/`icmpv6` service shorthands into canonical specs while preserving collision guards. `NamingPrefixes` SHALL sanitize `:` to `_` in `format_address_range()` (keeping `Host_`/`Net_`/`IPR_` defaults) and provide `icmp6` (default `"ICMP6_"`) and `format_icmp6()`.

#### Scenario: SCN-CPCRUD-028-1 — Shorthand parser handles IPv6 CIDRs, IPv6 ranges, custom-named IPv6 expressions, and inline groups without custom-name collisions

- **GIVEN** shorthand expressions `2001:db8::/32`, `2001:db8::1-2001:db8::ff`, `MyNet6:2001:db8::/32`, `MyRange6:2001:db8::1-2001:db8::ff`, and `Grp6(2001:db8::/32, MyHost6:2001:db8::1)`
- **WHEN** `parse_object_expression()`, `parse_range_token()`, and `expand_group_expression()` parse each input
- **THEN** bare `2001:db8::/32` and `2001:db8::1-2001:db8::ff` SHALL NOT trigger `<CustomName>:<Value>` splitting and SHALL emit `network` (`subnet6`, `mask-length6`) and `address-range` (`ipv6-address-first`, `ipv6-address-last`) specs
- **AND** `MyNet6:...`, `MyRange6:...`, and `Grp6(...)` SHALL assign the explicit custom names and populate group member specs accurately

#### Scenario: SCN-CPCRUD-028-2 — NamingPrefixes sanitizes IPv6 colons in ranges and auto-names service-icmp6 with ICMP6_

- **GIVEN** default `NamingPrefixes()` and a `service-icmp6` conflict with `on_ip_conflict="create_new"`
- **WHEN** `format_host("2001:db8::1")`, `format_network("2001:db8::", 32)`, `format_address_range("2001:db8::1", "2001:db8::ff")`, and `format_icmp6(128, 0)` are evaluated
- **THEN** `format_address_range` SHALL replace `:` with `_` (producing `"IPR_2001_db8__1-2001_db8__ff"`) alongside `"Host_2001_db8__1"` and `"Net_2001_db8___32"`
- **AND** `NamingPrefixes.icmp6` (default `"ICMP6_"`) and `format_icmp6(128, 0)` SHALL produce `"ICMP6_128_0"` so `service-icmp6` auto-naming never collides with `ICMP_128_0`

#### Scenario: SCN-CPCRUD-028-3 — Service shorthand parses icmp6/icmpv6 expressions and reserves icmp6/icmpv6 custom-name keywords

- **GIVEN** service expressions `icmp6/128`, `icmp6/128/0`, `icmp6:128`, `icmp6:128:0`, `icmpv6/128/0`, `ICMP6_128_0`, `MyPing6:icmp6/128/0`, and invalid `icmp6:tcp/443` / `icmpv6:tcp/443`
- **WHEN** `parse_service_expression()` evaluates each input
- **THEN** valid ICMPv6 expressions SHALL return canonical `service-icmp6` dicts with `icmp-type`, optional `icmp-code`, and `ICMP6_...` or custom names
- **AND** `icmp6` and `icmpv6` SHALL be rejected as reserved `<CustomName>` prefixes (`ValidationError`)

### Requirement: Inherited Global Value-Conflict Parity, Integer Rule Anchors, Staged Safety, and Prefixed Service Shorthands

**ID**: REQ-CPCRUD-029\
**Intent**: Ensure MDSM Global inheritance parity in CPCRUD lookups, accurate integer rule placement, fail-safe staged cleanup, and prefixed custom service parsing.\
**Non-goals**: Changing `on_ip_conflict` defaults or introducing new CPCRUD operation verbs.

Local MDSM CPCRUD value-conflict and single lookups SHALL honor inherited `Global` entities and `Global` virtual overlays, integer rule positions SHALL anchor virtual rules at the requested 1-based slot, staged provenance checks and shielded discards SHALL preserve cancellation, TLS errors, and SID redaction, and `parse_service_expression()` SHALL accept `<PrefixedCustomName>:<Value>` shorthands.

#### Scenario: SCN-CPCRUD-029-1 — Local MDSM value-conflict lookups and single lookups honor inherited Global entities and Global virtual overlays

- **GIVEN** an MDSM local domain with fresh cache alongside a fresh or stale `Global` slice (or planned `Global` virtual objects/services)
- **WHEN** `CPCRUDService.plan()` performs a value-conflict lookup or cold-cache single lookup in the local domain
- **THEN** fresh local + fresh `Global` slices SHALL detect inherited `Global` value conflicts (`Outcome.REUSE`/`Outcome.ERROR`) and stale/cold `Global` slices SHALL fall back to live queries
- **AND** cold-cache local lookups SHALL still resolve planned `Global` virtual entities

#### Scenario: SCN-CPCRUD-029-2 — Integer rule position anchors place virtual rules at the requested 1-based slot

- **GIVEN** a rulebase layer where Step 1 plans a rule with an integer `position: 1`
- **WHEN** Step 2 plans a subsequent rule with `position: "bottom"` in the same plan
- **THEN** the Step 1 virtual rule SHALL occupy 1-based index `0` (`position=1`) in the virtual rulebase so `"bottom"` anchors below existing rules rather than above Step 1

#### Scenario: SCN-CPCRUD-029-3 — Staged provenance inspection and shielded discard preserve cancellation, TLS errors, and SID redaction, and prefixed custom service shorthands parse cleanly

- **GIVEN** a transport failure during staged `show-session {}`, a cancellation or `ServerIdentityError` during `discard`, or a custom service expression prefixed with `TCP_`/`UDP_`/`ICMP_`/`ICMP6_`
- **WHEN** `adopt_staged_session()`, `apply(no_publish=True)`, or `parse_service_expression()` executes
- **THEN** staged `show-session {}` failures SHALL return a SID-redacted `ApiCallResult(success=False)` while propagating `ServerIdentityError`, and `discard` SHALL propagate `CancelledError` and `ServerIdentityError`
- **AND** `parse_service_expression("TCP_App_HTTPS:tcp/8443")` and sibling prefixed custom names SHALL parse as custom-named services while rejecting bare invalid `TCP_70000`

### Requirement: Layer-Isolated Where-Used Overlays, Exclusive Template Buckets, No-Publish Retry Safety, and Discard Visibility

**ID**: REQ-CPCRUD-030\
**Intent**: Prevent cross-layer rule-deletion overlay false positives, silent drops of mixed CPCRUD template buckets, fragmented `no_publish` retry sessions, reverse-rename oscillation, empty-section anchor drift, and silent discard failures.\
**Non-goals**: Changing single-bucket template semantics (`REQ-CPCRUD-006`) or publish-mode retry loops (`REQ-CPCRUD-010`).

CPCRUD `check_where_used` SHALL isolate rule-deletion overlays by UID and `(rulebase_type, layer)`, template validation/planning SHALL reject mixed buckets while `build_inverse_template()` emits only `operations`, `compute_rule_diff()` SHALL remain idempotent on applied renames, `retry_remaining > 0` with `no_publish=True` SHALL be rejected, and failed discards SHALL stay visible.

#### Scenario: SCN-CPCRUD-030-1 — check_where_used isolates deleted rule names by UID and layer while matching empty-section virtual anchors

- **GIVEN** a rule `"Allow-Web"` deleted or renamed in `LayerB` while an untouched rule `"Allow-Web"` (`uid="r-A"`) in `LayerA` references host `H`, OR a rule created with `{"bottom": "EmptySection"}`
- **WHEN** `plan()` checks `check_where_used: true` on `H` or resolves intra-plan virtual rule ordering
- **THEN** `check_where_used` SHALL NOT treat `r-A` (or a same-named typed object) as deleted and SHALL emit `ERROR`
- **AND** intra-plan virtual rule placement SHALL consult `sections` metadata so `{"bottom": "EmptySection"}` matches `resolve_rule_position()`

#### Scenario: SCN-CPCRUD-030-2 — Mixed CPCRUD template buckets are rejected, inverse emits operations only, and rule renames are idempotent

- **GIVEN** a template mixing `operations` with typed buckets, mixing root buckets with `targets`/`domains`, or specifying both `targets` and `domains`, OR an already-applied UID-keyed rule rename `{uid, name: "Old", new_name: "New"}`
- **WHEN** schema validation, `validate_template()`, `plan()`, `build_inverse_template()`, or `compute_rule_diff()` runs
- **THEN** mixed templates SHALL raise `ValidationError` rather than silently dropping buckets
- **AND** `build_inverse_template()` SHALL emit `operations` without duplicate typed buckets, and `compute_rule_diff()` SHALL NOT emit a reverse rename when `new_name == existing.name`

#### Scenario: SCN-CPCRUD-030-3 — retry_remaining with no_publish is rejected and failed session discards do not mark discarded=True

- **GIVEN** `Executor.stream_apply(..., no_publish=True, retry_remaining=1)` OR an unpublished session whose `discard` returns `ApiCallResult(success=False)` or fails
- **WHEN** execution validates inputs or runs shielded discard cleanup
- **THEN** `retry_remaining > 0` with `no_publish=True` SHALL fail fast with `ValidationError`
- **AND** failed `discard` calls SHALL NOT set `ws.discarded = True` and SHALL emit a SID-redacted warning in results/events before logout

### Requirement: Strict Rule and Entity Identity, Accurate Where-Used Classification, Single-Discard Reporting, and Schema Consolidation

**ID**: REQ-CPCRUD-031\
**Intent**: Prevent named rule deletes and action-only or `Any/Any/Any` specs from mutating unrelated rules/objects, classify HTTPS/Threat `where-used` references accurately, surface discard failures cleanly without double-discarding, and eliminate validator/schema bucket drift.\
**Non-goals**: Prohibiting intentional unnamed rule deletion when explicit non-Any traffic tuples are supplied (`REQ-CPCRUD-008`, `REQ-CPCRUD-023`).

CPCRUD SHALL enforce `strict_name`, require at least one explicit traffic cell (`source`, `destination`, or `service`) before access/HTTPS/threat traffic-tuple fallback, and skip unnamed `Any/Any/Any` cleanup rules; enforce authoritative entity `uid` and `entity_type` checks; classify `https`/`threat` `where-used` accurately; emit single-discard failure warnings; and unify validator/schema bucket exclusivity.

#### Scenario: SCN-CPCRUD-031-1 — Named rule delete and action-only specs never delete unnamed cleanup or NAT rules

- **GIVEN** an access, HTTPS, threat, or NAT layer containing an unnamed `Any/Any/Any` cleanup rule alongside a named rule
- **WHEN** CPCRUD plans `delete` by `name` for a missing rule, or plans a verb-only or action-only `delete`/`set`/`present` spec (carrying `action`/`rule_action` without explicit `source`/`destination`/`service`), or plans an `Any/Any/Any` traffic tuple against an unnamed rule
- **THEN** `match_rule()` SHALL enforce `strict_name` on named `set`/`delete` operations, require at least one explicit traffic cell (`source`, `destination`, or `service`) before running access/HTTPS/threat traffic-tuple fallback, and skip unnamed `Any/Any/Any` cleanup rules using canonical `"Any"` comparison
- **AND** unrelated unnamed cleanup or NAT rules SHALL NOT be matched, hijacked, or deleted while non-Any unnamed rule matching (`SCN-CPCRUD-023-2`) remains intact
- **AND** the NAT traffic-tuple fallback SHALL treat `method` alone as no explicit traffic field and SHALL skip unnamed `NatRuleEntry` rules whose tuple equals the `Any/Any/Any` + `Original/Original/Original` default, while unnamed hide-NAT rules with an explicit non-`Original` translated target remain matchable

#### Scenario: SCN-CPCRUD-031-2 — Explicit entity UID lookups and virtual overlay reads enforce UID authority and entity_type parity

- **GIVEN** an object, service, or group step or inverse rollback specifying an explicit `uid`, or an active virtual overlay entry with `type="host"`
- **WHEN** `plan_object_step` / `plan_service_step` / `plan_group_step` or `_HybridStateReaderBase._get_entity_by_uid(entity_type="network", ...)` runs
- **THEN** entity planners SHALL NOT fall back to `get_*_by_name()` when the explicit `uid` is absent in state
- **AND** `_get_entity_by_uid()` SHALL return `None` when a local virtual overlay entry has a mismatched `entity_type`

#### Scenario: SCN-CPCRUD-031-3 — check_where_used classifies HTTPS/Threat references accurately and executor reports single discard failures

- **GIVEN** an object referenced in `https-rules` or `threat-prevention-rules` alongside a pending `WriteSession` virtual delete, or an executor session whose `discard` returns `success=False`
- **WHEN** `check_where_used` evaluates active references or `_execute_domain_batch()` cleans up
- **THEN** `_find_active_where_used_refs()` SHALL classify `https` and `threat` references under their real rulebase types rather than `"access"`
- **AND** `_execute_domain_batch()` SHALL attempt `discard` at most once per non-staged session, emit a SID-redacted warning `CPCRUDEvent` and `ApplyReport` warning on discard failure, and pass `known_sids` to `shielded_best_effort()`

#### Scenario: SCN-CPCRUD-031-4 — Validator, planner, and JSON schema share bucket exclusivity and GroupOperation parity

- **GIVEN** a template combining `targets`/`domains` with root buckets or `GroupOperation` using `ignore_warnings`/`set_if_exists`
- **WHEN** `TemplateValidator`, `compute_plan()`, or `checkpoint_ops_schema.json` validates the template
- **THEN** bucket exclusivity SHALL run uniformly before target expansion and `checkpoint_ops_schema.json` SHALL share `#/definitions/RuleListCell` and accept valid `GroupOperation` flags

### Requirement: Write-Session Lifecycle Invariants Under Arbitrary Operation Sequences

**ID**: REQ-CPCRUD-032\
**Intent**: Guarantee that lock release and discard reporting hold for every interleaving of mutations, publishes, discards, and API failures, not only for the sequences covered by example tests.\
**Non-goals**: Changing publish/discard semantics (`REQ-CPCRUD-031`) or concurrent multi-session behavior.

For any sequence of CPCRUD add, set, delete, publish, and discard steps with API failures injected at any step, a finished `CPCRUDService` run SHALL leave no object lock held by its session, SHALL report `discarded=True` only when the server session was discarded, and SHALL report `published=True` only when the server session was published.

#### Scenario: SCN-CPCRUD-032-1 — No lock outlives a finished run

- **GIVEN** an arbitrary sequence of CPCRUD steps executed against a stateful Check Point test double
- **WHEN** each run finishes by publish, discard, or failure
- **THEN** the server SHALL hold no object lock owned by that run's session

#### Scenario: SCN-CPCRUD-032-2 — Reported discard and publish flags match server state

- **GIVEN** an arbitrary sequence of CPCRUD steps with a `discard` or `publish` call made to fail at an arbitrary point
- **WHEN** the run finishes
- **THEN** `discarded` SHALL be `True` only if the server session state is discarded
- **AND** `published` SHALL be `True` only if the server session state is published

#### Scenario: SCN-CPCRUD-032-3 — Failed discard is reported once and visibly

- **GIVEN** a run whose only `discard` attempt fails
- **WHEN** the run finishes
- **THEN** exactly one `discard` call SHALL have been sent for that session
- **AND** the run result SHALL contain a discard-failure warning free of session identifiers

### Requirement: Closed CPCRUD Algebraic Enums and Domain-Target Classification

**ID**: REQ-CPCRUD-033\
**Intent**: Enforce closed algebraic enums and `ADR-003` domain classification while preserving `Literal` aliases.\
**Non-goals**: Changing `ConflictPolicy` defaults or breaking `typing.get_args()`.

`arodonata.cpcrud.models` SHALL define closed `StrEnum` types `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` while keeping flat `Literal` aliases `NameConflictPolicy` and `IpConflictPolicy`. CPCRUD SHALL classify domains via `classify_domain_key()` and normalize staged `dom_label` and `head_check` domain keys.

#### Scenario: SCN-CPCRUD-033-1 — Closed StrEnums preserve Literal aliases and typing.get_args

- **GIVEN** callers importing `NameConflictPolicy`, `IpConflictPolicy`, `NameConflictPolicyKind`, `IpConflictPolicyKind`, `OperationVerb`, and `PublishOutcomeKind` from `arodonata.cpcrud.models`
- **WHEN** `typing.get_args(NameConflictPolicy)` and `typing.get_args(IpConflictPolicy)` are inspected or `ConflictPolicy` accepts enum values
- **THEN** `typing.get_args()` SHALL return `("update", "reuse", "error")` and `("reuse", "create_new", "error")`
- **AND** `StrEnum` members SHALL serialize and compare equal to their canonical lowercase strings

#### Scenario: SCN-CPCRUD-033-2 — Domain classification and staged head checks use normalized domain keys

- **GIVEN** an MDSM domain target, an inherited `Global` entity, or a staged publish targeting `domain=None` (`System Data`) or a named domain
- **WHEN** CPCRUD classifies local vs. `Global` scope or invokes `check_domain_head` during staged publishing
- **THEN** scope checks SHALL delegate to `classify_domain_key()` (`ADR-003`) instead of raw `"Global"` or `SYSTEM_DOMAIN_KEY` comparisons
- **AND** `head_check` SHALL receive normalized `(mgmt_name, dom_key)` and emit `f"{mgmt_name}:{dom_key}"` labels while matching legacy `domain_name=""` entries in `Plan.domain_stamps`

### Requirement: Strict Fail-Closed CPCRUD Input, Position, Schema, and Diff Validation

**ID**: REQ-CPCRUD-034\
**Intent**: Reject `bool`-as-`int`, non-`bool` flags, invalid rule positions, invalid `Executor` args, blank `members`, and `{add, remove}` conflicts.\
**Non-goals**: Altering valid schema-conforming CPCRUD templates or disjoint incremental deltas.

CPCRUD SHALL fail closed with `ValidationError` or `DiffSafetyError` before executing API mutations on invalid integers (`bool`, out-of-range `icmp-type`/`icmp-code`/`session-timeout`/`retry_remaining`), non-finite/non-positive `timeout`, blank/NUL `mgmt_name`/`session_uid`, non-`bool` flags, invalid `resolve_rule_position()` inputs, blank `members`/`groups` items, bool-as-`port`/`protocol` service fields, or `{add, remove}` intersections (including `application-site` `url-list`).

#### Scenario: SCN-CPCRUD-034-1 — Bool-as-int, numeric bounds, non-bool flags, and position validation fail closed

- **GIVEN** a CPCRUD spec, inverse template, or rule position supplying `True`/`False` for integer fields, out-of-range `icmp-type`/`icmp-code` (`0..255`) or `session-timeout` (`< 0`), non-`bool` values such as `"false"` for boolean flags (`enabled`, `*_negate`, `is-sub-domain`, `urls-defined-as-regular-expression`, `ignore-warnings`, `set-if-exists`, `match-for-any`), or invalid positions (`0`, `-1`, `"²"`, `"custom-anchor"`, `["unexpected"]`, unknown dict keys, empty anchors)
- **WHEN** `resolve_rule_position()`, `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `compute_rule_diff()`, `Planner.decide()`, or `build_inverse_template()` runs
- **THEN** the engine SHALL raise `ValidationError` before issuing any API mutation
- **AND** valid `"top"`, `"bottom"`, ASCII positive ints/strings (`>= 1`), and single-key `{top|bottom|above|below: non-blank str}` anchors SHALL succeed

#### Scenario: SCN-CPCRUD-034-2 — Executor rejects invalid retry_remaining, timeout, mgmt_name, and session_uid

- **GIVEN** calls to `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, or `discard_staged_session()` with `retry_remaining=True`/`-1`/`1.5`, `timeout=True`/`0`/`-5`/`nan`/`inf`, or blank/NUL `mgmt_name` or `session_uid`
- **WHEN** `CPCRUDService` or `Executor` validates arguments
- **THEN** it SHALL raise `ValidationError` immediately without opening a session or calling `ApiPort`

#### Scenario: SCN-CPCRUD-034-3 — Blank members and contradictory add/remove deltas fail closed

- **GIVEN** a template or diff containing `members` with empty/whitespace-only items (including `add`/`remove`) or an incremental `{add: [X], remove: [X]}` overlap on `members` or a rule list cell
- **WHEN** `validate_template()`, `compute_object_diff()`, or `compute_rule_diff()` evaluates the input
- **THEN** `checkpoint_ops_schema.json` (`minLength: 1`, `pattern: "\\S"`) and `validate_template()` SHALL reject blank/whitespace `members`
- **AND** diff computation SHALL raise `DiffSafetyError` when `{add, remove}` items overlap on the same normalized target

#### Scenario: SCN-CPCRUD-034-4 — Contradictory or blank url-list deltas, blank CREATE groups, and bool-as-port/protocol fail closed across validator, differ, planner, and schema

- **GIVEN** an `application-site` with `url-list={'add': [X], 'remove': [X]}` (case- or regex-equivalent) or a blank entry in a `url-list` list/`add`/`remove`, a host/service/group CREATE with whitespace-only `groups` items, or a service spec carrying `port=True` or `ip-protocol=True`
- **WHEN** `validate_template()`, `compute_object_diff()`, `compute_service_diff()`, `Planner.decide()`, or `CPCRUDService.plan(..., validate_schema=False)` processes the input
- **THEN** `DiffSafetyError` or `ValidationError` SHALL be raised before any API mutation, prohibiting silent add-over-remove `url-list` resolution and `'True'` port/protocol coercion
- **AND** `checkpoint_ops_schema.json` SHALL reject blank `groups`, `uid`, `IncrementalListDelta`, and `RuleListCell` items via shared non-blank `$defs`

### Requirement: Executor Staged Concurrency, ADR-001 Indeterminate Publish Safety, and Close Lifecycle

**ID**: REQ-CPCRUD-035\
**Intent**: Prevent double discard/logout, concurrent staged races, dead-SID retention, `ADR-001` publish-indeterminacy bugs, and missing `close()` cleanup.\
**Non-goals**: Discarding remote `keep_session=True` staged sessions during local `CPCRUDService.close()`.

`Executor` SHALL clean up failed staged registrations once, serialize staged publish/discard/eviction, notify SID logout on adopted cleanup, obey `ADR-001` on indeterminate `publish` (including staged publish exceptions and `CancelledError`, no discard race, invalidate cache, exclude whole domain from `retry_remaining`), avoid `assert self._last_*`, log redacted errors without suppressing `ServerIdentityError`, and provide idempotent `CPCRUDService.close()`.

#### Scenario: SCN-CPCRUD-035-1 — Failed staged registration cleans up once and concurrent staged finalization serializes

- **GIVEN** staged registration failure (missing `session_uid` or full registry) or concurrent `publish_staged_session()` / `discard_staged_session()` calls targeting the same `(mgmt_name, domain_key, session_uid)`
- **WHEN** `apply(no_publish=True, keep_session=True)` or concurrent staged calls execute
- **THEN** failed registration SHALL perform at most one `discard` and one `logout_sid` call, and capacity eviction SHALL skip `in_flight` keys while discarding/logging out evicted entries
- **AND** concurrent finalization for the same staged key SHALL fail closed without double-publishing or corrupting `_staged_sessions`, while failed adopted calls SHALL clear dead SIDs via `notify_sid_logged_out()`

#### Scenario: SCN-CPCRUD-035-2 — Indeterminate publish obeys ADR-001 and invalidates domain cache

- **GIVEN** a `publish` call during batch `apply()` or `publish_staged_session()` / `stream_publish_staged_session()` failing with `CancelledError`, `TransportError(request_sent=True)`, `ApiTimeoutError`, `TaskTimeoutError`, `TaskPollError`, `task_partially_succeeded`, `task_partial_failure_indeterminate`, `task_unknown`, `invalid_json_response`, or HTTP `502`/`503`/`504`
- **WHEN** `Executor` finalizes the domain batch (with or without `retry_remaining > 0`) or adopted staged session publish via the shared `classify_publish_outcome()` helper
- **THEN** `Executor` SHALL NOT invoke `_shielded_discard`, SHALL immediately call `invalidate_domain()` for the affected domain (including before re-raising `CancelledError`), SHALL exclude the entire indeterminate `(mgmt_name, dom_key)` from subsequent `retry_remaining` passes, and SHALL emit `error_code="publish_indeterminate"` (classified as `INDETERMINATE` by `classify_publish_outcome()`) when converting non-cancel indeterminate staged publish exceptions into `ApiCallResult`
- **AND** `apply()` and `publish_staged_session()` SHALL return the per-call result without relying on `assert self._last_*`

#### Scenario: SCN-CPCRUD-035-3 — CPCRUDService.close() is idempotent and preserves remote staged sessions

- **GIVEN** an `ArodonataClient` or `CPCRUDService` holding local `_staged_sessions` entries created with `keep_session=True`
- **WHEN** `await client.close()` or `await client.cpcrud.close()` executes under the staged registry lock
- **THEN** `CPCRUDService.close()` SHALL set `_closed = True` under lock before `_api.close()`, clear local SID tracking without issuing `discard` against intentionally kept remote staged sessions, prevent in-flight re-insertion, and be idempotent
- **AND** subsequent `plan()`, `apply()`, `stream_apply()`, `publish_staged_session()`, `stream_publish_staged_session()`, and `discard_staged_session()` calls on the closed service SHALL fail closed

### Requirement: Complete CPCRUD SID Redaction and Secret Canary Verification

**ID**: REQ-CPCRUD-036\
**Intent**: Prevent raw SIDs from leaking via `ApplyReport`, `PlannedAction`, executor errors, or secret-carrier models.\
**Non-goals**: Altering non-secret diagnostic structure or changing `REDACTED_PLACEHOLDER`.

`ApplyReport` and `PlannedAction` SHALL scrub SIDs in `warnings`, `message`, and `error`, and executor failures SHALL pass `known_sids` to `redact_sid()`. `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession` SHALL pass Secret Canary checks (`INV-CPCRUD-005`).

#### Scenario: SCN-CPCRUD-036-1 — Model post-init and executor errors scrub SIDs across known_sids

- **GIVEN** an active or newly allocated SID embedded in `ApplyReport.warnings`, `PlannedAction.message`/`error`, or domain-head/session-open failure text
- **WHEN** models are constructed or executor batch execution records the failure
- **THEN** the resulting strings SHALL replace every SID with `REDACTED_PLACEHOLDER` and SHALL NOT contain the raw SID

#### Scenario: SCN-CPCRUD-036-2 — Secret Canary verifies CPCRUD models and WriteSession

- **GIVEN** canary secrets injected into `StagedSessionInfo`, `ApplyReport`, `PlannedAction`, `DomainStamp`, and `WriteSession`
- **WHEN** `tests/property/test_secret_canary.py` inspects `repr()`, `str()`, logs, and tracebacks
- **THEN** no canary string SHALL appear in any output and `(CPCRUDCompletedEvent, "report")` SHALL carry an accurate exemption rationale

### Requirement: CPCRUDService v2 Contract, Wave-5 Module Bounds, and Property Invariants

**ID**: REQ-CPCRUD-037\
**Intent**: Upgrade `CPCRUDService` to contract schema v2, keep every `cpcrud` module `<= 700` LOC under dynamic discovery, and enforce invariants via Hypothesis.\
**Non-goals**: Breaking any `MMP_v2`, `FPCR_v2`, or `MMP` public signature or legacy `CPCRUDService` constructor attribute.

`openspec/contracts/CPCRUDService.yaml` SHALL conform to schema v2 (`INV-CPCRUD-001..005` with `INV-CPCRUD-003` as `property` and `INV-CPCRUD-005` as `canary`). Every module discovered by `sorted((src/arodonata/cpcrud).glob("*.py"))` SHALL stay `<= 700` LOC with unchanged `@traced` identities and re-exports, backed by Hypothesis property suites; the LOC gate SHALL discover the cpcrud set dynamically (while continuing to check the `rulebase/` and `reports/` modules).

#### Scenario: SCN-CPCRUD-037-1 — Contract v2, Wave-5 LOC, @traced, and downstream seams pass

- **GIVEN** the updated `CPCRUDService.yaml` v2 contract and the decomposed `cpcrud` private helper
  modules (`_validation.py`, `_executor_lifecycle.py`, `_differ_*.py`, `_expressions_*.py`)
- **WHEN** `scripts/check_contracts.py`, `test_wave5_domain_engines.py`, and
  `test_architecture_boundaries.py` run
- **THEN** every module discovered under `src/arodonata/cpcrud/*.py` SHALL be `<= 700` LOC
  (including `differ.py` and `expressions.py` and all `_differ_*`/`_expressions_*` siblings), all
  `@traced` qualnames/modules and public re-exports of `arodonata.cpcrud.differ`,
  `arodonata.cpcrud.expressions`, and `arodonata.cpcrud` SHALL match identically, and all v2
  contract invariants SHALL be covered by matching tests

#### Scenario: SCN-CPCRUD-037-2 — Hypothesis suites verify CPCRUD state machine and fail-closed validation

- **GIVEN** randomized staged-session sequences, publish/discard races, indeterminate publish
  faults, and invalid validation inputs
- **WHEN** `tests/property/test_cpcrud_state_machine.py` and
  `tests/property/test_cpcrud_validation_invariants.py` execute
- **THEN** `INV-CPCRUD-001` through `INV-CPCRUD-004` SHALL hold across all generated sequences with
  zero leaked locks, zero `ADR-001` retries, and zero API mutations on invalid inputs

#### Scenario: SCN-CPCRUD-037-3 — Shared non-group entity planning skeleton and consolidated JSON schema `$defs`

- **GIVEN** the decomposed `_planner_entity_steps.py` and `checkpoint_ops_schema.json`
- **WHEN** `test_wave5_domain_engines.py` inspects module LOC, planner delegation, and schema definitions
- **THEN** `plan_object_step()` and `plan_service_step()` SHALL both delegate to one shared `_plan_non_group_entity_step()` coordinator and `_planner_entity_steps.py` SHALL stay below the 700-LOC cap
- **AND** the schema SHALL define `NonBlankString`, `MembersCell`, `UrlListCell`, and `GroupRefList` under `definitions` and reference them via `$ref` from every `ObjectOperation`, `ServiceOperation`, `GroupOperation`, and `RuleOperation` copy of `members`, `url-list`, `groups`, `uid`, and `RuleListCell`

### Requirement: Global Domain Object Prefix Application

**ID**: REQ-CPCRUD-038\
**Intent**: Enable automatic prefix application to all auto-generated object names in the MDSM `Global` domain when configured, to prevent naming conflicts and enforce organizational naming conventions.\
**Non-goals**: Read-only protection for inherited Global entities (`REQ-CPCRUD-025`), shorthand expression parsing (`REQ-CPCRUD-002`).

When `CPCRUDService.plan()` auto-names a newly created object or service in the `Global` domain, the system SHALL prepend the configured `global_object_prefix` (e.g., `"g_"`) to the auto-generated name when the prefix is set, or use the default naming when the prefix is `None` (disabled).

#### Scenario: SCN-CPCRUD-038-1 — Global domain auto-naming applies prefix when configured

- **GIVEN** a CPCRUD template targeting the `Global` domain with a `host` operation (no explicit `name`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and no existing object matches the IP address
- **THEN** the planned `add-host` action SHALL generate a name with the prefix prepended (e.g., `g_Host_1.1.1.1` instead of `Host_1.1.1.1`)
- **AND** the planned action's `name` field SHALL reflect the prefixed name

#### Scenario: SCN-CPCRUD-038-2 — Local domain auto-naming uses default naming (no prefix)

- **GIVEN** a CPCRUD template targeting a local MDSM domain (e.g., `"Corp"`) with a `host` operation and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and no existing object matches the IP address
- **THEN** the planned `add-host` action SHALL generate a name using default naming (e.g., `Host_1.1.1.1`)
- **AND** the global prefix SHALL NOT apply to local domains

#### Scenario: SCN-CPCRUD-038-3 — Global domain prefix is disabled by default

- **GIVEN** a CPCRUD template targeting the `Global` domain with `naming_prefixes` configured WITHOUT `global_object_prefix` (or `global_object_prefix=None`)
- **WHEN** `CPCRUDService.plan()` runs and auto-naming is required
- **THEN** the system SHALL use default naming (e.g., `Host_1.1.1.1`, `Net_10.1.1.0_24`)
- **AND** existing templates and configurations SHALL continue to work without modification

#### Scenario: SCN-CPCRUD-038-4 — Prefix applies to all auto-named entity types (networks, ranges, services)

- **GIVEN** a CPCRUD template targeting the `Global` domain with `network`, `address-range`, and `service-tcp` operations (no explicit `name`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs and auto-naming is required for all operations
- **THEN** all planned actions SHALL have the prefix prepended to their auto-generated names
- **AND** examples: `g_Net_10.1.1.0_24`, `g_IPR_10.1.1.1-10.1.1.9`, `g_TCP_443`
- **AND** `NamingPrefixes(global_object_prefix="g_").apply_global_prefix("grpMyGroup")` SHALL equal `"g_grpMyGroup"` for group shorthand names

#### Scenario: SCN-CPCRUD-038-5 — Prefix does not apply to explicitly named objects

- **GIVEN** a CPCRUD template targeting the `Global` domain with a `host` operation that has an explicit `name` field (e.g., `"name": "MyHost"`) and `naming_prefixes` configured with `global_object_prefix="g_"`
- **WHEN** `CPCRUDService.plan()` runs
- **THEN** the planned action SHALL use the explicit name `"MyHost"` without the prefix
- **AND** the prefix SHALL only apply to auto-generated names (when `name` is omitted)

### Requirement: Unnamed Auto-Namable Schema Parity, Auto-Name Conflict Guards, and Retry Warning Folding

**ID**: REQ-CPCRUD-039\
**Intent**: Align CPCRUD schema validation with auto-naming, enforce auto-name conflict guards, and preserve retry warnings.\
**Non-goals**: Unnamed creation for non-auto-namable types or changing `NamingPrefixes` defaults (`REQ-CPCRUD-038`).

Default schema validation SHALL accept unnamed `present`/`add` auto-namable specs with canonical values while rejecting blank names and invalid unnamed verbs/types; planning SHALL fail closed on empty names and enforce conflict/Global guards on auto-names; retries SHALL fold warnings.

#### Scenario: SCN-CPCRUD-039-1 — Default schema validation accepts unnamed auto-namable specs and rejects whitespace-only names or invalid unnamed verbs/types

- **GIVEN** CPCRUD templates validated under default `validate_schema=True` containing unnamed `present`/`add` specs for `host`, `network`, `address-range`, `service-tcp`, `service-udp`, `service-icmp`, and `service-icmp6` with canonical value fields, versus templates with whitespace-only `"name": " "`, unnamed `delete`/`set`/`update` operations, or unnamed `dns-domain`/`group`/`application-site`/`service-other`/`service-group` operations
- **WHEN** `validate_template()` or `CPCRUDService.plan()` executes with default `validate_schema=True`
- **THEN** valid unnamed auto-namable `present`/`add` specs SHALL pass schema and semantic validation without requiring `validate_schema=False`
- **AND** whitespace-only `name` values, unnamed `delete`/`set`/`update` operations, and unnamed non-auto-namable entity types SHALL fail validation

#### Scenario: SCN-CPCRUD-039-2 — Unnamed auto-named entities enforce name-conflict policy, inherited Global read-only protection, and empty-name fail-closed guards

- **GIVEN** an unnamed `host` or `service-tcp` spec whose computed auto-name (with or without `global_object_prefix`) collides with an existing local or inherited Global entity holding a different IP/port value, OR an unnamed non-auto-namable spec reaching entity planning with an empty target name
- **WHEN** `CPCRUDService.plan()` plans the operation
- **THEN** planning SHALL look up the existing entity by computed `auto_name` even when no value match exists and route the collision through `on_name_conflict` (`error`/`reuse`/`update`) and `REQ-CPCRUD-025` inherited Global read-only protection
- **AND** any object, service, or group step whose resolved `target_create_name` is empty SHALL fail closed with `Outcome.ERROR` rather than emitting `add-<type>` with `name=""`

#### Scenario: SCN-CPCRUD-039-3 — Retry pass discard-failure warnings fold into cumulative ApplyReport.warnings

- **GIVEN** a `CPCRUDService.apply(..., retry_remaining=1)` run whose retry pass encounters a failed session `discard` and records a SID-redacted warning on the retry pass report
- **WHEN** the executor folds the retry pass report into the cumulative `ApplyReport`
- **THEN** top-level `ApplyReport.warnings` SHALL include the deduplicated SID-redacted warnings from `retry_rep.warnings` in order
