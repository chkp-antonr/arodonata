# Spec Delta

## ADDED Requirements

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
