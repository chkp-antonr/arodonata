# Spec Delta

## ADDED Requirements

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
