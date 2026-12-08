# Spec Delta

## ADDED Requirements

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
