# Proposal

## Why

Arodonata v2 already supports IPv6 in transport/TLS, MCP server hosting, `host.ipv6_address` storage, and change-report rendering, but lacks end-to-end IPv6 and dual-stack support across cached `network` and `address-range` objects, `service-icmp6` default caching and naming, object/rulebase search, and declarative CPCRUD workflows. Adding full IPv6 support for objects, services, and rules closes this gap cleanly without touching gateway topology or live routing tables.

## What Changes

- Persist and index `ipv6_address`, `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last` on `CPObject` (`arodonata_objects`, plus an `ipv6_address` index on `AssetRecord`) via additive nullable columns.
- Add RFC-5952 IPv6 canonicalization and dual-stack address-family-isolated IP interval primitives (`object_ip_bounds`, `MAX_IPV6_INT`, IPv6 `parse_cidr_or_range_bounds`) while keeping `object_ipv4_bounds` backward compatible.
- Include `"service-icmp6"` in `DEFAULT_SERVICE_TYPES` so default service refreshes and cache warm-up populate ICMPv6 services automatically.
- Extend `SearchService` (`search_objects`, `query_objects`, `describe_objects`) to classify and match IPv6 addresses, CIDRs, ranges, dual-stack objects, and asset interface IPv6 addresses with strict address-family isolation, exposing `subnet6` and `mask_length6` in `query_objects`.
- Extend `CPCRUDService` (`checkpoint_ops_schema.json`, `differ.py`, planner, virtual overlay, state reader, `inverse.py`) to support IPv6 and dual-stack `host`/`network`/`address-range` lifecycles, generic `ip-address`/`subnet` family detection, RFC-5952 diff normalization, dual-stack single-family upgrade (`UPDATE` when a dual-stack spec matches an existing object whose complementary IP family is empty under `on_ip_conflict="reuse"`, updating the complementary IP family and other supplied fields via standard diff rules), and Access/NAT (including `nat64`/`nat46`) rule references.
- Extend `arodonata.cpcrud.expressions` (`parse_object_expression`, `parse_range_token`, `parse_service_expression`, `expand_group_expression`) and `NamingPrefixes` (`icmp6="ICMP6_"`, `format_icmp6()`, colon sanitization in `format_address_range()`) for IPv6 CIDRs, IPv6 ranges, custom-named IPv6 expressions, and `icmp6`/`icmpv6` shorthands while preserving existing `Host_`/`Net_`/`IPR_` prefixes.
- Extend local rulebase filtering (`filter_rulebase`, `filter_numbered_rulebase`, `rule_matches_filter`) to match IPv6 addresses/CIDRs (strict address-family isolation, transitive groups) and `service-icmp`/`service-icmp6` protocol/type filters (`icmp`, `icmp6`, `icmpv6`, `icmp6/<type>`).
- Resolve `nat-settings.ipv6-address` references in change reports and add IPv6/dual-stack/`service-icmp6`/NAT64 coverage to `FileReplayApiMock` and test datasets.

## Capabilities

### New Capabilities

<!-- None -->

### Modified Capabilities

- `cache-and-sync`: Include `service-icmp6` in `DEFAULT_SERVICE_TYPES` (`REQ-CACHE-007`), and add IPv6/dual-stack object schema columns, indexes, and AF-isolated search/query matching (`REQ-CACHE-026`).
- `cpcrud`: Add IPv6/dual-stack object schema, diff/overlay/rollback, RFC-5952 normalization, and dual-stack complementary-AF `UPDATE` upgrades (`REQ-CPCRUD-027`), plus IPv6 CIDR/range/`icmp6` shorthand expressions and `NamingPrefixes.icmp6` (`REQ-CPCRUD-028`).
- `rulebase-and-numbering`: Add IPv6 address/CIDR and `service-icmp`/`service-icmp6` protocol/type matching to local rulebase filtering (`REQ-RULE-014`).

## Impact

- Core primitives, models, search, and cache: `src/arodonata/core/primitives.py`, `src/arodonata/core/models/common.py`, `src/arodonata/core/models/objects.py`, `src/arodonata/core/config.py`, `src/arodonata/adapters/storage/tables.py`, `src/arodonata/adapters/storage/cache/mappers.py`, `src/arodonata/core/services/search/terms.py`, `src/arodonata/core/services/search/query.py`.
- CPCRUD: `src/arodonata/cpcrud/checkpoint_ops_schema.json`, `src/arodonata/cpcrud/expressions.py`, `src/arodonata/cpcrud/differ.py`, `src/arodonata/cpcrud/_planner_helpers.py`, `src/arodonata/cpcrud/_planner_diff.py`, `src/arodonata/cpcrud/_planner_entity_steps.py`, `src/arodonata/cpcrud/_state_reader_objects.py`, `src/arodonata/cpcrud/inverse.py`.
- Rulebase, reports, testing, docs: `src/arodonata/rulebase/filter.py`, `src/arodonata/reports/_collector_changes.py`, `src/arodonata/testing/`, `tests/`, `docs/`, `docs-notebooklm/`, `plugins/arodonata-aibuilder/`.
- Explicitly out of scope: `gateway-topology` (`arodonata_gateway_topology`, `arodonata_topology_network_exclusions`, live Gaia `ip -6 route` / `clish show ipv6 route` collection, and `find_affected_gateways` IPv6 path prediction).
