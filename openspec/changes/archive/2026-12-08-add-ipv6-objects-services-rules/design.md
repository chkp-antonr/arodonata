# Design

## Context

See [proposal.md](proposal.md) for motivation and scope. Transport/TLS (`[ipv6]:port` pooling and MCP `issuer_url`), `service-icmp6` database/API-map support, `CPObject.ipv6_address` / `Asset.ipv6_address`, `nat64`/`nat46` rule schemas, and `arodonata.reports` IPv6 object summaries (`REQ-REPORT-007`) already exist in Arodonata v2. However, `CPObject` and `arodonata_objects` lack `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last`; `DEFAULT_SERVICE_TYPES` omits `service-icmp6`; and object search, local rulebase filtering, and CPCRUD network/range/conflict pipelines assume IPv4-only integers (`object_ipv4_bounds`).

## Goals / Non-Goals

**Goals:**

- Evolve `arodonata_objects` and `arodonata_assets` in place with additive nullable columns and indexes without dropping cached rows.
- Enforce strict address-family isolation (`ip_version: Literal[4, 6]`) in interval computations so IPv4 integer bounds (`0..2^32-1`) never collide with IPv6 `::/96` (`0..2^32-1`).
- Normalize IPv6 strings to RFC-5952 compressed lowercase form across search, CPCRUD value lookups, and diffing.
- Support dual-stack complementary-AF `UPDATE` upgrades when `on_ip_conflict="reuse"` matches an existing object on one IP family with an empty complementary family.
- Support IPv6 CIDRs, IPv6 ranges, custom-named IPv6 expressions, `icmp6`/`icmpv6` service shorthands, and `NamingPrefixes.icmp6` (`ICMP6_`) while preserving existing `Host_`/`Net_`/`IPR_` defaults.

**Non-Goals:**

- `arodonata_gateway_topology` and `arodonata_topology_network_exclusions` 128-bit storage, Gaia `ip -6 route` / `clish show ipv6 route` collection, and `find_affected_gateways` IPv6 path prediction (deferred to a dedicated topology change).

## Decisions

### 1. Additive Nullable Columns and Indexes on `arodonata_objects` / `arodonata_assets`

- Add `subnet6: str | None`, `mask_length6: int | None`, `ipv6_address_first: str | None`, and `ipv6_address_last: str | None` to `CPObject` (`src/arodonata/core/models/objects.py`), `CPObjectRecord` (`src/arodonata/adapters/storage/tables.py`), and `mappers.py`.
- Index `CPObjectRecord.ipv6_address`, `CPObjectRecord.subnet6`, and `AssetRecord.ipv6_address`.
- **Rationale**: `DatabaseManager` applies missing nullable columns via `ALTER TABLE ADD COLUMN` and missing indexes via `CREATE INDEX`, avoiding table drops or data loss.
- **Alternatives considered**: Separate IPv6 interval table for objects — unnecessary complexity while topology is out of scope, and dual-stack objects naturally live in single rows matching Check Point's object model.

### 2. Address-Family-Tagged Interval Primitive (`IPInterval`)

- Introduce `IPInterval(ip_version: Literal[4, 6], lo: int, hi: int, prefix_len: int)` and `object_ip_bounds(obj) -> list[IPInterval]` in `src/arodonata/core/primitives.py`, alongside `MAX_IPV6_INT = (1 << 128) - 1`, `canonicalize_ipv6()`, IPv6 `mask_to_prefix_len(..., max_prefix_len=128)` / `normalize_mask_length(..., ip_version=6)`, and IPv6-aware `parse_cidr_or_range_bounds()`.
- Keep `object_ipv4_bounds(obj)` intact as a backward-compatible IPv4 wrapper for existing callers (including `gateway-topology`).
- **Rationale**: A single dual-stack Check Point `host`, `network`, or `address-range` can carry both IPv4 and IPv6 definitions simultaneously, and raw integers overlap between IPv4 and IPv6 `::/96`. Tagging intervals with `ip_version` guarantees zero cross-family false positives in `SearchService` and `rulebase/filter.py`.

### 3. RFC-5952 Canonicalization Across Search, CPCRUD, and Rulebase Filtering

- Canonicalize IPv6 literals via `ipaddress.IPv6Address(...).compressed` when classifying terms, querying cold-cache `show-objects`, comparing value-conflict candidates, diffing `CPObject` attributes (`_diff_host`, `_diff_network`, `_diff_address_range`), and building rulebase filter tokens.
- **Rationale**: Check Point stores and returns RFC-5952 compressed IPv6 strings (e.g. `2001:db8::1`), whereas templates or queries may pass expanded or uppercase forms (`2001:0DB8:0000::1`). Canonicalization prevents false `UPDATE` diffs and missed value matches.

### 4. Dual-Stack Value Conflict Resolution & Complementary-AF Upgrade in CPCRUD

- Update `_find_object_value_matches()` in `src/arodonata/cpcrud/_planner_entity_steps.py` and `src/arodonata/cpcrud/_state_reader_objects.py` to inspect all IP families supplied in `spec` (routing generic `ip-address` and `subnet` via `ipaddress.ip_address()` / `ipaddress.ip_network()` rather than hardcoding IPv4).
- Under `on_ip_conflict="reuse"`:
  - Single-family `spec` keeps existing semantics (`Outcome.REUSE` on exact value match).
  - Dual-stack `spec` matching an existing object on one family (`IPv4` or `IPv6`) while the matched object's complementary family is empty/unset delegates to `_plan_existing_object_diff(..., display_name=req_name, existing=matched, ...)` so `plan()` emits `Outcome.UPDATE` (`set-<type>`) adding the missing family and any other supplied fields (`comments`, `color`, `tags`, `groups`, `new-name`), registers `res_map[req_name]`, updates the intra-plan virtual overlay, captures `prior_state` for `inverse()`, and honors `NameConflictPolicy` plus inherited Global read-only protection (`REQ-CPCRUD-025`).
  - If the matched object already holds a different non-empty complementary IP value, or if IPv4 and IPv6 match two distinct objects, fail closed with `Outcome.ERROR`.
- **Rationale**: Prevents silently dropping IPv6 (or IPv4) attributes when upgrading an existing single-stack Check Point object with a dual-stack template spec, while preventing silent overwrites of conflicting addresses.
- **Alternatives considered**: Returning `Outcome.REUSE` when only IPv4 matches — rejected because it silently ignores the caller's desired IPv6 address.

### 5. Collision-Safe IPv6 Shorthand Parsing and `NamingPrefixes.icmp6`

- In `src/arodonata/cpcrud/expressions.py`, extend the colon collision guard in `_parse_object_expression_inner()` so that before splitting `<CustomName>:<Value>`, it checks whether the stripped expression is a bare IPv6 literal, IPv6 CIDR (`ipaddress.IPv6Network(..., strict=False)`), or IPv6 range (`left-right` where both ends parse as `IPv6Address`). Only tokens that are not bare IPv6 forms fall through to `<CustomName>:<Value>` splitting (preserving `MyNet6:2001:db8::/32` and `MyRange6:2001:db8::1-2001:db8::ff`).
- Extend `parse_range_token()` for IPv6 ranges (no compressed single-octet tail for IPv6) and `NamingPrefixes.format_address_range()` to sanitize `:` to `_` (consistent with `format_host()` and `format_network()`).
- Add `NamingPrefixes.icmp6: str = "ICMP6_"` (plus `ARODONATA_CPCRUD_AUTO_NAME_PREFIX_ICMP6` / `CPCRUD_PREFIX_ICMP6` env vars and `service_icmp6`/`service-icmp6` schema aliases) and `format_icmp6()`, wire `plan_service_step()` for `service-icmp6` auto-naming, and add `icmp6`/`icmpv6` parsing and reserved custom-name guards to `parse_service_expression()`.

### 6. Default Service Caching for `service-icmp6` & Change Reports

- Add `"service-icmp6"` to `DEFAULT_SERVICE_TYPES` in `src/arodonata/core/models/common.py`.
- Add `"ipv6-address"` alongside `"ipv4-address"` in `src/arodonata/reports/_collector_changes.py` for `nat-settings` reference extraction.

## Risks / Trade-offs

- [Risk] Integer-interval overlap between IPv4 (`0..2^32-1`) and IPv6 `::/96` (`0..2^32-1`) → Mitigation: Pair every interval with `ip_version: Literal[4, 6]` via `IPInterval` and enforce matching `ip_version` in search and rulebase filters.
- [Risk] Cold-cache `show-objects` filter mismatch on expanded vs. compressed IPv6 strings → Mitigation: Canonicalize IPv6 strings to RFC-5952 compressed form before passing `filter=` to `show-objects` and before comparing results.
- [Risk] Adding `"service-icmp6"` to `DEFAULT_SERVICE_TYPES` adds one single-page `show-services-icmp6` call per domain during default service refresh and may affect existing unit tests asserting exact `DEFAULT_SERVICE_TYPES` contents or call counts → Mitigation: Update affected service-cache/mock expectations cleanly alongside the change.
- [Risk] Ambiguity between `<CustomName>:<Value>` and IPv6 CIDRs/ranges containing colons → Mitigation: Probe bare IPv6 address/CIDR/range validity before `<CustomName>:<Value>` splitting and cover both bare and custom-named forms in unit tests.

## Migration Plan

- `DatabaseManager.initialize()` handles schema evolution automatically on startup by executing `ALTER TABLE arodonata_objects ADD COLUMN ...` for the four new nullable IPv6 columns and `CREATE INDEX` for the new indexes.
- No table drops or destructive migrations occur; existing cached `network` and `address-range` rows populate the new IPv6 columns on the next domain refresh.
- Rollback is code-only: older versions ignore extra nullable columns on `arodonata_objects` (or re-create only if schema hashes diverge cleanly via `arodonata_schema_version`).
