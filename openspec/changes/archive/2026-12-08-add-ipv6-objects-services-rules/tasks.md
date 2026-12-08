# Tasks

## 1. Core IPv6 Primitives, Models, and Cache Schema

- [x] 1.1 Add `MAX_IPV6_INT`, RFC-5952 IPv6 canonicalization, `IPInterval`, `object_ip_bounds()`, IPv6 mask length validation (`0..128`), and IPv6-aware `parse_cidr_or_range_bounds()` in `src/arodonata/core/primitives.py` (keeping `object_ipv4_bounds()` backward compatible); add unit tests in `tests/unit/test_primitives.py` verifying IPv4/IPv6 bounds, dual-stack objects, and address-family isolation (`uv run pytest tests/unit/test_primitives.py`).
- [x] 1.2 Add `subnet6`, `mask_length6`, `ipv6_address_first`, and `ipv6_address_last` to `CPObject` (`src/arodonata/core/models/objects.py`), `CPObjectRecord` (`src/arodonata/adapters/storage/tables.py`, with indexes on `ipv6_address` and `subnet6`, plus an index on `AssetRecord.ipv6_address`), and `src/arodonata/adapters/storage/cache/mappers.py`; add `"service-icmp6"` to `DEFAULT_SERVICE_TYPES` (`src/arodonata/core/models/common.py`); add `@pytest.mark.spec("SCN-CACHE-007-1")` and `@pytest.mark.spec("SCN-CACHE-026-1")` tests for round-trip persistence, in-place migration, and default service refresh (`uv run pytest tests/unit/test_storage_cache.py tests/unit/test_service_cache.py`).

## 2. IPv6 Object Search and Structured Queries

- [x] 2.1 Extend `src/arodonata/core/services/search/terms.py` (`classify_search_term`, `matches_classified_term`, `asset_matches_classified_term`) for IPv6 addresses, CIDRs, ranges, RFC-5952 normalization, dual-stack objects, asset interface `ipv6-address`, and strict address-family isolation; add `@pytest.mark.spec("SCN-CACHE-026-2")` unit tests (`uv run pytest tests/unit/test_search_service.py`).
- [x] 2.2 Extend `src/arodonata/core/services/search/query.py` (`ALLOWED_QUERY_GROUP_BY_FIELDS`, `filterable_fields`) with `subnet6` and `mask_length6`, and verify `query_objects(ip_subnet=...)`, `group_by`, and `describe_objects()` with `@pytest.mark.spec("SCN-CACHE-026-3")` tests (`uv run pytest tests/unit/test_search_service.py`).

## 3. CPCRUD IPv6 Schema, Shorthands, and NamingPrefixes

- [x] 3.1 Extend `NamingPrefixes` in `src/arodonata/core/config.py` with `icmp6: str = "ICMP6_"` (aliases and env vars), `format_icmp6()`, and colon-to-underscore sanitization in `format_address_range()`; update `src/arodonata/cpcrud/checkpoint_ops_schema.json` with `subnet6`, `mask_length6`/`mask-length6`, `ipv6_address_first`/`ipv6-address-first`, `ipv6_address_last`/`ipv6-address-last`, `mask_length`/`mask-length`, `ip_address_first`/`ip-address-first`, `ip_address_last`/`ip-address-last`, and `icmp6` prefix config keys; add `@pytest.mark.spec("SCN-CPCRUD-028-2")` tests (`uv run pytest tests/unit/test_cpcrud_validator.py tests/unit/test_cpcrud_expressions.py`).
- [x] 3.2 Extend `src/arodonata/cpcrud/expressions.py` (`parse_object_expression`, `parse_range_token`, `parse_service_expression`, `expand_group_expression`) for IPv6 CIDRs, IPv6 ranges, custom-named IPv6 expressions, collision guards, and `icmp6`/`icmpv6` service tokens (reserving `icmp6`/`icmpv6` custom-name keywords); add `@pytest.mark.spec("SCN-CPCRUD-028-1")` and `@pytest.mark.spec("SCN-CPCRUD-028-3")` tests (`uv run pytest tests/unit/test_cpcrud_expressions.py`).

## 4. CPCRUD IPv6/Dual-Stack Planning, Diffing, Conflict Upgrade, and Rollback

- [x] 4.1 Update `src/arodonata/cpcrud/differ.py`, `src/arodonata/cpcrud/_planner_helpers.py`, `src/arodonata/cpcrud/_planner_diff.py`, and `src/arodonata/cpcrud/inverse.py` for IPv6/dual-stack `host`/`network`/`address-range` payload building, generic `ip-address`/`subnet` IP-version routing, RFC-5952 diff normalization, virtual overlay updates, `prior_state`, and inverse rollback; add `@pytest.mark.spec("SCN-CPCRUD-027-1")` and `@pytest.mark.spec("SCN-CPCRUD-027-2")` tests (`uv run pytest tests/unit/test_cpcrud_differ.py tests/unit/test_cpcrud_planner.py tests/unit/test_cpcrud_inverse.py`).
- [x] 4.2 Update `src/arodonata/cpcrud/_state_reader_objects.py` and `src/arodonata/cpcrud/_planner_entity_steps.py` for RFC-5952 IPv6 value lookups (`host`, `network`, `address-range`), `service-icmp6` auto-naming via `format_icmp6()`, and dual-stack complementary-AF `UPDATE` upgrades (plus fail-closed conflicting-AF and split-object errors) under `on_ip_conflict="reuse"`; add `@pytest.mark.spec("SCN-CPCRUD-027-3")` tests (`uv run pytest tests/unit/test_cpcrud_planner.py tests/unit/test_cpcrud_state_reader.py`).

## 5. Local Rulebase Filtering, Change Reports, and Replay Emulator

- [x] 5.1 Extend `src/arodonata/rulebase/filter.py` for IPv6 address/CIDR matching (via `object_ip_bounds`, AF-isolated, RFC-5952 normalized) and `service-icmp`/`service-icmp6` protocol/type matching (`icmp`, `icmp6`, `icmpv6`, `icmp/<type>`, `icmp6/<type>`); add `@pytest.mark.spec("SCN-RULE-014-1")` and `@pytest.mark.spec("SCN-RULE-014-2")` tests (`uv run pytest tests/unit/test_rulebase_filter.py`).
- [x] 5.2 Update `src/arodonata/reports/_collector_changes.py` to resolve `nat-settings.ipv6-address` references and extend `src/arodonata/testing/` replay/emulator datasets and CRUD handlers for IPv6/dual-stack objects, `service-icmp6`, and Access/NAT (`nat64`/`nat46`) rules; add `@pytest.mark.spec("SCN-CPCRUD-027-4")` end-to-end tests (`uv run pytest tests/unit/test_change_reports.py tests/unit/test_cpcrud_e2e.py`).

## 6. Documentation, Reference Bundles, and Full Quality Gates

- [x] 6.1 Update relevant documentation (`docs/architecture/database-schema.md`, `docs/architecture/cpcrud.md`, `docs/CAPABILITIES.md`, `docs/user-guide/`) for IPv6 object/service/rule support and rebuild NotebookLM & plugin reference bundles (`uv run python docs/scripts/build_notebooklm_docs.py`).
- [x] 6.2 Run full verification suite: `uv run ruff check .`, `uv run ruff format --check .`, `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`, `uv run mypy src`, `uv run pytest --cov --cov-report=json`, `uv run python scripts/check_branch_coverage.py --json coverage.json`, `openspec schema validate arodonata`, `openspec validate --specs --strict --no-interactive`, and `uv run python scripts/check_spec_traceability.py`.

## Workflow follow-up

- Archive the change via `/openspec-archive-change` once implementation and review are complete.
- Verify archived main specs with `openspec validate --specs --strict --no-interactive` and `uv run python scripts/check_spec_traceability.py`.
