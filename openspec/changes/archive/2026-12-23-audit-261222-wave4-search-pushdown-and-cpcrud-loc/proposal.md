# Proposal: Audit 261222 Wave 4 – Search SQL Pushdown & CPCRUD Module LOC Compliance

## Why

The deep audit `docs/_audit_/2612221203-deep-audit.md` confirmed two remaining findings.
`DA-017` (medium): `query_objects_impl()` builds `ObjectQuery`/`ServiceQuery` only when
`raw_filters` is set and never forwards `name_pattern`, `tags`, `port`, or `protocol`, so
`limit=scan_cap + 1` fetches `scan_cap + 1` unfiltered rows and `_enforce_scan_cap()` raises a false
`ValidationError` before `_apply_query_filters()` can apply those predicates. With
`max_cache_scan_rows=100`, a selective `port=443` query against 101 non-matching cached rows fails
instead of returning the single match, violating `REQ-CACHE-024`/`REQ-CACHE-027` (SQL filter
pushdown with a bounded scan cap) and `SCN-CACHE-024-2`. `DA-018` (medium, spec drift):
`REQ-CPCRUD-037`/`SCN-CPCRUD-037-1` require every Wave-5 `cpcrud` module to stay `<= 700` LOC, but
`src/arodonata/cpcrud/differ.py` (1175 LOC) and `src/arodonata/cpcrud/expressions.py` (728 LOC)
exceed the ceiling and the LOC gate test enumerates a static file list that never discovers them.

## What Changes

- `src/arodonata/core/services/search/query.py`: `query_objects_impl()` always constructs
  `ObjectQuery` (with `name_pattern`, `tags`, `types`, `raw_filters`, `limit=scan_cap + 1`) and
  `ServiceQuery` (with `name_pattern`, `tags`, `port`, `protocol`, `types`, `raw_filters`,
  `limit=scan_cap + 1`) and passes them via `query=` to `get_objects()`/`get_services()`, with
  fail-closed normalization guards so every pushed predicate is a superset of (or identical to) the
  Python predicate in `_apply_query_filters()` (no under-fetch of composite `id`/`object_id`/
  `service_id` pattern matches, no `fnmatch` character-class/backslash divergence, no empty-
  `protocol` NULL-column divergence).
- `src/arodonata/adapters/storage/cache/query_compiler.py` and `src/arodonata/core/models/query.py`:
  `name_pattern` SQL compilation and the pure-Python evaluator match `name` OR the stored composite
  identifier columns (`id`, `object_id`/`service_id`) 1-to-1 (superset-safe pushdown preserves the
  documented `query_objects` composite-ID behavior); `tags`/`name_pattern` post-filter paths keep
  applying the Python evaluator before `offset`/`limit` with no silent truncation.
- `src/arodonata/cpcrud/differ.py` (1175 LOC) decomposes into private siblings `_differ_members.py`,
  `_differ_objects.py`, `_differ_rules.py`, `_differ_policy_rules.py`; `src/arodonata/cpcrud/
  expressions.py` (728 LOC) decomposes into `_expressions_common.py`, `_expressions_domains.py`,
  `_expressions_ranges.py`, `_expressions_services.py`, `_expressions_objects.py`. `differ.py`,
  `expressions.py`, and `arodonata.cpcrud` re-export every public symbol unchanged.
- `tests/unit/test_wave5_domain_engines.py`: the LOC gate discovers every `src/arodonata/cpcrud/*.py`
  module dynamically via `sorted((_SRC_ROOT / "cpcrud").glob("*.py"))` (keeping the `rulebase/` and
  `reports/` lists) and adds re-export identity assertions for `differ` and `expressions`.
- New unit regressions: `DA-017` pushdown tests with `max_cache_scan_rows=100` (small cap), more
  non-matching rows than the cap plus one match for `port=443`, `protocol`, `name_pattern`, and
  `tags` returning the single match; more genuinely matching rows than the cap still raising
  `ValidationError`; `WriteSession` staged items remaining visible and filtered under pushdown.

## Capabilities

- `cache-and-sync`: `ADDED` requirement `REQ-CACHE-040` (structured predicate pushdown before the
  `max_cache_scan_rows` cap, identifier-column parity for `name_pattern`, fail-closed scan cap
  preserved, `WriteSession` overlay visibility under pushdown).
- `cpcrud`: `MODIFIED` requirement `REQ-CPCRUD-037` (module bound enforced by dynamic discovery of
  every `src/arodonata/cpcrud/*.py` module; unchanged re-export/`@traced` identity parity).

## Impact

- Affected code: `core/services/search/query.py`, `core/models/query.py`,
  `adapters/storage/cache/query_compiler.py`, `cpcrud/differ.py`, `cpcrud/expressions.py` plus new
  private `cpcrud/_differ_*.py` / `cpcrud/_expressions_*.py` modules.
- No public `SearchService`, `CPCRUDService`, `differ`, or `expressions` signature changes; no
  version bump, no `CHANGELOG.md` edit, no commits (uncommitted worktree for Tier 2 review).
- Tests: property oracle reference evaluator updated in lockstep for identifier-column `name_pattern`
  parity; `test_wave5_domain_engines.py` LOC gate made dynamic.
