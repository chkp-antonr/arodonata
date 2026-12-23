# Tasks: Audit 261222 Wave 4 – Search SQL Pushdown & CPCRUD Module LOC Compliance

## 1. DA-017 – Identifier-column parity for cache `name_pattern`

- [x] 1.0 Add opt-in `match_identifiers: bool = False` and optional `max_scanned_rows: int | None`
      fields to `CacheQueryBase` (fail-closed validators like `case_insensitive`/`limit`).
- [x] 1.1 In `src/arodonata/adapters/storage/cache/query_compiler.py`, compile `name_pattern` as a
      case-insensitive `LIKE` OR across `name`, `id`, and `object_id`/`service_id` (local branch)
      when `match_identifiers=True`, with the shared branch reproducing the composite identifier
      via `COALESCE`-wrapped concatenation; keep the SQLite non-ASCII `needs_post_filter=True`
      fallback and the escaped-LIKE parameterization.
- [x] 1.2 In `src/arodonata/core/models/query.py`, extend `_matches_base_query()` `name_pattern`
      evaluation to the same candidate set (`name`, `id`, `object_id`/`service_id`) when
      `match_identifiers=True`, keeping `matches_name_pattern()` semantics unchanged.
- [x] 1.3 Update the property oracle reference evaluator in
      `tests/property/test_cache_query_oracle.py` in lockstep (identifier candidates).
- [x] 1.4 Add compiler/evaluator parity unit tests for composite-ID `name_pattern` matching.

## 2. DA-017 – Push structured predicates before the scan cap in `query_objects_impl()`

- [x] 2.1 Always construct `ObjectQuery` (`name_pattern`, `tags`, `types`, `raw_filters`, domain
      scope, `limit=scan_cap + 1`) and `ServiceQuery` (`name_pattern`, `tags`, `port`, `protocol`,
      `types`, `raw_filters`, domain scope, `limit=scan_cap + 1`) and pass them via `query=`;
      remove the `if norm_raw_filters:` bifurcation.
- [x] 2.2 Normalize pushed values so each cache predicate is a superset of or identical to
      `_apply_query_filters()`: `tags` only when non-empty; `port = str(port).strip()` when
      supplied; `protocol = str(protocol).strip().lower()` only when non-empty; `name_pattern`
      pushed only when `strip()` is non-empty, ASCII, and not wildcard-plus-`[`/backslash; set
      `match_identifiers=True` and `max_scanned_rows = (scan_cap + 1) * 50`.
- [x] 2.3 Verify `needs_post_filter` streams (`tags`, non-ASCII `name_pattern`, `any_*`) apply the
      Python evaluator before `offset`/`limit` with no silent truncation and that
      `_enforce_scan_cap()` then counts matching rows only.
- [x] 2.4 Verify `WriteSession` overlay items remain visible and filtered via
      `apply_context_overlay()` after the pushed cache read.
- [x] 2.5 Add unit regressions tagged `@pytest.mark.spec("SCN-CACHE-040-1")`/
      `@pytest.mark.spec("SCN-CACHE-040-2")`/`@pytest.mark.spec("SCN-CACHE-040-3")`/
      `@pytest.mark.spec("SCN-CACHE-040-4")` in `tests/unit/test_search_service.py`: small cap +
      `> cap` non-matching rows + one match for `port=443`, `protocol`, `name_pattern`, `tags`;
      `> cap` matching rows still raising `ValidationError`; sparse-match `max_scanned_rows`
      fail-closed; composite-ID parity (objects, services, and Global/shared projections);
      overlay behavior including edited items whose stale base row is excluded by pushdown.

## 3. DA-018 – Decompose `cpcrud/differ.py` and `cpcrud/expressions.py`

- [x] 3.1 Extract `cpcrud/_differ_members.py`, `_differ_objects.py`, `_differ_rules.py`,
      `_differ_policy_rules.py` from `differ.py`; keep `differ.py` re-exporting every public symbol
      with its exact `__all__` (`DiffSafetyError`, `compute_object_diff`, `compute_rule_diff`,
      `compute_service_diff`, `resolve_member_reference`) plus the helper names existing callers
      import.
- [x] 3.2 Extract `cpcrud/_expressions_common.py`, `_expressions_domains.py`, `_expressions_ranges.py`,
      `_expressions_services.py`, `_expressions_objects.py` from `expressions.py` (object + group
      parsing kept in one module due to mutual recursion); keep the exact `__all__` re-exported.
- [x] 3.3 Confirm every `src/arodonata/cpcrud/*.py` module is `<= 700` LOC (target `<= 650`) and no
      import cycles exist.

## 4. DA-018 – Dynamic LOC gate

- [x] 4.1 Update `tests/unit/test_wave5_domain_engines.py::test_wave5_compat_imports_logger_traced_parity_and_loc_limits()`
      to discover every `src/arodonata/cpcrud/*.py` via `sorted((_SRC_ROOT / "cpcrud").glob("*.py"))`
      (keeping the `rulebase/` and `reports/` lists) and assert all are `<= 700` LOC.
- [x] 4.2 Add re-export identity assertions for `differ` and `expressions` through
      `arodonata.cpcrud` (`is` identity for compute/parse entry points).

## 5. Governance & quality rails

- [x] 5.1 Rebuild NotebookLM bundles + plugin references and assert determinism.
- [x] 5.2 Run `ruff check`, `ruff format --check`, `mypy src`, `markdownlint-cli`.
- [x] 5.3 Run `openspec schema validate arodonata`, `openspec validate --all --strict`,
      `check_spec_traceability.py`, `check_external_assumptions.py`, `check_contracts.py`,
      `check_api_contract_doubles.py`, `check_outbound_boundary.py`.
- [x] 5.4 Run `./pytest.sh cov` (combined `>= 90%`, pure branch `>= 85%`).
- [x] 5.5 Archive the change and re-run docs/openspec/traceability checks.
