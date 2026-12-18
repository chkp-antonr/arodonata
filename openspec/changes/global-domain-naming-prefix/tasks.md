# Tasks

## 1. Extend NamingPrefixes with global_object_prefix field

- [x] 1.1 Add **optional** `global_object_prefix: str | None = None` field to `NamingPrefixes` class in `src/arodonata/core/config.py`
- [x] 1.2 Add helper method `apply_global_prefix(name: str) -> str` to `NamingPrefixes` that prepends `global_object_prefix` when set, returns name unchanged when `None`
- [x] 1.3 Add unit tests for new field and `apply_global_prefix()` method in `tests/unit/test_cpcrud_naming.py` (verify default behavior is unchanged when `None`)

## 2. Extend environment variable resolution (opt-in)

- [x] 2.1 Add `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` to `_CPCRUD_NAMING_STRING_ENV_VARS` tuple in `src/arodonata/core/config.py`
- [x] 2.2 Update `_resolve_cpcrud_naming_prefixes_env_overrides()` to handle `ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX` (only when set)
- [x] 2.3 Add integration tests for environment variable resolution in `tests/unit/test_config.py` (verify default is `None` when not set)

## 3. Modify CPCRUD planner for global prefix application

- [x] 3.1 Update `Planner.decide()` in `src/arodonata/cpcrud/planner.py` to detect `Global` domain using `classify_domain_key()`
- [x] 3.2 When target domain is `Global` and `global_object_prefix` is set, apply prefix to all auto-generated object names before creating `PlannedAction`
- [x] 3.3 Pass updated names to `plan_object_step()` and `plan_service_step()` calls
- [x] 3.4 Add unit tests for domain detection and prefix application in `tests/unit/test_cpcrud_planner.py`

## 4. Update expression parsers to support global prefix

- [x] 4.1 Modify `parse_object_expression()` in `src/arodonata/cpcrud/expressions.py` to accept optional `apply_global_prefix: bool = False` parameter
- [x] 4.2 Update `parse_service_expression()` and `parse_group_expression()` similarly
- [x] 4.3 Modify `_find_object_value_matches()` in `src/arodonata/cpcrud/_planner_object_matching.py` to apply global prefix when configured
- [x] 4.4 Add unit tests for expression parsing with global prefix in `tests/unit/test_cpcrud_expressions.py`

## 5. Update CPCRUD service and public API

- [x] 5.1 Update `CPCRUDService.plan()` signature in `src/arodonata/cpcrud/service.py` to document global prefix behavior
- [x] 5.2 Update type hints and docstrings to reflect new `global_object_prefix` field in `NamingPrefixes`
- [x] 5.3 Add integration test for end-to-end Global domain auto-naming in `tests/integration/b2/test_cpcrud_live.py`

## 6. Documentation and knowledge base updates

- [x] 6.1 Update `.env.example` with commented example: `# ARODONATA_CPCRUD_GLOBAL_OBJECT_PREFIX=g_`
- [x] 6.2 Update `docs/user-guide/cpcrud.md` or create new section explaining global prefix feature
- [x] 6.3 Update `docs/_notes/` or `docs/guides/` with knowledge base entry for AI Assistant
- [x] 6.4 Add example script demonstrating global prefix in `examples/` directory

## 7. Quality gates and validation

- [ ] 7.1 Run `uv run ruff check .` and `uv run ruff format --check .`
- [ ] 7.2 Run `uv run mypy src`
- [ ] 7.3 Run `uv run pytest` with full test suite
- [ ] 7.4 Run `openspec validate --specs --strict --no-interactive`
- [ ] 7.5 Run `uv run python scripts/check_spec_traceability.py`
- [ ] 7.6 Run `uv run python scripts/check_external_assumptions.py`
- [ ] 7.7 Run `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`

## Workflow follow-up

- Archive the change after the project's review requirements are satisfied
- Verify the archived result
<!-- Tasks 3.1-3.3 completed: Added global prefix logic to planner -->
