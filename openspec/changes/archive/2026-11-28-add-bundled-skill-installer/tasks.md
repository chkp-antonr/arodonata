# Tasks

- [x] 1.1 Bundle `plugins/arodonata-aibuilder/skills/arodonata-aibuilder` as `arodonata/_aibuilder_skill` in `pyproject.toml` wheel/sdist targets and implement pure-stdlib `src/arodonata/skill_cli.py` (`arodonata-skill` entry point with `install` defaulting to `--target both`/`--mode copy` and `path` subcommand)
- [x] 1.2 Update `docs/guides/ai-builder-developer-guide.md`, `plugins/arodonata-aibuilder/README.md`, `README.md`, and `CHANGELOG.md` to document `arodonata-skill install` across `uv`, PEP 723/`uvx`, and standard `venv + pip` workflows without `npx` or cloning `arodonata_v2`
- [x] 1.3 Update `SCN-AIBUILD-001-1`/`SCN-AIBUILD-001-2` and add `SCN-AIBUILD-008-1`/`SCN-AIBUILD-008-2` tests in `tests/unit/test_aibuilder_docs_and_packaging.py`, sync `ai-builder/spec.md`, archive change, rebuild docs/plugin refs, and pass all quality gates (`ruff`, `markdownlint-cli`, `mypy src`, `openspec`, `check_spec_traceability.py`, `uv build`, `pytest`)
