# Spec Delta

## MODIFIED Requirements

### Requirement: Python Distribution Packaging Isolation

**ID**: REQ-AIBUILD-001\
**Intent**: Keep `uv add arodonata` and `pip install arodonata` lightweight and free of large NotebookLM bundles or plugin manifests while shipping the compact `arodonata-aibuilder` skill assets inside the wheel.\
**Non-goals**: Publishing `plugins/arodonata-aibuilder` as an importable Python runtime module inside `arodonata`.

Both wheel and source distribution (`sdist`) builds of the `arodonata` package MUST exclude `docs-notebooklm/`, plugin root manifests (`plugin.json`, `.claude-plugin/`, `README.md`), `openspec/`, and `examples/`, while packaging the compact `arodonata-aibuilder` skill assets as `arodonata/_aibuilder_skill/` inside the wheel (and preserving `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/` in `sdist` for wheel builds from source).

#### Scenario: SCN-AIBUILD-001-1 — Wheel and sdist exclude plugin manifests and NotebookLM bundles while bundling skill assets

- **GIVEN** the repository contains `docs-notebooklm/` bundles and `plugins/arodonata-aibuilder/` assets
- **WHEN** wheel and source distribution package targets are inspected from `pyproject.toml`
- **THEN** wheel packages SHALL target `src/arodonata` with `force-include` bundling `plugins/arodonata-aibuilder/skills/arodonata-aibuilder` as `arodonata/_aibuilder_skill`
- **AND** sdist `exclude` SHALL keep `docs-notebooklm/`, `docs/_html/`, `openspec/`, and `examples/` excluded while `sdist.force-include` includes only the skill directory

#### Scenario: SCN-AIBUILD-001-2 — Built wheel and sdist artifacts ship skill assets cleanly without plugin manifests or docs-notebooklm

- **GIVEN** `plugins/arodonata-aibuilder/` and `docs-notebooklm/` contain tracked files in the repository
- **WHEN** Hatchling wheel and sdist build file sets are constructed from `pyproject.toml`
- **THEN** the wheel artifact SHALL contain `arodonata/_aibuilder_skill/SKILL.md` alongside Python package files and exclude `docs-notebooklm/`, `plugin.json`, and `.claude-plugin/`
- **AND** the sdist artifact SHALL exclude `docs-notebooklm/` and `plugins/arodonata-aibuilder/plugin.json` while including `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/SKILL.md`

## ADDED Requirements

### Requirement: Bundled Python Skill Installer CLI

**ID**: REQ-AIBUILD-008\
**Intent**: Let Python developers install and refresh the `arodonata-aibuilder` coding skill directly from their installed `arodonata` package using pure stdlib Python without `npx`, `uv`, or a local repository clone.\
**Non-goals**: Installing global OS-wide plugins outside the requested project directory or introducing third-party CLI dependencies.

`arodonata` MUST provide a pure-stdlib `arodonata-skill` CLI (`python -m arodonata.skill_cli`) with `install` and `path` subcommands that resolve the bundled skill across wheel and editable layouts, install to both `.claude/skills/` and `.agents/skills/` in copy mode by default, and refuse overwrites unless `--force` is given.

#### Scenario: SCN-AIBUILD-008-1 — arodonata-skill install populates both skill targets cleanly and guards overwrites

- **GIVEN** an empty project directory with no cloned `arodonata_v2` repository
- **WHEN** `arodonata-skill install --project <dir>` executes with default flags, is invoked again without `--force`, and is re-run with `--force` or `--target`/`--mode` overrides
- **THEN** the default install SHALL copy `SKILL.md`, `references/`, and `templates/` into both `.claude/skills/arodonata-aibuilder` and `.agents/skills/arodonata-aibuilder`
- **AND** re-running without `--force` SHALL exit non-zero before mutating existing targets, while `--force`, `--target claude|agents`, and `--mode symlink` SHALL succeed cleanly

#### Scenario: SCN-AIBUILD-008-2 — arodonata-skill path and built wheel resolve bundled skill assets via stdlib only

- **GIVEN** either an installed wheel package layout (`arodonata/_aibuilder_skill`) or an editable repository checkout
- **WHEN** `resolve_skill_source_dir()` or `python -m arodonata.skill_cli path` runs in an isolated subprocess
- **THEN** it SHALL resolve and print a directory containing `SKILL.md` using only the Python standard library and without importing third-party CLI packages
- **AND** Hatchling wheel builds from `pyproject.toml` SHALL include `arodonata/_aibuilder_skill/SKILL.md`
