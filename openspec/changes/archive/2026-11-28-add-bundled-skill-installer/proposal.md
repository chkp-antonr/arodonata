# Proposal: Bundle `arodonata-aibuilder` Skill in Wheel and Add `arodonata-skill` CLI

## Why

Once `arodonata` is published on PyPI, requiring administrators to clone `arodonata_v2` and create local `ln -s /path/to/arodonata_v2/plugins/...` symlinks adds unnecessary setup friction and couples their project skill files to an external local clone. Requiring `npx` or `uv` is equally unsuitable for Python-only corporate environments using standard `venv` + `pip`.

## What Changes

1. Bundle the compact `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/` skill directory inside the `arodonata` wheel as `arodonata/_aibuilder_skill/` (and in the sdist for source builds), while keeping `docs-notebooklm/`, plugin root manifests, `openspec/`, and `examples/` excluded from distributions (`REQ-AIBUILD-001` update).
2. Add a pure-stdlib CLI (`arodonata-skill` / `python -m arodonata.skill_cli`, `src/arodonata/skill_cli.py`) supporting `install` (defaulting to `--target both` for `.claude/skills/arodonata-aibuilder` + `.agents/skills/arodonata-aibuilder` and `--mode copy`, plus `--force`, `--project`, `--target claude|agents|both`, `--mode copy|symlink`) and `path` (`REQ-AIBUILD-008`).
3. Update `docs/guides/ai-builder-developer-guide.md`, `plugins/arodonata-aibuilder/README.md`, and `README.md` to make `arodonata-skill install` the primary setup path across `uv`, PEP 723/`uvx`, and standard `venv + pip`, removing the outdated unreleased-`master_v2` note.
