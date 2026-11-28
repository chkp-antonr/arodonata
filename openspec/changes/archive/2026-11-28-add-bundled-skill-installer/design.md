# Design: Bundled Skill Distribution & Stdlib `arodonata-skill` CLI

## Packaging Layout (`pyproject.toml`)

- Single source of truth stays at `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/`.
- `[tool.hatch.build.targets.wheel.force-include]` maps `plugins/arodonata-aibuilder/skills/arodonata-aibuilder` to `arodonata/_aibuilder_skill` so installed wheels always ship matching `SKILL.md`, `references/`, and `templates/` without adding any top-level Python module or runtime dependencies.
- `[tool.hatch.build.targets.sdist.force-include]` includes `plugins/arodonata-aibuilder/skills/arodonata-aibuilder` so `uv build` building wheel-from-sdist succeeds while `exclude` keeps `docs-notebooklm/`, `plugins/arodonata-aibuilder/plugin.json`, `.claude-plugin/`, `README.md`, `openspec/`, and `examples/` out of sdist and wheel.

## CLI Design (`src/arodonata/skill_cli.py`)

- Pure Python stdlib (`argparse`, `os`, `shutil`, `sys`, `pathlib.Path`) registered under `[project.scripts]` as `arodonata-skill = "arodonata.skill_cli:main"`.
- `resolve_skill_source_dir()` resolves `arodonata/_aibuilder_skill` inside an installed wheel first and falls back to the repository's `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/` in editable checkouts.
- `install_skill()` defaults to `--target both` (`.claude/skills/arodonata-aibuilder` and `.agents/skills/arodonata-aibuilder`) and `--mode copy`, guards against source/destination overlap, and pre-checks all target paths before mutating any directory so `--force` failures never leave partial installs.
