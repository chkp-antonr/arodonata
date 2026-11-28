# Arodonata AI Builder (`arodonata-aibuilder`)

Multi-agent skill and verified starter bundle for building, securing, and offline-testing Check Point Security Management and MDSM automation scripts on **Arodonata v2** and **`arlogi`**.

> New to Python or AI-assisted scripting? Read the step-by-step Check Point administrator walkthrough in [docs/guides/ai-builder-developer-guide.md](../../docs/guides/ai-builder-developer-guide.md).

## Quick Start (Recommended: Project-Local Install)

Install the skill inside a specific automation project so it only activates for Check Point work (no global clutter):

```bash
# 1. Create a project directory (do NOT build scripts inside arodonata_v2 itself)
mkdir -p ~/Code/cp-automation && cd ~/Code/cp-automation

# 2. Link the skill for Claude Code (or use cp -R instead of ln -s for shared Git repos)
mkdir -p .claude/skills
ln -s /path/to/arodonata_v2/plugins/arodonata-aibuilder/skills/arodonata-aibuilder \
  .claude/skills/arodonata-aibuilder

# 3. Also link for Antigravity, Codex CLI, Cursor, or Gemini CLI (optional)
mkdir -p .agents/skills
ln -s ../../.claude/skills/arodonata-aibuilder .agents/skills/arodonata-aibuilder
```

If `.claude/skills/arodonata-aibuilder` is a local symlink rather than a copied folder, add `.claude/skills/` and `.agents/skills/` to your project `.gitignore`.

## Python Environment Options

Pick whichever workflow fits your task:

- **Option A — Single-file PEP 723 script with `uv` (no `uv init` needed)**:

  ```bash
  uv run --env-file .env my_audit_script.py --dry-run
  ```

- **Option B — Multi-file `uv` project (CLI + `pytest` suite)**:

  ```bash
  uv init --python 3.13 && uv add arodonata arlogi && uv add --dev pytest pytest-asyncio ruff mypy
  ```

- **Option C — Standard Python `venv` + `pip` (without `uv`)**:

  ```bash
  python3.13 -m venv .venv && .venv/bin/pip install arodonata arlogi pytest pytest-asyncio
  ```

*(To test unreleased `master_v2` features before a PyPI release, install from your local clone: `uv add --editable /path/to/arodonata_v2` or `.venv/bin/pip install -e /path/to/arodonata_v2`.)*

## What Is Included

- **Manifests**: `plugin.json` (Antigravity) and `.claude-plugin/plugin.json` (Claude Code) kept in sync with `arodonata.__version__`.
- **Portable Skill (`skills/arodonata-aibuilder/`)**:
  - `SKILL.md`: Enforces "Delegate, Never Duplicate", the 3-Tier API Lookup Ladder, a 5-step authoring workflow, and strict secret/SID hygiene.
  - `references/sdk-quickref.md`: Compact AST-extracted `arodonata` & `arlogi` signature reference (synced).
  - `references/checkpoint-api-quirks.md` & `checkpoint-ops-quirks.md`: Check Point API, MDSM, Gaia/VSX, and CLI pitfalls (synced).
  - `references/cli-architecture-and-arlogi.md` & `replay-testing-guide.md`: CLI structure, `.env`/SQLite, `--dry-run`, and `FileReplayApiMock` guides.
  - `templates/`: Verified starters (`cli_script_pep723.py`, `cli_project_pyproject.toml`, `test_script_replay.py`).

## Why `mcp_config.json` Is Omitted

Check Point Management IPs, MDSM credentials, API keys, and TLS fingerprints/trust stores (`tofu` / `pinned`) differ per environment. Never bundle secrets inside a plugin; configure `arodonata-mcp` or `.env` locally per operator workspace.

## Optional: Global Machine-Wide Install

Only use global links if you want `arodonata-aibuilder` loaded in every workspace on your machine:

```bash
# Claude Code plugin
claude plugin add /path/to/arodonata_v2/plugins/arodonata-aibuilder

# Antigravity global plugin
ln -s /path/to/arodonata_v2/plugins/arodonata-aibuilder ~/.gemini/config/plugins/arodonata-aibuilder

# Codex CLI / Cursor / Gemini CLI global skill
ln -s /path/to/arodonata_v2/plugins/arodonata-aibuilder/skills/arodonata-aibuilder ~/.agents/skills/arodonata-aibuilder
```

## Reference Synchronization (`arodonata_v2` Maintainers)

Whenever SDK signatures, quirk guides, or version numbers change, run:

```bash
uv run python docs/scripts/build_notebooklm_docs.py
```
