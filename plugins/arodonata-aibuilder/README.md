# Arodonata AI Builder (`arodonata-aibuilder`)

Multi-agent skill and verified starter bundle for building, securing, and offline-testing Check Point Security Management and MDSM automation scripts on **Arodonata v2** and **`arlogi`**.

> New to Python or AI-assisted scripting? Read the step-by-step Check Point administrator walkthrough in [docs/guides/ai-builder-developer-guide.md](../../docs/guides/ai-builder-developer-guide.md).

## Quick Start (Recommended: Project-Local Install from PyPI)

Install `arodonata` in your automation project and run the bundled pure-Python `arodonata-skill install` CLI (no `arodonata_v2` Git clone, no `npx`, and works with either `uv` or standard `venv` + `pip`):

```bash
# Create a dedicated project directory (do NOT build scripts inside arodonata_v2 itself)
mkdir -p ~/Code/cp-automation && cd ~/Code/cp-automation

# Option B (uv project):
uv init --python 3.13 && uv add arodonata arlogi && uv add --dev pytest pytest-asyncio ruff mypy
uv run arodonata-skill install

# Option A (single-file PEP 723 script with uv, no uv init needed):
uvx --from arodonata arodonata-skill install

# Option C (standard venv + pip, no uv / no npx):
python3.13 -m venv .venv && .venv/bin/pip install arodonata arlogi pytest pytest-asyncio
.venv/bin/arodonata-skill install
# (Or `.venv/bin/python -m arodonata.skill_cli install` on any OS)
```

By default, `arodonata-skill install` uses `--target both --mode copy`, installing standalone copies into both `.claude/skills/arodonata-aibuilder` (Claude Code) and `.agents/skills/arodonata-aibuilder` (Antigravity, Codex CLI, Cursor, Gemini CLI). Pass `--force` after upgrading `arodonata`, `--target claude|agents` to restrict targets, or `--mode symlink` if you prefer linking into your `.venv` (if using symlinks, add `.claude/skills/` and `.agents/skills/` to `.gitignore`).

## Python Environment Notes

- **Single-file PEP 723 script with `uv`**: `uv run --env-file .env my_audit_script.py --dry-run`
- **Multi-file `uv` project**: `uv run --env-file .env cp-tool ...` and `uv run pytest`
- **Standard Python `venv` + `pip`**: `set -a && source .env && set +a && .venv/bin/python my_audit_script.py --dry-run`

*(For contributors testing unreleased `master_v2` changes from a local `arodonata_v2` clone: `uv add --editable /path/to/arodonata_v2` or `.venv/bin/pip install -e /path/to/arodonata_v2`, then run `arodonata-skill install --mode symlink --force`.)*

## What Is Included

- **Manifests**: `plugin.json` (Antigravity) and `.claude-plugin/plugin.json` (Claude Code) kept in sync with `arodonata.__version__`.
- **Portable Skill (`skills/arodonata-aibuilder/`)**:
  - `SKILL.md`: Enforces "Delegate, Never Duplicate", the 3-Tier API Lookup Ladder, `uv`/`venv` auto-detection, explicit `SPEC.md` review handoffs, interactive `.env` scaffolding with manual local secret entry, and strict secret/SID hygiene.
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
