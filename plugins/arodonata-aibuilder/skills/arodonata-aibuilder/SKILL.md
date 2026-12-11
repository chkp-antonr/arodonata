---
name: arodonata-aibuilder
description: Author, secure, and replay-test lightweight Check Point Security Management and MDSM automation scripts on top of Arodonata v2, arlogi, CPCRUD, ScriptRepositoryService, native Asset classification, and FileReplayApiMock.
---

# Arodonata AI Builder

Build concise, production-safe Python 3.13 (`uv` or standard `venv` + `pip`) automation scripts and CLI tools for Check Point Security Management (SMS) and Multi-Domain Security Management (MDSM) using **Arodonata v2** and **`arlogi`**.

## Core Principle: Delegate, Never Duplicate

Treat `arodonata` as the single authoritative engine for Check Point operations:

- **Transport, Auth, & Sessions**: Always use `ArodonataClient` (`async with ArodonataClient(...) as client:`) — never roll custom `aiohttp`/`requests` clients, manual login cooldowns, or raw `show-task` polling loops.
- **Inventory & Asset Classification**: Use `client.get_gateways(roles=..., platforms=...)`, `client.query_objects(...)`, and native `Asset` fields (`asset_role`, `platform_family`, `is_policy_target`, `is_execution_target`) — never write ad-hoc regexes on `Asset.name`, `comments`, or `tags`.
- **Policy Mutations & Reporting**: Use `client.cpcrud` (`validate`/`plan`/`apply`/`inverse`) or `client.write_session(...)` with `client.collect_change_report(...)` / `build_change_report_from_plan(...)`.
- **On-Box Execution**: Use `client.collect_gateway_commands(GatewayCommandBundle(...))` and `client.run_gateway_script(...)` (powered by optional built-in `arodonata[ssh]` / `AsyncSshGatewayCliAdapter` with `SshHostKeyPolicy`, custom `GatewayTransportPort` via `client.set_gateway_transport()`, or automatic Management API `cprid` fallback), plus `ScriptRepositoryService` (`client.ensure_command_bundle_script`, `client.ensure_repository_script`, and `client.run_repository_script`) when RBAC restricts inline scripts.

## 3-Tier Check Point API Lookup Ladder

Always verify Check Point Management API commands and payloads before writing code:

1. **Tier 1 (`arodonata.api_reference`)**: Query the bundled offline Check Point API index first (`search_api_commands()`, `describe_api_command()`, `validate_api_payload()`).
2. **Tier 2 (Bundled Quirks & MCP Docs)**: Consult [checkpoint-api-quirks.md](references/checkpoint-api-quirks.md), [checkpoint-ops-quirks.md](references/checkpoint-ops-quirks.md), or `context7` / `cp-documentation` MCP servers for MDSM Global/Local nuances, Gaia `clish`, CDT, and hotfix behavior.
3. **Tier 3 (Explicit Verification Gate)**: For undocumented commands or R81.x/R82+ nuances unconfirmed by Tiers 1–2, add an explicit `# VERIFY:` comment and validate read-only against a lab or `FileReplayApiMock` before mutating production.

## 5-Step Script Authoring Workflow

1. **Clarify Scope, Environment & Target Classification**:
   - Inspect the project root first to auto-detect whether it uses `uv` (`uv.lock` / PEP 723 `# /// script` header) or standard Python `venv` + `pip` (`.venv/`). Always emit runnable commands matching the detected environment (`uv run ...` vs. `.venv/bin/python ./<script>.py` / `.venv/bin/pytest`), without requiring `uv` or `npx`.
   - **Shebang & execution rule**: When the project uses `.venv` + `pip` (without `uv`), NEVER copy `#!/usr/bin/env -S uv run --script` or the `# /// script` PEP 723 block from [cli_script_pep723.py](templates/cli_script_pep723.py); use `#!/usr/bin/env python3` and instruct running via `.venv/bin/python ./<script>.py` (or `source .venv/bin/activate && python <script>.py`), never `bash ./<script>.py`. Reserve `#!/usr/bin/env -S uv run --script` strictly for `uv` PEP 723 scripts (and `chmod +x` if invoked directly).
   - Determine SMS (`domain=None`) vs. MDSM (`domains` / `include_global=False`), read-only vs. mutating (`--dry-run` mandatory for mutations), and single-file PEP 723 script vs. multi-file project.
   - **Caching strategy (never silently assume)**: `ArodonataSettings` defaults to in-memory SQLite (`sqlite+aiosqlite:///:memory:`, cleared on exit). If the prompt does not specify caching, explicitly ask or recommend before coding:
     - **In-memory (`:memory:`, default)** — good for occasional one-off audits or daily cron jobs (no DB file left on disk; can still be enabled later via `ARODONATA_DATABASE_URL` in `.env`).
     - **Persistent disk SQLite (`./state/arodonata_cache.db`) + `--cache-mode smart|cache|live`** — recommended for large MDSMs, repeated queries/filters, rulebase inspection, or `plan` -> `apply` workflows (`smart` checks `show-last-published-session` and reuses disk cache when unchanged, `cache` reads offline, `live` forces refresh).
   - Separate policy installation targets (`asset.is_policy_target`) from OS/CLI execution hosts (`asset.is_execution_target`) and inspect `asset.platform_family` (`gaia`, `gaia_embedded`, `maestro`, `elasticxl`, `cloudguard`, `open_server`).
2. **Verify Exact SDK & API Signatures**:
   - Check [sdk-quickref.md](references/sdk-quickref.md) before emitting any `ArodonataClient`, `ArodonataSettings`, `CPCRUDService`, `ScriptRepositoryService`, or `arodonata.testing` call.
3. **Scaffold with `arlogi` & Lifecycle Guards**:
   - Follow [cli-architecture-and-arlogi.md](references/cli-architecture-and-arlogi.md): initialize `arlogi.setup_logging(..., json_file_only=False)`, support `--dry-run`, use `:memory:` SQLite for single-shot reads or a file-backed `sqlite+aiosqlite:///...` URL for multi-step `plan`/`apply` workflows, and wrap `ArodonataClient` in `async with`.
4. **Enforce Security & Operational Quirks**:
   - **Never** log, `repr()`, or export `sid`, `api_key`, `password`, private keys, or raw auth headers.
   - Always `discard` or `publish` dirty sessions before `logout`; never sweep-discard foreign sessions on a shared MDSM (`show-session(uid=...)` -> targeted `take-over-session(uid=...)`).
   - On MDSM, never target `"Network"` ambiguously by bare name if Global Policy collides with a local layer; post-filter `show-networks` by exact `subnet4` + `mask_length4`; check `RefreshOutcome.failed_domains` before treating empty inventory as zero assets.
   - On Gaia boxes, run `cpinfo -y all` in a single pass; run `clish -c "<cmd>" < /dev/null` with `lock database override` (aborting on `CLINFR0771`); use stdlib `python3` on Gaia (`gaia` / `maestro` / `elasticxl`) and pure POSIX `sh` on Quantum Spark (`gaia_embedded`); on ElasticXL/VSNext, connect via SMO `VS 0` with `vsenv.sh` / `gexec` + Base64 instead of direct VGW SSH or `eval "$1"` repository wrappers.
5. **Write & Run Offline Replay Tests First**:
   - Follow [replay-testing-guide.md](references/replay-testing-guide.md) and start from [test_script_replay.py](templates/test_script_replay.py) using `FileReplayApiMock` and `FileReplayCliMock` with zero network access.

## `SPEC.md` Review Gate & Next-Step Handoff

Never leave the operator guessing how to proceed or how to run what was generated. Always match commands to the detected project environment (`uv run ...` vs. `.venv/bin/python ...` / `.venv/bin/pytest`):

- **After writing or updating `SPEC.md`**: Stop before writing Python implementation code and end your response with:
  1. A short **Key Check Point Decisions** summary (SMS vs. MDSM and `Global` policy exclusion, `is_policy_target` vs. `is_execution_target`, caching strategy `:memory:` vs. persistent `./state/arodonata_cache.db` + `--cache-mode`, `--dry-run` default, and any `# VERIFY:` items).
  2. A 1-line roadmap showing the phases ahead (`SPEC.md` approval -> Stage 1 offline replay tests -> Stage 2 localhost mock server -> Stage 3 `.env` setup & live `--dry-run`).
  3. A clear **How to Continue** block giving the operator explicit copy-paste reply options:
     - Reply `Approved` (or `Approve — implement it`) to generate implementation code, `.gitignore`, `.env.example`, `.env.mock`, project `README.md`, and run Stage 1 `pytest` replay tests.
     - Or reply with edits/questions in plain text to revise `SPEC.md` first.
- **After implementation and Stage 1 offline replay tests pass**:
  1. Create or update a concise project `README.md` documenting install, `.env.mock`/`.env` setup, CLI flags, and log/report paths.
  2. End your response with a **How to Run & Next Steps** block containing exact copy-paste commands matched to the project's environment (`uv` vs. `.venv`):
     - Re-running the Stage 1 offline `pytest` suite (`uv run pytest -v` or `.venv/bin/pytest -v`);
     - Inspecting CLI options (`--help`);
     - Running **Stage 2** locally against `CheckPointReplayHttpServer` in **Terminal 1** (`python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443`) and **Terminal 2** (exact script/CLI command with `.env.mock`, `--dry-run`, and a safe output flag such as `--format table`), plus where `./logs/*.jsonl` and any `./reports/` appear;
     - Proceeding to **Stage 3** by replying: `"Create .env — ask me what to fill"`.

## Interactive `.env` Scaffolding & Strict Secret Boundary

When scaffolding a project or asked to create `.env` (for example, `"create .env — ask me what to fill"`):

1. Ensure `.gitignore` already ignores `.env`, `.env.*` (`!.env.example`), `.venv/`, `logs/`, `state/`, and `*.db`.
2. Ask concise questions **only for non-secret architecture choices**:
   - Single SMS/MDSM vs. multi-server fleet (`ARODONATA_MGMT_NAME`/`IP` vs. `ARODONATA_MGMT_NAMES`/`SERVERS`);
   - Logical server name(s) and IP/hostname[:port];
   - Auth mode (`api_key` vs. `username`/`password`);
   - TLS verification mode (`tofu`, `pinned`, or `lab-memory`);
   - Whether persistent SQLite cache (`ARODONATA_DATABASE_URL`) or `cprid_script_mode` (`inline` / `repository`) is needed.
3. Generate `.env.example`, `.env.mock` (safe `offline-replay-placeholder`), and `.env` (with `chmod 600 .env` on POSIX) following strict syntax & clarity rules:
   - **Strict `.env` syntax**: Every non-blank line MUST start with `#` (comment) or be a valid `KEY=VALUE` assignment — NEVER use `***`, `;`, `//`, or Markdown bullets/headings inside `.env` files.
   - **Minimal, mode-specific `.env`**: Include ONLY the variables needed for the operator's chosen mode (for example, omit `ARODONATA_USERNAME`/`ARODONATA_PASSWORD` when API key auth is selected, and omit `ARODONATA_API_KEY` when credential auth is selected) instead of leaving confusing commented-out alternatives, with blank secret lines (`ARODONATA_API_KEY=`, `ARODONATA_PASSWORD=`, `CP_KEY_*=`).
   - **Zero-warning validation**: After writing `.env`, `.env.example`, and `.env.mock`, verify every non-blank line is `#` or `KEY=VALUE` and that `python-dotenv` parses the file with zero warnings before handing off.
4. **NEVER ask or offer to let the user paste real API keys, passwords, or private keys into chat.** Always instruct the user to open `.env` locally in their editor to enter secrets on the exact line number(s).
5. End the `.env` setup reply with a complete **How to Run Against Live / Lab Check Point** block matched to the project's environment (`uv run --env-file .env ...` vs. `set -a && source .env && set +a && .venv/bin/python ...`, or direct `.venv/bin/python ...` when `load_dotenv()` is wired):
   - Safe connection/config check (`--help` and `--dry-run`);
   - First real run (read-only audit command, or single-domain `--apply` + `--rollback` for mutating tools);
   - Where to inspect audit logs (`./logs/*.jsonl`), SQLite cache (`./state/*.db`), and verify no leftover open sessions remain in SmartConsole.

## References (Progressive Disclosure)

- [SDK & CLI Quick-Reference](references/sdk-quickref.md) — AST-extracted `ArodonataClient`, `ArodonataSettings`, models, `CPCRUDService`, `ScriptRepositoryService`, `ChangeReport`, and `arodonata.testing` signatures.
- [Check Point Management API Quirks](references/checkpoint-api-quirks.md) — Login throttling, dirty logout locks, `show-changes`, `Any`/`Original` sentinels, `show-networks` post-filtering, and MDSM `Global` domain boundaries.
- [Check Point Operational & CLI Quirks](references/checkpoint-ops-quirks.md) — `Asset` role/platform rules, Maestro/SMB nuances, `ScriptRepositoryService`, `clish`, `cpinfo -y all`, `cplp`, `autoupdatercli`, and CDT constraints.
- [CLI Architecture & `arlogi` Bootstrap](references/cli-architecture-and-arlogi.md) — PEP 723 vs. project layout, `ArodonataSettings` env vars, SQLite lifecycle, `--dry-run`, and `arlogi` logging rules.
- [Offline Replay & Mock Testing Guide](references/replay-testing-guide.md) — `FileReplayApiMock`, `FileReplayCliMock`, `CheckPointReplayHttpServer`, `snapshot_state()`/`restore_state()`, and call-log assertions.

## Starter Templates

- [Single-File PEP 723 `uv` Script](templates/cli_script_pep723.py) — Runnable Python 3.13 CLI with `arlogi`, `--dry-run`, `ArodonataClient`, and native `Asset` filtering.
- [Multi-File `uv` Project Manifest](templates/cli_project_pyproject.toml) — `pyproject.toml` starter with `arodonata`, `arlogi`, `pytest-asyncio`, `ruff`, and `mypy`.
- [Offline Replay Test Template](templates/test_script_replay.py) — Ready-to-run `pytest` suite exercising `ArodonataClient` + `Asset` classification against `FileReplayApiMock`.
