# AI Builder Developer Guide (Check Point Administrators)

A complete step-by-step handbook for Check Point Security Management and MDSM administrators who want to build reliable, auditable Python automation tools using **Arodonata AI Builder** (`arodonata-aibuilder`) and an AI coding assistant such as **Claude Code** (or Antigravity, Codex CLI, Cursor, and Gemini CLI).

You do **not** need to be a Python expert. Your job as the Check Point administrator is to clearly describe the operational goal, review the specification and safety boundaries the agent proposes, and verify the offline test results before running against a live SmartCenter or MDSM.

---

## Why Use Arodonata AI Builder Instead of Plain AI Chat?

When a general-purpose AI writes a Check Point script from scratch, it usually invents raw `requests`/`aiohttp` calls or brittle SSH loops — missing Check Point-specific traps such as:

- 70-second login throttle windows (`err_login_failed_too_many_requests`) and leftover session locks after exceptions;
- Check Point Management `show-networks` returning CIDR supernets/subnets cleanly only if post-filtered by exact `subnet4` + `mask-length4`;
- Accidental writes against the MDSM `Global` domain (`generic_err_object_read_only`);
- ClusterXL cluster objects (`is_policy_target=True`) vs. cluster member gateways where CLI/SSH scripts actually run (`is_execution_target=True`);
- Gaia Python 3 availability (`gaia` / `maestro`) vs. Quantum Spark (`gaia_embedded`) having only POSIX `sh`;
- Hanging or locked `clish -c` runs without `< /dev/null` or `CLINFR0771` database lock detection.

Loading the `arodonata-aibuilder` skill teaches the coding agent three key habits:

1. **Delegate, Never Duplicate**: Always call `ArodonataClient`, `CPCRUDService`, `ScriptRepositoryService`, `Asset` classification, and `arlogi` rather than reimplementing transport, session pooling, diffing, or logging.
2. **Verify Before Coding**: Look up exact Check Point Web API commands via `arodonata.api_reference` and check bundled quirk guides before inventing payload fields.
3. **Test Offline First**: Prove every script against `FileReplayApiMock` and `FileReplayCliMock` (using a built-in 10-domain enterprise Check Point dataset) before touching a live Management Server.

---

## 1. Preparing Your New Project Folder (Project-Local Setup)

Always create a **dedicated folder** for each automation tool outside the `arodonata_v2` repository itself. Installing `arodonata` into that project (via `uv` or standard `venv` + `pip`) already brings the `arodonata-aibuilder` skill with it—no Git clone of `arodonata_v2`, no Node.js/`npx`, and no global skill clutter required.

### Step 1A — Create the directory and choose your Python environment (`uv` vs. standard `venv`)

Pick the option that fits your host (corporate jump hosts without `uv` can use Option C with plain Python):

| Option | Best for | Environment setup | How you run scripts & tests |
| --- | --- | --- | --- |
| **A. Single-file `uv` (no `uv init`)** | Quick read-only audits, CSV/JSON inventory reports, scheduled one-off scripts | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit` (dependencies live in the script's `# /// script` PEP 723 header) | `uv run --env-file .env audit.py` |
| **B. Multi-file `uv` project (`uv init`)** | Tools with CLI subcommands, CPCRUD plans, HTML/Markdown reports, and a `pytest` suite | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit && uv init --python 3.13 && uv add arodonata arlogi && uv add --dev pytest pytest-asyncio ruff mypy` | `uv run --env-file .env cp-tool ...` and `uv run pytest` |
| **C. Standard `venv` + `pip` (no `uv`)** | Corporate hosts or air-gapped jump servers with only Python + `pip` | `mkdir -p ~/Code/cp-hotfix-audit && cd ~/Code/cp-hotfix-audit && python3.13 -m venv .venv && .venv/bin/pip install arodonata arlogi pytest pytest-asyncio` | `set -a && source .env && set +a && .venv/bin/python audit.py` and `.venv/bin/pytest` |

### Step 1B — Install the bundled `arodonata-aibuilder` skill into the project

Run the pure-Python `arodonata-skill install` command matching your environment:

```bash
# Option B (uv project):
uv run arodonata-skill install

# Option A (PEP 723 single-file script with uvx, no uv init needed):
uvx --from arodonata arodonata-skill install

# Option C (standard venv + pip, no uv / no npx):
.venv/bin/arodonata-skill install
# Or explicitly via Python module (works on Windows/macOS/Linux):
.venv/bin/python -m arodonata.skill_cli install
```

By default, `arodonata-skill install` uses `--target both --mode copy`, placing standalone copies in both `.claude/skills/arodonata-aibuilder` (Claude Code) and `.agents/skills/arodonata-aibuilder` (Antigravity, Codex CLI, Cursor, Gemini CLI):

- **Works everywhere**: copied files survive `.venv` rebuilds, work without symlinks across Windows/macOS/Linux, and can be committed to a team repo without requiring collaborators to have `.venv` or `arodonata_v2` paths matching yours.
- **Updating after `arodonata` upgrade**: re-run `arodonata-skill install --force` (add `--target claude` or `--target agents` if you only want one directory, or `--mode symlink` if you prefer linking into your `.venv`).

### Step 1C — Add `.gitignore` before creating `.env`

Create a `.gitignore` file immediately so credentials, SQLite cache databases, and logs are never committed:

```gitignore
.env
.env.*
!.env.example
.venv/
__pycache__/
*.db
state/
logs/
# Optional: uncomment if you want personal/generated agent skill copies untracked
# .claude/skills/
# .agents/skills/
```

*(Leave `.claude/skills/` and `.agents/skills/` tracked when you want teammates cloning the repo to get the exact pinned `arodonata-aibuilder` skill out of the box.)*

---

## 2. Configuring `.env`: What Variables Are Expected & How It Loads

### Important: How `ArodonataSettings` reads `.env`

By design (`env_file=None`), `ArodonataSettings()` reads **process environment variables (`os.environ`)**, not `.env` files automatically. This avoids hidden configuration surprises in production libraries. You have three clean ways to load your `.env` file:

1. **`uv run --env-file .env my_script.py`** (simplest with `uv`, zero extra dependencies).
2. **Shell export** before running without `uv`: `set -a && source .env && set +a && .venv/bin/python my_script.py`.
3. **Explicit `python-dotenv` call in your CLI entrypoint**: ask Claude Code to add `from dotenv import load_dotenv; load_dotenv()` at startup so running the CLI command directly (`uv run cp-tool ...` or `.venv/bin/cp-tool`) picks up `.env` automatically (without overriding already-exported shell variables).

### Template 1: Single SmartCenter (SMS) with API Key

```ini
# Server connection
ARODONATA_MGMT_NAME=prod-sms
ARODONATA_MGMT_IP=192.0.2.10
ARODONATA_MGMT_PORT=443
ARODONATA_API_KEY=your-management-api-key

# TLS certificate verification ("tofu", "pinned", or "lab-memory")
ARODONATA_TLS_TRUST=tofu
# Optional override path (defaults to ~/.config/arodonata/tls_known_hosts.json):
# ARODONATA_TLS_KNOWN_HOSTS_PATH=./state/tls_known_hosts.json
```

### Template 2: Multi-Server / MDSM Setup with Persistent Cache

Use plural list settings (`ARODONATA_MGMT_NAMES`, `ARODONATA_MGMT_SERVERS`, `ARODONATA_API_KEY_VARS`) when connecting to multiple MDSes or separate management servers:

```ini
# Comma-separated positional lists (1st server -> 1st host -> 1st key env var)
ARODONATA_MGMT_NAMES=mds-eu,mds-us
ARODONATA_MGMT_SERVERS=198.51.100.10,198.51.100.20:443
ARODONATA_API_KEY_VARS=CP_KEY_MDS_EU,CP_KEY_MDS_US

# Actual secret values referenced above
CP_KEY_MDS_EU=eu-api-key-value
CP_KEY_MDS_US=us-api-key-value

# TLS pinning for production (recommended)
ARODONATA_TLS_TRUST=pinned
ARODONATA_TLS_FINGERPRINTS=198.51.100.10:443=SHA256:...,198.51.100.20:443=SHA256:...

# Persistent SQLite cache for multi-step plan -> apply workflows (default is :memory:)
ARODONATA_DATABASE_URL=sqlite+aiosqlite:///./state/arodonata_cache.db
```

### Template 3: Username & Password Authentication

If your lab or RBAC policy uses administrator username/password instead of an API key:

```ini
ARODONATA_MGMT_NAME=lab-sms
ARODONATA_MGMT_IP=203.0.113.50
ARODONATA_AUTH_MODE=credential
ARODONATA_USERNAME=admin
ARODONATA_PASSWORD=change-me
ARODONATA_TLS_TRUST=tofu
```

### `.env` Variable Cheat Sheet

| Variable | What it controls | When to set it |
| --- | --- | --- |
| `ARODONATA_MGMT_NAME` / `ARODONATA_MGMT_IP` | Logical name and IP/hostname of a single SMS/MDSM | Any single-server script |
| `ARODONATA_MGMT_NAMES` / `ARODONATA_MGMT_SERVERS` | Comma-separated server names and `host[:port]` entries | Multi-MDS or multi-SMS fleets |
| `ARODONATA_API_KEY` or `ARODONATA_API_KEY_VARS` | API key value (single) or names of key env vars (multi) | Standard API key auth |
| `ARODONATA_TLS_TRUST` | `"tofu"` (save fingerprint on 1st connect), `"pinned"` (require exact `ARODONATA_TLS_FINGERPRINTS`), `"lab-memory"` (trust ephemeral cert in memory only) | Always `"tofu"` or `"pinned"` in production; `"lab-memory"` only for temporary labs or local mock server |
| `ARODONATA_TLS_FINGERPRINTS` | SHA-256 server fingerprints (`host:port=SHA256:...`) | Production / CI with `tls_trust="pinned"` |
| `ARODONATA_DATABASE_URL` | SQLAlchemy cache DB (`sqlite+aiosqlite:///./state/cache.db` or `:memory:`) | Keep `:memory:` for one-shot reads; set a file path for repeated runs or `plan` -> `apply` |
| `ARODONATA_CPRID_SCRIPT_MODE` | `"inline"` (default), `"repository"`, or `"auto"` | Set `"repository"` if RBAC forbids one-time scripts (`run-script`) |
| `ARODONATA_CONCURRENT_LIMIT` | Parallel requests per server (`1..20`, default `4`) | Lower to `1..2` on overloaded MDSM boxes |

> **Security rule**: Commit an `.env.example` with placeholders only. Never commit real `.env` files, and never paste real API keys or session IDs (`sid`) into prompts, bug reports, or code.

---

## 3. Giving the Task to Claude Code (Prompt Guide & Examples)

Launch `claude` inside your project folder:

```bash
cd ~/Code/cp-hotfix-audit
claude
```

First, press **`Shift+Tab` in Claude Code to switch into Plan Mode** (or explicitly tell Claude to draft `SPEC.md` and pause for approval before writing Python code). This lets you catch Check Point misunderstandings before a single line of code is written.

### What to include in your prompt (6 quick questions)

Before typing your prompt, answer whichever of these apply:

1. **Architecture**: Single SMS (`domain=None`) or MDSM (all user domains or a specific list)? Read `Global` too or skip it?
2. **Risk level**: Strictly read-only, or mutating? (Always ask for `--dry-run` by default if mutating.)
3. **Target devices**: Management DB objects/rules only, **policy targets** (clusters + standalone gateways), or **execution targets** (actual OS nodes for SSH/`cprid`)?
4. **On-box checks** (if running gateway commands): Do we need Gaia `python3`, Quantum Spark `sh`, `cpinfo -y all`, `clish`, or `ScriptRepositoryService`?
5. **Outputs**: Console table, CSV/JSON file, and/or Arodonata `ChangeReport` (Markdown/HTML)?
6. **Project shape**: Single-file PEP 723 script or multi-file `uv` project with `pytest` tests on `FileReplayApiMock`?

### Prompt Example 1 — Read-Only MDSM Gateway & Role Inventory (Single-File Script)

```text
Use the `arodonata-aibuilder` skill.
Create `SPEC.md` first and wait for my confirmation before writing code.

Goal: Build a single-file Python 3.13 `uv` CLI script (`inventory.py`) that connects to our Check Point MDSM using `ArodonataSettings` (loading `.env` automatically if present via `python-dotenv` or `--env-file`), discovers all user domains (excluding `Global`), refreshes gateway assets, and outputs a JSON/CSV/table report separating:
- Policy targets (`is_policy_target=True`) vs. OS execution targets (`is_execution_target=True`)
- Platform families (`gaia`, `gaia_embedded`, `maestro`, `cloudguard`, `open_server`)
- Failed domains (`failed_domains`) so unreachable domains are reported cleanly instead of silently showing zero gateways.

Constraints:
- Strictly read-only; never expose API keys, passwords, or session IDs (`sid`) in logs or output files.
- Use `arlogi.setup_logging(..., json_file_only=False)` writing JSONL audit logs to `./logs/inventory.jsonl`.
- Write offline unit tests in `tests/test_inventory_replay.py` using `FileReplayApiMock` proving read-only safety and failed-domain reporting.
```

### Prompt Example 2 — Gaia On-Box Jumbo Hotfix Compliance Audit (`ScriptRepositoryService`)

```text
Use the `arodonata-aibuilder` skill.
First draft `SPEC.md` describing the architecture, CLI options, Check Point commands, and error handling, and wait for my approval.

Goal: Build a multi-file `uv` project (`cp-hotfix-audit`) that checks installed Jumbo Hotfix Take numbers across Check Point gateways in MDSM without direct SSH access (using Management API `ScriptRepositoryService`):
1. Query cached/refreshed assets and target only `is_execution_target=True` nodes, ignoring ClusterXL parent objects and VSX Virtual Systems without execution endpoints.
2. Run a single-pass `cpinfo -y all` check via `ScriptRepositoryService` (supporting RBAC `"write"` auto-ensure or `"read"` pre-staged scripts via CLI flags), respecting `gaia` vs. `gaia_embedded` (POSIX `sh` only).
3. Support `--domain`, `--min-take`, `--format table|json|csv`, and `--dry-run` (lists target execution nodes without running any on-box script).
4. Persist cache in `./state/arodonata_cache.db` and logs in `./logs/cp-hotfix-audit.jsonl`.
5. Include full `pytest` replay tests using `FileReplayApiMock` (testing both `"write"` and `"read"` RBAC modes) and `CheckPointReplayHttpServer` smoke instructions.
```

### Prompt Example 3 — Safe `--dry-run` Host & Access Rule Provisioner (CPCRUD)

```text
Use the `arodonata-aibuilder` skill. Write `SPEC.md` first for review.

Goal: Create a `uv` CLI (`cp-provision`) that reads a YAML list of hosts and access rules and applies them safely to a target MDSM domain (never `Global`) using `CPCRUDService`:
- Default to `--dry-run`: load persistent SQLite cache (`./state/arodonata_cache.db`), run `cpcrud.plan(...)`, and print the planned actions (`CREATE`, `UPDATE`, `UNCHANGED`, `CONFLICT`, `ERROR`) + saved plan JSON without modifying Check Point.
- Require explicit `--apply` to execute `cpcrud.apply(...)` and produce a Markdown + HTML `ChangeReport` in `./reports/`.
- Support `--rollback` using `cpcrud.inverse(...)` when a previous apply report is given.
- Test offline with `FileReplayApiMock` (`assert_no_global_mutations()` and `snapshot_state()`/`restore_state()`).
```

---

## 4. What Specification Claude Code Creates — and What You Should Check

When you ask for `SPEC.md` first, expect a concise 1–2 page engineering spec before code generation begins. Here is an abbreviated example of what `SPEC.md` looks like for **Example 2**:

```markdown
# Specification: cp-hotfix-audit

## 1. Scope & Safety Classification
- Mode: Management API read + bounded on-box execution (`ScriptRepositoryService`), `--dry-run` supported.
- Target Selection: User domains (excluding `Global`); selects `Asset` rows with `is_execution_target=True`.
- Persistence: SQLite cache (`./state/arodonata_cache.db`), audit logs (`./logs/cp-hotfix-audit.jsonl`).

## 2. Check Point API & On-Box Commands
- Management discovery: `ArodonataClient.get_domains()`, `get_gateways(roles=..., platforms=...)`.
- On-box execution: `ScriptRepositoryService.ensure_repository_script(...)` + `run_repository_script(...)` running single-pass `cpinfo -y all` (with POSIX `sh` compatibility for `gaia_embedded`).

## 3. CLI Interface & Configuration
- `uv run --env-file .env cp-hotfix-audit --domain Branch --min-take 90 [--dry-run] [--rbac-mode write|read] [--format table|json|csv]`
- Reads `ARODONATA_*` settings from environment / `.env`; TLS defaults to `tofu` (or `pinned` when `ARODONATA_TLS_FINGERPRINTS` is set).

## 4. Failure Modes & Security Hygiene
- Unreachable domains recorded from `RefreshOutcome.failed_domains` and surfaced with non-zero exit / warning banner.
- Zero `sid`, `api_key`, or `password` values written to stdout, CSV/JSON reports, or `arlogi` logs.

## 5. Offline Verification Plan
- `pytest` suite against `FileReplayApiMock` covering `Asset` execution target filtering (`gw_members` yes, clusters no), `cpinfo` Take parsing, `--dry-run` zero-script-calls check, and `"read"` vs `"write"` RBAC parity.
```

### Check Point Administrator Review Checklist ("What to Verify Before Saying Yes")

Read the generated `SPEC.md` through the eyes of a Check Point firewall admin:

| Question to check in `SPEC.md` | Why it matters |
| --- | --- |
| Does it exclude **`Global`** for writes (`include_global=False` or domain guard)? | Attempting local writes against `Global` fails with `generic_err_object_read_only`; MDSM Global policy needs explicit `System Data` workflows. |
| Does it separate **`is_policy_target`** from **`is_execution_target`**? | You install policy on a ClusterXL object (`is_policy_target`), **never** via SSH/`cprid`. Conversely, `cpinfo`/`clish` run on cluster members (`is_execution_target`), not the parent cluster object. |
| Does it respect **`gaia_embedded`** vs **`gaia`**? | Quantum Spark (`SMB` / `gaia_embedded`) lacks Python 3 and supports only POSIX `sh` (`/bin/sh`). |
| For mutating tools, is **`--dry-run` (or `plan`-first) the default**? | Prevents accidental production changes from a typo or unexpected object conflict. |
| For Gaia `clish`, does it handle **`CLINFR0771`** and `< /dev/null`? | Prevents hung SSH channels and broken database locks (`lock database override`). |
| Are **`RefreshOutcome.failed_domains`** checked instead of assuming empty = zero devices? | A domain whose CMA is down returns zero assets in that slice; ignoring `failed_domains` produces dangerously misleading compliance "100% clean" reports. |
| Did the agent list any **`# VERIFY:`** comments? | Anything flagged `# VERIFY:` came from Tier 3 (unconfirmed by `arodonata.api_reference`/quirks) — inspect or test it in lab before production. |
| Are **no `sid` / `api_key` / `password`** values printed or exported? | Protects SmartCenter admin sessions from leaking into terminal recordings or SIEM logs. |

Once `SPEC.md` looks right, tell Claude Code: *"Approved — implement the project and run the offline replay tests."*

---

## 5. Testing Everything Safely in 3 Stages Before Touching Production

Never jump straight from code generation to a production MDSM. Follow this 3-stage ladder:

### Stage 1 — Zero-Network Unit & Replay Tests (`FileReplayApiMock`)

Claude Code writes `pytest` tests using Arodonata's built-in 10-domain, 315-gateway enterprise simulator (`FileReplayApiMock` + `FileReplayCliMock`) — **zero sockets, zero VPN, zero credentials**:

```bash
uv run pytest -v
uv run ruff check .
uv run mypy src
```

What Stage 1 proves:

- Your code handles ClusterXL, VSX chassis, Virtual Systems, `Global` domain protections, RBAC restrictions (`manage_repository_scripts="read"` or `"none"`), and missing targets cleanly.
- Call assertions like `api_mock.assert_no_global_mutations()` and `api_mock.assert_command_not_called("publish")` verify your `--dry-run` mode truly sends zero mutations.

### Stage 2 — Real CLI + `.env` End-to-End Against Localhost Mock Server (`CheckPointReplayHttpServer`)

Even when Stage 1 unit tests pass, you should verify your **real CLI entrypoint, `.env` parsing, argument flags, TLS certificate verification, and `arlogi` output** without touching a real Check Point server.

Open **Terminal 1** in your project folder (using the virtualenv that has `arodonata` installed) and start the local HTTPS Check Point emulator:

```bash
uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443
```

Create a temporary **`.env.mock`** file (never real credentials!):

```ini
ARODONATA_MGMT_NAME=local-mock-mds
ARODONATA_MGMT_IP=127.0.0.1
ARODONATA_MGMT_PORT=8443
ARODONATA_API_KEY=offline-replay-placeholder
ARODONATA_TLS_TRUST=lab-memory
```

Now in **Terminal 2**, run your real script against the mock HTTPS server:

```bash
# Multi-step uv run (or Option C with set -a && source .env.mock && set +a)
uv run --env-file .env.mock python inventory.py --format table
uv run --env-file .env.mock cp-hotfix-audit --domain Branch --min-take 90 --dry-run
```

Inspect stdout and `./logs/*.jsonl` to confirm formatting, filtering, domain lists, and absence of secrets/SIDs look right.

### Stage 3 — Controlled Live Lab / Production Dry-Run

1. Point `.env` at your **lab SmartCenter/MDSM** first (`ARODONATA_TLS_TRUST=tofu`), then run `--dry-run`.
2. Inspect the saved `Plan` or dry-run summary, verify `./state/arodonata_cache.db` populated cleanly, and check SmartConsole *Sessions* view to confirm no open locked sessions remain after exit.
3. Only after `--dry-run` looks exact, run `--apply` on a single test domain and inspect the generated `ChangeReport` before expanding scope.

---

## 6. Quick Troubleshooting Reference

| Symptom / Error | Likely Cause | Fix |
| --- | --- | --- |
| `MissingConfigurationError: api_key or username/password required` | `.env` exists on disk but wasn't loaded into process env (`env_file=None`). | Run via `uv run --env-file .env ...`, `source .env`, or call `load_dotenv()` in CLI startup. |
| `ServerIdentityError` / TLS fingerprint mismatch | Certificate changed or `--port 8443` mock server regenerated an ephemeral cert while `tofu` stored an older one. | For `CheckPointReplayHttpServer`, use `ARODONATA_TLS_TRUST=lab-memory` in `.env.mock`. For real servers, verify the new cert SHA-256 fingerprint out-of-band before updating `tls_known_hosts.json` or `ARODONATA_TLS_FINGERPRINTS`. |
| `generic_err_object_read_only` | Script tried mutating an object owned by the MDSM `Global` domain. | Filter out `Global` for domain writes (`include_global=False`) or route global changes explicitly. |
| `CLINFR0771` / Gaia configuration locked | Another admin/session holds the Gaia `clish` config database lock. | Ask the agent to respect `CLINFR0771` (fail safely or `lock database override` only when explicitly authorized) and never run `clish` without `< /dev/null`. |
| Claude Code doesn't trigger `arodonata-aibuilder` automatically | Skill folder wasn't installed at `.claude/skills/arodonata-aibuilder` inside CWD, or `claude` started outside the project root. | `cd` into your project root, run `arodonata-skill install`, verify `ls .claude/skills/arodonata-aibuilder/SKILL.md`, and start prompts with `"Use the arodonata-aibuilder skill..."`. |
| Signatures in skill look older than installed `arodonata` | Project skill copy is from an older `arodonata` version. | Run `arodonata-skill install --force` (via `uv run`, `uvx --from arodonata`, or `.venv/bin/arodonata-skill`) to refresh `.claude/skills/` and `.agents/skills/` from the installed wheel. |
