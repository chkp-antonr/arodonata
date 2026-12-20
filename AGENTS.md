# Arodonata v2 — AI Agent Guidelines & Engineering Standards

## 1. Spec-Driven Development (SDD) & OpenSpec

This repository strictly adheres to **Spec-Driven Development** powered by **OpenSpec**.

- **Single Source of Truth**: All capabilities, architecture decisions, requirements, and business rules are recorded in `openspec/` (`openspec/specs/`, `openspec/changes/`, `openspec/schemas/arodonata/`, `openspec/config.yaml`).
- **Traceability Standard (`arodonata` schema)**: Every requirement MUST carry `**ID**: REQ-<DOM>-<NNN>\`, `**Intent**: ...\`, and `**Non-goals**: ...`, and every scenario (`#### Scenario: SCN-<DOM>-<NNN>-<K> — <Title>`) MUST link to tests via `@pytest.mark.spec("SCN-...")` enforced by `scripts/check_spec_traceability.py`.
- **No Parallel Specs**: Do NOT create ad-hoc spec folders (e.g. `docs/internal/features/`). When designing or modifying features, use OpenSpec commands (`openspec change new`, `openspec validate`).
- **Language**: All specifications, code comments, documentation, and commit messages MUST be written in **English**.

---

## 2. Documentation Architecture

```text
arodonata-v2/
├── openspec/                 # [TRACKED] Canonical specs, changes, and system invariants
│   ├── config.yaml           # OpenSpec project configuration (schema: arodonata)
│   ├── contracts/            # [TRACKED] Machine-checked API & task contracts (`check_contracts.py`)
│   ├── external-assumptions.yaml  # [TRACKED] EA registry of live-lab assumptions (`check_external_assumptions.py`)
│   ├── schemas/arodonata/    # Custom OpenSpec schema & spec template with REQ/SCN IDs
│   └── specs/                # Deployed library capabilities
├── scripts/                  # [TRACKED] Repository tooling (`check_spec_traceability.py`, `check_branch_coverage.py`)
├── mkdocs.yml                # [TRACKED] Hermetic MkDocs Material site configuration (`.github/workflows/docs.yml`)
├── docs/
│   ├── CAPABILITIES.md       # [TRACKED] Downstream integration guide & capability matrix
│   ├── index.md              # [TRACKED] MkDocs home & quickstart
│   ├── _html/                # [TRACKED] Optional manually-rebuilt portable single-file HTML bundle (out-of-gate)
│   ├── adr/                  # [TRACKED] Architecture Decision Records (ADR-001..)
│   ├── architecture/         # [TRACKED] Architecture, database schema, caching, sessions, CPCRUD
│   ├── configuration/        # [TRACKED] Settings, multi-server setup, TLS verification
│   ├── development/          # [TRACKED] Contributor & development notes
│   ├── examples/             # [TRACKED] Documentation narrative pages for runnable examples
│   ├── getting-started/      # [TRACKED] Onboarding & installation walkthroughs
│   ├── guides/               # [TRACKED] Usage, mock/replay, and AI Builder guides
│   ├── img/                  # [TRACKED] Documentation images and diagrams
│   ├── mcp/                  # [TRACKED] MCP server setup, security, and tool reference
│   ├── scripts/              # [TRACKED] Documentation bundle build scripts (`build_notebooklm_docs.py` — also syncs `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`)
│   ├── troubleshooting/      # [TRACKED] Post-mortems, Check Point API & ops quirks, knowledge base
│   ├── user-guide/           # [TRACKED] Core SDK usage and workflow guides
│   ├── _audit_/              # [IGNORED] Local code-review and deep-audit reports
│   ├── _build_bundle/        # [IGNORED] Staging directory for optional portable HTML bundling
│   └── _notes/               # [IGNORED] Scratchpads, raw LLM transcripts, and temporary notes
├── _tmp/                     # [IGNORED] Local runtime state (`integration.lock`, `arodonata.db`, `cp_baseline/`)
├── examples/_tmp/            # [IGNORED] Local example crash-recovery state (`session_guard_state.json`)
├── docs-notebooklm/          # [TRACKED] Consolidated LLM/NotebookLM knowledge bundles (`01..05.md`)
├── plugins/
│   └── arodonata-aibuilder/  # [TRACKED] Multi-agent plugin bundle (manifests, skill, synced references, templates)
└── README.md                 # [TRACKED] Project entry point
```

- **Hermetic Docs vs. Optional Portable HTML**: CI builds documentation hermetically with MkDocs (`mkdocs.yml`, `.github/workflows/docs.yml`) and enforces NotebookLM/plugin reference determinism (`build_notebooklm_docs.py`). Building the standalone portable HTML file (`docs/_html/arodonata-v2-docs.html` via external `node ~/.claude/docs-build/build-docs.js`) is an optional, manual local step outside the mandatory PR quality gate.
- **Runtime State (`_tmp/` and `examples/_tmp/`)**: Integration runs store mutual-exclusion locks (`_tmp/integration.lock`), default SQLite caches (`_tmp/arodonata.db`), and live lab baseline snapshots (`_tmp/cp_baseline/`). Scripted example guards store scope-checked recovery state in `examples/_tmp/session_guard_state.json`. Both `_tmp/` directories are gitignored.

### Session Notes, Plan Archival & Task Finalization (`docs/_notes/`)

- **Task Finalizer (`/archive-task`)**: Use `/archive-task <topic>` (`.agents/workflows/archive-task.md`, `.claude/commands/archive-task.md`) as the primary finalizer to aggregate session achievements, save the note, update `CHANGELOG.md`, run all quality gates, commit to the working branch, and prepare a PR. These `.agents/` and `.claude/` workflow helpers are local developer conveniences (gitignored where configured) and not CI dependencies.
- **Save Plan Workflow (`/save-plan`)**: Use `/save-plan <topic>` (`.agents/workflows/save-plan.md`, `.claude/commands/save-plan.md`) to persist intermediate implementation plans or scratch notes.
- **Naming Convention**: `docs/_notes/YYMMDDHHMM-<topic>.md`:
  - `YYMMDDHHMM`: 2-digit year, month, day, hour, and minute in 24h format (e.g. `2610222230`).
  - `<topic>`: Short descriptive Latin slug with hyphens (e.g. `milestone-1-core-ports`).
  - **Single-Line Formatting**: In note files, write each paragraph and list item as a single line without hard-wrapping line breaks.
- **Git Status**: Files in `docs/_notes/` are gitignored to prevent cluttering version history while maintaining local session records.

---

## 3. Technology Stack & Architectural Invariants

- **Python Runtime**: Python 3.13 (`.python-version` specifies `3.13.5`).
- **Package Management**: `uv`. Run `uv sync` to install dependencies.
- **Hexagonal Architecture (Ports & Adapters)**:
  - Business logic in `core` depends strictly on pure port protocols (`ApiPort`, `LockPort`, `AuthProvider`, `GatewayCliPort`, `GatewayTransportPort`, `SshHostKeyVerifier`, `RulebaseRefreshPort`, and `CachePort` / its eight ISP sub-protocols: `DomainCachePort`, `SidCachePort`, `SyncStatePort`, `ObjectCachePort`, `ServiceCachePort`, `AssetCachePort`, `TopologyCachePort`, `RulebaseCachePort`), never directly on HTTP transport (`aiohttp`/`cpapi`) or database drivers (`asyncpg`/`aiosqlite`).
- **Database-Backed Cache**:
  - SQLAlchemy 2.0+ async + SQLModel on PostgreSQL or SQLite with schema hash auto-migration (`arodonata_schema_version`) and distributed locks (`arodonata_distributed_locks`).
- **Security Hygiene**:
  - Session identifiers (`sid`) and API keys/passwords MUST NEVER appear in logs, `repr()`, OpenTelemetry spans, error messages, or reports.
- **Observability & Logging**:
  - Provider-agnostic OpenTelemetry instrumentation (`opentelemetry-api` + `arodonata.core.telemetry.traced` wrapping `arlogi.otel.traced`); never owns or configures a global `TracerProvider`.
  - Structured logging via `arlogi`.

---

## 4. Quality Gates & Linting Standards

Always run quality checks before finishing a task or after modifying files:

```bash
# Rebuild NotebookLM bundles (docs-notebooklm/*) & sync plugin references (plugins/arodonata-aibuilder/.../references/)
# MUST run whenever public SDK signatures, docs/troubleshooting/*, docs/guides/*, openspec/specs/*, or CHANGELOG.md change
uv run python docs/scripts/build_notebooklm_docs.py
git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references

# Python lint and format
uv run ruff check .
uv run ruff format --check .

# Markdown lint and auto-format (CI pins markdownlint-cli@0.50.0; MUST run on any markdown change)
npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix

# Type checking
uv run mypy src

# Tests & branch-coverage gate (90% combined floor + 85% pure branch floor;
# pyproject.toml omits src/arodonata/testing/* offline replay harness from production floors)
uv run pytest
uv run pytest --cov --cov-report=json
uv run python scripts/check_branch_coverage.py --json coverage.json
# Or via helper script: ./pytest.sh cov

# OpenSpec schema, specification, and traceability validation (CI pins @fission-ai/openspec@1.14.3)
openspec schema validate arodonata
openspec validate --all --strict --no-interactive
uv run python scripts/check_spec_traceability.py
uv run python scripts/check_external_assumptions.py
uv run python scripts/check_contracts.py
```

### Markdown Standards & Mandatory Linting on Save

Whenever creating or modifying any Markdown file (`.md` in `openspec/`, `docs/`, `README.md`, `AGENTS.md`, etc.):

- **Mandatory Check**: Agents MUST validate and format Markdown files using `markdownlint-cli` immediately after saving or before marking a task/step as complete:

  ```bash
  npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix
  ```

- **Configuration**: Governed strictly by `.markdownlint.yaml`.
- **Key Invariants**:
  - Always leave a blank line before and after headings (`MD022`).
  - Always surround lists with blank lines (`MD032`).
  - Never allow multiple consecutive blank lines (`MD012`).
  - Keep line endings clean without trailing whitespace (`MD009`).

### Python Code Style

Configured in `.ruff.toml`:

- Line length limit: 120 characters.
- Double quotes for strings.
- Known third-party imports: `arlogi`.
- Strict typing with `mypy`.

### Verification Rails v1.1 Discipline

- **Post-Incident Loop (1 Bug Class = 1 Automated Barrier):** Every bug discovered in production or a live Check Point lab MUST produce: (1) an `openspec/external-assumptions.yaml` (`EA-*`) / quirks update if external, (2) a regression test reproducing the failure on a real seam or `FileReplayApiMock` profile, and (3) a class-level automated barrier (algebraic type, AST gate, contract invariant, or property oracle) or an ADR explaining why none applies.
- **Time-Boxed Waivers:** Any exemption (`SECRET_EXEMPTIONS`, `CONTRACT_WAIVERS`, `api_contract_baseline.json`) MUST include a written justification and, for temporary waivers, an issue/review target – never comment out or disable CI gates under deadline pressure.
- **Advisory LLM Gates:** `/openspec-gate` (`design` / `pr`) is a probabilistic advisory check; verify every finding against source and rely on deterministic CI barriers for hard merge guarantees.

---

## 5. Git Branching, Commit Discipline & PR Workflow

- **Git Workflow Command (`/git-workflow`)**:
  - Use `/git-workflow <pr|pr nomerge|merge|cleanup|release>` (`.agents/workflows/git-workflow.md`, `.claude/commands/git-workflow.md`) to push topic branches to `chkpar`, open Pull Requests targeting `master_v2`, squash-merge (`gh pr merge --squash --delete-branch`), fast-forward sync `master_v2`, and prune merged local branches.
- **Dedicated Branches Only**:
  - All operations, bug fixes, refactoring, and feature work MUST be performed in dedicated branches (e.g. `feat/<topic>`, `fix/<topic>`, `chore/<topic>`).
  - Direct commits and direct pushes to `master_v2` are strictly prohibited.
- **Commits to Working Branch**:
  - All task commits MUST be made onto the active working branch adhering to Conventional Commits: `<type>(<scope>): <description>`.
- **Integration to `master_v2` via PR & Squash Merge Only**:
  - Merging into `master_v2` is executed strictly through a GitHub Pull Request (PR) with **Squash and Merge**.
  - Direct local fast-forward or non-squash merges into `master_v2` are forbidden.
- **Ask Before Commits**:
  - Never run `git commit` or `git push` without user alignment or explicit workflow step execution.
