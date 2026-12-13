# Design

## Context

See proposal.md – Why. Current state the design builds on:

- `scripts/check_external_assumptions.py` already iterates active (non-archived) change designs, parses `## External Assumptions` up to the next H2, and runs in the `quality` CI job via `uv run python` (PyYAML available).
- `scripts/check_spec_traceability.py` runs in the `specs` job with `--no-project` (stdlib only) and AST-scans `tests/` for `@pytest.mark.spec(...)`.
- `pytest` runs with `--strict-markers`; any new marker must be registered in `pyproject.toml`.
- `docs/scripts/build_notebooklm_docs.py` builds bundle `04-capabilities-db-mcp-and-openspec.md` from `docs/CAPABILITIES.md` and `openspec/specs/*/spec.md` only; `sync_plugin_references` copies only the SDK quick reference and the two quirks docs. CI enforces `git diff --exit-code` on both outputs.
- `tests/conftest.py` ships an autouse `sid_leak_guard` keyed on the `mock-sid-` prefix; `tests/property/test_redaction.py` covers redaction helpers, not models.
- Secret-bearing fields today: `AuthContext.password/api_key` (`repr=False`), `SIDCacheEntry.sid` (`repr=False, exclude=True`), `ServerEndpointConfig.api_key`, several `ArodonataSettings` fields (`repr=False`, `SecretStr`), `ArodonataMCPSettings.tokens` (`repr=False`, masking serializer), plus models in `cpcrud/models.py`, `core/events.py`, `reports/models.py`, and storage tables. `WriteSession` is a plain class.
- `openspec/changes/` currently holds no active change besides this one, so the new checklist gate retrofits nothing.

## Goals / Non-Goals

**Goals:**

- One small, stdlib-plus-PyYAML gate script per concern; no new dependencies.
- Hard failures without baselines for the checklist, contracts, and invariants (the pilot is small enough).
- Deterministic bundle output (sorted inputs, no timestamps).

**Non-Goals:**

- Contracts for more than the three pilot classes, or runtime enforcement of invariants.
- Changing `sync_plugin_references` or the optional portable HTML bundle.
- Rewriting existing tests; invariant coverage reuses existing tests via markers wherever one already proves the invariant.

## Decisions

### D1 – Checklist gate lives in `check_external_assumptions.py`

The script already owns "active design must contain section X". Add `_extract_adversarial_checklist(design_text)` reusing the same fence-aware H2 scanner, and call it from `_check_active_changes`. Rules: section present; a table row whose first cell matches each axis name (case-insensitive, prefix match on the five canonical labels); ADR Trigger cell either starts with `Not required` or contains at least one `ADR-\d{3}` token (free text allowed, for example `ADR-004 (promote to Accepted), ADR-005`), and every found number has an existing `docs/adr/ADR-NNN-*.md`. Alternative considered: a separate `check_design_gate.py` – rejected as a second walker over the same files and a second CI step for ~40 lines.

Template shape (`openspec/schemas/arodonata/templates/design.md`, placed right after `## External Assumptions`):

```markdown
## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | |
| Trust / Secret / Auth Boundary | |
| Concurrency / Cleanup / Idempotency | |
| Real Seam Verification | |
| ADR Trigger | |
```

The ADR trigger (four questions) is added verbatim to `schema.yaml` design and tasks instructions and to `config.yaml` `rules.design` / `rules.tasks`: an ADR is required when the change (1) alters a public contract or isolation boundary, (2) rejects the obvious simpler solution, (3) takes a decision that is expensive to roll back, or (4) reverses a prior ADR (which is then marked `Superseded by ADR-NNN`). The tasks rule requires a task creating or updating the cited ADR.

### D2 – ADR format and validation

`docs/adr/ADR-NNN-<kebab-slug>.md`, 35–50 lines, plus `docs/adr/README.md` (index + template). Structure:

```markdown
# ADR-001: No Resend After request_sent=True and the LoginCoordinator Exception

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** EA-002, REQ-TRANS-007

## Context
## Decision
## Rejected Alternatives
## Consequences
```

Status grammar: `Proposed | Accepted | Superseded by ADR-\d{3}`. Validation lives in `check_contracts.py` (D4), because contracts cite ADRs and the script already loads the registry: unique number, filename/title number match, status grammar, `## Rejected Alternatives` present and non-empty, successor exists. Alternative considered: validate in the bundle builder – rejected because the builder must stay a pure generator.

### D3 – Bundle 04 gains three parts; plugin references unchanged

`build_capabilities_and_specs()` appends, after Part 4: Part 5 "Accepted Architecture Decisions" (files whose metadata line parses to `Accepted`, sorted by number), Part 6 "Class Contracts" (`openspec/contracts/*.yaml`, sorted, fenced `yaml`), Part 7 "External Assumption Registry" (`openspec/external-assumptions.yaml`, fenced `yaml`). The status parser is a single regex shared by name with `check_contracts.py` (duplicated, both scripts stay standalone). `mkdocs.yml` nav gains `Architecture Decisions` (README + ADRs) and the PR validator checklist under Development.

### D4 – Contract schema and `scripts/check_contracts.py`

Contract fields (YAML, ~45–60 lines): `component`, `symbol` (dotted path), `intent`, `adr` (list), `boundaries.forbidden_imports` (module prefixes), optional `lifecycle.states` / `lifecycle.forbidden_transitions`, `invariants[]` (`id: INV-<COMP>-NNN`, `statement`, `check_kind: unit|property|canary|static`), `public_contracts[]` (`method`, `forbids`, `fail_mode: raise|typed_error|best_effort`), `assumptions` (`EA-*`). Unknown top-level keys and enum violations fail.

Checks, all AST-based on `src/arodonata/` and `tests/`, no imports of the library:

1. Resolve `symbol` to a module file and a `ClassDef`; every `public_contracts[].method` is a `FunctionDef`/`AsyncFunctionDef` (or property) on that class.
2. Walk every `Import`/`ImportFrom` in the module (any scope, including `TYPE_CHECKING` blocks); fail on prefix match with `forbidden_imports`.
3. Collect `pytest.mark.invariant("INV-...")` from decorators, `pytestmark` assignments, and `pytest.param(marks=...)` (same shapes as the spec-traceability scanner, copied rather than imported); each declared INV needs ≥1 usage; each usage must cite a declared INV; IDs are unique across contracts.
4. `assumptions` resolve in `openspec/external-assumptions.yaml`; `adr` entries resolve to files in `docs/adr/`.
5. ADR registry validation (D2).

Runs in the `quality` job next to `check_external_assumptions.py`. The `invariant` marker is registered in `pyproject.toml`. Alternative considered: extend `check_spec_traceability.py` – rejected because that script is stdlib-only in the `specs` job and YAML parsing would force a dependency there.

`openspec/contracts/LoginCoordinator.yaml` (reference shape; statements verified against code during apply):

```yaml
component: LoginCoordinator
symbol: arodonata.adapters.checkpoint.sessions.LoginCoordinator
intent: Single owner of Check Point login, SID cache reuse, keepalive, and logout per management server.
adr: [ADR-001]
boundaries:
  forbidden_imports:
    - arodonata.cpcrud
    - arodonata.mcp
    - arodonata.reports
    - arodonata.adapters.storage   # SID persistence only via SidCachePort
    - sqlalchemy
    - aiohttp                      # wire I/O only via ApiTransport
lifecycle:
  states: [absent, cached_fresh, active_dedicated, logged_out]
  forbidden_transitions:
    - logged_out -> active_dedicated   # never resurrect an evicted SID
invariants:
  - id: INV-LOGIN-001
    statement: Logins against one MDS member are serialized through LoginGate; backoff sleeps never hold the gate.
    check_kind: unit
  - id: INV-LOGIN-002
    statement: SIDs never appear in logs, repr(), spans, or raised error messages.
    check_kind: canary
  - id: INV-LOGIN-003
    statement: Login retries are bounded and cooldown-gated; no non-login command is resent after request_sent=True.
    check_kind: unit
  - id: INV-LOGIN-004
    statement: A login cancelled mid-flight leaves no half-registered SID in cache or the dedicated-session map.
    check_kind: unit
public_contracts:
  - method: get_readonly_session
    forbids: [stale SID past freshness window, silent fallback to an unpinned server_ip]
    fail_mode: raise
  - method: create_dedicated_session
    forbids: [sharing a dedicated SID across principals, caching write SIDs as read-only]
    fail_mode: raise
  - method: logout_sid
    forbids: [implicit discard of uncommitted changes]
    fail_mode: best_effort
  - method: logout_all
    forbids: [aborting on first failure]
    fail_mode: best_effort
assumptions: [EA-001, EA-002, EA-003]
```

`GatewayExecutionService` (methods `collect_gateway_commands`, `run_gateway_script`, `close`; forbids `arodonata.adapters.*`, `asyncssh`, `aiohttp`; invariants around script-token validation, `CancelledError` propagation through shielded cleanup, per-target coalescing, SID scrubbing of CLI output) and `CPCRUDService` (methods `plan`, `apply`, `publish_staged_session`, `discard_staged_session`, `notify_sid_logged_out`; forbids `arodonata.mcp`, `arodonata.adapters` (writes only via `ApiPort`), `sqlalchemy`, `aiohttp`; invariants around plan/apply state machine, idempotent discard, no publish with zero staged changes) follow the same shape; exact invariant lists are fixed when tagging tests, and each invariant without an existing test gets a new focused test.

### D5 – Secret Canary: discovery plus registry

`tests/property/test_secret_canary.py`:

- **Discovery**: `pkgutil.walk_packages(arodonata.__path__)` imports every module (skipping `arodonata.testing` replay data and optional-extra modules whose import fails with `ImportError`, which are listed explicitly), collects every `pydantic.BaseModel` subclass defined in `arodonata`, and flags a field when it has `repr=False`, `exclude=True`, a `SecretStr`/`SecretBytes` annotation, or a name matching `SECRET_NAME_RE` (`password|passwd|secret|api_key|token|tokens|private_key|passphrase|sid|encryption_key`, matched as a whole snake_case segment so `sid` hits `sid` and `write_sid` but not `side`). Plain classes known to hold secrets (`WriteSession`) are registered manually.
- **Registry**: `SECRET_CARRIERS: dict[type, Callable[[str], object]]` builds each carrier with the canary in every secret field; `SECRET_EXEMPTIONS: dict[tuple[type, str], str]` maps benign flagged fields (for example a `token_count` or `sid_cache_ttl` style name) to a written reason. The meta-test fails on any flagged `(model, field)` covered by neither.
- **Leak checks** per carrier: `repr()`, `str()`, `log.info("%s", obj)`, and `log.exception` inside `raise RuntimeError(obj)` with `exc_info=True`, all asserted against `caplog.text` and formatted tracebacks. The canary is `canary-secret-<hex>` (not `mock-sid-`) so failures come from this test, not the autouse guard. Tests carry `@pytest.mark.spec("SCN-ITEST-046-*")` and `@pytest.mark.invariant("INV-LOGIN-002")` where they prove SID hygiene.
- **Fix policy**: a leak found by the canary is fixed in this change when the fix is local (adding `repr=False`, `SecretStr`, or a masking `__str__`/`__repr__`) and does not change public API behavior; anything larger is split into a separate fix change and recorded in tasks.md.

Alternative considered: auto-instantiate every model from type hints – rejected as brittle (required fields, validators, discriminated unions); the discovery meta-test gives the same "nobody forgets" guarantee at a fraction of the code.

### D6 – PR validator checklist

`docs/development/pr-validator-checklist.md` (~40 lines): purpose (independent clean-context reviewer before squash-merge), how to launch it, and five axes with 3–4 concrete probes each: Secret/SID hygiene; Injection/Auth/TLS/allow-list; Fail-open/`CancelledError`; Real seam/`EA-*`/no unratified fakes; Class invariants/concurrency. Each axis references the relevant gate (`check_contracts.py`, Secret Canary, `check_external_assumptions.py`). Docs only; no requirement.

## External Assumptions

None – this change relies on no Check Point server behavior.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Every gate exits non-zero on missing files, unparsable YAML, empty registries, or unknown keys; no baselines or skip flags. |
| Trust / Secret / Auth Boundary | Secret Canary discovery flags by marker and by name; canary checked in `repr()`, `str()`, `%s` logs, and tracebacks. |
| Concurrency / Cleanup / Idempotency | Gates are read-only and deterministic; bundle output is sorted and timestamp-free so `git diff --exit-code` is stable. |
| Real Seam Verification | Contracts resolve against real source via AST; `INV-*` resolve to real tests; `EA-*` resolve to the existing registry gate. |
| ADR Trigger | Not required |

## Risks / Trade-offs

- [Name-based discovery produces false positives] → explicit `SECRET_EXEMPTIONS` with a reason per field; whole-segment matching limits noise.
- [Canary finds a leak needing an API change] → split into a separate fix change per D5; the carrier stays registered and the gap is recorded rather than silently exempted.
- [AST checks miss dynamic imports (`importlib`)] → accepted; contracts guard static architecture drift, not adversarial code.
- [Checklist answers become boilerplate] → the PR validator checklist (D6) reviews answer quality; the gate only guarantees presence.
- [Bundle 04 grows] → contracts and ADRs are compact by construction (≤60 / ≤50 lines).

## Migration Plan

Additive only. No archived change is retrofitted. Rollback is reverting the change; no data or public API is affected.
