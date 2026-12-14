# Testing & Quality Gates

Arodonata v2 enforces strict offline unit test coverage, static typing, linting, OpenSpec specification validation, and an 8-bucket live Check Point MDSM integration suite.

## 1. Unified Test Runner (`./pytest.sh`)

All test execution goes through `./pytest.sh`:

```bash
# Fast offline unit tests (mandatory pre-PR quality gate; zero network access)
./pytest.sh
./pytest.sh unit

# Pass extra pytest arguments (e.g. -k or specific test file)
./pytest.sh unit tests/unit/test_mcp_server.py
```

### Live Check Point MDSM/SMS Integration Buckets (`b1`..`b8`)

Live integration tests require `.env.test`, `.env.secrets`, and an optional lab overlay `.env.lab.<ARODONATA_LAB>` (e.g., `ARODONATA_LAB=home`). They acquire a non-blocking process-wide lock (`tests/integration/run_lock.py`), probe server readiness (`lab_ready.py`), and automatically snapshot and restore mutated domains via `revert-to-revision` (`cp_revision.py`).

| Command | Bucket | Scope |
| --- | --- | --- |
| `./pytest.sh int-1` | `bucket_1` | Authentication, session lifecycle, rate limiter, cached reads, search, rulebase reads, change reports |
| `./pytest.sh int-2` | `bucket_2` | Cache build, streaming sync events (`SyncProgressEvent`), live CPCRUD (`plan` / `apply` / `inverse`) |
| `./pytest.sh int-3` | `bucket_3` | `WriteSession` + `SessionOverlay`, `publish`, `discard`, `revert-to-revision`, and `70s` login throttle recovery |
| `./pytest.sh int-4` | `bucket_4` | Multi-domain isolation (`Domain4` vs `Domain5` vs `Global`) and `CacheMode` matrix (`cache`, `smart`, `smart-fast`, `force`) |
| `./pytest.sh int-5` | `bucket_5` | Full rebuilds, 120-rule layer pagination stitching, publish matrix, and session change reports |
| `./pytest.sh int-6` | `bucket_6` | Bounded soak loop (repeated `publish` → `smart-fast` → `revert` stability cycles) |
| `./pytest.sh int-7` | `bucket_7` | Live MCP server and consolidated tool surface verification |
| `./pytest.sh int-8` | `bucket_8` | Read-only inventory, topology, and SSH/CPRID `gwexec` |
| `./pytest.sh int-inventory` | `bucket_8` | Read-only inventory and policy-tolerant smoke |
| `./pytest.sh int-ro` | `bucket_8` | All Bucket 8 read-only tests (inventory + topology + `gwexec`) |
| `./pytest.sh int-smoke-rw` | `smoke` | Fast read-write smoke (`auth` + session + CPCRUD + `publish`/`revert` + throttle retry) |
| `./pytest.sh int-full` | `b1..b7` | Full sequential integration suite |

## 2. Mandatory Pre-Commit / Pre-PR Quality Gates

```bash
# 1. Python lint and formatting
uv run ruff check .
uv run ruff format --check .

# 2. Strict MyPy type checking (Python 3.13)
uv run mypy src

# 3. Offline unit test suite
./pytest.sh unit

# 4. Markdown linting
npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix

# 5. OpenSpec specification validation
openspec validate --specs --no-interactive
```

## 3. API Request-Contract Gate (`arodonata.testing`)

`FileReplayApiMock` validates every incoming request against the bundled versioned Check Point Management API schema via `ApiContractChecker` (using `MOCK_EXTENSION_COMMANDS` for emulator-only helper commands and `CONTRACT_WAIVERS` for documented schema exceptions).

Hand-written `ApiPort` test doubles in unit tests should be wrapped with `ContractCheckingApiPort` (or the `contract_checked` pytest fixture in `tests/conftest.py`), which records schema violations, raises `ApiContractViolationError`, and fails the test at teardown even if SDK error handling catches the exception:

```python
import asyncio
from arodonata.core.models.common import ApiCallResult
from arodonata.testing import ApiContractChecker, ContractCheckingApiPort


class MyDouble:
    async def api_call(self, mgmt_name, command, payload=None, **_kwargs):
        return ApiCallResult(success=True, status_code=200, data={"sid": "ok"})


async def main() -> None:
    checker = ApiContractChecker(api_version="v2.2")
    wrapped = ContractCheckingApiPort(MyDouble(), checker=checker)
    res = await wrapped.api_call("mds1", "login", {"user": "admin", "password": "secret"})
    assert res.success


asyncio.run(main())
```

## 4. Property-Based Testing (`tests/property/`)

Property-based tests use `hypothesis` (`MPL-2.0`, installed strictly in `[dependency-groups].dev`) and live in `tests/property/` under `@pytest.mark.property`. They are part of the default zero-network unit gate (`./pytest.sh` / `./pytest.sh unit`) and coverage gate (`./pytest.sh cov`).

### Hypothesis Profiles & Replay

`tests/conftest.py` registers three Hypothesis profiles:

- `default` (local runs): `deadline=None`, `max_examples=30`, `print_blob=True`.
- `ci` (selected automatically when `CI` is set and `HYPOTHESIS_PROFILE` is unset): derandomized, `database=None`, `deadline=None`, `max_examples=30`, `print_blob=True`, ensuring identical inputs across repeated runs on the same commit.
- `thorough` (opt-in soak): `deadline=None`, `max_examples=300` (10x default), `print_blob=True`.

Run commands:

```bash
# Default property suite
uv run pytest tests/property

# Thorough randomized profile (10x examples per property)
HYPOTHESIS_PROFILE=thorough uv run pytest tests/property

# Deterministic CI profile
CI=true uv run pytest tests/property
```

When a property fails, Hypothesis prints the minimal shrunk example alongside an `@reproduce_failure(...)` decorator line that can be pasted onto the test locally to replay that exact counterexample.

Measured default-profile wall time for the full `tests/property/` suite (`23` tests at `max_examples=30`): `~30.3s` (within the `60s` local gate budget).

### Findings Policy

When a property reveals a defect in existing code:

1. Defects confined to the mapper, validator, or scrub helper under test are fixed immediately with the property kept as the regression test.
2. Wider architectural or multi-module defects outside the immediate scope are documented in `BACKLOG.md` with their minimal failing input and tracked under `@pytest.mark.xfail(strict=True, reason="BACKLOG: ...")` so the test turns red automatically once fixed.

## 5. Server Profiles & Quirk Matrix (`tests/unit/test_server_profile_matrix.py`)

`arodonata.testing` ships composable server-kind and quirk profiles (`src/arodonata/testing/profiles.py`) that drive `FileReplayApiMock(profile=...)` without subclasses:

- `MDSM_DEFAULT` (`ServerKind.MDS`, `v2.2`): Default multi-domain management behavior (byte-identical baseline).
- `STANDALONE_SMS` (`ServerKind.SMS`, `v2.2`): Rejects `domain` on `login`, serves empty `show-domains`, and rejects MDS-only commands (`show-global-domain`, `show-mdss`, global assignments). Modeled offline per `EA-S1`–`EA-S3` (`unverified`).
- `STANDALONE_SMS_NO_SHOW_DOMAINS` (`ServerKind.SMS`, quirk `SMS_SHOW_DOMAINS_NOT_FOUND`): Returns `generic_err_command_not_found` (`404`) on `show-domains`.
- `MDSM_NO_SHOW_OBJECTS` (`ServerKind.MDS`, `v1.9`, quirk `NO_UNIVERSAL_SHOW_OBJECTS`): Rejects universal `show-objects` with `generic_err_command_not_recognized`, exercising type-scoped CPCRUD/sync fallbacks.
- `MDSM_R82_CHANGES` (`ServerKind.MDS`, `v2.2`, quirk `WRAPPED_SHOW_CHANGES`): Emits R82+ `new-object` / `old-object` wrapped `show-changes` items directly under `changes[i]` without `.operations`.

Run the profile matrix (`28` checks covering `ALL_PROFILES`, `~6.2s`):

```bash
uv run pytest tests/unit/test_server_profile_matrix.py
```

### Adding a New Server Quirk

1. Register an `EA-*` assumption entry in `openspec/external-assumptions.yaml` naming the quirk in its `quirks` list (`status: unverified` unless already proved by schema or an existing integration test).
2. Add the new member to `ServerQuirk` and define or update a named `ServerProfile` in `ALL_PROFILES` (`src/arodonata/testing/profiles.py`), hooking its behavior in `apply_profile_gate()` or the replay emulator handler.
3. Add or extend scenario tests in `tests/unit/test_server_profile_matrix.py`; the meta-test fails if any `ALL_PROFILES` entry lacks matrix coverage.

## 6. External Assumptions Registry (`openspec/external-assumptions.yaml`)

Every assumption about live Check Point server behavior that specs, quirks docs, or mock profiles rely on is recorded in `openspec/external-assumptions.yaml` and validated by `scripts/check_external_assumptions.py` (`REQ-ITEST-042`):

- **Statuses**: `schema-verified` (proved against bundled `ApiReferenceEngine` metadata), `live-verified` (citing an existing test node under `tests/integration/`), or `unverified` (paired with `none: true` and an explanatory `note`).
- **Evidence kinds**: `schema` (`command`, `versions`, `present_fields` / `absent_fields` / `required_fields`), `live` (`tests/integration/<bucket>/test_*.py::test_*`), or `none` with `note`.
- **Author workflow**: Active OpenSpec `design.md` files MUST include `## External Assumptions` (either an assumption table tied to `openspec/external-assumptions.yaml`, or `None – this change relies on no Check Point server behavior.`). Every `unverified` ID relied on by an active change MUST be named in that change's `tasks.md`.

```bash
# Enforce all registry, schema, live-node, quirk, and active-change rules
uv run python scripts/check_external_assumptions.py

# Print findings without failing (useful when auditing drafts)
uv run python scripts/check_external_assumptions.py --report-only
```

## 7. Class Contracts, ADRs & Adversarial Checklist (`scripts/check_contracts.py`)

Core services declare their boundaries, public methods, invariants, and external assumptions in `openspec/contracts/*.yaml` (`LoginCoordinator`, `GatewayExecutionService`, `CPCRUDService`), and durable architectural decisions live in `docs/adr/ADR-NNN-<slug>.md` (see `docs/adr/README.md` for the four-question ADR trigger and template).

- **Invariant traceability**: Every `INV-<COMP>-NNN` declared in a contract MUST be linked to at least one test via `@pytest.mark.invariant("INV-...")` (registered in `pyproject.toml`), with no baseline. Unknown marker IDs also fail.
- **Boundary & reference checks**: `scripts/check_contracts.py` AST-verifies symbol/method existence, `forbidden_imports` at any scope, `EA-*` references in `openspec/external-assumptions.yaml`, `ADR-*` references in `docs/adr/`, and ADR metadata (`Status`, `Date`, `Related`, non-empty `## Rejected Alternatives`, valid `Superseded by ADR-NNN`).
- **Adversarial Checklist**: Active change `design.md` files MUST carry the five-axis `## Adversarial Checklist` right after `## External Assumptions`; `scripts/check_external_assumptions.py` verifies all five axes and resolves every `ADR-NNN` cited in `ADR Trigger`.
- **Pre-merge review**: Before squash-merging, run [PR Validator Checklist](pr-validator-checklist.md) in a clean context.

```bash
uv run python scripts/check_contracts.py
```
