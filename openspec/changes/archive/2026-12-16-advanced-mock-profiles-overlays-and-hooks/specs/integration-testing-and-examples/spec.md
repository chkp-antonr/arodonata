# Spec Delta

## ADDED Requirements

### Requirement: Standalone arodonata-mock CLI, Mock Extra, Container Image, and Option 3 Extraction Boundary

**ID**: REQ-ITEST-052\
**Intent**: Provide zero-SDK standalone mock execution via CLI and container while locking in an extraction-ready internal import boundary.\
**Non-goals**: Splitting `arodonata.testing` into a separate repository or publishing a new PyPI release in Wave M1.

`pyproject.toml` SHALL define `arodonata-mock = "arodonata.testing.mock_server:main"`, optional extra `mock = ["cryptography>=44.0.0"]`, and exclude `/Dockerfile.mock` from sdist. Non-root multi-stage `Dockerfile.mock` SHALL pre-generate `enterprise_raw_dataset` and expose `8443`. An AST gate SHALL forbid protocol-pure `src/arodonata/testing/*.py` modules (all except `kit.py` and `conformance.py`) from importing `arodonata.client`, `core.config`, `core.services`, or `adapters.storage`.

#### Scenario: SCN-ITEST-052-1 — arodonata-mock CLI entrypoint and mock extra launch standalone server without user SDK code

- **GIVEN** `pyproject.toml` declares `arodonata-mock = "arodonata.testing.mock_server:main"` and optional extra `mock = ["cryptography>=44.0.0"]`
- **WHEN** `arodonata-mock` is invoked via CLI entrypoint or `mock_server.main(...)`
- **THEN** it SHALL parse standalone server flags cleanly and start `CheckPointReplayHttpServer` without requiring user SDK code

#### Scenario: SCN-ITEST-052-2 — Non-root multi-stage Dockerfile.mock pre-generates enterprise dataset and is excluded from sdist

- **GIVEN** `Dockerfile.mock` at repository root and `[tool.hatch.build.targets.sdist]` in `pyproject.toml`
- **WHEN** `Dockerfile.mock` and Hatchling sdist configuration are inspected
- **THEN** `Dockerfile.mock` SHALL use Python 3.13-slim multi-stage build, install `.[mock]`, pre-generate `enterprise_raw_dataset`, run as non-root, expose `8443`, and set `ENTRYPOINT ["arodonata-mock"]` with `CMD ["--host", "0.0.0.0", "--port", "8443"]`
- **AND** `/Dockerfile.mock` SHALL be excluded from sdist artifacts

#### Scenario: SCN-ITEST-052-3 — AST architecture boundary gate forbids SDK client, config, service, and storage imports in protocol-pure testing modules

- **GIVEN** all Python modules under `src/arodonata/testing/*.py`
- **WHEN** the Wave 6 decomposition AST boundary test runs
- **THEN** every module except `kit.py` and `conformance.py` SHALL have zero imports of `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`
- **AND** every module under `src/arodonata/testing/*.py` SHALL remain `<= 650 LOC` and cold-import cleanly in both forward and reverse order

### Requirement: Orthogonal TransportProfile, Named Profile Registry, and Runtime Profile Switching

**ID**: REQ-ITEST-053\
**Intent**: Decouple SSH/CPRID transport and script-RBAC presets from Check Point API release quirks and enable runtime profile switching.\
**Non-goals**: Modifying `ServerQuirk` enum members or expanding `ALL_PROFILES` beyond the 5 API-distinct profiles.

`arodonata.testing` SHALL export frozen `TransportProfile` (`TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, `TRANSPORT_SSH_ONLY`), optional `ServerProfile.transport`, composite presets (`mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`), and profile/transport registry helpers. Constructors, CLI flags (`--profile`, `--transport`, `--list-profiles`), `set_profile()`, and `POST /__testing__/profile` SHALL support runtime switching with explicit kwarg precedence.

#### Scenario: SCN-ITEST-053-1 — TransportProfile presets and composite named profiles resolve through registry while keeping ALL_PROFILES and ServerQuirk intact

- **GIVEN** the shipped `TransportProfile` constants and named profile registry in `arodonata.testing.profiles`
- **WHEN** callers query `list_profiles()`, `get_profile(name)`, `list_transport_profiles()`, and `get_transport_profile(name)`
- **THEN** all 5 base profiles plus `mdsm_hybrid`, `mdsm_cprid_only`, and `mdsm_cprid_repo_only` SHALL resolve deterministically, unknown names SHALL raise `ValueError`, and `ALL_PROFILES` and `ServerQuirk` SHALL remain unchanged

#### Scenario: SCN-ITEST-053-2 — FileReplayApiMock, kit factories, and CheckPointReplayHttpServer accept typed or string profiles with explicit kwarg precedence

- **GIVEN** `FileReplayApiMock`, `make_replay_client`, `replay_client`, and `CheckPointReplayHttpServer`
- **WHEN** constructed with `profile` and `transport_profile` (as names or dataclass instances) alongside optional explicit `allow_one_time_script`, `allow_repository_script`, `manage_repository_scripts`, or `cli_mock` kwargs
- **THEN** profile transport defaults SHALL configure SSH failure and script RBAC behavior while any explicit kwarg SHALL take precedence over profile transport defaults

#### Scenario: SCN-ITEST-053-3 — arodonata-mock CLI supports --list-profiles, --profile, and --transport flags

- **GIVEN** the `arodonata-mock` CLI argument parser and entrypoint
- **WHEN** invoked with `--list-profiles`, or with `--profile <name>` and `--transport <name>`
- **THEN** `--list-profiles` SHALL print available server and transport profiles and exit `0`, while `--profile` and `--transport` SHALL wire the resolved profiles into `CheckPointReplayHttpServer`

#### Scenario: SCN-ITEST-053-4 — Runtime set_profile and POST /**testing**/profile switch profile, schema version, and transport cleanly

- **GIVEN** a running `FileReplayApiMock` or `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `set_profile(profile, transport_profile=..., reset_sessions=...)` or authenticated `POST /__testing__/profile` is invoked
- **THEN** active `profile`, `transport_profile`, `api_version`, `ApiContractChecker`, and transport toggles SHALL update immediately, sessions SHALL clear when `reset_sessions=True` or persist when `reset_sessions=False`, and unknown profile names SHALL fail closed with HTTP `400`

### Requirement: Declarative Dataset Overlays with Layered JSON Merge, Tombstones, and M2/M3 Seams

**ID**: REQ-ITEST-054\
**Intent**: Allow tests and downstream consumers to layer custom domains, objects, rulebases, and CLI fixtures deterministically over the base enterprise dataset without mutating disk fixtures.\
**Non-goals**: Implementing Wave M2 PQC commands or Wave M3 `show-logs` query execution.

`FileReplayApiMock`, `FileReplayCliMock`, kit factories, `CheckPointReplayHttpServer`, and `--overlay-dir` SHALL accept ordered `overlay_dirs` layered in memory over immutable `dataset_dir`. Overlays SHALL support new domains/files, collection upsert + `__delete__` tombstones with recomputed `from`/`to`/`total`, detail/rulebase merge + `__replace__`, `show-generic-objects.json` upsert, singleton merge, last-overlay-wins `cli/` (legacy + M2), and optional `logs/` recording.

#### Scenario: SCN-ITEST-054-1 — Overlays merge collections, tombstones, detail maps, generic objects, and singletons without mutating dataset_dir

- **GIVEN** a base `dataset_dir` and one or more `overlay_dirs` containing collection upserts, `{"__delete__": true}` tombstones, detail/rulebase deep merges and `{"__replace__": true}` replacements, `show-generic-objects.json` updates, and singleton overrides
- **WHEN** `FileReplayApiMock(dataset_dir=..., overlay_dirs=...)` loads and serves API queries
- **THEN** merged responses SHALL reflect ordered overlay semantics with recomputed `from`/`to`/`total` and stripped control keys (`__delete__`, `__replace__`)
- **AND** `dataset_dir` on disk SHALL remain completely unmodified and `reset()` SHALL restore the overlaid baseline

#### Scenario: SCN-ITEST-054-2 — Overlays introduce new domains, new show-*.json files, and record optional logs/ paths

- **GIVEN** an overlay directory defining a brand-new domain under `domains/<new_domain>/`, a new schema-valid `show-*.json` file (such as `show-tags.json`), and an optional `logs/` subdirectory
- **WHEN** `FileReplayApiMock(overlay_dirs=...)` initializes
- **THEN** the new domain and new schema-valid `show-*.json` command SHALL be discoverable and queryable under `enforce_api_contract=True` (while non-schema custom commands still fail closed at `ApiContractChecker`), and existing `logs/` paths SHALL be recorded on the mock without requiring `logs/` to exist

#### Scenario: SCN-ITEST-054-3 — Layered CLI fixture resolution applies last-overlay-wins precedence across legacy and M2 command-keyed fixtures

- **GIVEN** multiple `overlay_dirs` and base `dataset_dir/cli/` containing legacy `<node>__vs_<vsid>.txt` / `<node>__vsx_stat_l.txt` files and M2 command-keyed fixtures (`<node>__sgm_<sgm>__vs_<vsid>__cmd_<key>.txt`, `<node>__sgm_<sgm>__cmd_<key>.txt`, `<node>__vs_<vsid>__cmd_<key>.txt`, `<node>__cmd_<key>.txt`)
- **WHEN** `FileReplayCliMock` or CPRID `run-script` resolves CLI output for a node, SGM, VSID, and command key
- **THEN** later overlays SHALL take precedence over earlier overlays and base `dataset_dir/cli/`, and more specific M2 command-keyed filenames SHALL win over less specific ones within each layer

#### Scenario: SCN-ITEST-054-4 — Missing or non-directory overlay paths fail closed and CLI accepts repeatable --overlay-dir flags

- **GIVEN** a nonexistent or non-directory path passed in `overlay_dirs` or repeatable `--overlay-dir` CLI arguments
- **WHEN** `FileReplayApiMock` or `arodonata-mock` initializes
- **THEN** invalid overlay paths SHALL fail closed with `FileNotFoundError` or `NotADirectoryError`, and valid repeatable `--overlay-dir` flags SHALL be applied in CLI order

### Requirement: Composable API Middleware Hooks, Unified SSH/CPRID CLI Hooks, and MockExtension Protocol

**ID**: REQ-ITEST-055\
**Intent**: Enable reusable middleware wrapping for API calls, unified CLI/CPRID command handlers, and packaged `MockExtension` plugins while keeping contract validation first and preserving legacy subclass compatibility.\
**Non-goals**: Allowing dynamic Python module loading over HTTP `/__testing__/*` or environment variables.

`ReplayCallContext` SHALL provide `call_default()` and `FileReplayApiMock` SHALL provide `register_api_hook` / `clear_api_hooks` with `ApiContractChecker` always first when `enforce_api_contract=True`. `FileReplayCliMock` SHALL provide `CliCallContext`, `CliHookResult`, and `register_cli_command_handler` shared across SSH and CPRID with deterministic precedence. `arodonata.testing` SHALL export `MockExtension(Protocol)` supported via `extensions` and CLI-only `--extension` in `mock_server.py`.

#### Scenario: SCN-ITEST-055-1 — ReplayCallContext.call_default() and register_api_hook compose middleware with contract-first enforcement

- **GIVEN** a `FileReplayApiMock(enforce_api_contract=True)` with chained `register_api_hook` middleware and a legacy `register_command_override` handler
- **WHEN** `api_call()` executes valid and contract-violating requests
- **THEN** contract-violating payloads SHALL be rejected by `ApiContractChecker` before any hook or override runs
- **AND** valid requests SHALL compose middleware via `ctx.call_default()` and preserve fallthrough semantics for handlers returning `None`

#### Scenario: SCN-ITEST-055-2 — Unified CLI command hooks and runtime overrides resolve identically across SSH and CPRID with deterministic precedence

- **GIVEN** a `FileReplayApiMock` and `FileReplayCliMock` with runtime `cli-override`, registered CLI command hooks, legacy `set_bundle_stdout`/`set_sgm_command_output`/`set_cli_stdout`, M2 command-keyed disk fixtures, and legacy disk fixtures
- **WHEN** commands (including `GatewayCommandBundle` keys and raw scripts) execute over SSH (`execute_command`) and over CPRID (`run-script` one-time and repository scripts)
- **THEN** both transports SHALL resolve outputs through the shared resolver honoring exact precedence: runtime `cli-override` > CLI command hooks > legacy overrides > M2 disk fixtures > legacy disk/`tasks/` fixtures

#### Scenario: SCN-ITEST-055-3 — MockExtension composes overlays and hooks across reset() and CLI --extension fails closed on invalid specs

- **GIVEN** a `MockExtension` supplying `overlay_dirs()` and `apply(mock)` passed via `extensions=[...]` or CLI `--extension module.path:factory`
- **WHEN** the mock initializes and later executes `reset()`, or when `--extension` receives a malformed spec or non-`MockExtension` factory result
- **THEN** extension overlays and hooks SHALL remain active cleanly across `reset()` without duplicate stacking
- **AND** malformed `--extension` specs (violating `^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$`) or non-`MockExtension` objects SHALL fail closed before server start

#### Scenario: SCN-ITEST-055-4 — Legacy FileReplayApiMock subclasses skipping super().**init**() remain compatible via immutable class defaults

- **GIVEN** a legacy subclass of `FileReplayApiMock` that skips `super().__init__()` and manually initializes legacy private attributes
- **WHEN** `api_call()`, `register_api_hook()`, or `configure_faults()` runs on that subclass instance
- **THEN** immutable class-level defaults (`None` or `()`) SHALL prevent `AttributeError` and prevent cross-instance mutable state sharing

### Requirement: Runtime Test-Control Mutations, Structured Fault Injection, and Snapshot/Reset Isolation

**ID**: REQ-ITEST-056\
**Intent**: Provide authenticated HTTP `/__testing__/*` and Python controls for mid-scenario CLI overrides, structured API/SSH/CPRID fault injection, and in-memory object/gateway seeding with deterministic snapshot and reset isolation.\
**Non-goals**: Exposing `/__testing__/*` by default when `enable_test_control=False` or persisting runtime mutations to disk.

`FileReplayApiMock`, `FileReplayCliMock`, and `CheckPointReplayHttpServer(enable_test_control=True)` SHALL expose authenticated `POST /__testing__/profile`, `cli-override`, `faults`, and `seed` (plus Python APIs). `snapshot_state()`, `restore_state()`, and `reset()` SHALL capture, restore, and revert profile, transport, faults (including one-shot counts), CLI overrides, hooks, and seeded objects deterministically in memory with zero disk I/O.

#### Scenario: SCN-ITEST-056-1 — POST /**testing**/cli-override and Python API manage per-node/vsid/sgm/command overrides behind test-control auth

- **GIVEN** a `CheckPointReplayHttpServer(enable_test_control=True)` with `X-Arodonata-Test-Token`
- **WHEN** unauthenticated and authenticated requests call `POST /__testing__/cli-override` to set, clear, or `clear_all` overrides
- **THEN** unauthenticated requests SHALL fail closed with HTTP `401`, and authenticated updates SHALL immediately control subsequent SSH and CPRID command outputs (stdout, stderr, exit_code)

#### Scenario: SCN-ITEST-056-2 — POST /**testing**/faults and Python API inject persistent and one-shot API, SSH, CPRID, and RBAC faults

- **GIVEN** a `FileReplayApiMock` or authenticated `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `POST /__testing__/faults` configures `fail_all_ssh`, `fail_ssh_nodes`, `fail_cprid_nodes` (with optional one-shot `count`), script RBAC toggles, and `api_faults` (matching `command`/`domain`/`node` with `status_code`, `error_code`, `message`, optional `times`)
- **THEN** matching API calls SHALL return configured errors (respecting `times` countdowns and running after `ApiContractChecker`), `fail_cprid_nodes` SHALL return realistic failed Check Point SIC/CPRID tasks, and `clear` SHALL remove active faults

#### Scenario: SCN-ITEST-056-3 — POST /**testing**/seed upserts domain objects and patches gateway attributes while rejecting System Data and unknown domains

- **GIVEN** an authenticated `CheckPointReplayHttpServer(enable_test_control=True)`
- **WHEN** `POST /__testing__/seed` upserts a domain object or patches gateway attributes (such as `interfaces`, `hardware`, `version`), or targets `System Data` / an unknown domain
- **THEN** valid upserts and gateway patches SHALL immediately appear in subsequent API queries without touching disk
- **AND** requests targeting `System Data` or an unknown domain SHALL fail closed with HTTP `400` or `404`

#### Scenario: SCN-ITEST-056-4 — snapshot_state(), restore_state(), and reset() isolate all Wave M1 runtime state deterministically in memory

- **GIVEN** a `FileReplayApiMock` mutated mid-scenario with profile/transport switches, one-shot and persistent faults, runtime CLI overrides, API/CLI hooks, and seeded/patched objects
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, and `reset()` are invoked
- **THEN** `restore_state()` SHALL restore exact active profile, transport, remaining one-shot fault counts, CLI overrides, hooks, and seeded objects
- **AND** `reset()` SHALL revert all runtime mutations back to the clean overlaid + extension baseline with zero disk I/O
