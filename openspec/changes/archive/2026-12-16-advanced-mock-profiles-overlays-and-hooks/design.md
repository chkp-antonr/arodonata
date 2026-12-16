# Design

## Context

`arodonata.testing` currently provides the deterministic 10-domain enterprise raw dataset generator (`dataset_generator.py`), stateful in-memory `FileReplayApiMock` (`replay_mock.py`, 641 LOC) and `FileReplayCliMock` (`_replay_cli.py`, 408 LOC), consumer testing kit (`kit.py`, 111 LOC), port conformance suite (`conformance.py`, 391 LOC), and standalone HTTPS server (`mock_server.py`, 629 LOC).

Key existing repository constraints that shape Wave M1:

- **Wave 6 Module Ceiling (`MAX_MODULE_LOC = 650`)**: `tests/unit/test_wave6_testing_decomposition.py` enforces `<= 650 LOC` per file under `src/arodonata/testing/*.py` and cold-imports every submodule in both forward and reverse alphabetical order. Because `replay_mock.py` (641 LOC) and `mock_server.py` (629 LOC) have minimal headroom, new logic MUST be extracted into cohesive internal modules while keeping all public methods on `FileReplayApiMock` and `CheckPointReplayHttpServer` (verified by `tests/unit/test_aibuilder_docs_and_packaging.py`).
- **Frozen Facade `__all__`**: `test_wave6_testing_decomposition.py` asserts exact `replay_mock.__all__` and `dataset_generator.__all__`. All new public symbols MUST be exported from `arodonata.testing.__init__` and their defining modules without altering `replay_mock.__all__` or `dataset_generator.__all__`.
- **Outbound-Network & Dynamic-Import Boundary (`scripts/check_outbound_boundary.py`)**: Only `src/arodonata/testing/mock_server.py` is allowlisted under `src/arodonata/testing/` for `aiohttp`, `ssl`, `subprocess`, and `importlib.import_module`. All newly extracted modules MUST be pure Python with zero forbidden imports so `ALLOWLIST_FILES` stays untouched.
- **External Assumptions & Profile Matrix**: `scripts/check_external_assumptions.py` requires every `ServerQuirk` member to cite an `EA-*` entry (`SCN-ITEST-042-5`), and `tests/unit/test_server_profile_matrix.py` requires exact coverage of `ALL_PROFILES` (`SCN-ITEST-041-3`).
- **Legacy Subclass Compatibility (`SCN-ITEST-047-4`)**: Legacy `FileReplayApiMock` subclasses skipping `super().__init__()` rely on immutable class-level defaults (`None` or `()`).

## Goals / Non-Goals

**Goals:**

- Deliver standalone `arodonata-mock` CLI (`[mock]` extra + non-root `Dockerfile.mock`) with a permanent AST Option 3 extraction boundary.
- Introduce orthogonal `TransportProfile` presets, composite named profiles, named registry helpers, and runtime profile switching (`set_profile` + `POST /__testing__/profile`).
- Support declarative `overlay_dirs` layering over immutable `dataset_dir` (including M2 command-keyed CLI fixtures and M3 `logs/` path recording).
- Provide composable API middleware (`ReplayCallContext.call_default()`, `register_api_hook`), unified SSH/CPRID CLI hooks (`CliCallContext`, `CliHookResult`, `register_cli_command_handler`), and `MockExtension` protocol with CLI-only `--extension`.
- Add authenticated `/__testing__/{profile,cli-override,faults,seed}` endpoints and Python APIs with complete in-memory `snapshot_state()` / `restore_state()` / `reset()` isolation.

**Non-Goals:**

- Wave M2 PQC Management API commands (`show-https-layers` fixtures, `show-vpn-communities-*`, `show-trusted-cas`, built-in InfoCollector/RMA/PQC CLI packs).
- Wave M3 `show-logs` emulator.
- Any edits to production SDK runtime modules (`src/arodonata/core/`, `src/arodonata/adapters/`, `src/arodonata/client.py`, `src/arodonata/cpcrud/`, `src/arodonata/mcp/`).
- Weakening `scripts/check_outbound_boundary.py` or any CI gate, or bumping package version / publishing to PyPI.

## Decisions

### 1. Module Decomposition & Option 3 Extraction Boundary (`ADR-017`)

Extract six cohesive pure-Python modules under `src/arodonata/testing/` (each `<= 650 LOC`, zero `aiohttp`/`ssl`/`subprocess`/`importlib.import_module`, zero imports of `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`):

- `_overlays.py`: overlay path validation, domain discovery, JSON collection/detail/generic/singleton merge, tombstone/replace handling, path-traversal sanitization, layered `cli/` resolution (legacy + M2 command-keyed), and `logs/` directory recording.
- `_faults.py`: `ApiFaultRule`, `CpridNodeFault`, `MockFaultState` (persistent and one-shot countdowns, `copy()`/`clear()`), and realistic Check Point SIC/CPRID failed task builder.
- `_cli_hooks.py`: `CliCallContext`, `CliHookResult`, `CliCommandHandler`, `CliCommandOverride`, `RegisteredCliHook`, and shared `resolve_cli_command_output()` used by both `_replay_cli.py` (SSH) and `_replay_run_script.py` (CPRID).
- `_extensions.py`: `@runtime_checkable class MockExtension(Protocol)`, strict `EXTENSION_SPEC_RE` parser (`^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$`), `validate_extension()`, and `collect_extension_overlay_dirs()`. Actual `importlib.import_module` stays strictly inside `mock_server.py`.
- `_testing_control.py`: pure-Python handlers for `/__testing__/{profile,cli-override,faults,seed}` returning `(status_code, response_dict)` tuples plus `_is_loopback_host` and `_rewrite_server_ips` (moved from `mock_server.py` to keep `mock_server.py` well under 650 LOC).
- `_mock_cli_args.py`: pure-Python `argparse` builder and `--list-profiles` formatter (re-exported as `build_arg_parser` from `mock_server.py` for full backward compatibility).

Add an AST boundary test in `tests/unit/test_wave6_testing_decomposition.py` walking all `Import` and `ImportFrom` nodes (including nested, lazy, and `TYPE_CHECKING` imports, resolving relative imports against `arodonata.testing`) to verify that no module under `src/arodonata/testing/*.py` except `kit.py` and `conformance.py` imports `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`.

In `Dockerfile.mock`, install non-editable from source (`pip install --no-cache-dir --prefix=/install '.[mock]'`), set `ENV XDG_CACHE_HOME=/opt/arodonata/cache` in BOTH `builder` and `runtime` stages, and pre-generate `enterprise_raw_dataset` via `ensure_enterprise_raw_dataset()` during build so the non-root runtime user reads the pre-generated cache automatically under `CMD ["--host", "0.0.0.0", "--port", "8443"]` (matching `_dataset_common.py`'s `XDG_CACHE_HOME` resolution). Re-export `_is_loopback_host` and `_rewrite_server_ips` from `mock_server.py` for existing unit-test compatibility. Exclude `/Dockerfile.mock` in `[tool.hatch.build.targets.sdist]`.

### 2. Orthogonal `TransportProfile` & Named Profile Registry

In `profiles.py`:

- Define `@dataclass(frozen=True, slots=True) class TransportProfile` with `name`, `fail_all_ssh: bool = False`, `fail_ssh_nodes: frozenset[str] | None = None`, `allow_one_time_script: bool = True`, `allow_repository_script: bool = True`, `manage_repository_scripts: str = "write"` (validated in `__post_init__`).
- Ship `TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, and `TRANSPORT_SSH_ONLY`.
- Add `transport: TransportProfile | None = None` to `ServerProfile`. Keep `ServerQuirk` and `ALL_PROFILES` strictly unchanged.
- Ship composite presets `MDSM_HYBRID`, `MDSM_CPRID_ONLY`, `MDSM_CPRID_REPO_ONLY` in the named registry alongside the 5 base profiles.
- Export `get_profile(name)`, `list_profiles()`, `get_transport_profile(name)`, `list_transport_profiles()`, `resolve_mock_profile(profile, api_version)`, and `resolve_transport_profile(transport_profile, resolved_profile)`.
- In `FileReplayApiMock.__init__`, change `allow_one_time_script: bool | None = None`, `allow_repository_script: bool | None = None`, and `manage_repository_scripts: str | None = None` so explicit caller kwargs always override `transport_profile` defaults, while omitted kwargs inherit from `transport_profile` (falling back to `True`/`True`/`"write"`). An explicitly supplied `cli_mock` is never clobbered by profile transport defaults.
- `FileReplayApiMock.set_profile(profile, *, transport_profile=None, reset_sessions=True)` updates active `_profile`, `_transport_profile`, `_api_version`, `_contract_checker` (preserving `extension_commands`, `waivers`, and `max_cache_size` from the previous checker), and transport toggles, clearing `_sid_bindings`/`_work_sessions` when `reset_sessions=True`, while preserving `_initial_profile` / `_initial_transport_profile` for `reset()`.

### 3. Declarative Dataset Overlays (`overlay_dirs`)

- Validate every path in `overlay_dirs` exists and is a directory (fail-closed `FileNotFoundError` / `NotADirectoryError`).
- Precedence order: `[extension.overlay_dirs()..., explicit overlay_dirs...]` layered on top of `dataset_dir` (last overlay wins -> earlier overlays -> base `dataset_dir`), so explicit user overlays can override extension overlays.
- Domain discovery: `ALL_DOMAINS` plus sorted subdirectories from `dataset_dir/domains/*` and each `<overlay_dir>/domains/*` (rejecting `.`, `..`, or path separators).
- JSON merge rules by file category:
  - Collections (`objects`, `packages`, `access-layers`, `https-layers`, `threat-layers`, `nat-rules`, `sessions`, plus `mds/show-domains.json`, `mds/show-mdss.json`, `mds/show-global-assignments.json`): upsert by `uid` (fallback `name`), remove entries matching `{"uid"|"name": ..., "__delete__": True}`, recompute `from`/`to`/`total`.
  - Detail/rulebase maps (`show-simple-gateway.json`, `show-simple-cluster.json`, `show-generic-object.json`, `show-access-rulebase.json`, `show-nat-rulebase.json`, and other `show-*-rulebase.json`): merge by top-level key with recursive dict merge; strip `"__replace__": True` for full replacement; remove key when `"__delete__": True`.
  - `show-generic-objects.json`: per `class-name` list upsert by `uid`/`name` with `__delete__` tombstones.
  - Singletons (`show-last-published-session.json`, `show-session.json`, `mds/show-global-domain.json`, `manifest.json`): deep dict merge.
- `cli/` layered resolution: iterate `reversed([base_cli_dir, *overlay_cli_dirs])` (last overlay wins), checking M2 specificity order (`<node>__sgm_<sgm>__vs_<vsid>__cmd_<key>.txt` -> `<node>__sgm_<sgm>__cmd_<key>.txt` -> `<node>__vs_<vsid>__cmd_<key>.txt` -> `<node>__cmd_<key>.txt`) and legacy filenames (`<node>__vs_<vsid>.txt`, `<node>__vs_none.txt`, `<node>__vsx_stat_l.txt`). `command_key` is populated from `GatewayCommandBundle` keys (and explicit `cli-override` keys), while raw scripts have `command_key=None`. Validate `node_name`, `sgm_id`, and `command_key` filename tokens against `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$` and confirm `candidate.resolve().is_relative_to(cli_dir.resolve())`.
- Schema contract invariant for overlay `show-*.json` files: overlays may add any Check Point schema-valid `show-*.json` file (e.g. `show-tags.json`, `show-https-layers.json`) and it is served automatically under `enforce_api_contract=True`; non-schema custom commands are NOT auto-exempted from `ApiContractChecker` (preserving `ADR-002` fail-closed contract enforcement).
- Record existing `logs/` directories on `mock.logs_dirs` without requiring `logs/` to exist.

### 4. Composable API Hooks, Unified CLI/CPRID Hooks & `MockExtension`

- **API Dispatch Order**:
  1. `ApiContractChecker` (ALWAYS first when `enforce_api_contract=True`).
  2. `MockFaultState.consume_api_fault(...)` (injected runtime HTTP faults, guarded by a `threading.Lock` so one-shot `times` countdowns and snapshots are atomic; faults may target `login` or any command, and a faulted `logout` leaves server-side bindings untouched just like a real pre-logout 503 until `reset()`/`restore_state()`).
  3. LIFO middleware chain: `register_command_override` (outermost if registered for `clean_cmd`) -> later-registered `register_api_hook` -> earlier-registered `register_api_hook` -> built-in emulator dispatch.
  - `ReplayCallContext` gains `_default_handler: Callable[[], ApiCallResult] | None = field(default=None, repr=False, compare=False)` and `call_default() -> ApiCallResult`. Returning `None` from any hook/override falls through to `next_handler()`.
- **Unified CLI/CPRID Resolver**:
  - Both `FileReplayCliMock.execute_command` (SSH) and `_replay_run_script.handle_run_script` (CPRID, both one-time and repository scripts, including `GatewayCommandBundle` keys and raw scripts) resolve via `_cli_hooks.resolve_cli_command_output` with exact precedence:
    `runtime cli-override` > `registered CLI command hooks (LIFO)` > `legacy set_bundle_stdout / set_sgm_command_output / set_cli_stdout` > `M2 command-keyed disk fixtures (overlays -> base)` > `legacy <node>__vs_<vsid>.txt / tasks/ fixtures`.
- **`MockExtension` Lifecycle**:
  - `FileReplayApiMock.__init__` validates each extension via `isinstance(ext, MockExtension)`, layers extension overlays before explicit `overlay_dirs`, and calls `ext.apply(self)`.
  - `reset()` clears runtime overrides/hooks/faults, restores clean overlaid domain baselines, re-applies `self._extensions`, and clears counters/call_log so extension state is cleanly part of the baseline with zero duplicate hook stacking.
  - CLI `--extension module.path:factory` is parsed and imported strictly inside `mock_server.py` before server start; never exposed over HTTP `/__testing__/*` or environment variables.

### 5. Runtime Control Endpoints & State Isolation

- Register `POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, and `POST /__testing__/seed` strictly when `enable_test_control=True`, each gated by `_authorize_testing_request`.
- `patch_gateway_attributes(domain, gateway_name_or_uid, patch)` updates summary and detail gateway stores in memory, marks the domain dirty, and rejects `System Data` or immutable identity fields (`uid`, `name`, `type`) with HTTP 400 `err_validation_failed`, and unknown domain/gateway with HTTP 404.
- `ReplayStateSnapshot` captures and restores `profile`, `transport_profile`, `fail_all_ssh`, `cli_command_overrides`, `cli_command_handlers`, `api_hooks`, `fault_state` (including remaining one-shot counts), and `node_uid_to_name` with zero disk I/O.
- Immutable class-level defaults (`None` or `()`) on `FileReplayApiMock` (`_transport_profile`, `_overlay_dirs`, `_logs_dirs`, `_extensions`, `_api_hooks`, `_fault_state`) preserve full compatibility with legacy subclasses skipping `super().__init__()`.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-A1 | Check Point Management API answers an unknown request field with `generic_err_invalid_parameter_name`. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_a1_unknown_field_error_code` |
| EA-A2 | Server error codes for missing required fields, type mismatches, and invalid enum values map to `generic_err_missing_required_parameters` and `generic_err_invalid_parameter`. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_a2_invalid_enum_missing_required_and_type_mismatch` |
| EA-A3 | The bundled schema index accurately describes command parameter sets across Management API v1.9, v2, v2.1, and v2.2. | schema-verified | `show-sessions` schema verification across v1.9..v2.2 |
| EA-S1 | A standalone SMS rejects login payloads carrying a `domain` field. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_s1_standalone_sms_rejects_login_with_domain` |
| EA-S2 | A standalone SMS answers `show-domains` with either an empty `objects` list or a command-not-found error. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_s2_standalone_sms_show_domains` |
| EA-S3 | A standalone SMS does not serve MDS-only `show-global-domain` or `show-mdss` commands. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_s3_standalone_sms_rejects_mds_commands` |
| EA-S5 | R82+ `show-changes` tasks may wrap changed entries inside `new-object` and `old-object`. | live-verified | `tests/integration/b1/test_external_assumptions_probe.py::test_ea_s5_show_changes_r82_wrapper_shape` |
| EA-030 | Check Point Management API `run-script` and R82+ `show-repository-script` encode task outputs and script bodies in Base64 and enforce zero-argument read-only execution semantics. | live-verified | `tests/integration/b3/test_repository_scripts_live.py::test_repository_script_lifecycle_and_revert_to_baseline` |
| EA-037 | Check Point `run-script` targeting a gateway with unreachable SIC/CPRID returns a failed task (`tasks[].status='failed'`, `task-details[].statusCode='failed'`, `statusDescription`, Base64 `responseError`). | unverified | Offline replay fault model for `fail_cprid_nodes` (`REQ-ITEST-056`); verification tracked in `tasks.md` |

## Red-Zone Threat Model

- **Assets:** `test_control_token`, active Check Point session SIDs (`X-chkp-sid`), API keys/passwords in request payloads, local Python process execution integrity (against arbitrary module loading via `--extension`), and read-only fixture files on disk (`dataset_dir` / `overlay_dirs`).
- **Trust Boundaries:** (1) CLI operator startup (`arodonata-mock --extension`, `--overlay-dir`) -> Python process; (2) HTTP client -> `/__testing__/*` control plane (opt-in `enable_test_control=False` by default, constant-time `hmac.compare_digest` auth); (3) HTTP / Python caller -> `FileReplayApiMock.api_call()` (`ApiContractChecker` validation barrier); (4) Untrusted domain/node/sgm/command-key tokens -> filesystem lookup under `overlay_dirs` / `cli/`.
- **Top 2 Abuse Cases:**
  1. **Arbitrary Code Execution via Extension Loading or Control-Plane Escalation**: An attacker with HTTP access to `/__testing__/*` or control over process environment variables attempts to load arbitrary Python code. *Mitigation*: Dynamic `importlib.import_module` is strictly CLI-only inside `mock_server.py` (enforced by `scripts/check_outbound_boundary.py`), validated against `^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$` and fail-closed `isinstance(ext, MockExtension)`, never reachable via HTTP `/__testing__/*` or environment variables. All `/__testing__/*` routes remain disabled by default and gated behind `_authorize_testing_request`.
  2. **Contract Bypass, Secret Leakage, or Path Traversal via Overlays/Faults/Overrides**: A crafted payload, `../` node/command key, or runtime fault/hook attempts to bypass `ApiContractChecker`, read arbitrary host files outside `cli/`, or leak `sid`/`test_control_token`/credentials into `call_log`, `repr()`, or error responses. *Mitigation*: `ApiContractChecker` unconditionally runs first before faults, hooks, and overrides when `enforce_api_contract=True`; `_overlays.py` rejects path separators and `..` in domain/node/sgm/command tokens; `ReplayCallContext`, `CliCallContext`, `call_log`, and `_testing_control.py` never echo `sid`, passwords, API keys, or `test_control_token` in `repr()`, logs, spans, or JSON error payloads.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Unknown profile/transport names, missing/non-dir `overlay_dirs`, path-traversal tokens, malformed `--extension` specs or non-`MockExtension` objects, invalid `/__testing__/*` payloads, and `System Data`/unknown domains in `/__testing__/seed` fail closed with `ValueError`/`TypeError` or HTTP 400/404; `ApiContractChecker` always runs first. |
| Trust / Secret / Auth Boundary | All new `/__testing__/{profile,cli-override,faults,seed}` routes are opt-in (`enable_test_control=True`) behind `_authorize_testing_request`; `--extension` is strictly CLI-only inside `mock_server.py` (`check_outbound_boundary.py` unchanged); SIDs, credentials, and `test_control_token` never leak into `call_log`, `repr()`, error payloads, or OTel spans. |
| Concurrency / Cleanup / Idempotency | In-memory state mutations, one-shot fault countdowns, active profile/transport, CLI overrides, hooks, and seeded objects isolate deterministically across `snapshot_state()`, `restore_state()`, and `reset()` with zero disk I/O; `reset()` clears runtime hooks before cleanly re-applying `extensions` to prevent duplicate hook stacking. |
| Real Seam Verification | Verified against real `ArodonataClient` (`make_replay_client`/`replay_client`), real `CheckPointReplayHttpServer` over loopback HTTPS, real `ApiContractChecker`, existing `ALL_PROFILES` matrix (`test_server_profile_matrix.py`), `test_wave6_testing_decomposition.py` AST/LOC/cold-import gates, and legacy `_BareSubclassMock` compatibility. |
| ADR Trigger | `ADR-017` (`docs/adr/ADR-017-standalone-replay-mock-boundary-overlays-and-hooks.md`, `Status: Accepted`, indexed in `docs/adr/README.md`) records the Option 3 extraction boundary, orthogonal `TransportProfile`, declarative overlay merge & M2/M3 seams, and CLI-only `--extension` / `/__testing__/*` security boundaries. |

## Risks / Trade-offs

- **LOC Budget Pressure on `replay_mock.py` and `mock_server.py`**: Mitigated by extracting `_overlays.py`, `_faults.py`, `_cli_hooks.py`, `_extensions.py`, `_testing_control.py`, and `_mock_cli_args.py` while preserving all public methods and `__all__` contracts.
- **One-Shot Fault Counter Determinism**: Deep-copying `MockFaultState` inside `ReplayStateSnapshot` ensures `restore_state()` replays exact remaining counts rather than sharing mutable counters across snapshots.
- **Extension Side Effects on `reset()`**: Re-applying `ext.apply(self)` after restoring clean overlaid domain baselines and clearing runtime hooks guarantees extensions remain part of the clean baseline without duplicating hooks or polluting `call_log`.
