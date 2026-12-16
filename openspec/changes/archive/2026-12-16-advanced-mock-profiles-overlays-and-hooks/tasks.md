# Tasks

## 1. Governance & Architecture Decision Record

- [x] 1.1 Author `docs/adr/ADR-017-standalone-replay-mock-boundary-overlays-and-hooks.md` (`Status: Accepted`) and index it in `docs/adr/README.md`.
- [x] 1.2 Validate OpenSpec change artifacts with `openspec validate --all --strict --no-interactive`, `scripts/check_external_assumptions.py`, and `scripts/check_contracts.py`.

## 2. Pillar 1 – Standalone CLI, `[mock]` Extra, `Dockerfile.mock`, and Option 3 Boundary

- [x] 2.1 Add `arodonata-mock = "arodonata.testing.mock_server:main"`, `mock = ["cryptography>=44.0.0"]`, and sdist exclusion `"/Dockerfile.mock"` in `pyproject.toml`.
- [x] 2.2 Create non-root multi-stage `Dockerfile.mock` at repository root pre-generating `enterprise_raw_dataset` into `XDG_CACHE_HOME` with `EXPOSE 8443`, `ENTRYPOINT ["arodonata-mock"]`, and `CMD ["--host", "0.0.0.0", "--port", "8443"]`.
- [x] 2.3 Add permanent AST architecture boundary test in `tests/unit/test_wave6_testing_decomposition.py` enforcing that protocol-pure modules in `src/arodonata/testing/*.py` (all except `kit.py` and `conformance.py`) never import `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`.

## 3. Pillar 2 – Orthogonal `TransportProfile`, Named Profile Registry, and Runtime Switching

- [x] 3.1 Implement `TransportProfile`, shipped presets (`TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, `TRANSPORT_SSH_ONLY`), optional `ServerProfile.transport`, composite presets (`MDSM_HYBRID`, `MDSM_CPRID_ONLY`, `MDSM_CPRID_REPO_ONLY`), and registry helpers (`get_profile`, `list_profiles`, `get_transport_profile`, `list_transport_profiles`) in `src/arodonata/testing/profiles.py`.
- [x] 3.2 Wire `profile: ServerProfile | str | None` and `transport_profile: TransportProfile | str | None` with explicit kwarg precedence into `FileReplayApiMock`, `make_replay_client`, `replay_client`, and `CheckPointReplayHttpServer`, plus `FileReplayApiMock.set_profile(...)`.
- [x] 3.3 Extract `_mock_cli_args.py` and add `--profile`, `--transport`, and `--list-profiles` flags to `arodonata-mock` CLI (re-exporting `build_arg_parser` from `mock_server.py`).

## 4. Pillar 3 – Declarative Dataset Overlays (`overlay_dirs`)

- [x] 4.1 Implement `src/arodonata/testing/_overlays.py` supporting validated `overlay_dirs`, new domain/file discovery, collection upsert + `__delete__` tombstones + `from`/`to`/`total` recomputation, detail/rulebase deep merge + `__replace__`, per-class `show-generic-objects.json` upsert, singleton deep merge, path-traversal protection, layered `cli/` resolution (legacy + M2 command-keyed fixtures), and optional `logs/` path recording.
- [x] 4.2 Wire `overlay_dirs` into `FileReplayApiMock`, `FileReplayCliMock`, `_replay_state.py`, `make_replay_client`, `replay_client`, `CheckPointReplayHttpServer`, and repeatable `--overlay-dir` on `arodonata-mock` CLI.

## 5. Pillar 4 – Composable API Hooks, Unified CLI/CPRID Hooks, and `MockExtension`

- [x] 5.1 Enhance `ReplayCallContext` with `call_default() -> ApiCallResult` and add `register_api_hook` / `clear_api_hooks` on `FileReplayApiMock` with contract-first enforcement and LIFO middleware composition in `_replay_dispatch.py`.
- [x] 5.2 Implement `src/arodonata/testing/_cli_hooks.py` (`CliCallContext`, `CliHookResult`, `CliCommandHandler`, `CliCommandOverride`, shared resolver) and wire it into both `_replay_cli.py` (SSH) and `_replay_run_script.py` (CPRID one-time, repository, and `GatewayCommandBundle`) with deterministic precedence.
- [x] 5.3 Implement `src/arodonata/testing/_extensions.py` (`MockExtension` protocol, strict spec regex, fail-closed validator), wire `extensions` into `FileReplayApiMock` / `kit.py` / `CheckPointReplayHttpServer` with clean re-application across `reset()`, and add CLI-only repeatable `--extension` loader strictly inside `mock_server.py`.

## 6. Pillar 5 – Runtime Mutations, Structured Fault Injection, and State Isolation

- [x] 6.1 Implement `src/arodonata/testing/_faults.py` (`ApiFaultRule`, `CpridNodeFault`, `MockFaultState` guarded by `threading.Lock`, realistic failed SIC/CPRID task builder aligned with `EA-037`) and wire API & CPRID fault consumption into `_replay_dispatch.py` and `_replay_run_script.py`.
- [x] 6.2 Implement `src/arodonata/testing/_testing_control.py` (pure Python, zero `aiohttp`; re-export `_is_loopback_host` and `_rewrite_server_ips` in `mock_server.py`) and expose authenticated `POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, and `POST /__testing__/seed` (including `patch_gateway_attributes` rejecting immutable `uid`/`name`/`type` and fail-closed `System Data`/unknown-domain rejection) in `CheckPointReplayHttpServer` plus matching Python APIs on `FileReplayApiMock` / `FileReplayCliMock`.
- [x] 6.3 Update `ReplayStateSnapshot`, `capture_snapshot`, `apply_snapshot`, and `reset_mock_state` to isolate profile, transport, faults (including one-shot counts), CLI overrides, hooks, and seeded objects deterministically in memory, and verify immutable class-level defaults for legacy subclasses.
- [x] 6.4 Export all new public symbols from `src/arodonata/testing/__init__.py` without altering `replay_mock.__all__` or `dataset_generator.__all__`.

## 7. Comprehensive Test Coverage (`@pytest.mark.spec("SCN-ITEST-052-1")`..`SCN-ITEST-056-4`)

- [x] 7.1 Add unit and HTTPS seam tests covering `arodonata-mock` CLI (`--list-profiles`, `--profile`, `--transport`, `--overlay-dir`, `--extension` valid + rejected), `Dockerfile.mock` / sdist exclusion, AST Option 3 boundary, profile/transport matrix & runtime switching, overlay merge/tombstone/new-domain/M2 CLI fixtures + zero base disk mutation, API middleware chaining + contract-first enforcement, unified SSH & CPRID CLI hooks, `MockExtension` lifecycle across `reset()`, `/__testing__/{profile,cli-override,faults,seed}` auth + RMA mid-chain mutation scenario + `snapshot_state()`/`restore_state()`/`reset()` isolation, and legacy `FileReplayApiMock` subclass compatibility.

## 8. Documentation & Knowledge Bundle Sync

- [x] 8.1 Update `docs/guides/enterprise-replay-mock-server.md`, `docs/guides/mock-testing-scenarios.md`, and `docs/CAPABILITIES.md` (if needed).
- [x] 8.2 Rebuild `docs-notebooklm/*` and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/` via `uv run python docs/scripts/build_notebooklm_docs.py` and verify zero diff.

## 9. Final Quality Gates & Archive

- [x] 9.1 Run `ruff check`, `ruff format --check`, `mypy src`, `markdownlint-cli --fix`, `openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `check_spec_traceability.py`, `check_api_contract_doubles.py`, `check_external_assumptions.py`, `check_contracts.py`, `check_outbound_boundary.py`, `./pytest.sh`, and `./pytest.sh cov`.
- [x] 9.2 Run `/openspec-archive-change` for `advanced-mock-profiles-overlays-and-hooks`, re-run `build_notebooklm_docs.py` and `markdownlint-cli --fix`, then run `/openspec-gate pr` once against `master_v2` and verify all confirmed findings.
