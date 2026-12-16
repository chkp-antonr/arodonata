# Proposal

## Why

Downstream Check Point automation suites (`FPCR_v2`, `MMP_v2`, `arodonata-pro`, `MMP`) and standalone CLI/container workflows need switchable server and SSH/CPRID transport profiles, declarative dataset overlays without mutating shared base fixtures, composable API and unified SSH/CPRID CLI hooks, and runtime fault/mutation controls over `/__testing__/*`. Delivering these capabilities as Wave M1 of Advanced Mocks v2 inside `arodonata_v2` (Option 3 – standalone ergonomics behind a strict extraction-ready internal boundary) eliminates downstream ad-hoc test doubles while preserving 100% backward compatibility with all existing callers and legacy `FileReplayApiMock` subclasses.

## What Changes

1. **Standalone CLI, `[mock]` Optional Extra, `Dockerfile.mock`, and Option 3 Extraction Boundary**:
   - Add `[project.scripts]` entrypoint `arodonata-mock = "arodonata.testing.mock_server:main"` and optional extra `mock = ["cryptography>=44.0.0"]` in `pyproject.toml`.
   - Add a lightweight non-root multi-stage `Dockerfile.mock` at repository root (Python 3.13-slim, installs `.[mock]`, pre-generates `enterprise_raw_dataset`, `EXPOSE 8443`, `ENTRYPOINT ["arodonata-mock"]`, `CMD ["--host", "0.0.0.0", "--port", "8443"]`) and exclude `/Dockerfile.mock` from sdist.
   - Enforce a permanent AST architecture boundary test in `tests/unit/test_wave6_testing_decomposition.py` forbidding protocol-pure modules in `src/arodonata/testing/*.py` from importing `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage` (only `kit.py` and `conformance.py` are permitted to import SDK client/config/service modules).
2. **Orthogonal `TransportProfile`, Named Profile Registry, and Runtime Profile Switching**:
   - Introduce frozen `TransportProfile` (`TRANSPORT_HYBRID`, `TRANSPORT_CPRID_ONLY`, `TRANSPORT_CPRID_REPO_ONLY`, `TRANSPORT_SSH_ONLY`) and optional `ServerProfile.transport: TransportProfile | None = None`, keeping `ServerQuirk` and `ALL_PROFILES` unchanged.
   - Ship composite named presets (`mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`) alongside the 5 existing `ServerProfile`s in a named registry (`get_profile`, `list_profiles`, `get_transport_profile`, `list_transport_profiles`).
   - Accept `profile: ServerProfile | str | None` and `transport_profile: TransportProfile | str | None` on `FileReplayApiMock`, `make_replay_client`, `replay_client`, and `CheckPointReplayHttpServer` (with explicit kwarg precedence), add `--profile`, `--transport`, and `--list-profiles` to `arodonata-mock`, and add `FileReplayApiMock.set_profile(...)` + `POST /__testing__/profile`.
3. **Declarative Dataset Overlays (`overlay_dirs`)**:
   - Accept `overlay_dirs: Sequence[Path | str] = ()` on `FileReplayApiMock`, `FileReplayCliMock`, `make_replay_client`, `replay_client`, and `CheckPointReplayHttpServer`, plus repeatable `--overlay-dir` on `arodonata-mock`.
   - Layer overlays deterministically in memory over immutable `dataset_dir`: new domain/file discovery, collection upsert + `__delete__` tombstones with `from`/`to`/`total` recomputation, detail/rulebase deep merge + `__replace__`, per-class `show-generic-objects.json` upsert, singleton deep merge, last-overlay-wins `cli/` resolution (legacy + Wave M2 command-keyed fixtures), and recorded optional `logs/` directories (Wave M3 seam).
4. **Composable Python Hooks (API + Unified CLI/CPRID) and `MockExtension` Protocol**:
   - Add `ReplayCallContext.call_default()`, `register_api_hook`, and `clear_api_hooks` while keeping `ApiContractChecker` first and preserving 100% compatibility with `register_command_override`.
   - Add `CliCallContext`, `CliHookResult`, `register_cli_command_handler`, and `clear_cli_command_handlers` on `FileReplayCliMock` with a shared resolver across both SSH and CPRID (`run-script`) enforcing deterministic precedence.
   - Define `@runtime_checkable class MockExtension(Protocol)` (`name`, `overlay_dirs()`, `apply(mock)`), accept `extensions` programmatically, support CLI-only repeatable `--extension module.path:factory` strictly in `mock_server.py`, and re-apply extensions cleanly across `reset()`.
5. **Runtime Mutations and Structured Fault Injection (`/__testing__/*` + Python API)**:
   - Add Python control methods and opt-in authenticated HTTP endpoints `POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, and `POST /__testing__/seed` (object upsert + gateway attribute patching; fail-closed rejection of `System Data` and unknown domains).
   - Ensure `snapshot_state()`, `restore_state()`, and `reset()` capture, restore, and revert profile, transport, faults (including one-shot counts), CLI overrides, hooks, and seeded objects deterministically in memory with zero disk I/O.

### Non-Goals

- Do NOT implement Wave M2 PQC Management API commands (`show-https-layers` fixtures, `show-vpn-communities-*`, `show-trusted-cas`, built-in InfoCollector/RMA/PQC CLI fixture packs) or Wave M3 `show-logs` emulator.
- Do NOT modify production SDK runtime behavior outside `src/arodonata/testing/` (no edits to `src/arodonata/core/`, `src/arodonata/adapters/`, `src/arodonata/client.py`, `src/arodonata/cpcrud/`, `src/arodonata/mcp/`).
- Do NOT weaken `scripts/check_outbound_boundary.py` allowlists or disable any CI gate.
- Do NOT bump package version (`pyproject.toml`, `CHANGELOG.md`, `plugin.json`) or publish to PyPI.

## Capabilities

### New Capabilities

<!-- None -->

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-052` through `REQ-ITEST-056` covering standalone `arodonata-mock` CLI and extraction boundary, orthogonal `TransportProfile` and runtime switching, declarative `overlay_dirs`, composable API/CLI hooks and `MockExtension`, and `/__testing__/*` runtime mutations and fault injection.

## Impact

- **Affected files**: `pyproject.toml`, `Dockerfile.mock`, `src/arodonata/testing/` (new pure-Python modules `_overlays.py`, `_faults.py`, `_cli_hooks.py`, `_extensions.py`, `_testing_control.py`, `_mock_cli_args.py` plus updates to `__init__.py`, `profiles.py`, `replay_mock.py`, `_emulator_models.py`, `_replay_state.py`, `_replay_dispatch.py`, `_replay_cli.py`, `_replay_run_script.py`, `mock_server.py`, `kit.py`), `tests/unit/`, `docs/guides/enterprise-replay-mock-server.md`, `docs/guides/mock-testing-scenarios.md`, `docs/CAPABILITIES.md`, `docs/adr/ADR-017-standalone-replay-mock-boundary-overlays-and-hooks.md`, `docs/adr/README.md`, and rebuilt `docs-notebooklm/*` / plugin references.
- **External assumptions**: `EA-A1`, `EA-A2`, `EA-A3`, `EA-S1`, `EA-S2`, `EA-S3`, `EA-S5`, `EA-030`, `EA-037` (`EA-037` added as `unverified` in `openspec/external-assumptions.yaml` for SIC/CPRID failed task shape).
