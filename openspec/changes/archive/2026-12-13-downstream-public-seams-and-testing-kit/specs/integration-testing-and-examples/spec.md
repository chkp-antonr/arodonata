# Spec Delta

## ADDED Requirements

### Requirement: Consumer Testing Kit with Replay Client Factory and FileReplayApiMock Extension Hooks

**ID**: REQ-ITEST-047\
**Intent**: Give downstream consumers a three-line factory to instantiate a real `ArodonataClient` over `FileReplayApiMock` and in-memory SQLite with public command-override and object-seeding hooks, eliminating ad-hoc `ArodonataClientLike` fakes and private `_domain_data` mutation in mock subclasses.\
**Non-goals**: Removing or breaking legacy `FileReplayApiMock` subclasses (such as `CustomDatasetReplayApiMock` that skip `super().__init__()`) or replacing `CheckPointReplayHttpServer` for full HTTPS wire tests.

`arodonata.testing` SHALL export `make_replay_client`, async context manager `replay_client`, and `ReplayCallContext`. `FileReplayApiMock` SHALL provide `register_command_override`, `clear_command_overrides`, and `seed_domain_object` with an immutable `None` class-level default for override storage and clean isolation across `reset()`, `snapshot_state()`, and `restore_state()`.

#### Scenario: SCN-ITEST-047-1 — make_replay_client and replay_client wire a real ArodonataClient over FileReplayApiMock with contract enforcement

- **GIVEN** a selected `ServerProfile` (such as `MDSM_DEFAULT`, `STANDALONE_SMS`, or `MDSM_R82_CHANGES`) and optional `command_overrides`
- **WHEN** a downstream test opens `async with replay_client(profile=...) as client:` or constructs `make_replay_client(profile=...)`
- **THEN** the returned object SHALL be a real `ArodonataClient` backed by `FileReplayApiMock` (with `enforce_api_contract=True` by default) and in-memory SQLite
- **AND** exiting `replay_client(...)` SHALL cleanly close the client and dispose its owned SQLite engine even when an exception occurs inside the block
- **AND** passing both an explicit `mock` and conflicting `profile` or `enforce_api_contract` arguments SHALL raise `ValueError` fail-closed

#### Scenario: SCN-ITEST-047-2 — register_command_override intercepts dispatch after contract validation and supports fallthrough

- **GIVEN** a `FileReplayApiMock` with `enforce_api_contract=True` and a handler registered via `register_command_override(command, handler)`
- **WHEN** `api_call()` executes that command with a valid vs. contract-violating payload
- **THEN** contract-violating payloads SHALL still be rejected by `ApiContractChecker` before the override runs
- **AND** valid payloads SHALL invoke `handler(ReplayCallContext(...))`, returning `ApiCallResult` directly, wrapping `Mapping` return values in `cp_ok(...)`, or falling through to built-in emulator dispatch when the handler returns `None`

#### Scenario: SCN-ITEST-047-3 — command_overrides and seeded domain objects isolate cleanly across reset, snapshot_state, and restore_state

- **GIVEN** a `FileReplayApiMock` where tests register command overrides via `register_command_override()` and add objects via `seed_domain_object()`
- **WHEN** `snapshot_state()`, `restore_state(snapshot)`, `clear_command_overrides()`, or `reset()` is invoked
- **THEN** `snapshot_state()` and `restore_state()` SHALL capture and restore active command overrides and seeded domain objects accurately
- **AND** `reset()` SHALL clear runtime command overrides and revert seeded domain objects back to the clean dataset baseline so state never leaks across tests

#### Scenario: SCN-ITEST-047-4 — Legacy FileReplayApiMock subclasses skipping `super().__init__()` remain fully compatible

- **GIVEN** a subclass of `FileReplayApiMock` (like `FPCR_v2`'s `CustomDatasetReplayApiMock`) that skips `super().__init__()` and initializes legacy private attributes manually
- **WHEN** `api_call()` executes or `register_command_override()` is called on that subclass instance
- **THEN** class-level defaults (`_command_overrides = None`) SHALL prevent `AttributeError` and avoid sharing mutable override dictionaries across instances

### Requirement: Provider-Supplied Port Conformance Suite for GatewayTransportPort and SshHostKeyVerifier

**ID**: REQ-ITEST-048\
**Intent**: Provide reusable conformance assertion helpers in `arodonata.testing` so third-party implementations of `GatewayTransportPort` and `SshHostKeyVerifier` verify exact runtime compatibility with `GatewayExecutionService` and fail-closed security contracts.\
**Non-goals**: Testing proprietary downstream business logic outside the hexagonal port contracts.

`arodonata.testing.conformance` (re-exported from `arodonata.testing`) SHALL provide `assert_gateway_transport_port_conformance(...)`, `assert_ssh_host_key_verifier_conformance(...)`, and `SshHostKeyConformanceScenario` to validate third-party `GatewayTransportPort` and `SshHostKeyVerifier` implementations.

#### Scenario: SCN-ITEST-048-1 — assert_gateway_transport_port_conformance verifies protocol, fail-closed errors, cancellation, identity errors, and GatewayExecutionService integration

- **GIVEN** a `GatewayTransportPort` implementation (built-in `CliPortGatewayTransport`, `CpridGatewayTransport`, or a downstream consumer adapter)
- **WHEN** `await assert_gateway_transport_port_conformance(factory, ...)` runs
- **THEN** it SHALL verify `isinstance(..., GatewayTransportPort)`, non-empty `name`, `supports_target()`, valid `GatewayCliResult` fields, fail-closed error handling, unmodified propagation of `asyncio.CancelledError` and `ServerIdentityError`, idempotent `await close()`, and end-to-end execution through `GatewayExecutionService`
- **AND** defective implementations (such as one that swallows `CancelledError` or returns `success=True` on failure) SHALL fail the conformance check with `AssertionError`

#### Scenario: SCN-ITEST-048-2 — assert_ssh_host_key_verifier_conformance verifies strict and TOFU fail-closed host-key contracts

- **GIVEN** an `SshHostKeyVerifier` implementation (`StrictSshHostKeyVerifier`, `KnownHostsSshVerifier`, `TofuSshHostKeyVerifier`, or a downstream verifier)
- **WHEN** `assert_ssh_host_key_verifier_conformance(factory, mode="strict" | "tofu")` runs
- **THEN** it SHALL verify `isinstance(..., SshHostKeyVerifier)`, acceptance of trusted keys (`verify(...) is None`), and fail-closed `ServerIdentityError` rejection on mismatched keys, mismatched key types, and unknown hosts (in `strict` mode) or host-key drift after first contact (in `tofu` mode)
- **AND** permissive verifiers that silently accept unknown or mismatched keys SHALL fail the conformance check with `AssertionError`
