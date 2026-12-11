# Spec Delta

## ADDED Requirements

### Requirement: Additive Gateway Execution Facade and Lazy Optional SSH Package Exports

**ID**: REQ-CLIENT-024\
**Intent**: Expose unified gateway execution and bundle lifecycle methods on `ArodonataClient` while keeping base SDK imports lightweight when `arodonata[ssh]` is not installed.\
**Non-goals**: Replacing existing `collect_gateway_routes()` or `ScriptRepositoryService` facade signatures (`REQ-CLIENT-001`..`REQ-CLIENT-023`).

`ArodonataClient` SHALL expose additive gateway-execution facade methods (`collect_gateway_commands`, `run_gateway_script`, `compile_gateway_command_bundle`, `check/ensure/delete_command_bundle_script`, `build_mgmt_cli_bootstrap/cleanup_script`, `set_gateway_transport`) without altering legacy signatures; `import arodonata` MUST succeed without `arodonata[ssh]` and raise `ImportError` mentioning `arodonata[ssh]` when constructing `AsyncSshGatewayCliAdapter` without `asyncssh`.

#### Scenario: SCN-CLIENT-024-1 — ArodonataClient delegates gateway execution and bundle lifecycle without breaking legacy facades

- **GIVEN** an initialized `ArodonataClient` with configured or mock transports
- **WHEN** a caller invokes `collect_gateway_commands()`, `run_gateway_script()`, `compile_gateway_command_bundle()`, `check_command_bundle_script()`, `ensure_command_bundle_script()`, `delete_command_bundle_script()`, or `build_mgmt_cli_bootstrap_script()`
- **THEN** each method SHALL delegate cleanly to the unified execution service and return typed outcomes without altering existing `collect_gateway_routes()` or repository-script facade behavior

#### Scenario: SCN-CLIENT-024-2 — Base package import succeeds without asyncssh and fails clearly when SSH adapter is requested

- **GIVEN** a base `arodonata` environment where `asyncssh` is absent
- **WHEN** caller code runs `import arodonata` and uses non-SSH client operations vs. instantiating `AsyncSshGatewayCliAdapter`
- **THEN** `import arodonata` SHALL succeed without `ModuleNotFoundError`
- **AND** instantiating `AsyncSshGatewayCliAdapter` without `asyncssh` SHALL raise `ImportError` instructing installation of `arodonata[ssh]`
