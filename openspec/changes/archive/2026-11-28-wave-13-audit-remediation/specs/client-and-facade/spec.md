# Spec Delta

## ADDED Requirements

### Requirement: Lazy MCP Package Exports, Script WriteSession Forwarding, and Staged Facade Parity

**ID**: REQ-CLIENT-021\
**Intent**: Keep base SDK imports working without `[mcp]` and keep facade session/baseline forwarding consistent across client layers.\
**Non-goals**: Moving MCP server symbols out of `arodonata.mcp` or changing staged session retention limits (`REQ-CPCRUD-011`).

Top-level `import arodonata` MUST succeed in base installations lacking the optional `[mcp]` dependencies and expose MCP helpers lazily with a clear `ImportError` when `[mcp]` is missing. Repository script CRUD/read calls MUST forward active `WriteSession` `sid` and `server_ip` to `ApiPort`, and `ArodonataClient` staged-session publish methods MUST forward `baseline_readable`, `baseline_session_uid`, and `baseline_published_at`.

#### Scenario: SCN-CLIENT-021-1 — Base package import succeeds without optional mcp dependencies

- **GIVEN** an environment with base `arodonata` installed and `mcp`/`starlette` absent
- **WHEN** caller code executes `import arodonata` and uses `ArodonataClient`
- **THEN** the import SHALL succeed without `ModuleNotFoundError`
- **AND** accessing an MCP export on `arodonata` without `[mcp]` installed SHALL raise a clear `ImportError` mentioning `arodonata[mcp]`

#### Scenario: SCN-CLIENT-021-2 — Script CRUD forwards WriteSession SID and client publish_staged_session forwards baseline stamps

- **GIVEN** an active `WriteSession` during `ensure_repository_script`/`delete_repository_script`/`get_repository_script`/`list_repository_scripts` or an explicit `baseline_*` stamp passed to `ArodonataClient.publish_staged_session`
- **WHEN** the script service or client facade executes the operation
- **THEN** all script `ApiPort` calls SHALL include the active `WriteSession` `sid` and `server_ip`
- **AND** `ArodonataClient.publish_staged_session` and `stream_publish_staged_session` SHALL forward `baseline_readable`, `baseline_session_uid`, and `baseline_published_at` without raising `TypeError`
