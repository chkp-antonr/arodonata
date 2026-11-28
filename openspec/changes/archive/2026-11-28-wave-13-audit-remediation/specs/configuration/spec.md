# Spec Delta

## ADDED Requirements

### Requirement: Prefixed-Only MCP Environment Resolution

**ID**: REQ-CONFIG-011\
**Intent**: Prevent ambient OS environment variables such as PATH, HOST, PORT, or AUTH_MODE from overriding ARODONATA_MCP_* settings.\
**Non-goals**: Changing ArodonataSettings field names or enabling implicit `.env` file loading (`REQ-CONFIG-001`).

`ArodonataMCPSettings` MUST resolve environment variables strictly from the `ARODONATA_MCP_` prefix and MUST NOT match unprefixed OS environment variables such as `PATH`, `HOST`, `PORT`, `AUTH_MODE`, `TOKENS`, `ALLOW_WRITE_API`, `CPCRUD`, or `ALLOW_INSECURE_UNAUTHENTICATED`. Explicit Python keyword arguments passed to `ArodonataMCPSettings(...)` SHALL remain supported.

#### Scenario: SCN-CONFIG-011-1 — Ambient OS environment variables do not shadow ARODONATA_MCP_* settings

- **GIVEN** `os.environ` contains ambient `PATH`, `HOST=0.0.0.0`, `PORT=9999`, `AUTH_MODE=none`, `ALLOW_WRITE_API=true`, `CPCRUD=true`, and `ALLOW_INSECURE_UNAUTHENTICATED=true`
- **WHEN** `ArodonataMCPSettings()` is instantiated without explicit overrides or with `ARODONATA_MCP_*` variables set
- **THEN** `path` SHALL default to `"/mcp"` (never `os.environ["PATH"]`), `host` SHALL remain `"127.0.0.1"` (or `ARODONATA_MCP_HOST`), and `auth_mode`, `port`, `allow_write_api`, `cpcrud`, and `allow_insecure_unauthenticated` SHALL ignore all unprefixed ambient OS variables
- **AND** explicit Python constructor keyword arguments such as `ArodonataMCPSettings(path="/custom", host="127.0.0.1")` SHALL still apply
