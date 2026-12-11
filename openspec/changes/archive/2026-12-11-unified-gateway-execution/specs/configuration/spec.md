# Spec Delta

## ADDED Requirements

### Requirement: Gateway Execution Concurrency, gexec Timeout, and Optional SSH Pool Configuration

**ID**: REQ-CONFIG-015\
**Intent**: Provide validated configuration knobs for independent SSH/CPRID concurrency, pooled SSH connections, host-key policy, and `gexec` timeouts with strict secret masking.\
**Non-goals**: Implicitly loading `.env` files (`REQ-CONFIG-001`) or altering `route_collect_concurrency` defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `gateway_ssh_concurrency` (default `10`, `1..64`), `gateway_cprid_concurrency` (default `0`, `0..16`), `gateway_ssh_connect_timeout` (default `10.0`), `gateway_ssh_pool_idle_ttl` (default `300.0`), `gateway_gexec_timeout` (default `30`, `5..600`), and optional SSH credential/host-key settings with `ARODONATA_*` aliases and `SecretStr` masking.

#### Scenario: SCN-CONFIG-015-1 — Gateway execution and SSH settings resolve defaults, env overrides, and bounds validation

- **GIVEN** default environment vs. `ARODONATA_GATEWAY_SSH_CONCURRENCY="16"`, `ARODONATA_GATEWAY_CPRID_CONCURRENCY="3"`, `ARODONATA_GATEWAY_GEXEC_TIMEOUT="45"`, and `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY="strict"`
- **WHEN** `ArodonataSettings()` is instantiated
- **THEN** defaults SHALL resolve to `gateway_ssh_concurrency == 10`, `gateway_cprid_concurrency == 0` (deferring to `route_collect_concurrency`), `gateway_gexec_timeout == 30`, `gateway_ssh_connect_timeout == 10.0`, `gateway_ssh_pool_idle_ttl == 300.0`, and `gateway_ssh_port == 22`
- **AND** out-of-range concurrency or timeout values SHALL fail immediately with `pydantic.ValidationError`

#### Scenario: SCN-CONFIG-015-2 — SSH password and passphrase SecretStr fields remain masked in all serialization outputs

- **GIVEN** `ArodonataSettings` configured with `gateway_ssh_password` and `gateway_ssh_passphrase`
- **WHEN** `repr(settings)`, `settings.model_dump()`, or `settings.model_dump_json()` is invoked (directly or inside a nesting model)
- **THEN** neither plaintext SSH secret SHALL appear in Python dicts, JSON strings, or `repr()` output
