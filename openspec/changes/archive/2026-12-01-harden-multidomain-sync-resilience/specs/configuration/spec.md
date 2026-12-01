# Spec Delta

## ADDED Requirements

### Requirement: Read-Only Transport Retry and Cross-Worker Sync Lock Wait Configuration

**ID**: REQ-CONFIG-012\
**Intent**: Provide bounded, type-validated knobs for read-only transport recovery retries and cross-worker sync lock wait timeouts with backward-compatible defaults.\
**Non-goals**: Changing existing socket connect/read/task timeout budgets (`REQ-CONFIG-004`) or per-MDS concurrency defaults (`REQ-CONFIG-001`).

`ArodonataSettings` SHALL expose and validate `readonly_transport_retries` (`int`, default `2`, range `0..5`, env `ARODONATA_READONLY_TRANSPORT_RETRIES`) and `sync_lock_wait_timeout` (`float`, default `0.0`, range `0.0..600.0`, env `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT`), resolving explicit constructor keyword arguments over `os.environ` without implicitly loading `.env` files.

#### Scenario: SCN-CONFIG-012-1 — Resilience defaults and constructor-over-env precedence

- **GIVEN** default environment vs `ARODONATA_READONLY_TRANSPORT_RETRIES="3"` and `ARODONATA_SYNC_LOCK_WAIT_TIMEOUT="30.0"` in `os.environ`
- **WHEN** `ArodonataSettings()` is instantiated without overrides, from `os.environ`, or with explicit constructor keyword arguments
- **THEN** defaults SHALL resolve to `readonly_transport_retries == 2` and `sync_lock_wait_timeout == 0.0`
- **AND** explicit constructor keyword arguments SHALL override `os.environ` without reading `.env` files from disk

#### Scenario: SCN-CONFIG-012-2 — Out-of-range retry or sync lock wait values fail validation

- **WHEN** `ArodonataSettings` receives `readonly_transport_retries < 0` or `> 5`, OR `sync_lock_wait_timeout < 0.0` or `> 600.0`
- **THEN** settings initialization SHALL fail immediately with `pydantic.ValidationError`
