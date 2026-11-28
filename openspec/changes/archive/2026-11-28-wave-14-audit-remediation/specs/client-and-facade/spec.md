# Spec Delta

## ADDED Requirements

### Requirement: Deterministic Resource Disposal and ExceptionGroup Secret Scrubbing

**ID**: REQ-CLIENT-022\
**Intent**: Guarantee transport and database disposal when session logouts fail on shutdown and prevent ExceptionGroup sub-exceptions or token fields from leaking secrets.\
**Non-goals**: Changing OpenTelemetry provider neutrality (`REQ-CLIENT-015`) or session-keepalive intervals (`REQ-SESS-016`).

`ArodonataClient.close()` and underlying client teardown MUST execute `transport.close()` and owned `db.close()` inside `try/finally` blocks while isolating per-server `logout_all()` errors. Exception-chain scrubbing for telemetry MUST recurse into `BaseExceptionGroup.exceptions`, and redaction helpers MUST mask `tokens` / `*_token` / `*_tokens` keys and JSON `"session_id"` / `"passwd"` values.

#### Scenario: SCN-CLIENT-022-1 — Client close disposes transport and database even when logout_all raises

- **GIVEN** an `ArodonataClient` with active sessions across multiple servers where one server raises `ServerIdentityError` or `ValidationError` during `logout_sid()`
- **WHEN** `await client.close()` (or context-manager exit) runs
- **THEN** `logout_all()` SHALL attempt best-effort logout for all remaining servers before propagating any `ServerIdentityError`
- **AND** both the HTTP transport session and owned database engine SHALL be closed deterministically in `finally` blocks

#### Scenario: SCN-CLIENT-022-2 — Telemetry scrubbing recurses into BaseExceptionGroup and redacts extended token and JSON secret patterns

- **GIVEN** an `ExceptionGroup` containing a sub-exception with a raw secret or JSON `"session_id"`/`"passwd"` payload, or a mapping containing `tokens` / `refresh_token`
- **WHEN** `@traced` telemetry exception scrubbing or `redact_sid()` / `sanitize_mapping()` runs
- **THEN** nested exceptions inside `BaseExceptionGroup.exceptions` SHALL be scrubbed before OpenTelemetry span recording
- **AND** `"session_id"`, `"passwd"`, `"tokens"`, and `*_token` / `*_tokens` / `*_api_keys` entries SHALL be masked
