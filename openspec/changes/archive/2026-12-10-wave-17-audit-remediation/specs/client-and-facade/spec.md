# Spec Delta

## ADDED Requirements

### Requirement: Comprehensive Secret Redaction, Nested Close Disposal, Warm-Up Cancellation, and Safe SSE Encoding

**ID**: REQ-CLIENT-023\
**Intent**: Close text/URL secret-redaction gaps, guarantee `close()` transport/DB disposal under outer cancellation, prevent stale `"running"` warm-up entries, and ensure valid SID-redacted SSE JSON frames.\
**Non-goals**: Changing public `ArodonataClient` signatures (`REQ-CLIENT-001`..`REQ-CLIENT-022`).

`redact_sid()` and `mask_database_url()` SHALL redact suffix-named secrets, Basic/bare Bearer/X-API-Key headers, empty-user URLs, and sensitive query parameters; `ArodonataClient.close()` SHALL nest `try/finally` disposal; pre-step cancelled warm-up tasks SHALL transition to `"cancelled"`; and `SSEEvent.encode()` SHALL emit single-line JSON with redacted fallback values.

#### Scenario: SCN-CLIENT-023-1 — Secret redaction covers refresh_token, Basic/bare Bearer, X-API-Key, empty-user URLs, and DSN query passwords

- **GIVEN** text or URLs containing `refresh_token=sec`, `client_secret: sec`, `Authorization: Basic dXNlcjpwYXNz`, bare `Bearer tok`, `X-API-Key: abc`, `redis://:pw@host`, or `postgresql://u@host/db?password=pw`
- **WHEN** `redact_sid()`, `sanitize_mapping()`, or `mask_database_url()` processes those strings or mappings
- **THEN** every secret value SHALL be replaced with `REDACTED_PLACEHOLDER` while preserving non-sensitive parameters and structure

#### Scenario: SCN-CLIENT-023-2 — Outer cancellation during close() still runs transport/logout and pre-step warm-up cancel marks status cancelled

- **GIVEN** an `ArodonataClient` with an active warm-up task cancelled during `asyncio.wait_for(client.close(), ...)` OR cancelled immediately after `start_object_cache_warmup()` before its first step
- **WHEN** `close()` unwinds or the cancelled warm-up task's done callback runs
- **THEN** `close()` SHALL still invoke `_api.close()` and `_db.close()` via nested `try/finally` cleanup
- **AND** `get_warmup_status()` SHALL mark pre-step cancelled flights `"cancelled"` with `completed_at` populated so status entries do not stay `"running"` forever

#### Scenario: SCN-CLIENT-023-3 — SSEEvent.encode preserves single-line JSON for U+2028/U+2029/U+0085 and redacts non-JSON objects

- **GIVEN** a `DomainEvent` or `SSEEvent` whose payload contains Unicode line separators (`U+2028`, `U+2029`, `U+0085`) or a non-JSON Python object in `details` containing `sid=secret_sid`
- **WHEN** `to_sse_event()` and `SSEEvent.encode()` serialize the frame
- **THEN** `encode()` SHALL emit a single valid JSON `data:` line without splitting on `U+2028`/`U+2029`/`U+0085`
- **AND** non-JSON fallback values SHALL pass through `redact_sid()` before appearing in the SSE frame
