# Delta Specification: client-and-facade

## MODIFIED Requirements

### Requirement: Complete Client/Warmup SID Redaction and Canonical Port/Governance Documentation Parity

**ID**: REQ-CLIENT-025\
**Intent**: Ensure bare SIDs, quote-containing secrets, and sensitive dictionary keys cannot leak through domain discovery, sync probes, warm-up status entries, or transport/mapping redaction, and keep canonical port inventories synchronized across code and governance specs.\
**Non-goals**: Changing `ArodonataClient` warm-up 6-tuple flight keys (`REQ-CLIENT-002`).

`ApiTransport._parse_cp_json_response()`, `DomainService` / `discover_mds_domains()` (including post-login and partial-discovery branches), sync probes (forwarding `api=`), `CacheWarmupCoordinator`, `redact_sid()` (linear-time opposite/escaped/unclosed quotes), and `sanitize_mapping()` (including dictionary keys) SHALL scrub `known_sids` and secrets across errors, mappings, and logs; port inventories SHALL include `GatewayTransportPort` and `SshHostKeyVerifier`.

#### Scenario: SCN-CLIENT-025-1 — Domain discovery and background warm-up scrub known_sids across logs, DB sync state, and WarmupStatusEntry

- **GIVEN** an active Check Point SID (including in-memory SIDs under `persist_sid_cache=False` or newly issued SIDs during partial `show-domains` pagination) echoed inside a Check Point JSON error body, discovery exception, sync probe failure, quoted secret containing opposite or escaped quotes, or dictionary key
- **WHEN** `ApiTransport` parses the error, `DomainService` / `discover_mds_domains()` records total or partial discovery state, `verify_session_clean()` / `collect_discovery_failures()` formats failures, `WarmupStatusEntry` stores `error` / `failed_domains`, or `redact_sid()` / `sanitize_mapping()` scrubs text or mappings
- **THEN** fresh `known_sids` (including `api.list_known_sids()`) SHALL be passed into `redact_sid()` before logging, DB persistence, or storing `WarmupStatusEntry` / `RefreshOutcome` / `DirtySessionError` fields so bare SIDs never leak
- **AND** `redact_sid()` SHALL redact quoted secrets containing opposite or escaped quotes in linear time without catastrophic backtracking on unclosed quotes, and `sanitize_mapping()` SHALL redact dictionary keys while checking `is_sensitive_key()` against the raw key

#### Scenario: SCN-CLIENT-025-2 — Canonical port inventories include GatewayTransportPort and SshHostKeyVerifier

- **GIVEN** `src/arodonata/core/ports/__init__.py`, `openspec/specs/client-and-facade/spec.md`, `openspec/config.yaml`, and `AGENTS.md`
- **WHEN** hexagonal port inventories and README capability/extra counts are validated
- **THEN** `GatewayTransportPort` and `SshHostKeyVerifier` SHALL be documented consistently alongside the existing core ports and README extras (`crypto`, `ssh`) and OpenSpec capability count (`14`)
