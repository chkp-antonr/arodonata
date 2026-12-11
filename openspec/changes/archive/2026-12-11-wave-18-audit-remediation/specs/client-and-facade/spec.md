# Spec Delta

## ADDED Requirements

### Requirement: Complete Client/Warmup SID Redaction and Canonical Port/Governance Documentation Parity

**ID**: REQ-CLIENT-025\
**Intent**: Ensure bare SIDs cannot leak through domain discovery, warm-up status entries, or transport error messages, and keep canonical port inventories synchronized across code and governance specs.\
**Non-goals**: Changing `ArodonataClient` warm-up 6-tuple flight keys (`REQ-CLIENT-002`).

`ApiTransport._parse_cp_json_response()`, `DomainService` / `discover_mds_domains()`, and `CacheWarmupCoordinator` / `WarmupStatusEntry` SHALL scrub `known_sids` across error strings, logs, and failed-domain maps, and canonical port/documentation inventories SHALL include `GatewayTransportPort` and `SshHostKeyVerifier`.

#### Scenario: SCN-CLIENT-025-1 — Domain discovery and background warm-up scrub known_sids across logs, DB sync state, and WarmupStatusEntry

- **GIVEN** an active Check Point SID echoed inside a Check Point JSON error body or discovery exception during `discover_mds_domains()` or `CacheWarmupCoordinator` warm-up
- **WHEN** `ApiTransport` parses the error, `DomainService` records sync state, or `WarmupStatusEntry` stores `error` / `failed_domains`
- **THEN** `known_sids` SHALL be passed into `redact_sid()` before logging, DB persistence, or storing `WarmupStatusEntry` fields so the bare SID never appears in `get_warmup_status()` or logs

#### Scenario: SCN-CLIENT-025-2 — Canonical port inventories include GatewayTransportPort and SshHostKeyVerifier

- **GIVEN** `src/arodonata/core/ports/__init__.py`, `openspec/specs/client-and-facade/spec.md`, `openspec/config.yaml`, and `AGENTS.md`
- **WHEN** hexagonal port inventories and README capability/extra counts are validated
- **THEN** `GatewayTransportPort` and `SshHostKeyVerifier` SHALL be documented consistently alongside the existing core ports and README extras (`crypto`, `ssh`) and OpenSpec capability count (`14`)
