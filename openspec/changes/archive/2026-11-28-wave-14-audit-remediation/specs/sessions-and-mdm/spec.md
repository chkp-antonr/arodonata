# Spec Delta

## ADDED Requirements

### Requirement: Pinned HTTP Failover, Explicit-SID Identity Preservation, and Fail-Visible Session Cleanup

**ID**: REQ-SESS-018\
**Intent**: Close remaining hostname TLS identity bypasses during HTTP-response login failover and explicit-SID API calls, and surface unsuccessful cleanup responses accurately.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID pool capacities (`REQ-SESS-001`).

HTTP-response domain failover during login MUST resolve switched targets through pinned IP resolution with `tls_identity_host` preserved, and cold-cache hostname detection MUST compare canonicalized hosts. Explicit-SID `api_call(..., server_ip=None)` MUST preserve `tls_identity_host` from the configured or cached target host. `SessionCleaner` MUST log a scrubbed warning and return `False` when `show-sessions` returns `success=False`.

#### Scenario: SCN-SESS-018-1 — HTTP login failover and explicit-SID api_call preserve pinned IP and tls_identity_host

- **GIVEN** a hostname-configured MDS `"mgmt.example.com"` with a hostname-bound TLS pin and an external or failover session SID
- **WHEN** domain login encounters HTTP `err_domain_not_active` failover to a hostname or `api_call(..., sid=external_sid, server_ip=None)` executes
- **THEN** the client SHALL resolve and connect to the pinned IP with `tls_identity_host` preserved for TLS verification
- **AND** cold-cache non-failover login rejections on hostname/IPv6 servers SHALL trigger CMA IP discovery properly

#### Scenario: SCN-SESS-018-2 — Failed show-sessions response returns False with scrubbed warning during cleanup

- **GIVEN** `SessionCleaner.cleanup_server_sessions()` runs against a server returning `ApiCallResult(success=False)` for `show-sessions`
- **WHEN** startup cleanup or max-sessions recovery evaluates the result
- **THEN** `cleanup_server_sessions()` SHALL log a SID-scrubbed warning and return `False` instead of silently returning `True`
- **AND** `LoginCoordinator` max-sessions recovery SHALL NOT issue a futile retry login based on a false `True` cleanup result
