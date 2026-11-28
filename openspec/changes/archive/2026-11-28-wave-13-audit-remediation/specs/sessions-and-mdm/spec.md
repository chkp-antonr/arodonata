# Spec Delta

## ADDED Requirements

### Requirement: DNS-Pinned Login/Logout/Failover Paths and Resilient Session Cleanup

**ID**: REQ-SESS-017\
**Intent**: Prevent hostname-configured management servers from bypassing IP-bound TLS pins and prevent transient cleanup errors from aborting recovery.\
**Non-goals**: Altering max-sessions eviction thresholds (`REQ-SESS-011`) or read-only SID caching rules (`REQ-SESS-001`).

All login, logout, domain failover, and stale-session cleanup requests for hostname-configured management servers MUST resolve and dial a canonical pinned IP with `tls_identity_host` preserved, failing closed when DNS resolution fails. During stale-session cleanup, transient `show-sessions` or per-session `discard` transport/timeout errors MUST log warnings without aborting remaining sessions or sibling servers.

#### Scenario: SCN-SESS-017-1 — Hostname login, logout, cleanup, and failover preserve pinned IP and tls_identity_host

- **GIVEN** a management server configured by DNS hostname `"mgmt.example.com"` resolving to `"10.0.0.50"` and pinned at `"10.0.0.50:443"`
- **WHEN** `api_call()`, `logout_sid()`, `SessionCleaner` cleanup, or domain failover executes with `server_ip=None`
- **THEN** transport requests SHALL connect to pinned `"10.0.0.50"` with `tls_identity_host="mgmt.example.com"` (never unpinned `"mgmt.example.com"` with `tls_identity_host=None`)
- **AND** first-contact TOFU SHALL record both `"10.0.0.50:443"` and `"mgmt.example.com:443"`, and unresolvable hostnames SHALL fail closed with `ValidationError`

#### Scenario: SCN-SESS-017-2 — Transient show-sessions or discard errors do not abort multi-server session cleanup

- **GIVEN** `SessionCleaner` runs startup cleanup across two servers (`"mds1"`, `"mds2"`) or max-sessions recovery
- **WHEN** `"mds1"` encounters `TransportError` or `ApiTimeoutError` on `show-sessions` or one stale `discard` call
- **THEN** `SessionCleaner` SHALL log a scrubbed warning, continue discarding remaining stale sessions on `"mds1"` if `show-sessions` succeeded, and proceed to clean `"mds2"`
- **AND** `ServerIdentityError` SHALL still propagate immediately without suppression
