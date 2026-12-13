# Spec Delta

## ADDED Requirements

### Requirement: Public Peer-Address SSRF Policy, IP Pinning, and Hostname SNI Preservation

**ID**: REQ-TRANS-016\
**Intent**: Provide a supported, fail-closed peer-IP validation and hostname-to-IP pinning seam directly inside `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` so downstream consumers never wrap private transport internals or bypass TLS pinning, `3xx` rejection, keep-alive pooling, or `ADR-001` no-resend invariants.\
**Non-goals**: Replacing SHA-256 certificate fingerprint verification (`REQ-TRANS-002`) or permitting HTTP proxy connections (`REQ-TRANS-009`).

`arodonata` SHALL expose frozen `PeerAddressPolicy` and `PeerAddressBlockedError(ServerIdentityError)` accepted by `TrustPolicy`, `ApiTransport`, `AMgmtClient`, and `ArodonataClient`. When configured, the policy SHALL validate `pinned_ips` at construction, resolve pinned hostnames without DNS, preserve hostname SNI (`server_hostname`), enforce `peer_ip_validator` pre-connect, on pooled reuse, and post-connect (`peername`), and fail closed with `PeerAddressBlockedError` without retry or failover.

#### Scenario: SCN-TRANS-016-1 — PeerAddressPolicy validates pinned_ips at construction and enforces fail-closed pre-connect peer validation

- **GIVEN** a `PeerAddressPolicy` configured with `pinned_ips` and/or `peer_ip_validator`
- **WHEN** `PeerAddressPolicy` is constructed with malformed IP literals, string values instead of sequences, empty IP lists, or blank host keys, OR when `ApiTransport` / `FingerprintTCPConnector` resolves a host to a disallowed IP (including IPv4-mapped IPv6 `::ffff:127.0.0.1` or scoped IPv6 `fe80::1%eth0`)
- **THEN** invalid `pinned_ips` inputs SHALL raise `ConfigurationError` at construction time and valid policies SHALL normalize IPv4-mapped IPv6 / `%scope` forms and remain deeply immutable and hashable
- **AND** any disallowed peer IP (whether `peer_ip_validator` returns `False` or raises an `Exception`) SHALL raise `PeerAddressBlockedError` (a `ServerIdentityError` subclass) before any TCP socket is opened or any HTTP bytes are transmitted, while `asyncio.CancelledError` SHALL propagate unmodified

#### Scenario: SCN-TRANS-016-2 — Pinned hostnames connect to pinned IPs without DNS lookup while preserving hostname SNI and TrustPolicy verification

- **GIVEN** a `PeerAddressPolicy(pinned_ips={"mds.corp.local": ["10.20.30.40"]}, require_pinned_hostnames=True)` wired into `ArodonataClient`, `AMgmtClient`, or `ApiTransport`
- **WHEN** a request targets `"mds.corp.local"` (with or without system DNS availability), or two distinct pinned hostnames share the same IP
- **THEN** target resolution and `FingerprintTCPConnector` SHALL connect strictly to `"10.20.30.40"` without calling system DNS (`getaddrinfo`), pass `server_hostname="mds.corp.local"` for TLS SNI, isolate `VerifiedConnectionPool` reuse per SNI hostname, verify the peer certificate against `TrustPolicy` with `identity_host="mds.corp.local"`, and preserve `3xx` redirect rejection
- **AND** targeting an unpinned non-IP hostname while `require_pinned_hostnames=True` (or any unpinned IP literal while `require_pinned_ips=True`) SHALL raise `PeerAddressBlockedError` before any DNS lookup or socket connection

#### Scenario: SCN-TRANS-016-3 — Dynamic CMA or failover IP returned by show-domains is blocked fail-closed with zero retries

- **GIVEN** an `AMgmtClient` configured with a `PeerAddressPolicy` whose `peer_ip_validator` rejects loopback and link-local metadata ranges (`127.0.0.1`, `169.254.169.254`)
- **WHEN** MDS `show-domains` discovery or domain failover returns a CMA `active_ip` of `169.254.169.254` or `127.0.0.1`
- **THEN** `LoginCoordinator` and `ApiTransport` SHALL reject the target with `PeerAddressBlockedError` before opening a TCP socket and SHALL NOT retry or trigger failover recovery

#### Scenario: SCN-TRANS-016-4 — Post-connect peername check and pooled-socket reuse check enforce defense-in-depth

- **GIVEN** an `ApiTransport` / `FingerprintTCPConnector` with an active `PeerAddressPolicy`
- **WHEN** a newly established transport reports a `peername` rejected by `peer_ip_validator` (or missing `peername`), OR a previously pooled socket in `VerifiedConnectionPool` is subsequently rejected by a dynamic `peer_ip_validator`
- **THEN** the connector SHALL close the transport or pooled socket immediately before sending any HTTP request bytes and raise `PeerAddressBlockedError`

#### Scenario: SCN-TRANS-016-5 — Conflicting peer_address_policy configuration fails closed with ConfigurationError

- **GIVEN** a `TrustPolicy` constructed with one `PeerAddressPolicy` instance
- **WHEN** a caller constructs `ApiTransport`, `AMgmtClient`, or `ArodonataClient` with a different `peer_address_policy` instance (or passes both `transport` and a differing `peer_address_policy`)
- **THEN** construction SHALL raise `ConfigurationError` fail-closed rather than silently discarding either security policy
