# Spec Delta

## ADDED Requirements

### Requirement: Canonical Host Keys and Cumulative Read-Phase Timeouts

**ID**: REQ-TRANS-009\
**Intent**: Eliminate mixed-case TLS pin bypasses, fragmented host/IP rate-limit keys, and unbounded slow-trickle response reads.\
**Non-goals**: Changing default timeout numbers (`REQ-CONFIG-004`) or TOFU/pinned trust modes (`REQ-TRANS-002`).

All TLS pin lookups, known-host persistence, connection pooling, target resolution, and per-server rate-limiter/login-gate keying MUST canonicalize hosts uniformly (lowercase DNS hostnames and compressed IPv6). Every HTTPS Management API call MUST also enforce a cumulative response read-phase deadline bounded by the effective `read_timeout` across headers and body streaming.

#### Scenario: SCN-TRANS-009-1 — Case-insensitive DNS hostnames and canonical IPv6 keys across TLS and rate limiting

- **GIVEN** `ARODONATA_TLS_FINGERPRINTS` pins `"mgmt.example.com:443=<LEGIT_FP>"` or a rate-limiter/login-gate slot tracks `"2001:db8::1"`
- **WHEN** a caller connects with mixed-case `"MGMT.EXAMPLE.COM"` or uncanonicalized `"2001:0db8::1"`
- **THEN** TLS pin lookup and trust-store persistence SHALL normalize `"MGMT.EXAMPLE.COM"` to `"mgmt.example.com:443"` and reject rogue or cross-host certificates with `CertificateMismatchError`
- **AND** rate-limiter slots and login cooldown gates SHALL map `"2001:0db8::1"` and `"2001:db8::1"` to the identical canonical key

#### Scenario: SCN-TRANS-009-2 — Slow-trickle responses fail closed at cumulative read_timeout

- **GIVEN** a Management API endpoint sends response headers or 1-byte body chunks every few seconds below idle `sock_read`
- **WHEN** cumulative response reading exceeds the effective `read_timeout` budget
- **THEN** the transport SHALL abort reading and raise `ApiTimeoutError(phase="read", request_sent=True)` without automatic resend
- **AND** the host connection pool entry SHALL be evicted so the slow-trickle stream cannot outlive distributed lock TTLs
