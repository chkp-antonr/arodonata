# Spec Delta

## ADDED Requirements

### Requirement: Bare TLS Fingerprint Global Anchor Semantics

**ID**: REQ-TRANS-011\
**Intent**: Document and verify the trust boundary when operators configure host-less bare SHA-256 fingerprints in `ARODONATA_TLS_FINGERPRINTS`.\
**Non-goals**: Keyed `host:port=FINGERPRINT` matching (`REQ-TRANS-002`) or known-hosts file persistence (`REQ-TRANS-003`).

Host-less (bare) SHA-256 entries configured in `ARODONATA_TLS_FINGERPRINTS` SHALL register as global `*:<idx>` trust anchors accepted for any managed host across `"tofu"`, `"pinned"`, and `"lab"` modes via known-identity matching (`SCN-TRANS-002-2`), whereas `host:port=FINGERPRINT` entries SHALL remain strictly bound to their specified host and port.

#### Scenario: SCN-TRANS-011-1 — Bare fingerprint acts as global cluster anchor in pinned mode while keyed pin stays host-bound

- **GIVEN** `tls_trust="pinned"` with a bare SHA-256 fingerprint configured in `ARODONATA_TLS_FINGERPRINTS`
- **WHEN** `TrustPolicy` verifies a certificate matching that bare fingerprint on any managed `host:port`
- **THEN** verification SHALL accept the certificate as a globally trusted cluster anchor without failing for missing per-host pin keys
- **AND** an unknown certificate fingerprint on that host SHALL still be rejected with `ServerIdentityError`
