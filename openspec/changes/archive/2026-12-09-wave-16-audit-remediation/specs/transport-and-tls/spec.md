# Spec Delta

## ADDED Requirements

### Requirement: Symmetric TLS Pin Dual-Key Binding, Ancestor Validation, and Read-Only Failover Retries

**ID**: REQ-TRANS-013\
**Intent**: Prevent TOFU dual-key MITM gaps, unsafe parent directory creation, and lost read-only retry protection on failover.\
**Non-goals**: Modifying pinned-mode read-only constraints or allowing retries on mutating commands.

Explicit `ARODONATA_TLS_FINGERPRINTS` pins SHALL check unpinned counterpart keys for conflicts and symmetrically bind them in `tofu` or `lab-memory` mode, storage directory creation SHALL validate the nearest existing ancestor before creating missing parents, and read-only retry protection SHALL remain active across domain failover and expired-SID retries without unbounded fallback reads.

#### Scenario: SCN-TRANS-013-1 — Explicit TLS pin validates and symmetrically binds unpinned counterpart in TOFU and lab-memory modes

- **GIVEN** default `tofu` (or `lab-memory`) trust mode with an explicit pin for either the hostname or resolved IP
- **WHEN** an initial TLS handshake succeeds against that explicit pin
- **THEN** any conflicting entry for the unpinned counterpart SHALL raise `ServerIdentityError`
- **AND** the unpinned counterpart key SHALL be bound symmetrically (persisted in `tofu` mode, in-memory in `lab-memory` mode, and skipped in `pinned` mode)

#### Scenario: SCN-TRANS-013-2 — Nearest existing ancestor directory is validated before TrustStore or SQLite directory creation

- **GIVEN** a `tls_known_hosts.json` or SQLite cache path whose immediate parent directories do not yet exist
- **WHEN** Arodonata prepares to create the missing parent directory hierarchy
- **THEN** Arodonata SHALL walk missing parents without following symlinks and validate security of the nearest existing ancestor before calling directory creation

#### Scenario: SCN-TRANS-013-3 — Read-only retry protection is preserved across domain failover and expired-SID retries without unbounded fallback reads

- **GIVEN** an idempotent `show-*` command experiencing domain failover or an expired read-only SID
- **WHEN** the command is retried on the replacement session or target
- **THEN** bounded fresh-socket retry protection SHALL apply identically to the initial call while mutating commands remain single-attempt
- **AND** transport response reading SHALL enforce streaming byte caps with no unbounded buffered fallback path
