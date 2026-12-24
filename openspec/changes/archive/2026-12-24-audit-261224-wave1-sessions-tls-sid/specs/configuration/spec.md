# Delta Specification: configuration

## MODIFIED Requirements

### Requirement: Optional At-Rest SID Cache Encryption, Non-Persistent SID Mode, and Identity Pepper

**ID**: REQ-CONFIG-014\
**Intent**: Protect cached read-only SIDs and credential digests at rest in shared PostgreSQL or SQLite deployments and allow opting out of persistent SID storage.\
**Non-goals**: Changing SQLite `0700`/`0600` file-permission hardening (`SCN-CACHE-001-4`) or transport TLS pinning (`REQ-TRANS-002`).

`ArodonataSettings` SHALL expose optional `sid_cache_encryption_key` (`SecretStr`, `ARODONATA_SID_CACHE_KEY`), `persist_sid_cache` (`bool = True`), and masked `repr()`/`model_dump()`, failing closed without `cryptography` or on decrypt error, keeping SIDs in memory when `persist_sid_cache=False`, and routing programmatic `sid_cache_encryption_key` into `AuthContext` identity derivation over ambient `ARODONATA_SID_CACHE_KEY`.

#### Scenario: SCN-CONFIG-014-1 — Optional AES-256-GCM encryption protects arodonata_sid_cache at rest and fails closed on decrypt error

- **GIVEN** `ArodonataSettings(sid_cache_encryption_key=...)` with `arodonata[crypto]` installed
- **WHEN** a read-only SID is cached in `arodonata_sid_cache` and subsequently read back or tampered with
- **THEN** the persisted `sid` column SHALL store an encrypted ciphertext envelope (never plaintext `sid`), decrypt cleanly with the matching key, and raise a non-secret configuration/cache error (without returning corrupted SIDs or leaking keys) if decryption fails or `cryptography` is missing
- **AND** `repr(settings)` and `settings.model_dump()` SHALL mask `sid_cache_encryption_key`

#### Scenario: SCN-CONFIG-014-2 — Non-persistent SID mode keeps SIDs in memory only and identity_key binds optional key

- **GIVEN** `ArodonataSettings(persist_sid_cache=False)` or programmatic `ArodonataSettings(sid_cache_encryption_key=...)` (even when `ARODONATA_SID_CACHE_KEY` is unset or holds a different value in `os.environ`)
- **WHEN** read-only sessions, `SessionCleaner`, and CPCRUD executor owner keys derive `auth_identity`
- **THEN** `arodonata_sid_cache` database rows SHALL NOT be written when `persist_sid_cache=False` while in-process read-only SID reuse and logout remain operational
- **AND** `AuthContext.identity_key_for(pepper=...)` (used with `settings.sid_cache_encryption_key`) SHALL incorporate the constructor-supplied installation key without falling back to a stale ambient `ARODONATA_SID_CACHE_KEY`, while the zero-arg `AuthContext.identity_key` property preserves backward compatibility with `ARODONATA_SID_CACHE_KEY`
