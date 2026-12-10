# Spec Delta

## ADDED Requirements

### Requirement: Optional At-Rest SID Cache Encryption, Non-Persistent SID Mode, and Identity Pepper

**ID**: REQ-CONFIG-014\
**Intent**: Protect cached read-only SIDs and credential digests at rest in shared PostgreSQL or SQLite deployments and allow opting out of persistent SID storage.\
**Non-goals**: Changing SQLite `0700`/`0600` file-permission hardening (`SCN-CACHE-001-4`) or transport TLS pinning (`REQ-TRANS-002`).

`ArodonataSettings` SHALL expose optional `sid_cache_encryption_key` (`SecretStr`, `ARODONATA_SID_CACHE_KEY`), optional `persist_sid_cache` (`bool = True`), and masked `repr()`/`model_dump()` handling, failing closed when encryption is enabled without `cryptography` or on decryption failure while keeping SIDs in process memory when `persist_sid_cache=False`.

#### Scenario: SCN-CONFIG-014-1 — Optional AES-256-GCM encryption protects arodonata_sid_cache at rest and fails closed on decrypt error

- **GIVEN** `ArodonataSettings(sid_cache_encryption_key=...)` with `arodonata[crypto]` installed
- **WHEN** a read-only SID is cached in `arodonata_sid_cache` and subsequently read back or tampered with
- **THEN** the persisted `sid` column SHALL store an encrypted ciphertext envelope (never plaintext `sid`), decrypt cleanly with the matching key, and raise a non-secret configuration/cache error (without returning corrupted SIDs or leaking keys) if decryption fails or `cryptography` is missing
- **AND** `repr(settings)` and `settings.model_dump()` SHALL mask `sid_cache_encryption_key`

#### Scenario: SCN-CONFIG-014-2 — Non-persistent SID mode keeps SIDs in memory only and identity_key binds optional key

- **GIVEN** `ArodonataSettings(persist_sid_cache=False)` or `ARODONATA_SID_CACHE_KEY` configured
- **WHEN** read-only sessions are cached and reused across calls on the client instance
- **THEN** `arodonata_sid_cache` database rows SHALL NOT be written when `persist_sid_cache=False` while in-process read-only SID reuse and logout remain operational
- **AND** `AuthContext.identity_key` SHALL incorporate the configured installation key when present
