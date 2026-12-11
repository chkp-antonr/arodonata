# Spec Delta

## ADDED Requirements

### Requirement: Manual Lab Selection, Help Output, and Fast Read-Write Smoke Runner

**ID**: REQ-ITEST-032\
**Intent**: Give operators self-documenting CLI lab selection, rich help on invalid inputs, and a fast read-write smoke regression target.\
**Non-goals**: Read-only bucket 8 runner targets (`REQ-ITEST-001`) or profile precedence internals (`REQ-ITEST-003`).

The `./pytest.sh` runner SHALL accept `--lab <profile>` (or `--lab=<profile>`) to set `ARODONATA_LAB`, print complete usage including valid targets and available `.env.lab.*` profiles on `--help`/`-h`/`help` or invalid arguments, and provide `./pytest.sh int-smoke-rw` for fast read-write core regression checks.

#### Scenario: SCN-ITEST-032-1 — Manual --lab option selects target lab profile for integration runs

- **WHEN** `./pytest.sh --lab <profile> <mode>` (or `./pytest.sh <mode> --lab=<profile>`) is invoked
- **THEN** the runner SHALL export `ARODONATA_LAB=<profile>` before launching pytest
- **AND** invoking `--lab` without a profile value SHALL print usage help to `stderr` and exit with code `2`

#### Scenario: SCN-ITEST-032-2 — Help flag and invalid parameters print full usage with valid modes and available lab profiles

- **WHEN** `./pytest.sh --help`, `./pytest.sh -h`, `./pytest.sh help`, or `./pytest.sh <invalid-arg>` is executed
- **THEN** `--help`/`-h`/`help` SHALL exit with code `0` and print all valid modes (`unit`, `cov`, `int-1`..`int-8`, `int-full`, `int-inventory`, `int-ro`, `int-smoke-rw`) and discovered `.env.lab.*` profiles
- **AND** any invalid mode or flag SHALL exit with code `2` and print both the `Valid:` summary and full usage help to `stderr`

#### Scenario: SCN-ITEST-032-3 — Fast int-smoke-rw target runs core auth, session, CPCRUD, publish/revert, and throttle-retry tests

- **WHEN** `./pytest.sh int-smoke-rw` is executed against a read-write lab profile
- **THEN** it SHALL run `b1/test_auth.py`, `b1/test_session_lifecycle.py`, `b2/test_cpcrud_live.py`, `b3/test_publish_revert.py`, and `b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal` in one session

### Requirement: Live Negative Auth, TLS Pinning, and Invalid-Domain Login Regression Tests

**ID**: REQ-ITEST-033\
**Intent**: Verify live authentication, TLS trust pinning, and domain-login error handling fail fast without poisoning cached sessions.\
**Non-goals**: Read-only API-key-only lab profiles lacking user credentials (`REQ-ITEST-029`).

Bucket 1 (`tests/integration/b1/test_auth.py`) SHALL verify against a live Check Point MDSM that invalid API keys raise `InvalidCredentialsError` without throttle backoff, mismatched pinned TLS fingerprints raise `ServerIdentityError`, and logins targeting a non-existent domain fail cleanly without corrupting `sid_cache`.

#### Scenario: SCN-ITEST-033-1 — Invalid API key fails fast with InvalidCredentialsError without login-throttle backoff

- **GIVEN** an `ArodonataClient` configured with a malformed or revoked `api_key`
- **WHEN** `create_dedicated_session()` or `api_call()` executes against the live MDSM
- **THEN** it SHALL raise `InvalidCredentialsError` in under `30s` without sleeping for the login throttle window

#### Scenario: SCN-ITEST-033-2 — Mismatched pinned TLS fingerprint fails fast with ServerIdentityError

- **GIVEN** an `ArodonataClient` configured with `tls_trust="pinned"` and a non-matching SHA-256 certificate fingerprint
- **WHEN** a live API call executes
- **THEN** it SHALL fail immediately with `ServerIdentityError`

#### Scenario: SCN-ITEST-033-3 — Login targeting a non-existent domain fails cleanly without poisoning sid_cache

- **GIVEN** a valid `api_key` and a non-existent domain name
- **WHEN** `create_dedicated_session()` or `api_call()` targets that domain
- **THEN** the call SHALL fail cleanly without persisting an invalid entry in `sid_cache` for valid domains

### Requirement: Live IPv6/Dual-Stack CPCRUD, DNS-Domain Reuse, and HA Multi-MDS Deduplication Tests

**ID**: REQ-ITEST-034\
**Intent**: Cover live read-write IPv6/dual-stack CPCRUD, dns-domain shorthand reuse, application-site opt-in, and HA Multi-MDS deduplication.\
**Non-goals**: Read-only inventory and topology checks (`REQ-ITEST-030`, `REQ-ITEST-031`).

Live read-write suites (`b2` and `b4`) SHALL verify IPv6 and dual-stack CPCRUD (`service-icmp6`, RFC-5952 reuse, dual-stack upgrade, `inverse()` rollback), `dns-domain` reuse with `CustomName:Value` shorthand and `application-site` opt-in, and HA Multi-MDS peer domain deduplication across `API_MGMT` and `API_MGMT_STANDBY`.

#### Scenario: SCN-ITEST-034-1 — Live CPCRUD creates, reuses via RFC-5952, upgrades to dual-stack, and inversely rolls back IPv6 objects and service-icmp6

- **GIVEN** a read-write sandbox domain on the live MDSM
- **WHEN** `cpcrud.apply()` runs IPv6 `host`, `network`, `address-range`, `service-icmp6`, RFC-5952 alias reuse, IPv4-to-dual-stack host upgrade, and `cpcrud.inverse()` rollback
- **THEN** all operations SHALL succeed and leave the domain restored via inverse rollback and baseline revert

#### Scenario: SCN-ITEST-034-2 — Live CPCRUD verifies dns-domain reuse, CustomName:Value shorthand, and application-site opt-in object types

- **GIVEN** a read-write sandbox domain and `ARODONATA_DEFAULT_OBJECT_TYPES` configuration
- **WHEN** `cpcrud.plan()`/`apply()` creates and reuses `dns-domain` objects (including `CustomName:Value` shorthand) and refreshes `application-site` objects with opt-in defaults
- **THEN** `dns-domain` reuse and `CustomName:Value` resolution SHALL succeed and `application-site` refresh SHALL honor opt-in configuration

#### Scenario: SCN-ITEST-034-3 — Live HA Multi-MDS client deduplicates peer domains across primary and standby MDS servers

- **GIVEN** `.env.lab.home` configuring both `API_MGMT` and `API_MGMT_STANDBY`
- **WHEN** an `ArodonataClient` initialized with both servers calls `get_domains(include_global=True)` with `deduplicate_ha_mds_domains=True`
- **THEN** each domain SHALL be returned once without peer duplicates and `show-global-domain` with `{"name": "Global"}` SHALL succeed
