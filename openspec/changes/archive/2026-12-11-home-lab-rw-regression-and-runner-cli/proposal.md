# Proposal

## Why

Operators need an explicit, self-documenting `./pytest.sh` CLI to target a specific lab profile manually (`--lab <profile>` such as `home` or `ipv6`, with complete usage help on `--help` or any invalid parameter), alongside a fast read-write regression target (`int-smoke-rw`) for the `home` (`mdsH5`) lab. Today `tests/integration/` also lacks live read-write coverage for recent features – negative `api_key`/TLS/unknown-domain login errors, IPv6/dual-stack CPCRUD (`service-icmp6`, RFC-5952 reuse, dual-stack upgrades), `dns-domain` reuse + `CustomName:Value` shorthand, `application-site` opt-in object types, and HA Multi-MDS peer domain deduplication across `mdsH5a`/`mdsH5b`.

## What Changes

- Enhance `./pytest.sh` CLI ergonomics and lab targeting:
  - Add `--lab <profile>` / `--lab=<profile>` option (accepted before or after the run mode) that exports `ARODONATA_LAB=<profile>`, validates the profile exists, and rejects missing option values cleanly with exit code `2` and full help.
  - Add `-h`, `--help`, and `help` modes outputting complete usage instructions, all valid test modes, `--lab` examples, and available `.env.lab.*` profiles discovered in the repository root.
  - Print the full help output (preserving the `Valid: ...` line) to `stderr` whenever an unknown mode or invalid parameter is passed (exit code `2`).
  - Add `./pytest.sh int-smoke-rw` running a fast (~2–3 minute) read-write core regression suite across `b1/test_auth.py`, `b1/test_session_lifecycle.py`, `b2/test_cpcrud_live.py`, `b3/test_publish_revert.py`, and `b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal`.
- Expand live negative authentication and connection tests in `tests/integration/b1/test_auth.py`:
  - Invalid `api_key` fails fast with `InvalidCredentialsError` (no 70s throttle wait).
  - Mismatched pinned TLS fingerprint fails fast with `ServerIdentityError`.
  - Login to a non-existent Check Point domain fails cleanly without poisoning `sid_cache`.
- Expand live read-write CPCRUD regression tests in `tests/integration/b2/test_cpcrud_live.py`:
  - Live IPv6 and dual-stack CPCRUD (`host`, `network`, `address-range`, `service-icmp6`, RFC-5952 canonical reuse, IPv4-to-dual-stack host upgrade, and `inverse()` rollback).
  - Live `dns-domain` reuse, `CustomName:Value` shorthand, and `ARODONATA_DEFAULT_OBJECT_TYPES` opt-in verification for `application-site`.
- Add `API_MGMT_STANDBY=192.168.5.170` to `.env.lab.home` and add a live HA Multi-MDS peer deduplication test in `tests/integration/b4/test_multi_domain.py` configuring both `mdsH5a` and `mdsH5b` in a single `ArodonataClient` (`deduplicate_ha_mds_domains=True`, single domain entry per domain, and `show-global-domain` with `{"name": "Global"}`).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `integration-testing-and-examples`: Adds manual `--lab <profile>` CLI targeting, full help output on `--help` and invalid parameters, fast `int-smoke-rw` target, and expanded live `home` RW regression coverage (negative auth/TLS/domain errors, IPv6/dual-stack CPCRUD, `dns-domain` reuse, and HA Multi-MDS deduplication).

## Impact

- Runner & profile config: `pytest.sh`, `.env.lab.home`.
- Live integration tests: `tests/integration/b1/test_auth.py`, `tests/integration/b2/test_cpcrud_live.py`, `tests/integration/b4/test_multi_domain.py`.
- Unit & spec tests: `tests/unit/test_integration_harness.py`, `tests/spec/test_spec_integration_harness_and_emulator.py`.
- Production SDK (`src/arodonata/`): No code changes required.
