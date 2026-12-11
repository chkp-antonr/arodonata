# Design

## Context

See `proposal.md` – Why for motivation. Currently `pytest.sh` relies on setting `ARODONATA_LAB=<profile>` externally via an environment prefix (`ARODONATA_LAB=home ./pytest.sh int-1`) and prints only a brief two-line error on unknown modes without listing discovered `.env.lab.*` profiles or full usage examples. Meanwhile, `int-full` runs all 7 buckets sequentially with 90-second pauses (~15+ minutes), leaving no fast (~2–3 minute) read-write regression command for verifying login error paths, session recovery, CPCRUD, and publish/revert on the `home` (`mdsH5`) lab.

Additionally, recent SDK enhancements – IPv6/dual-stack CPCRUD (`service-icmp6`, RFC-5952 canonical reuse, dual-stack upgrades), `dns-domain` reuse with `CustomName:Value` shorthand, `ARODONATA_DEFAULT_OBJECT_TYPES` opt-in for `application-site`, and HA Multi-MDS peer domain deduplication (`REQ-SESS-023`) – are covered by unit/replay tests, while `home` (`mdsH5`) has both writable sandbox domains (`Domain4`, `Domain5`) and a live HA MDS pair (`mdsH5a` `192.168.5.140` + `mdsH5b` `192.168.5.170`) ready to validate them end-to-end.

## Goals / Non-Goals

**Goals:**

- Make `./pytest.sh` self-documenting and ergonomic for manual per-lab runs (`--lab <profile>`, `--help`, full help on invalid args, and `int-smoke-rw`).
- Cover negative login/TLS/invalid-domain paths on a live MDSM without polluting shared `apikey_client` session caches.
- Verify IPv6/dual-stack CPCRUD, `dns-domain` reuse + `CustomName:Value`, `application-site` opt-in defaults, and HA Multi-MDS deduplication live against `home` (`mdsH5`) while keeping all mutations cleanly reverted via `cpcrud.inverse()` and `cp_baseline_snapshot`.

**Non-Goals:**

- Modifying read-only `mds6` bucket 8 suites (handled by `readonly-lab-inventory-and-gateway-tests`).
- Changing production SDK behavior in `src/arodonata/`.
- Removing the 70-second live login-throttle flood test from `int-3` / `int-full`.

## Decisions

### 1. Argument Parsing & Help Output in `pytest.sh`

Parse `--lab <profile>` and `--lab=<profile>` anywhere in the argument list before dispatching the mode (`unit`, `cov`, `int-1..8`, `int-full`, `int-inventory`, `int-ro`, `int-smoke-rw`):

- Extract `--lab <val>` / `--lab=<val>` into `ARODONATA_LAB` (exported before invoking `uv run pytest`), leaving all other arguments and pytest flags intact.
- Auto-discover available lab profiles by scanning `.env.lab.*` in the repository root so help output stays accurate whenever a new lab profile is added.
- Support `-h`, `--help`, and `help` (exiting `0`) printing full usage, all valid modes, `--lab` examples, and available lab profiles.
- On missing `--lab` value, unknown `--*` runner option (except bare `-k ...` style flags forwarded when no mode was given, preserving `./pytest.sh -k cache`), or unknown mode: print `Unknown mode: ...` + `Valid: unit | cov | int-1 .. int-8 | int-full | int-inventory | int-ro | int-smoke-rw` + full help block to `stderr` and exit `2`. Preserving the `Valid: ...` line keeps backward compatibility with existing `SCN-ITEST-001-4` assertions.

*Alternative considered:* Keeping `ARODONATA_LAB=...` env-var-only and writing a separate Python wrapper script. Rejected because the user runs `./pytest.sh` directly as the canonical test entry point and expects help + `--lab` right on `./pytest.sh`.

### 2. Fast Read-Write Smoke Target (`int-smoke-rw`)

`./pytest.sh int-smoke-rw` runs a single `pytest` session over:

- `tests/integration/b1/test_auth.py`
- `tests/integration/b1/test_session_lifecycle.py`
- `tests/integration/b2/test_cpcrud_live.py`
- `tests/integration/b3/test_publish_revert.py`
- `tests/integration/b3/test_throttling.py` filtered with `-k test_throttle_error_code_is_retried_not_fatal` (Wait: `pytest` `-k` filters across all passed paths, so passing `tests/integration/b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal` directly as a node ID avoids filtering out `b1`/`b2` tests!).

Because all five targets execute in one pytest session, `cp_baseline_snapshot` snapshots once at session start and reverts once at teardown, and `test_rapid_logout_login_cycles_handled` (~70–100s flood) stays reserved for `int-3` / `int-full`.

### 3. Isolated Clients for Negative Auth & TLS Tests (`b1/test_auth.py`)

Each new negative test instantiates a fresh `ArodonataClient` (closed with `logout=False` in `finally:`) rather than mutating `apikey_client`:

- **Invalid API key**: `ArodonataSettings(mgmt_name=mgmt_name, mgmt_ip=mgmt_ip, api_key="invalid-api-key-000", tls_trust=..., tls_fingerprints=...)` asserts `InvalidCredentialsError` is raised within `< 30.0s` (proving `LoginCoordinator` fails fast on bad API keys just like bad passwords).
- **Mismatched TLS fingerprint**: `tls_trust="pinned"` with `"0" * 64` asserts `ServerIdentityError` is raised immediately.
- **Invalid domain**: `create_dedicated_session(mgmt_name, domain="NonExistentDomain_XYZ")` or `api_call(..., domain="NonExistentDomain_XYZ")` asserts failure and verifies `apikey_client.cache.get_sid(mgmt_name, "NonExistentDomain_XYZ")` remains `None` while `test_domain_a` cached SIDs remain functional.

### 4. Live IPv6/Dual-Stack CPCRUD & `dns-domain` Reuse (`b2/test_cpcrud_live.py`)

Add `@pytest.mark.cp_mutates` tests using RFC 3849 (`2001:db8:...`) documentation prefixes and unique per-run UUID tags:

- **IPv6 & dual-stack**: Create IPv6 `host`, `network`, `address-range`, `service-icmp6`, and IPv6 `access-rule`; re-plan with non-canonical `2001:0db8:...` (`Outcome.REUSE` / `Outcome.UNCHANGED`); upgrade an IPv4-only host in-place by adding `ipv6-address`; verify `inverse()` rollback deletes/restores cleanly.
- **`dns-domain` reuse + `CustomName:Value` + `application-site` opt-in**: Create a `dns-domain` object (`.it-b2-<tag>.example.com`), verify `on_name_conflict` / reuse and `CustomName:Value` shorthand parsing (`CustomHost:198.51.100.222`), and verify `application-site` visibility respects `ARODONATA_DEFAULT_OBJECT_TYPES` configuration.

### 5. HA Multi-MDS Peer Deduplication Test (`b4/test_multi_domain.py`)

Add optional `API_MGMT_STANDBY=192.168.5.170` to `.env.lab.home` (both `mdsH5a` and `mdsH5b` TLS SHA-256 fingerprints are already pinned in `ARODONATA_TLS_FINGERPRINTS` in `.env.lab.home`). In `b4/test_multi_domain.py`, skip cleanly if `API_MGMT_STANDBY` is unset; otherwise construct `ArodonataClient` with `mgmt_names=["mds_primary", "mds_standby"]`, `mgmt_servers=[mgmt_ip, standby_ip]`, `api_keys=[api_key, api_key]`, `deduplicate_ha_mds_domains=True`, assert `get_domains(include_global=True, cache_mode="force")` returns unique domain names without peer duplicates, and verify `show-global-domain` succeeds with `{"name": "Global"}`.

## Risks / Trade-offs

- [Risk] Live `mdsH5` Check Point version or license might reject `service-icmp6` or IPv6 objects if IPv6 is disabled on the CMA/gateway → Mitigation: Use RFC 3849 `2001:db8::/32` management DB objects (Check Point Management DB supports IPv6 host/network/range/icmp6 objects natively on R81.20+/R82 without requiring IPv6 routing enabled on gateways).
- [Risk] `mdsH5b` (`192.168.5.170`) standby VM might be powered off during a `home` lab run → Mitigation: Probe standby API readiness cleanly (or skip with explicit `mdsH5b unreachable` message if TCP/HTTPS connect fails) so single-node `home` runs do not break unrelated `b4` tests.
- [Risk] Changing `pytest.sh` invalid-argument message could break existing `test_unknown_integration_target_exits_2_before_pytest_collection` → Mitigation: Keep `Unknown mode: ...` and `Valid: ...` lines intact in `stderr` before printing the expanded usage block.
