# Tasks

## 1. Runner CLI (`--lab`, Help Output, `int-smoke-rw`)

- [x] 1.1 Update `pytest.sh` to parse `--lab <profile>` / `--lab=<profile>` (exporting `ARODONATA_LAB`), implement `-h`/`--help`/`help` and full help output listing all valid modes and discovered `.env.lab.*` profiles on any invalid parameter (preserving `Valid: ...` on `stderr` with exit code `2`), and add the `int-smoke-rw` mode targeting `b1/test_auth.py`, `b1/test_session_lifecycle.py`, `b2/test_cpcrud_live.py`, `b3/test_publish_revert.py`, and `b3/test_throttling.py::test_throttle_error_code_is_retried_not_fatal` (verify `./pytest.sh --help` exits `0` and `./pytest.sh int-unknown` exits `2` with full help).
- [x] 1.2 Add unit/spec tests in `tests/unit/test_integration_harness.py` (and keep `tests/spec/test_spec_integration_harness_and_emulator.py` aligned) verifying `--lab`, `--help`, invalid-argument help output with `.env.lab.*` profiles, and `int-smoke-rw` dispatch marked with `@pytest.mark.spec("SCN-ITEST-032-1", "SCN-ITEST-032-2", "SCN-ITEST-032-3")` (verify with `uv run pytest tests/unit/test_integration_harness.py tests/spec/test_spec_integration_harness_and_emulator.py`).

## 2. Live Negative Auth, TLS Pinning, and Invalid-Domain Login Tests

- [x] 2.1 Add live negative authentication and connection tests in `tests/integration/b1/test_auth.py` covering invalid `api_key` fail-fast `InvalidCredentialsError` (`< 30s`), mismatched pinned TLS fingerprint `ServerIdentityError`, and non-existent domain login failure without polluting `sid_cache`, tagged with `@pytest.mark.spec("SCN-ITEST-033-1", "SCN-ITEST-033-2", "SCN-ITEST-033-3")` (verify collection with `uv run pytest --collect-only -m bucket_1 tests/integration/b1/test_auth.py`).

## 3. Live IPv6/Dual-Stack CPCRUD, DNS-Domain Reuse, and Opt-In Types

- [x] 3.1 Add live `@pytest.mark.cp_mutates` tests in `tests/integration/b2/test_cpcrud_live.py` covering IPv6 `host`/`network`/`address-range`/`service-icmp6`, RFC-5952 canonical reuse, IPv4-to-dual-stack host upgrade, and `cpcrud.inverse()` rollback, tagged with `@pytest.mark.spec("SCN-ITEST-034-1")` (verify collection with `uv run pytest --collect-only -m bucket_2 tests/integration/b2/test_cpcrud_live.py`).
- [x] 3.2 Add live `@pytest.mark.cp_mutates` tests in `tests/integration/b2/test_cpcrud_live.py` covering `dns-domain` reuse, `CustomName:Value` shorthand resolution, and `ARODONATA_DEFAULT_OBJECT_TYPES` opt-in behavior for `application-site`, tagged with `@pytest.mark.spec("SCN-ITEST-034-2")` (verify collection with `uv run pytest --collect-only -m bucket_2 tests/integration/b2/test_cpcrud_live.py`).

## 4. Live HA Multi-MDS Peer Deduplication Test

- [x] 4.1 Add `API_MGMT_STANDBY=192.168.5.170` to `.env.lab.home` and add a live HA Multi-MDS peer deduplication test in `tests/integration/b4/test_multi_domain.py` configuring both `API_MGMT` and `API_MGMT_STANDBY` in a single `ArodonataClient` (`deduplicate_ha_mds_domains=True`, single domain entry per domain, and `show-global-domain` with `{"name": "Global"}`), tagged with `@pytest.mark.spec("SCN-ITEST-034-3")` (verify collection with `uv run pytest --collect-only -m bucket_4 tests/integration/b4/test_multi_domain.py`).

## 5. Final Offline Gates & Live `home` (`mdsH5`) Verification

- [x] 5.1 Run offline quality gates (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh cov`, `openspec validate --all --strict --no-interactive`, and `uv run python scripts/check_spec_traceability.py`) and verify zero errors and all coverage/spec floors met.
- [x] 5.2 Run `./pytest.sh --lab home int-smoke-rw` and `./pytest.sh --lab home int-4` against the live `home` (`mdsH5`) lab and verify clean pass plus baseline domain restoration.

## Workflow follow-up

- Archive `home-lab-rw-regression-and-runner-cli` after implementation, review, and live verification pass.
