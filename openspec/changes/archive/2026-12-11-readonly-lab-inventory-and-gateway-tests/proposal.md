# Proposal

## Why

Recent releases introduced dual-stack IPv4/IPv6 topology, deterministic `Asset` role/platform/target classification (`elasticxl`, `virtual_switch`, `*_dls`), cross-domain VSX/VSNext linking, and the unified `GatewayExecutionService` with pooled `asyncssh` and CPRID transports – none of which have live integration tests. Meanwhile, the new `mds6` lab (`.env.lab.ipv6`) must be used strictly read-only while its security policies continue to evolve, whereas its gateway fleet is stable; today's integration harness (`tests/integration/conftest.py`) lacks a read-only guard, runs `cp_baseline_snapshot` unconditionally (`autouse=True`, `auto_recover_dirty=True`), and falls back to `TEST_DOMAIN_B=Domain5` from `.env.test`, risking failures or unintended `revert-to-revision` calls on `mds6`.

## What Changes

- Add strict read-only lab mode (`ARODONATA_LAB_READ_ONLY=true`) in the integration harness: skip/deselect `cp_mutates` tests, bypass `cp_baseline_snapshot` capture and teardown `revert-to-revision` completely, and wrap `ArodonataClient` transport execution with an explicit read-only command allowlist (`ReadOnlyTransportGuard`) that permits `show-*`, `login`, `logout`, `keepalive`, `where-used`, and optionally `run-script` only when `ARODONATA_LAB_ALLOW_RO_CPRID=true` while unconditionally blocking all management DB mutations (`add-*`, `set-*`, `delete-*`, `publish`, `discard`, `revert-to-revision`, `install-policy`, `verify-policy`, `assign-global-*`, `take-over-session`, `switch-session`, and repository-script writes).
- Isolate OS run locks per lab profile (`_tmp/integration.<lab>.lock`) and support single-domain and API-key-only lab profiles (explicitly empty `TEST_DOMAIN_B`, optional `USER_*` credentials, and IPv6-only hosts in read-only assertions).
- Add dedicated read-only integration bucket `tests/integration/b8/` (`bucket_8`, `read_only`, `inventory`, `topology`, `gwexec`) and `./pytest.sh` targets (`int-8`, `int-inventory`, `int-ro`) covering:
  - Gateway inventory, `Asset` role/platform/target classification, ClusterXL/VSX/VSNext relationships, optional per-lab gateway expectations manifest (without policy or rule count assertions), and policy-tolerant object/service/rulebase cache smoke.
  - Dual-stack IPv4/IPv6 topology interface extraction, noise and link-local filtering, dynamic `find_affected_gateways()` matching, and live route collection over both SSH (`AsyncSshGatewayCliAdapter`) and CPRID (`run-script`).
  - Unified `GatewayExecutionService` read-only command bundle execution over both pooled SSH and CPRID (`one_time` and optional pre-provisioned `repository` script without mutating the repository).
- Update `.env.lab.ipv6` with read-only safety flags and non-secret SSH/SMO/gateway target placeholders.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `integration-testing-and-examples`: Adds read-only lab mode, explicit transport command allowlist guard, per-lab lock isolation, bucket 8 runner targets (`int-8`, `int-inventory`, `int-ro`), and read-only live inventory, dual-stack topology, and dual-transport (SSH + CPRID) gateway execution suites.

## Impact

- Harness & runner: `tests/integration/conftest.py`, `tests/integration/lab_env.py`, `tests/integration/ro_guard.py` (new), `pytest.sh`, `pyproject.toml`, `.env.lab.ipv6`.
- Live tests & unit tests: `tests/integration/b8/` (new), minor read-only/IPv6 compatibility adjustments in `tests/integration/b1/test_reads_and_search.py`, `tests/integration/b1/test_harness_smoke.py`, `tests/integration/b1/test_change_report_reads.py`, and new unit tests in `tests/unit/test_integration_harness.py`.
- Production SDK (`src/arodonata/`): No code changes required.
