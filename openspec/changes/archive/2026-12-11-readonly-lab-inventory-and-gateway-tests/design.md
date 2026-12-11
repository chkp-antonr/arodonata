# Design

## Context

See `proposal.md` – Why for motivation. Today `tests/integration/` (`conftest.py`, `lab_env.py`, `cp_revision.py`, `b1..b7`) assumes a single read-write lab (`home` / `mdsH5`) with two mutable sandbox domains (`TEST_DOMAIN_A`, `TEST_DOMAIN_B`), five user credentials (`USER_admin`, `USER_Eng1..4`), an exclusive global lock file `_tmp/integration.lock`, and an `autouse=True` `cp_baseline_snapshot` fixture that may invoke `revert-to-revision` on startup (`auto_recover_dirty=True`) and teardown.

The new `mds6` lab (`.env.lab.ipv6`) hosts a stable gateway fleet (including IPv6/dual-stack, ClusterXL, VSX/VSNext, or ElasticXL targets with both SSH and CPRID reachability), while its security policies continue to change independently. To safely test inventory, dual-stack topology, and dual-transport (SSH + CPRID) gateway execution against `mds6` without modifying any Check Point management database state or assuming fixed policy counts, the integration harness needs explicit read-only guardrails and a dedicated bucket `b8`.

## Goals / Non-Goals

**Goals:**

- Enforce zero-mutation safety whenever `ARODONATA_LAB_READ_ONLY=true` is active, both at pytest collection/fixture level and at the transport boundary (`ReadOnlyTransportGuard`).
- Support single-domain and API-key-only lab profiles (`TEST_DOMAIN_B=""`, optional `USER_*` variables, IPv6-only hosts) and isolate run locks per lab profile.
- Provide `tests/integration/b8/` (`int-8`, `int-inventory`, `int-ro`) covering gateway inventory/classification, optional gateway manifest validation, policy-tolerant cache smoke, dual-stack topology discovery, and non-mutating SSH + CPRID gateway execution.

**Non-Goals:**

- Expanding read-write CRUD, negative login/TLS/domain-auth error coverage, or HA Multi-MDS peer deduplication tests for the `home` (`mdsH5`) lab – those will be proposed in a separate follow-up OpenSpec change.
- Modifying production SDK behavior in `src/arodonata/`.
- Adding `b8` into `./pytest.sh int-full` (which remains the `b1..b7` read-write suite for `home`).

## Decisions

### 1. Explicit Command Allowlist (`ReadOnlyTransportGuard`) over Denylist

In `tests/integration/ro_guard.py`, `ReadOnlyTransportGuard` wraps `client.amgmt.transport.execute` for all clients created under `ARODONATA_LAB_READ_ONLY=true`. It normalizes commands (stripping optional `/web_api/` or `web_api/` prefix) and uses an **allowlist**:

- Always allowed: `show-*`, `login`, `logout`, `keepalive`, `where-used`.
- Conditionally allowed: `run-script` **only** when `ARODONATA_LAB_ALLOW_RO_CPRID=true` (so CPRID route collection and `GatewayExecutionService` tests can run explicitly while blocking one-time CPRID calls if disabled).
- Unconditionally rejected (raising `ReadOnlyLabViolationError`, a subclass of `AssertionError`): `add-*`, `set-*`, `delete-*`, `publish`, `discard`, `revert-to-revision`, `install-policy`, `verify-policy`, `assign-global-*`, `take-over-session`, `switch-session`, `add-repository-script`, `set-repository-script`, `delete-repository-script`, and any unrecognized command.

*Alternative considered:* A denylist of known write verbs (`add-*`, `set-*`, `delete-*`, `publish`). Rejected because newly introduced Check Point management commands would bypass a denylist by default, whereas an allowlist fails closed before sending anything over HTTPS.

### 2. Separate Bucket `b8` with Semantic Sub-Markers and Dedicated `./pytest.sh` Targets

Create `tests/integration/b8/` containing:

- `test_inventory_readonly.py` (`@pytest.mark.read_only`, `@pytest.mark.inventory`)
- `test_topology_readonly.py` (`@pytest.mark.read_only`, `@pytest.mark.topology`)
- `test_gateway_exec_readonly.py` (`@pytest.mark.read_only`, `@pytest.mark.gwexec`)

`pytest_collection_modifyitems` continues to attach `integration` and `bucket_8` automatically based on directory path. `./pytest.sh` adds `int-8`, `int-inventory` (`-m "bucket_8 and inventory"`), and `int-ro` (`-m "bucket_8 and read_only"`). `int-full` stays `b1..b7` so `home` runs do not pay an extra 90-second inter-bucket pause.

*Alternative considered:* Mixing read-only inventory/topology tests into `b1` and `b5`. Rejected because `b5` contains mutating rulebase tests (`cp_mutates`) and `b1` includes credential/write-session tests (`test_session_names.py`, `test_concurrent_admins.py`) that fail or skip on API-key-only read-only labs.

### 3. Per-Lab OS Lock Isolation and Optional Empty `TEST_DOMAIN_B`

In `tests/integration/conftest.py` and `lab_env.py`:

- Resolve lock path via `resolve_lock_file(active_lab)` -> `_tmp/integration.<sanitized_lab>.lock` when `ARODONATA_LAB` is non-empty (falling back to `_tmp/integration.lock` when unset), enabling concurrent runs against `home` and `ipv6` without contention.
- Distinguish unset vs explicitly empty `TEST_DOMAIN_B`: `.env.lab.ipv6` sets `TEST_DOMAIN_B=""` so `load_lab_env()` overrides `.env.test`'s `Domain5`, and `sandbox_domains` returns `[d for d in (test_domain_a, test_domain_b) if d]`.
- When `ARODONATA_LAB_READ_ONLY=true`:
  - `pytest_collection_modifyitems` skips or marks `cp_mutates` items with `pytest.mark.skip(reason="Skipped in read-only lab mode (ARODONATA_LAB_READ_ONLY=true)")`.
  - `cp_baseline_snapshot` returns `None` (no `show-sessions`, no `_tmp/cp_baseline.json`, no `revert-to-revision`).
  - Helper fixtures in `b1` (`test_reads_and_search.py`, `test_harness_smoke.py`, `test_change_report_reads.py`) tolerate IPv6-only hosts (`sample.ipv4_address or sample.ipv6_address`) and single-domain `sandbox_domains`.

### 4. Policy-Tolerant & Dynamic Assertions for Evolving Policies

Because policies on `mds6` are still changing while gateway membership is stable:

- Inventory assertions validate structural invariants (`RefreshOutcome.failed_domains == []`, non-unknown `asset_role`/`platform_family`, `virtual_switch` and `*_dls` excluded from `is_policy_target`, ClusterXL/VSX `parent_uid` and `virtual_system_uids` integrity, and `get_gateways`/`query_objects` consistency).
- Stable gateway pinning uses an optional JSON manifest path (`ARODONATA_LAB_INVENTORY_EXPECTATIONS`), checked only when configured and skipping cleanly otherwise.
- Topology assertions sample live interface IPv4/IPv6 addresses from cached `get_gateway_topology()` rows to drive `find_affected_gateways()` dynamically instead of hardcoding lab subnets or rule objects.
- Object/service/rulebase smoke tests verify error-free `refresh_*` completion and schema validity without asserting fixed counts.

### 5. Dual-Transport Verification (Pooled SSH + CPRID `run-script`)

`test_topology_readonly.py` and `test_gateway_exec_readonly.py` test both transport paths without mutating Check Point state:

- **Target scoping**: Optional `ARODONATA_TEST_GATEWAYS` (comma-separated) bounds live CLI/SSH/CPRID fan-out to a deterministic subset of execution targets; if unset, tests select reachable `is_execution_target` gateways from the cached inventory.
- **Pooled SSH (`arodonata[ssh]`)**: Enabled when `ARODONATA_GATEWAY_SSH_USERNAME` (and key or password) is configured; constructs `AsyncSshGatewayCliAdapter` from `ArodonataSettings`, registers it on `client.set_gateway_cli(...)`, and verifies `collect_gateway_routes()` + `collect_gateway_commands(..., transports=["ssh"], fallback=False)` using a hardcoded read-only `GatewayCommandBundle` (`uname -a`, `show version all`).
- **CPRID (`run-script`)**: Enabled when `ARODONATA_LAB_ALLOW_RO_CPRID=true`; runs `collect_gateway_routes()` (with `gateway_cli=None` / `transports=["cprid"]`) and `collect_gateway_commands(..., transports=["cprid"], cprid_script_mode="one_time", fallback=False)`.
- **Pre-provisioned repository script**: When `ARODONATA_LAB_RO_REPO_SCRIPT` is configured, tests probe it read-only via `check_repository_script()`; if present and matching the compiled bundle, they execute `run_repository_script()` and `collect_gateway_commands(..., cprid_script_mode="repository")`, otherwise they skip with an instruction to provision it via offline `build_mgmt_cli_bootstrap_script()` rather than writing to the read-only MDS.

## Risks / Trade-offs

- [Risk] `run-script` allowed under `ARODONATA_LAB_ALLOW_RO_CPRID=true` could execute a mutating OS command on a gateway if a test passes bad shell code → Mitigation: Bucket 8 tests use fixed, inline read-only inspection commands (`uname -a`, `clish -c "show version all" < /dev/null`, and Arodonata's built-in read-only route-collection script), never user-supplied command strings.
- [Risk] CPRID route/command execution across all gateways can hit MDS task queue saturation or slow timeouts → Mitigation: Support `ARODONATA_TEST_GATEWAYS` to scope live CLI tests to representative gateways (e.g., 1 gateway + 1 VSX/ElasticXL SMO) and honor `ARODONATA_GATEWAY_CPRID_CONCURRENCY`.
- [Risk] Live `mds6` SSH host keys or credentials may not be configured in all environments → Mitigation: SSH and CPRID tests gate cleanly via `pytest.skip(...)` with clear env var hints when credentials or `ARODONATA_LAB_ALLOW_RO_CPRID` are absent, keeping `int-inventory` purely API-only.
