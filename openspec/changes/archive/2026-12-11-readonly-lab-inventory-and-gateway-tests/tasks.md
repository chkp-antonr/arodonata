# Tasks

## 1. Read-Only Harness Guardrails & Lab Profile Isolation

- [x] 1.1 Add `resolve_lock_file()` and `is_read_only_lab()` / `allow_ro_cprid()` helpers in `tests/integration/lab_env.py`, update `tests/integration/conftest.py` to isolate lock files per lab profile (`_tmp/integration.<lab>.lock`), support empty `TEST_DOMAIN_B=""` in `sandbox_domains`, skip `cp_mutates` tests and `cp_baseline_snapshot` when `ARODONATA_LAB_READ_ONLY=true`, and add unit tests in `tests/unit/test_integration_harness.py` marked with `@pytest.mark.spec("SCN-ITEST-004-3", "SCN-ITEST-005-3")` (verify with `uv run pytest tests/unit/test_integration_harness.py`).
- [x] 1.2 Create `tests/integration/ro_guard.py` implementing `ReadOnlyTransportGuard` (`ReadOnlyLabViolationError` allowlisting `show-*`, `login`, `logout`, `keepalive`, `where-used`, and `run-script` gated by `ARODONATA_LAB_ALLOW_RO_CPRID=true`, unconditionally blocking all writes and repository-script CRUD), wire it into `_make_client()` in `tests/integration/conftest.py` when `ARODONATA_LAB_READ_ONLY=true`, and add unit tests in `tests/unit/test_integration_harness.py` marked with `@pytest.mark.spec("SCN-ITEST-029-1", "SCN-ITEST-029-2")` (verify with `uv run pytest tests/unit/test_integration_harness.py`).
- [x] 1.3 Update `.env.lab.ipv6` with `ARODONATA_LAB_READ_ONLY=true`, `TEST_DOMAIN_B=""`, `ARODONATA_LAB_ALLOW_RO_CPRID=true`, and documented non-secret optional SSH/SMO/gateway target placeholders, and update read-only assertions in `tests/integration/b1/test_reads_and_search.py`, `tests/integration/b1/test_harness_smoke.py`, and `tests/integration/b1/test_change_report_reads.py` to tolerate IPv6-only hosts and single-domain profiles (verify with unit tests in `tests/unit/test_integration_harness.py` marked with `@pytest.mark.spec("SCN-ITEST-029-3")`).

## 2. Runner Targets & Pytest Markers

- [x] 2.1 Register `bucket_8`, `read_only`, `inventory`, `topology`, and `gwexec` markers in `pyproject.toml`, and add `int-8`, `int-inventory`, and `int-ro` targets (plus updated invalid-target help/usage output) in `pytest.sh` while keeping `int-full` scoped to `b1..b7` (verify `chmod +x pytest.sh` and `./pytest.sh int-unknown` exits with code `2`).
- [x] 2.2 Add unit tests in `tests/unit/test_integration_harness.py` verifying `./pytest.sh int-inventory`, `./pytest.sh int-ro`, `./pytest.sh int-unknown` dispatch and `pytest_collection_modifyitems` `bucket_8` marker assignment marked with `@pytest.mark.spec("SCN-ITEST-001-5")` (verify with `uv run pytest tests/unit/test_integration_harness.py`).

## 3. Bucket 8 Read-Only Inventory & Policy-Tolerant Smoke Tests

- [x] 3.1 Create `tests/integration/b8/__init__.py` and `tests/integration/b8/test_inventory_readonly.py` (`read_only`, `inventory`) testing `refresh_assets(mode="force")`, `AssetRole`/`AssetPlatform`/`is_policy_target`/`is_execution_target` invariants (`virtual_switch` and `*_dls` exclusions, ClusterXL/VSX `parent_uid` and `virtual_system_uids` linking, `query_objects(group_by=["role", "platform"])`), optional `ARODONATA_LAB_INVENTORY_EXPECTATIONS` manifest validation, and policy-tolerant `refresh_objects`/`refresh_services`/`refresh_rulebases` IPv6/ICMPv6 cache smoke (tag tests with `@pytest.mark.spec("SCN-ITEST-030-1", "SCN-ITEST-030-2", "SCN-ITEST-030-3")` and verify collection with `uv run pytest --collect-only tests/integration/b8/test_inventory_readonly.py`).
- [x] 3.2 Add offline unit coverage in `tests/unit/test_integration_harness.py` validating the optional gateway expectations manifest helper against mock `Asset` lists so manifest validation logic is verified without lab network access (verify with `uv run pytest tests/unit/test_integration_harness.py`).

## 4. Bucket 8 Dual-Stack Topology & Dual-Transport (SSH + CPRID) Gateway Execution Tests

- [x] 4.1 Create `tests/integration/b8/test_topology_readonly.py` (`read_only`, `topology`) testing `refresh_topology(collect_routes=False, mode="force")`, IPv4/IPv6 dual-stack entry fields and noise/link-local filtering (`fe80::/64`, loopback, `Sync`, `cpfifo_*`, `br500`, `wrpj*`, `virtual_switch`), dynamic `find_affected_gateways()` verification using sampled live interface IPs, and read-only `collect_gateway_routes()` over pooled SSH (`AsyncSshGatewayCliAdapter`) and CPRID (`run-script`) scoped by optional `ARODONATA_TEST_GATEWAYS` (tag tests with `@pytest.mark.spec("SCN-ITEST-031-1", "SCN-ITEST-031-2")` and verify collection with `uv run pytest --collect-only tests/integration/b8/test_topology_readonly.py`).
- [x] 4.2 Create `tests/integration/b8/test_gateway_exec_readonly.py` (`read_only`, `gwexec`) testing non-mutating `GatewayCommandBundle` execution via `collect_gateway_commands()` over `transports=["ssh"]` (pooled `AsyncSshGatewayCliAdapter`) and `transports=["cprid"]` (`cprid_script_mode="one_time"`, `fallback=False`), plus read-only `check_repository_script()` -> `run_repository_script()` / `cprid_script_mode="repository"` when `ARODONATA_LAB_RO_REPO_SCRIPT` is pre-provisioned (skipping cleanly with offline bootstrap hint otherwise) (tag tests with `@pytest.mark.spec("SCN-ITEST-031-2", "SCN-ITEST-031-3")` and verify collection with `uv run pytest --collect-only tests/integration/b8/test_gateway_exec_readonly.py`).

## 5. Final Verification & Live Read-Only Smoke

- [x] 5.1 Run full offline quality gates: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh cov`, `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv --fix`, `openspec validate --all --strict --no-interactive`, and `uv run python scripts/check_spec_traceability.py`, confirming zero errors and coverage floors met.
- [x] 5.2 When `mds6` network access is available, run `ARODONATA_LAB=ipv6 ./pytest.sh int-inventory` and `ARODONATA_LAB=ipv6 ./pytest.sh int-ro` and confirm zero management DB mutations and passing inventory, dual-stack topology, SSH, and CPRID checks.

## Workflow follow-up

- Create and execute the companion OpenSpec proposal for the read-write `home` (`mdsH5`) lab test improvements (fast `int-smoke-rw`, negative auth/TLS/domain tests, IPv6/dual-stack CPCRUD, and HA Multi-MDS peer deduplication).
- Archive `readonly-lab-inventory-and-gateway-tests` once implementation and review checks pass.
