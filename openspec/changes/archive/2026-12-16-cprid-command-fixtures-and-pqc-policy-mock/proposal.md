# Proposal

## Why

Wave M1 (`#170`) delivered the standalone `arodonata-mock` CLI, `TransportProfile`, declarative dataset overlays, composable hooks, and `/__testing__/*` runtime controls, but left three gaps needed for Wave M2 of Advanced Mocks v2:

1. **CLI/CPRID precedence duplication (Wave M1 Gate B Note #5):** `_replay_run_script.py` and `_replay_cli.py` still invoke `match_runtime_cli_override(...)` and `invoke_cli_hooks(...)` directly across multiple branches instead of delegating to a single shared `resolve_cli_command_output(...)` path in `_cli_hooks.py`.
2. **Missing built-in standard Check Point CLI/CPRID fixtures:** Downstream RMA, upgrade, and operational inspection suites must manually mock standard Gaia/Check Point commands (`fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, `clish -c "show configuration"`, multi-SGM `gexec -a`, and VSX `vsenv`) instead of receiving realistic, deterministic, gateway-aware baseline outputs overridable via `/__testing__/cli-override`.
3. **Missing PQC / HTTPS Inspection / VPN / PKI Management API emulation:** `enterprise_raw_dataset` (`v1.3.1`) and `FileReplayApiMock` do not yet populate or emulate HTTPS Inspection layers/rulebases, Multiple Key Exchanges (`show-multiple-key-exchanges*`), Meshed/Star/Remote-Access VPN communities, Trusted/External/OPSEC CAs, or Interoperable Devices with full `ApiContractChecker`, `where-used`, and delete referential integrity support.

## What Changes

- **Single-source CLI/CPRID command resolution (`_cli_hooks.py`, `_replay_cli.py`, `_replay_run_script.py`):**
  - Consolidate all SSH and CPRID (`one time` and `repository`, compiled `GatewayCommandBundle` and standalone scripts) command resolution into `resolve_cli_command_output(...)` in `src/arodonata/testing/_cli_hooks.py` with exact 6-tier precedence: (1) runtime `cli-override`, (2) registered CLI command hooks (LIFO), (3) legacy memory overrides (`set_bundle_stdout` / `set_sgm_command_output` / `set_cli_stdout`), (4) command-keyed disk fixtures (`overlay_dirs` -> base `dataset_dir/cli/`), (5) built-in standard Check Point CLI responder (`_cli_builtin_fixtures.py`), and (6) legacy `<node>__vs_<vsid>.txt` / `tasks/` fixtures or fallback (`replay-ok:<node>`).
  - Remove duplicated direct `match_runtime_cli_override(...)` and `invoke_cli_hooks(...)` branches from `_replay_run_script.py` and `_replay_cli.py`.
- **Built-in standard Check Point CLI & CPRID command fixtures (`_cli_builtin_fixtures.py`):**
  - Parse `(key, inner_command)` pairs from compiled `GatewayCommandBundle` scripts (including base64-decoded `gexec -a` inner blocks) and match standalone raw shell/clish commands over SSH and CPRID.
  - Lazily index gateway metadata from `dataset_dir` + `overlay_dirs` (plus optional live in-memory metadata callback from `FileReplayApiMock`) with deterministic SHA-256 hardware identity (`Serial Number`, `Model`, `Mgmt MAC`, `LOM`).
  - Emit deterministic outputs for `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, and `clish -c "show configuration"` (modeling `R81.20` vs `R82`/`R82.20` syntax differences), plus per-SGM `[1_01]`/`[1_02]` blocks on Scalable Platforms and per-VS blocks on VSX chassis.
- **PQC / HTTPS Inspection / VPN / PKI emulation & dataset v1.4.0 (`_dataset_pqc_policy.py`, `_replay_pqc_reads.py`):**
  - Bump `DATASET_VERSION` from `"1.3.1"` to `"1.4.0"` and add `_dataset_pqc_policy.py` populating HTTPS layers/rulebases, Multiple Key Exchanges, Meshed/Star/Remote-Access VPN communities, Trusted/External/OPSEC CAs, and Interoperable Devices across key enterprise domains while preserving all 9 existing manifest counts unchanged and adding additive PQC/HTTPS/VPN/CA counts.
  - Add `_replay_pqc_reads.py` wired into `_replay_reads.py` serving all 11 plural/rulebase commands and 7 schema-defined singular commands under `enforce_api_contract=True` with pagination, `details-level`, `filter`, HTTP 404 misses, and `v1.9` vs `v2.2` version gating.
  - Extend `EXTRA_OBJECT_BUCKETS`, `RULE_DICT_SCALAR_FIELDS` (`certificate`), `where-used`, `collect_blocking_references()`, `collect_referenced_uids()`, and `seed_domain_object()` collection-key detection for full referential integrity, overlay, and snapshot/reset compatibility.
- **Documentation & knowledge bundles:** Update `docs/guides/enterprise-replay-mock-server.md` and rebuild `docs-notebooklm/*` + synced plugin references.

## Capabilities

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-057` (single-source CLI/CPRID resolution), `REQ-ITEST-058` (built-in standard Check Point CLI/CPRID fixtures), and `REQ-ITEST-059` (PQC/HTTPS/VPN/PKI Management API emulation and dataset v1.4.0).

## Impact

- **Affected code:** Confined strictly to `src/arodonata/testing/`, `tests/`, `docs/`, `docs-notebooklm/`, and `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`. Zero changes to production SDK runtime (`src/arodonata/core/`, `adapters/`, `client.py`, `cpcrud/`, `mcp/`), zero changes to `scripts/check_outbound_boundary.py` allowlists, and zero changes to `replay_mock.__all__` or `dataset_generator.__all__`.
- **External assumptions**: `EA-038`, `EA-039`, `EA-040`, `EA-041`, `EA-042`, `EA-043`, `EA-A3`
