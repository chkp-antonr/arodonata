# Design

## Context

`arodonata.testing` currently enforces three strict architectural invariants established by Wave 6 and Wave M1 (`ADR-017`, `ADR-002`):

1. **Module LOC ceiling (`MAX_MODULE_LOC = 650`) & bidirectional cold-import safety:** `_emulator_projection.py` sits at 638 LOC, `replay_mock.py` at 642 LOC, `_testing_control.py` at 636 LOC, and `_replay_state.py` at 621 LOC. All new Wave M2 logic must decompose into cohesive new modules (`_cli_builtin_fixtures.py`, `_dataset_pqc_policy.py`, `_replay_pqc_reads.py`) with strictly acyclic imports.
2. **Option 3 extraction-ready AST boundary (`SCN-ITEST-052-3`):** Protocol-pure modules under `src/arodonata/testing/*.py` (everything except `kit.py` and `conformance.py`) must not import `arodonata.client`, `arodonata.core.config`, `arodonata.core.services`, or `arodonata.adapters.storage`.
3. **Contract-first schema enforcement (`ADR-002`) & dataset parity (`SCN-ITEST-006-1`):** `ApiContractChecker` validates every incoming API call against `cp_api_index.json.gz` before dispatch, and `enterprise_raw_dataset` must preserve all 9 existing manifest counts (`10`, `9`, `346`, `317`, `2951`, `210`, `1050`, `120`, `327`) with byte-for-byte deterministic generation.

## Goals / Non-Goals

**Goals:**

- Unify all SSH and CPRID (`one time` and `repository`, `GatewayCommandBundle` and standalone scripts) command resolution behind single-source `resolve_cli_command_output(...)` in `_cli_hooks.py`, closing Wave M1 Gate B Note #5.
- Provide deterministic, gateway-aware built-in Check Point operational CLI fixtures (`_cli_builtin_fixtures.py`) covering OS/hotfix/status, hardware/RMA baseline, R81.20 vs R82/R82.20 CLISH configuration, multi-SGM `gexec -a` `[1_01]`/`[1_02]`, and VSX `vsenv` blocks.
- Extend `enterprise_raw_dataset` to `v1.4.0` (`_dataset_pqc_policy.py`) and `FileReplayApiMock` (`_replay_pqc_reads.py`) with full PQC (`multiple-key-exchanges`), HTTPS Inspection, VPN Community, Trusted/External/OPSEC CA, and Interoperable Device emulation, `where-used`, and delete referential integrity.

**Non-Goals:**

- Implementing Wave M3 (`show-logs` emulator or log fixtures).
- Modifying production SDK runtime code outside `src/arodonata/testing/`.
- Hardcoding proprietary downstream (`MMP_v2`) script templates in `arodonata_v2`.
- Weakening `scripts/check_outbound_boundary.py` allowlists, changing `replay_mock.__all__` / `dataset_generator.__all__`, or bumping package version / publishing to PyPI.

## Decisions

### 1. Single-Source 6-Tier CLI/CPRID Command Resolution (`_cli_hooks.py`, `_replay_cli.py`, `_replay_run_script.py`)

- **Decision:** Route every SSH and CPRID (`one time` and `repository`, bundle and standalone) command lookup through `resolve_cli_command_output(cli_mock, ctx, *, legacy_fallback=None, include_disk_fixtures=True, include_builtin_fixtures=True, include_legacy_disk_fixtures=True, skip_tiers_1_2=False)` in `_cli_hooks.py`. Remove all direct `match_runtime_cli_override(...)` and `invoke_cli_hooks(...)` calls from `_replay_run_script.py` and `_replay_cli.py`.
- **Acyclic CLI import hierarchy & no recursion:**
  - `_overlays.py` (stdlib only)
  - `_cli_builtin_fixtures.py` (pure leaf module: imports ONLY stdlib and `_overlays`; NEVER imports `_cli_hooks` or `_replay_cli`)
  - `_cli_hooks.py` (imports `_overlays` and `_cli_builtin_fixtures`; `resolve_cli_command_output(...)` resolves strictly a single leaf command and NEVER invokes bundle/SGM/VS fan-out, making recursion structurally impossible)
  - `_replay_cli.py` (imports `_cli_hooks` and `_cli_builtin_fixtures`; owns SGM `[1_01]`/`[1_02]` and VS `list_virtual_systems` fan-out inside `render_exec_bundle_stdout(...)`)
  - `_replay_run_script.py` (imports `_cli_hooks` and `_replay_cli`)
- **Canonical command-key inference & route-collection non-interference:** When `ctx.command_key` is `None` (standalone raw scripts), infer canonical `command_key` via `_cli_builtin_fixtures.infer_command_key(ctx.command)` before Tier 1 so runtime `cli-override`, registered CLI hooks, and M2 command-keyed disk fixtures match standalone scripts identically to `GatewayCommandBundle` keys. Explicit bundle keys (`ctx.command_key is not None`) are preserved verbatim for Tiers 1, 2, and 4, while Tier 5 matches either `ctx.command_key` or normalized `ctx.command`. Multi-marker route scripts containing `===ARODONATA_IP_ROUTE_START===`, `===ARODONATA_CLISH_ROUTE_START===`, `===ARODONATA_VSX_BUNDLE_START===`, or `===ARODONATA_EXEC_BUNDLE_START===` return `None` from `infer_command_key(...)` and Tier 5 built-in matching, preserving Tier 6 legacy route fixtures byte-for-byte.
- **Exact 6-tier precedence & Tier 5 before Tier 6 rationale:**
  1. Runtime `cli-override` (`cli_mock._command_overrides`, specificity order `(node, vsid, sgm, key)` down to `(node, None, None, None)`).
  2. Registered unified CLI command hooks (`cli_mock._command_handlers`, LIFO).
  3. Legacy memory overrides (`set_bundle_stdout` / `set_sgm_command_output` at bundle level, and `set_cli_stdout` per `(node_name, vsid)`).
  4. Command-keyed disk fixtures (`overlay_dirs` -> base `dataset_dir/cli/`).
  5. Built-in standard Check Point CLI responder (`_cli_builtin_fixtures.py`; opt-outable via `include_builtin_fixtures=False`).
  6. Legacy `<node>__vs_<vsid>.txt` / `tasks/` fixtures and generic fallback (`replay-ok:<node>` for bundles; `target=<node> script=<name> args=<args>` for non-route repository scripts).
  - *Why Tier 5 precedes Tier 6:* All 327 gateways in `enterprise_raw_dataset` ship legacy routing-table `<node>__vs_*.txt` / `tasks/*.json` files; placing Tier 6 before Tier 5 would shadow built-in `fw ver` / `show asset all` / `show configuration` on 100% of enterprise gateways. Zero existing tests store built-in command keys in legacy `__vs_none.txt` files, and multi-marker route-collection scripts strictly bypass Tier 5 to preserve Tier 6 byte-for-byte.
- **Mixed-tier bundle resolution & single-firing hook invariant:** In `FileReplayCliMock.render_exec_bundle_stdout(...)` (shared identically by SSH and CPRID), evaluate Tiers 1 & 2 **once per `(sgm_id, vsid, command_key)` leaf** (never on the outer bundle wrapper). If zero leaves hit Tiers 1–2 AND a Tier 3 whole-bundle override (`_bundle_overrides` / `_sgm_command_overrides`) exists for `node_name`, return that Tier 3 whole-bundle override. Otherwise, resolve each remaining leaf independently through Tiers 3 (`set_cli_stdout`) -> 4 (M2 disk) -> 5 (built-in) -> 6 (legacy/`replay-ok:<node>`) with `skip_tiers_1_2=True` so hooks never fire twice, rendering each leaf's exact `stdout` and `exit_code`.

### 2. Built-In Standard Check Point CLI & CPRID Fixtures (`_cli_builtin_fixtures.py`)

- **Decision:** Implement a pure-Python leaf module `src/arodonata/testing/_cli_builtin_fixtures.py` (`<= 450 LOC`) returning plain `(stdout, stderr, exit_code) | None` tuples and `ParsedExecBundle` dataclasses with zero imports from `_cli_hooks`, `_replay_cli`, or forbidden SDK packages.
- **Authoritative live metadata callback & disk-index invalidation:** When `FileReplayApiMock` attaches a live gateway metadata callback on `cli_mock`, that live callback is **authoritative** over the lazy disk `GatewayFixtureIndex`, returning a fresh immutable `GatewayFixtureMetadata` snapshot directly from current in-memory `_domain_data` (single-threaded asyncio event-loop execution; zero stale cache across `patch_gateway_attributes`, `seed_domain_object`, `restore_state`, and `reset`). Standalone `FileReplayCliMock` falls back to the lazy disk index (`dataset_dir` + `overlay_dirs`), which is cleared on `reset()` and `restore_state()`.
- **Deterministic SHA-256 hardware identity:** Derive `Serial Number` (`CP<10-hex>`), `Mgmt MAC` (`00:1c:7f:xx:yy:zz`), `Model`, and `LOM` metadata from `hashlib.sha256(f"{node_name}:{sgm_id or 'local'}")`.
- **Metadata-first platform detection, `gexec -a`, and VSX `vsenv`:**
  - Parse compiled `GatewayCommandBundle` scripts (outer `global`/`local` sections and base64-decoded `gexec` payloads generated by `compiler.py`) extracting `(key, shell, inner_command)` pairs via `shlex.split` unquoting. Malformed base64 `gexec` inner blocks fail closed by emitting `===ARODONATA_GEXEC_START===\n===ARODONATA_GEXEC_ERROR rc=1===\n===ARODONATA_GEXEC_END===` (never raising uncaught exceptions or silently falling through to Tier 6).
  - Detect Scalable Platforms primarily from gateway metadata (`hardware` containing `elasticxl`/`maestro`/`scalable`) with secondary name heuristic fallback (`maestro`/`exl`) and explicit `gexec` script presence; emit `[1_01]` and `[1_02]` per-SGM blocks in `_replay_cli.py`.
  - Detect and exclude L2 Virtual Switches strictly from metadata (`isBridge=True` and `firewall="NOT_MINUS_INSTALLED"`, or `Type: Virtual Switch` in `vsx stat -l` via `list_virtual_systems(node_name)`), not hardcoded node names.
- **Standard commands:** `fw ver` (`fw_ver`), `cpinfo -y all` (`cpinfo_y_all`), `cpstat os -f all` (`cpstat_os`), `cphaprob state` (`cphaprob_state`), `asg stat` (`asg_stat`), `clish -c "show asset all"` (`show_asset_all`), `clish -c "show version all"` (`show_version_all`), and `clish -c "show configuration"` (`show_configuration`, emitting distinct `R81.20` vs `R82`/`R82.20` NTP/TLS/edition syntax).

### 3. Dataset v1.4.0 PQC/HTTPS/VPN/PKI Generator (`_dataset_pqc_policy.py`)

- **Decision:** Bump `DATASET_VERSION` to `"1.4.0"` and execute `populate_pqc_and_https_policy(ctx)` after `populate_policies_and_rulebases(ctx)` so the RNG stream and all 9 existing manifest counts remain 100% unchanged.
- **Collision & unused-object safety:** Name generated HTTPS layers `<PackageName> HTTPS` (e.g., `Branch_Standard_Pkg HTTPS`, `Perimeter_Edge_Pkg HTTPS`, `DC_Pod_Tier_Pkg HTTPS`, `Partner_DMZ_Pkg HTTPS`) to avoid colliding with `"Branch_HTTPS"` in unit tests. Reference only already-referenced hosts/networks in HTTPS rules while strictly excluding `uid-perimeter-bulk-host-001` (used by `test_replay_mock_where_used.py`) and any unused bulk objects.
- **Schema-valid payloads:** Use exact `cp_api_index.json.gz` field names and enum values (`group-14`, `group-19`, `kyber-768`, `kyber-1024` with comments noting `ML-KEM-768` / `ML-KEM-1024`; `use-multiple-key-exchanges` and `multiple-key-exchanges` in `ike-phase-1` / `ike-phase-2`; `https-layers` key for `show-https-layers.json`).

### 4. PQC/HTTPS/VPN/PKI Read Emulation & Referential Integrity (`_replay_pqc_reads.py`)

- **Decision:** Place all PQC/HTTPS/VPN/PKI plural/singular read handlers and `iter_vpn_community_refs(...)` in `src/arodonata/testing/_replay_pqc_reads.py` (`<= 300 LOC`) to preserve `MAX_MODULE_LOC = 650` on `_emulator_projection.py` (`<= 648 LOC`) and `_replay_reads.py`.
- **Strictly acyclic top-down import hierarchy (zero cycles):**
  - `_emulator_models.py` (base models & sentinels)
  - `_emulator_projection.py` (imports ONLY `_emulator_models`; adds the 8 extra bucket tuples and `"certificate"` in `RULE_DICT_SCALAR_FIELDS`; NEVER imports `_replay_pqc_reads`)
  - `_replay_pqc_reads.py` (imports ONLY `_emulator_models` and `_emulator_projection`; NEVER imports `_emulator_lookup`, `_replay_queries`, or `_replay_reads`)
  - `_emulator_lookup.py` and `_replay_queries.py` (import `iter_vpn_community_refs` from `_replay_pqc_reads`)
  - `_replay_reads.py` (imports `_replay_pqc_reads`, `_emulator_lookup`, and `_replay_queries`)
- **Command coverage:** Support all 11 plural/rulebase commands (`show-https-layers`, `show-https-layer`, `show-https-rulebase`, `show-multiple-key-exchanges-objects`, `show-vpn-communities-meshed`, `show-vpn-communities-star`, `show-vpn-communities-remote-access`, `show-trusted-cas`, `show-external-trusted-cas`, `show-opsec-trusted-cas`, `show-interoperable-devices`) with pagination (`limit`, `offset`), `details-level`, and `filter`, plus all 7 schema-defined singular commands (`show-multiple-key-exchanges`, `show-vpn-community-meshed`, `show-vpn-community-star`, `show-vpn-community-remote-access`, `show-external-trusted-ca`, `show-opsec-trusted-ca`, `show-interoperable-device`) returning HTTP `404` `generic_err_object_not_found` on miss.
- **Referential integrity & seeding:** Extend `EXTRA_OBJECT_BUCKETS`, `RULE_DICT_SCALAR_FIELDS` (`certificate`), `HTTPS_REF_FIELDS`, `where-used` (`_replay_queries.py`), `collect_blocking_references()` / `collect_referenced_uids()` (`_emulator_lookup.py`), and `seed_domain_object()` (`_replay_state.py`) collection-key detection (`https-layers`, `access-layers`, `threat-layers`, `packages`, `objects`).

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-038 | Check Point Gaia R81.20 vs R82/R82.20 CLI output formats (`clish -c "show configuration"`, `clish -c "show asset all"`, `clish -c "show version all"`, `fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`) modeled by `_cli_builtin_fixtures.py` reflect real appliance syntax and field labels. | unverified | Open live-lab verification task (`7.1`) in `tasks.md`; overridable per `(node_name, vsid, sgm_id, command_key)` via `/__testing__/cli-override`. |
| EA-039 | `show-multiple-key-exchanges-objects` exists in Management API `v2`..`v2.2` with `filter`, `limit`, `offset`, and `details-level` and is absent in `v1.9`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |
| EA-040 | `show-trusted-cas` exists in Management API `v2`..`v2.2` with `filter`, `limit`, `offset`, and `details-level` and is absent in `v1.9`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |
| EA-041 | `show-external-trusted-cas` exists in Management API `v2`..`v2.2` with `filter`, `limit`, `offset`, and `details-level` and is absent in `v1.9`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |
| EA-042 | `show-opsec-trusted-cas` exists in Management API `v2`..`v2.2` with `filter`, `limit`, `offset`, and `details-level` and is absent in `v1.9`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |
| EA-043 | `add-multiple-key-exchanges` exposes `name`, `key-exchange-methods`, and `additional-key-exchange-1-methods` across `v2`..`v2.2`. | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |
| EA-A3 | The bundled schema index accurately describes command parameter sets across Management API `v1.9`, `v2`, `v2.1`, and `v2.2` (including `show-https-*`, `show-vpn-communities-*`, and `show-interoperable-devices`). | schema-verified | `cp_api_index.json.gz` via `scripts/check_external_assumptions.py`. |

## Red-Zone Threat Model

Not applicable – all changes are confined to the offline `src/arodonata/testing/` replay emulator and synthetic fixtures. `ApiContractChecker` contract-first enforcement, SID/secret redaction, test-control authentication, and Option 3 AST boundaries remain unchanged.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Unknown singular PQC/VPN/CA/Interoperable lookups return HTTP `404` `generic_err_object_not_found`; `v1.9` rejects `v2+`-only PQC/CA commands at `ApiContractChecker`; malformed base64 `gexec` blocks emit `===ARODONATA_GEXEC_ERROR rc=1===` and unresolvable VS names fail closed without leaking exceptions. |
| Trust / Secret / Auth Boundary | Zero secrets or raw SIDs appear in CLI fixtures, `call_log`, or PQC/CA payloads (synthetic dummy Base64 certs only); `/__testing__/cli-override` remains gated behind `enable_test_control=True` and `_authorize_testing_request`; Option 3 AST boundary and `check_outbound_boundary.py` remain untouched. |
| Concurrency / Cleanup / Idempotency | All built-in CLI fixtures and dataset v1.4.0 generation are pure and deterministic; authoritative live metadata callback + disk-index invalidation on `reset()`/`restore_state()` prevent stale metadata; `snapshot_state()`, `restore_state()`, and `reset()` isolate all runtime state in memory with zero disk mutation. |
| Real Seam Verification | Verified through real `FileReplayApiMock(enforce_api_contract=True)`, `FileReplayCliMock`, and `CheckPointReplayHttpServer` HTTPS seam tests against `cp_api_index.json.gz` (`v1.9` and `v2.2`) and compiled `GatewayCommandBundle` scripts from `compiler.py`. |
| ADR Trigger | Not required – Wave M2 plugs directly into the M2 CLI/overlay seam pre-approved by `ADR-017` and the contract gate in `ADR-002`, preserves all Wave M1 public APIs, all 9 legacy dataset manifest counts, and legacy route-collection fixtures, and keeps Tier 5 opt-outable. |

## Risks / Trade-offs

- **Module LOC headroom:** `_emulator_projection.py` (638 LOC) and `_replay_state.py` (621 LOC) are close to `MAX_MODULE_LOC = 650`. Keeping new PQC read and VPN reference helpers in `_replay_pqc_reads.py` keeps all modules comfortably below 650 LOC.
- **Route-collection fixture stability:** Single-command inference in `_cli_hooks.py` must strictly exclude multi-marker route scripts so existing `TopologyService` SSH/CPRID tests remain 100% green.
- **Live-lab CLI format drift (`EA-038`):** Modeled R81.20 vs R82/R82.20 CLISH/asset/asg outputs are marked `unverified` in `EA-038` with an open live-lab verification task and remain overridable per `(node_name, vsid, sgm_id, command_key)` at runtime.
