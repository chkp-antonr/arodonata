# Design: Mock Wave B – Built-In R82.10/R82.20 VPN CLI Responders & ClusterXL Active-Member SmartLog `orig`

## Context

Two live-verified R82.10/R82.20 behaviors (`EA-049`, `docs/troubleshooting/checkpoint-ops-quirks.md` §5) are documented but not yet emulated offline. The replay mock (`src/arodonata/testing/`) is governed by `MAX_MODULE_LOC = 650` per module (enforced by `tests/unit/test_wave6_testing_decomposition.py`) and the ADR-017 Option 3 AST boundary (testing modules except `kit.py`/`conformance.py` may not import `arodonata.client`, `core.config`, `core.services`, `adapters.storage`). `_cli_builtin_fixtures.py` sits at 641 LOC (9 lines free) and `_dataset_logs.py` at 599 LOC (task target <= 630), so the new VPN CLI rendering logic must live in a new pure-leaf module with a <= 6-line delegation hook, and the dataset orig-resolution helper must be compact. The enterprise dataset (`tests/fixtures/enterprise_raw_dataset/`, `DATASET_VERSION = "1.5.5"`, seed `20261108`) is byte-deterministic; only `Perimeter` has a ClusterXL policy gateway (`perim-edge-cluster`, `CpmiGatewayCluster`, members `perim-edge-1a` index 0 active / `perim-edge-1b` index 1 standby) in the first two policy-gateway slots of a PQC-active domain – `Branch` (`br-spb-gw-01`), `DC_Pod` (`dc-vs-tier1-web`), and `Partner_DMZ` (`partner-onearm-gw-01`) keep standalone/Virtual System gateways at `gws[0]`, so the orig change touches only `logs/Perimeter.json` plus `manifest.json`.

## Goals / Non-Goals

**Goals:**

- Attribute canonical `blade: "VPN"` IKE SmartLog records of the `Perimeter` ClusterXL policy gateway to the active member hostname `perim-edge-1a` (zero entries under the parent cluster object name), per `EA-049`, while preserving every log field, every manifest count (9 legacy + 10 Wave M2 + 4 Wave M3), and byte-deterministic regeneration except `manifest.json` + `logs/Perimeter.json`.
- Add built-in R82.10/R82.20 VPN CLI responders (`vpn_tu_tlist`, `fw_tab_summary`, `cpstat_vpn`) resolved through the unified 6-tier precedence over SSH and CPRID (`one time`, `repository`, `GatewayCommandBundle`), with ClusterXL Active/Standby stat-line fidelity and deterministic SPI correlation to the SmartLog IKE fixtures.
- Bump `DATASET_VERSION` to `"1.5.6"` and sync all unit-test, spec, and guide version references.

**Non-Goals:**

- No changes to `src/arodonata/core/`, `src/arodonata/adapters/`, `src/arodonata/cpcrud/`, `src/arodonata/mcp/`, or `src/arodonata/rulebase/`.
- No live Check Point behavior verification in this wave (`EA-049` stays `unverified`; its deferred live-lab probe task remains the verification target).
- No emulated `vpn tu tlist` behavior for non-PQC-active domains beyond the deterministic empty/no-tunnel message; no `ike2sas` table creation; no case-insensitive `cpstat vpn` flavor tolerance (fail-closed is the live-verified contract).
- No `pyproject.toml` version bump, no CHANGELOG edit, no commit/push/PR in this wave.

## Decisions

### D1 – Pillar 1: `_resolve_vpn_ike_orig_name(ctx, domain, gw_name)` in `_dataset_logs.py`

`_build_vpn_ike_logs()` currently sets `orig` to the raw policy-gateway name (`gws[0]` for the hybrid PQC tunnel logs 001–003, `gws[1 % len(gws)]` for the classical Star logs 004–005). Live ClusterXL Active-Up behavior attributes `orig` to the active member hostname. Decision: add a compact helper that, for a gateway whose `type` is `CpmiGatewayCluster` or `simple-cluster` and that carries a non-empty `cluster-members` (list of member objects with `name`) or `cluster-member-names` (list of strings), returns the first member's `name`; otherwise returns `gw_name` unchanged. The helper resolves `gw_name` against `ctx.gateways_by_domain[domain]` (insertion-ordered, same source `_policy_gateway_names` uses). `_build_vpn_ike_logs` gains a `ctx` parameter and applies the helper to both the PQC and the classical gateway names, so `Perimeter` logs 001–003 carry `orig = "perim-edge-1a"` while `perim-dmz-gw-01` (classical, standalone) and all standalone/Virtual System domains are unchanged. Member lookup prefers the cluster summary object's own `cluster-members` list (present in `ctx.gateways_by_domain` for `perim-edge-cluster`); first element = active (`index == 0`), matching `EA-049` and the `vpn_tu_tlist` responder's active/standby rule. Counts, rule UIDs, `relative_age_seconds` buckets, SPI/key-id values, communities, and methods are untouched – only the `orig` string of the three `Perimeter` VPN IKE records changes.

### D2 – Pillar 2: new pure-leaf `_cli_vpn_fixtures.py` with a <= 6-line delegation hook

The new module exposes `VPN_BUILTIN_COMMAND_KEYS`, `infer_vpn_command_key(norm)`, and `render_vpn_cli_command(node_name, *, command, command_key, metadata)`. `_cli_builtin_fixtures.py` (641 LOC) imports the three names (1 line), unions `VPN_BUILTIN_COMMAND_KEYS` into `BUILTIN_COMMAND_KEYS` (0 net lines – appended to the existing frozenset literal close), replaces the trailing `return None` of `infer_command_key` with `return infer_vpn_command_key(norm)` (0 net lines), and inserts a 3-line delegation in `render_builtin_cli_command` (`vpn_hit = render_vpn_cli_command(...)` / `if vpn_hit is not None:` / `return vpn_hit`) before the first key branch, landing at 645 LOC <= 650 with a 4-line hook <= 6. The module is a pure leaf: it imports only stdlib + `._dataset_logs.PQC_ACTIVE_DOMAINS` (no `_cli_builtin_fixtures` import – avoids the import cycle – and no forbidden SDK packages). Key inference matches the lowercased normalized command (`vpn tu tlist ...`, `fw tab ... -t <table>`, `cpstat vpn ...`); because `cpstat vpn` flavors are case-sensitive, the renderer re-parses the raw command (local `_unwrap_shell_command` clone for `clish`/`gclish`/`bash -c` wrappers) to recover the exact flavor casing. Since `resolve_cli_command_output(...)` in `_cli_hooks.py` already routes SSH (`_replay_cli.execute_command`) and CPRID (`_replay_run_script` one-time, repository, and bundle paths – bundles pass their explicit `command_key` which lands in `BUILTIN_COMMAND_KEYS`) through Tier 5 built-ins, all three execution paths inherit the new commands with zero changes to `_replay_cli.py`/`_replay_run_script.py`, and Tier 1–4 overrides keep precedence.

### D3 – `vpn_tu_tlist` output shape and SPI alignment

For a node whose `metadata.domain` is in `PQC_ACTIVE_DOMAINS`, the responder emits both deterministic tunnels of that domain (hybrid PQC Meshed + classical Star), each as a `|`-prefixed ASCII-bordered block per `checkpoint-ops-quirks.md` §5: `| Peer: 198.51.101.{10+dom_idx} - Peer_<dom>_External_GW_01 | MSA: <peer_ip> | i: 1 ref: 1 |` followed by `Community`, `Out SPI`, `In SPI`, `State: Connected`, `IKEv2` lines. `dom_idx` is the 1-based position in `PQC_ACTIVE_DOMAINS` (Branch=1 ... Partner_DMZ=4); SPIs reuse the exact `_dataset_logs.py` formulas (`0x{dom_idx:02x}11aa01`/`0x{dom_idx:02x}22bb01` PQC, `0x{dom_idx:02x}33cc02`/`0x{dom_idx:02x}44dd02` classical) so `srckeyid`/`dstkeyid` correlation with `show-logs blade:"VPN"` works out of the box. ClusterXL Active/Standby fidelity from `metadata.cluster_members`: the active member (`index == 0`, or the cluster object itself queried as a target) emits `In Stat:`/`Out Stat:` lines (values = the tunnel's In/Out SPIs, state-synced identity); a standby member (`index >= 1`) emits the same `Connected` box with the same `Out SPI` but omits both stat lines. Standalone gateways and Virtual Systems emit the full box with stat lines. Nodes outside PQC-active domains (or with no metadata) get the repo-standard one-line deterministic message (`No active IKE tunnels on <node_name>.`) with `RC=0`, mirroring the `cphaprob_state`/`asg_stat` not-applicable pattern.

### D4 – `fw_tab_summary` and `cpstat_vpn` fail-closed semantics

`fw tab -t <table> [-s]` / `fw tab -s -t <table>`: real kernel tables (`ikev2_sas`, `IKE_SA_table`, `userc_users`, `connections`, plus a small deterministic set) emit the live-verified whitespace-delimited summary row `localhost <table_name> <id> <vals> <peak> <slinks>` (for `ikev2_sas` the exact live-lab row `localhost ikev2_sas 461 1 1 0` from `checkpoint-ops-quirks.md` §5; other tables get deterministic values) with no `#VALS =` line and no `RC=0` token in stdout. The non-existent `ike2sas` table (with or without `-s`) returns empty stdout/stderr with `RC=0` – the live silent-failure quirk. `cpstat vpn -f <flavor>`: exact-uppercase `IKE` and exact-lowercase `ipsec` return realistic deterministic stats with `RC=0` (the `ipsec` flavor includes `IPsec Remote Access Licenses:`); every other flavor – `remote_access`, wrong-case `ike`/`IPSEC`, or a missing `-f` – fails closed with `RC=1` and a realistic stderr message. Unknown `fw tab` table names fail closed with `RC=1` and a stderr error (only the known real tables are emulated; `ike2sas` is the documented special silent case).

### D5 – Dataset `v1.5.6` regeneration and reference sync

`DATASET_VERSION` bumps `"1.5.5"` -> `"1.5.6"` in `_dataset_common.py`; regeneration via `ensure_enterprise_raw_dataset(force=True)`/`generate_enterprise_raw_dataset()` must produce a `git status` diff of exactly `manifest.json` (version field) + `logs/Perimeter.json` (three `orig` values) under `tests/fixtures/enterprise_raw_dataset/` – every other file byte-identical (verified by `git status --porcelain`). Unit-test version assertions (`test_wave_m3_show_logs.py`, `test_wave6_testing_decomposition.py`, `test_wave_m2_pqc_policy_mock.py`, `test_dataset_global_refs.py`) and guide/spec text references move to `1.5.6`; historical narrative ranges (e.g. `v1.4.0 – v1.5.5` feature-window labels) stay accurate by extending the upper bound only where the sentence describes the current dataset. The stale `v1.5.3` docstring header of `_dataset_logs.py` is refreshed to `v1.5.6` as hygiene.

## External Assumptions

| ID | Status | Summary & Verification Plan |
| --- | --- | --- |
| `EA-049` | `unverified` | Live R82.10/R82.20 canonical `blade:"VPN"` SmartLog IKE schema; ClusterXL Active-Up `orig` attribution to the active member hostname with zero entries under the parent cluster object; standby holds the state-synced SA with identical `Out SPI` and omitted `In Stat`/`Out Stat`; `vpn tu tlist` `\|`-bordered peer tables; `fw tab -t <tbl> -s` whitespace-delimited rows without `#VALS =`; `fw tab -t ike2sas` silent `RC=0`; case-sensitive `cpstat vpn -f IKE`/`-f ipsec` flavors with `-f remote_access` failing `RC=1`. This change guards all of it offline (Dataset `v1.5.6` + built-in VPN CLI responders + `SCN-ITEST-058-5`/`SCN-ITEST-061-4` tests); the live-lab probe remains deferred per the existing `EA-049` evidence note and is covered by verification task 5.3. |
| `EA-051` | `unverified` | MDSM multi-target `run-script` all-or-nothing HTTP `404` on `*_dls`/stale/foreign-domain targets. Referenced only as context for CPRID test-target hygiene in the new real-seam tests (targets are always valid SIC gateways); no behavior in this change depends on it. |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | `cpstat vpn` wrong-case/unknown flavors and missing `-f` fail closed with `RC=1` + realistic stderr (never silently succeed); unknown `fw tab` tables fail closed `RC=1`; `ike2sas` stays the single documented silent-`RC=0` exception per `EA-049`; `vpn tu tlist` on non-PQC domains degrades to the deterministic one-line not-applicable message; `_resolve_vpn_ike_orig_name` returns the gateway name unchanged when the object is not a cluster or has no members (no fabricated `orig`). |
| Trust / Secret / Auth Boundary | No secrets, SIDs, or credentials enter any fixture output or log entry; CLI responders only read `GatewayFixtureMetadata` (names, IPs, cluster membership) already present in the dataset; the HTTPS seam tests reuse the existing dummy-key login flow; no new public API surface. |
| Concurrency / Cleanup / Idempotency | The new module is pure/stateless (no mutable globals, no I/O at import); dataset regeneration is deterministic under fixed seed `20261108` (re-running `ensure_enterprise_raw_dataset(force=True)` yields byte-identical output); `reset()`/`restore_state()` behavior is unchanged because Tier 1–4 precedence and the built-in delegation are pure functions of `(node, command, metadata)`. |
| Real Seam Verification | New tests exercise real seams: SSH (`FileReplayCliMock.execute_command`), CPRID one-time + repository (`run-script`), compiled `GatewayCommandBundle`, and the authenticated HTTPS `CheckPointReplayHttpServer` (show-logs VPN IKE + VPN CLI override), each with `@pytest.mark.spec(...)` markers enforced by `scripts/check_spec_traceability.py`. |
| ADR Trigger | Not required – no public contract or isolation boundary changes (the ADR-017 Option 3 AST boundary is preserved and extended by a pure leaf), no simpler rejected alternative is locked in, and the decision is cheap to roll back (remove the new module + delegation lines + revert `DATASET_VERSION`). |

## Migration Plan

1. Add `_cli_vpn_fixtures.py` (pure leaf) and the <= 6-line delegation in `_cli_builtin_fixtures.py`; verify `infer_command_key`, `BUILTIN_COMMAND_KEYS`, and 6-tier precedence tests stay green.
2. Add `_resolve_vpn_ike_orig_name` to `_dataset_logs.py`, bump `DATASET_VERSION`, regenerate the dataset, and confirm the `git status` diff is exactly `manifest.json` + `logs/Perimeter.json`.
3. Realign `SCN-ITEST-061-1`/`SCN-ITEST-061-4` tests and add the `SCN-ITEST-058-5` unit + real-seam tests; update version references in tests/specs/guides.
4. Run the full 12-rail quality gate, archive the change, and re-verify OpenSpec + traceability + markdownlint + NotebookLM determinism.

## Open Questions

(none – all behaviors are pinned by `EA-049`, `checkpoint-ops-quirks.md` §5, and the deterministic dataset formulas)
