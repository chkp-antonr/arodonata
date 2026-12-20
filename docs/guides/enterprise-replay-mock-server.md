# Enterprise Raw-Replay Dataset & Standalone HTTPS Mock Server

`arodonata.testing` provides a deterministic, enterprise-scale raw Check Point Management API and Gateway CLI fixture dataset (`tests/fixtures/enterprise_raw_dataset/`), in-memory replay adapters (`FileReplayApiMock`, `FileReplayCliMock`), and a standalone/embeddable HTTPS server (`CheckPointReplayHttpServer`).

This allows downstream applications such as **MMP** and **FPCR** to point `ArodonataClient` at `localhost:443` (or any custom `host:port`) and receive 10 MDSM domains, 315 policy-enforcing gateways, 2,950+ objects (including 7-level nested groups), 1,050+ access rules, 120 NAT rules, and live gateway CLI routes via real HTTPS without requiring physical Check Point appliances or waiting for artificial rate limits / login throttling.

> **Practical Test Scenarios**: Looking for concrete source/destination IP flows across multiple gateways, pre-existing object/service reuse examples for `Evidence` verification, and planted topology discrepancies in **FPCR v2**? See [Mock Testing Scenarios & Rule Creation Guide](mock-testing-scenarios.md).

## 1. Enterprise Dataset Overview (`tests/fixtures/enterprise_raw_dataset/`)

Generated deterministically with `DEFAULT_SEED = 20261108` (`DATASET_VERSION = "1.5.6"`) via `ensure_enterprise_raw_dataset()`:

- **Domains (10 total)**: 9 user domains (`Branch`, `Regional`, `WAN_Core`, `Perimeter`, `Transit`, `DC_Spine`, `DC_Pod`, `DB_Seg`, `Partner_DMZ`) plus `Global`.
- **Gateways & Assets (341 total assets / 315 policy-enforcing gateways, 325 CLI routing targets)**:
  - Simple gateways (`simple-gateway`), clusters (`simple-cluster` / `CpmiGatewayCluster` with `cluster-member` nodes), VSX physical chassis (`vsx-cluster` / `CpmiVsxNetobj` / `CpmiVsxSlotObj`), and VSX Virtual Systems (`virtual-system` / `CpmiVsNetobj` / `CpmiVsSlotObj`) distributed heterogeneously across every user domain (`Branch` through `Partner_DMZ`), including 15+ cross-domain VSX Virtual Systems.
  - Covers all Check Point interface topology representations (`interfaces`, `interfaces_installed`, `leads-to-internet`, `leads-to-specific-network`, `anti-spoofing-settings`, `routes_installed`).
- **Network & Service Objects (2,951 network objects, 210 services)**:
  - Hosts, networks, address ranges, DNS domains, and nested object groups up to 7 levels deep (`G_L1_*` through `G_L7_*`).
- **Policy Packages & Rulebases (1,050 access rules, 120 NAT rules)**:
  - Ordered access layers, sections, inline layers, `Global` placeholder rules, and NAT rulebases across all domains.
- **Raw Gateway CLI Routing Outputs (`cli/` & `tasks/`) & Built-In Operational CLI Fixtures**:
  - `vsx stat -l`, `ip -4 route show`, and `clish -c "show route"` covering `kernel`/`C`, `static`/`S`, `bgp`/`B`, `ospf`/`O`, `routed`/`R`, `I` IS-IS, ECMP, and cluster member drift.
  - Base64-encoded `run-script` / `show-task` payloads (`tasks/<node>__vs_<vsid>.json`) for `cprid` fallback testing.
  - Unified 6-tier SSH/CPRID command resolution (`resolve_cli_command_output` in `_cli_hooks.py`): runtime `cli-override` > LIFO CLI hooks > legacy memory overrides > M2 command-keyed disk fixtures > built-in standard Check Point CLI responder (`fw ver`, `cpinfo -y all`, `cpstat os -f all`, `cphaprob state`, `asg stat`, `clish -c "show asset all"`, `clish -c "show version all"`, `clish -c "show configuration"` with R81.20 vs R82/R82.20 syntax, SHA-256 hardware identity, multi-SGM `[1_01]`/`[1_02]`, and VSX `vsenv` blocks; plus the R82.10/R82.20 VPN responders `vpn tu tlist` (`|`-bordered Connected tunnel tables with deterministic Peer/SPI alignment and ClusterXL Active `In Stat:`/`Out Stat:` vs Standby stat-line omission), `fw tab -t <table> [-s]` (whitespace-delimited `localhost <table> <id> <vals> <peak> <slinks>` rows without `#VALS =`, silent `RC=0` for `ike2sas`, `RC=1` for unknown tables), and `cpstat vpn -f IKE|ipsec` (strict case-sensitive flavors; wrong-case, `remote_access`, and missing `-f` fail closed with `RC=1`)) > legacy disk/`tasks/` fixtures.
- **PQC, HTTPS Inspection, VPN Communities, and PKI Fixtures (Dataset v1.4.0 – v1.5.6)**:
  - Populates `show-https-layers`, `show-https-rulebase`, `show-multiple-key-exchanges-objects` (classical DH + hybrid `kyber-768`/`kyber-1024`), `show-vpn-communities-meshed`/`star`/`remote-access` (including R82.20 nested `"encryption"` on `vpn-community-remote-access` and populated `multiple-key-exchanges` with `use-multiple-key-exchanges: false` on even-domain `vpn-community-star`), `show-trusted-cas`, `show-external-trusted-cas`, `show-opsec-trusted-cas`, and `show-interoperable-devices` with full pagination, `details-level`, `filter`, singular 404 lookups, `v1.9` vs `v2.2` contract gating, `where-used`, and delete referential integrity.
  - Dataset `v1.5.6` ships 19 VPN communities (9 meshed, 6 star, 4 remote access) covering the full downstream PQC VPN classification spectrum: the 12 original communities (4 `VPN_Meshed_<dom>_PQC`, 4 `VPN_Star_<dom>_Hub`, 4 `VPN_RemoteAccess_<dom>`) plus 7 additive communities – 4 quantum-safe ready `VPN_Meshed_<dom>_PQC_Ready` (ML-KEM-ready members with active `uid-mke-<dom>-pqc1024` refs and no external peers), `VPN_Star_Perimeter_QSKE_Off` (QSKE explicitly disabled), `VPN_Star_Branch_Kyber_Draft` (R82 Kyber-768 draft members, no MKE configured), and `VPN_Meshed_DC_Pod_Unused_Legacy` (explicit empty `gateways: []` retaining 3DES/SHA1/DH-group-2 and IKEv1 hygiene blockers).

## 2. Running the Standalone HTTPS Mock Server for MMP / FPCR

Start the HTTPS mock server from the command line:

```bash
# Run on localhost:8443 (unprivileged)
uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 8443

# Or bind to port 443 for applications configured with default HTTPS port
sudo uv run python -m arodonata.testing.mock_server --host 127.0.0.1 --port 443
```

When started, the server automatically:

1. Generates a self-signed RSA-2048 TLS certificate and prints its SHA-256 fingerprint (`SHA256:...`).
2. Tracks `X-chkp-sid -> domain` mappings created during `POST /web_api/login` (`{"domain": "..."}`) so subsequent domain-scoped `POST /web_api/<command>` calls are routed to the right CMA domain dataset.
3. Rewrites CMA and MDS `ipv4-address` entries in `/web_api/show-domains`, `/web_api/show-global-domain`, and `/web_api/show-mdss` to the mock server's bound host (`127.0.0.1` / `localhost`), so multi-domain `ArodonataClient` connections stay on the local mock server.

### Connecting `ArodonataClient` (or MMP / FPCR) to the Mock Server

```python
from arodonata import ArodonataClient, ArodonataSettings

settings = ArodonataSettings(
    database_url="sqlite+aiosqlite:////tmp/arodonata_mock.sqlite",
    mgmt_name="mds",
    mgmt_ip="127.0.0.1",
    mgmt_port=8443,
    api_key="mock-key",
    tls_trust="tofu",
    tls_known_hosts_path="/tmp/mock_known_hosts",
)

async with ArodonataClient(settings=settings) as client:
    domains = await client.get_domains(mgmt_name="mds", include_global=True)
    await client.topology_service.refresh_topology(mgmt_name="mds", collect_routes=True)
    hops = await client.topology_service.find_affected_gateways(
        sources=["10.11.1.25"],
        destinations=["10.220.77.50"],
        mgmt_name="mds",
        cache_mode="cache",
    )
```

## 3. Using `FileReplayApiMock` and `FileReplayCliMock` in Automated Tests

For fast, zero-socket unit and scale tests, inject `FileReplayApiMock` (`ApiPort`) and `FileReplayCliMock` (`GatewayCliPort`) directly into `ArodonataClient`:

```python
from arodonata import ArodonataClient, ArodonataSettings
from arodonata.testing import FileReplayApiMock, FileReplayCliMock

cli_mock = FileReplayCliMock()
api_mock = FileReplayApiMock(cli_mock=cli_mock)
settings = ArodonataSettings(
    database_url="sqlite+aiosqlite:///:memory:",
    mgmt_name="mds",
    mgmt_ip="127.0.0.1",
    mgmt_port=8443,
    api_key="mock-key",
)

async with ArodonataClient(settings=settings, api=api_mock, gateway_cli=cli_mock) as client:
    await client.topology_service.refresh_topology(mgmt_name="mds", collect_routes=True)
```

## Stateful Session Isolation, CRUD, and MDSM Emulation

Both `FileReplayApiMock` and `CheckPointReplayHttpServer` emulate stateful Check Point Management & MDSM behavior on top of the loaded dataset:

- **Per-`sid` Staging Overlays & Session Lifecycle**: Sessions opened via `login`, `/web_api/login`, or `create_dedicated_session` receive an isolated copy-on-write staging overlay and acquire per-object UID locks on modification. Supports `read-only` sessions, `set-session`, `take-over-session` (including disconnecting the prior active SID), `switch-session`, `discard`, `logout` / `logout_sid`, `publish` (with conflict-checked rebase fallback and post-publish work-session rotation), `show-session`, `show-sessions`, `show-last-published-session`, and `show-changes`.
- **Stateful Object, Service, Group & Rule CRUD**: Supports `show-*` / `add-*` / `set-*` / `delete-*` for `host`, `network`, `address-range`, `dns-domain`, `application-site`, `group`, `service-tcp`, `service-udp`, `service-icmp`, `service-icmp6`, `service-other`, `service-group`, `access-rule`, `access-section`, `access-layer` (including inline layers), `https-rule`, `threat-rule`, `nat-rule`, `nat-section`, plus `show-https-rulebase`, `show-threat-rulebase`, `verify-policy`, `install-policy`, `show-unused-objects`, and `delete-unused-objects`.
- **Referential Integrity & Consistency**: Enforces Check Point deletion blocking (`generic_err_object_cannot_be_deleted` with `blocking-errors`) whenever an object or group is referenced by groups, Access rules, or NAT rules, and keeps `where-used`, `show-objects`, `show-object`, and `objects-dictionary` synchronized after every change.
- **MDSM `Global` Read/Write Protection**: `Global` objects and groups are visible across local user domains (`show-object`, `show-objects`, `where-used`, `show-access-rulebase`), while local-domain `set-*` / `delete-*` calls targeting `Global` entities are rejected with `generic_err_object_read_only`. Also supports `show-global-assignments`, `show-global-assignment`, `assign-global-assignment`, and `assign-global-policy`.
- **Stateful Script Repository & `run-script` Permissions**: Supports per-domain `add-repository-script`, `show-repository-script`, `show-repository-scripts`, `set-repository-script`, and `delete-repository-script` (isolated in uncommitted `WorkSession` overlays until `publish`), `script-type="repository"` execution with positional `args`, `read-only` session rejection, configurable `allow_one_time_script` / `allow_repository_script` boolean toggles, and the `manage_repository_scripts` RBAC mode (`"write"`, `"read"`, or `"none"`).

## Fast Snapshot/Restore, Test Control Endpoints, and Call-Log Assertions

### In-Memory Snapshot & Reset (`ReplayStateSnapshot`)

Use `snapshot_state()` and `restore_state(snapshot)` on either `FileReplayApiMock` or `CheckPointReplayHttpServer` to isolate multi-step E2E scenarios in milliseconds without regenerating disk fixtures (capturing domain data, sessions, locks, tasks, global assignments, and `FileReplayCliMock` overrides), or call `reset()` to return to the baseline fixture state.

### Opt-In HTTP Test-Control Endpoints (`--enable-test-control`)

Programmatic `CheckPointReplayHttpServer(..., enable_test_control=True)` (default `False` in both the constructor and CLI; opt-in via `--enable-test-control`, optionally with `--test-control-token`) requires authentication on all control endpoints via `X-Arodonata-Test-Token: <server.test_control_token>` (an active `X-chkp-sid` header is accepted only when the server was started without an explicit `--test-control-token`/`test_control_token`), and exposes:

- `POST /__testing__/reset`: Resets all server state back to dataset baseline.
- `POST /__testing__/snapshot`: Saves a named snapshot (`{"name": "..."}`, defaults to `"default"`).
- `POST /__testing__/restore`: Restores a named snapshot (`{"name": "..."}`, defaults to `"default"`).
- `GET /__testing__/call-log`: Returns the SID-redacted `api_mock.call_log`.

### SID-Safe `call_log` & Assertion Helpers

`FileReplayApiMock.call_log` redacts raw SIDs, passwords, and API keys while recording non-secret `mgmt_name`, `domain`, `command`, `is_mutating`, `sid_ref`, `session_uid`, `read_only_session`, `payload`, `payload_summary`, `status_code`, `success`, and `error_code`. Built-in helpers:

- `get_calls(domain=..., command=..., mutating_only=...)`
- `assert_no_global_mutations()`
- `assert_no_full_object_scans(...)`
- `assert_command_called(command, domain=..., times=...)`
- `assert_command_not_called(command, domain=...)`

## Consumer Testing Kit & Port Conformance Suite

Downstream repositories can exercise a real `ArodonataClient` backed by `FileReplayApiMock`, in-memory SQLite, and `enforce_api_contract=True` in three lines:

```python
from arodonata.testing import MDSM_DEFAULT, replay_client

async with replay_client(
    profile=MDSM_DEFAULT,
    command_overrides={"show-api-versions": lambda ctx: {"current-version": "2.2"}},
) as client:
    domains = await client.get_domains("mds")
```

- Use `make_replay_client(...)` for synchronous DI factories (`CPExecutionManager`) or `async with make_replay_client(...) as client:`.
- Use `mock.register_command_override(command, handler)`, `mock.clear_command_overrides()`, and `mock.seed_domain_object(domain, collection_command, obj)` instead of mutating `_domain_data` or subclassing `FileReplayApiMock` (overrides run strictly after `ApiContractChecker` and isolate cleanly across `snapshot_state()`, `restore_state()`, and `reset()`).
- Validate third-party hexagonal port adapters with `assert_gateway_transport_port_conformance(...)` and `assert_ssh_host_key_verifier_conformance(...)` from `arodonata.testing`.

## Standalone `arodonata-mock` CLI, Profiles, Overlays & Runtime Control (Wave M1)

Install the standalone `[mock]` extra (`pip install 'arodonata[mock]'` or `uvx --from 'arodonata[mock]' arodonata-mock`) or build `Dockerfile.mock` to run the HTTPS replay server without writing Python code:

```bash
# List available server and transport profiles
arodonata-mock --list-profiles

# Start with a composite profile, dataset overlays, and a CLI-only MockExtension
arodonata-mock \
  --host 127.0.0.1 \
  --port 8443 \
  --profile mdsm_cprid_only \
  --overlay-dir ./fixtures/overlay-base \
  --overlay-dir ./fixtures/overlay-rma \
  --extension my_pkg.mock_ext:build_extension \
  --enable-test-control \
  --test-control-token "$MOCK_TEST_TOKEN"
```

### Transport Profiles & Named Registry

`arodonata.testing` decouples SSH/CPRID transport and script-RBAC presets (`TransportProfile`: `hybrid`, `cprid_only`, `cprid_repo_only`, `ssh_only`) from Check Point API quirks (`ServerProfile` / `ALL_PROFILES`). Composite presets (`mdsm_hybrid`, `mdsm_cprid_only`, `mdsm_cprid_repo_only`) and all 5 base profiles resolve via `get_profile(name)` / `list_profiles()` and `get_transport_profile(name)` / `list_transport_profiles()`.

### Declarative Dataset Overlays (`overlay_dirs`)

Pass `overlay_dirs=[...]` (or repeatable `--overlay-dir`) to layer JSON fixtures and `cli/` outputs in memory without mutating `dataset_dir` on disk. Overlays support new domains, new schema-valid `show-*.json` files, collection upsert + `{"__delete__": true}` tombstones (recomputing `from`/`to`/`total`), detail/rulebase deep merges + `{"__replace__": true}`, layered `cli/` resolution (including M2 command-keyed `<node>__sgm_<sgm>__vs_<vsid>__cmd_<key>.txt` fixtures), and optional `logs/` path recording (`mock.logs_dirs`).

### Composable Hooks, `MockExtension`, and `/__testing__/*` Control Endpoints

- **API middleware hooks**: `mock.register_api_hook(handler, commands=...)` composes in LIFO order via `ctx.call_default()`, strictly after `ApiContractChecker` (when `enforce_api_contract=True`) and runtime fault rules.
- **Unified SSH/CPRID CLI hooks**: `cli_mock.register_cli_command_handler(...)` and `cli_mock.set_command_override(...)` share deterministic precedence across SSH and CPRID (`cli-override` > CLI hooks > legacy overrides > M2 disk fixtures > legacy disk/`tasks/` fixtures).
- **Authenticated runtime control (`enable_test_control=True`)**: `POST /__testing__/profile`, `POST /__testing__/cli-override`, `POST /__testing__/faults`, and `POST /__testing__/seed` mutate runtime state in memory with full `snapshot_state()` / `restore_state()` / `reset()` isolation.

## 5. Stateful `show-logs` Emulator, HTTPS Inspection & VPN IKE PQC Logs & `logs/` Overlays (Dataset v1.5.6)

`FileReplayApiMock` and `CheckPointReplayHttpServer` emulate Check Point Management API `show-logs` synchronously across `v1.9`..`v2.2` with strict `NewQueryRequest` / `TopRequest` validation, safe recursive-descent SmartConsole filter parsing (`()` > `NOT` > explicit/implicit `AND` > `OR`, `*` wildcards, max 256 tokens / depth 16), bounded 256-entry LRU `query-id` cursor pagination, domain / `System Data` / `standalone_sms` scoping, and reverse-chronological ordering:

- **Built-in v1.5.6 log fixtures (`logs/<domain>.json`, 176 entries)**: Stored with deterministic `relative_age_seconds` offsets (no wall-clock timestamps on disk) and materialized at query time into `{"iso-8601": "...Z", "posix": <ms>}`. The 4 PQC-active domains (`Branch`, `Perimeter`, `DC_Pod`, `Partner_DMZ`) include:
  - All 4 asymmetric HTTPS Inspection dual-leg postures (`both_legs_pqc`, `gw_upgrades_to_pqc`, `gw_downgrades_from_pqc`, `both_legs_classical` [TLSv1.3 & TLSv1.2]) using R82.20 SmartLog fields (`client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`, `type: "Connection"` for `Inspect` and TLS-failure entries, `type: "Session"` for `Bypass` entries, and `type: "Control"` for control records so `blade:"HTTPS Inspection" AND NOT type:Control` filters them cleanly; `48` total HTTPS Inspection logs).
  - 20 deterministic canonical R82.20 `blade: "VPN"` IKE negotiation records (`5` per PQC-active domain: a 3-record hybrid PQC tunnel and a 2-record classical IKEv2 tunnel emitting `vpn_feature_name: "IKE"`, `action: "Key Install"`, `scheme: "IKEv2 [UDP (IPv4)]"`, `description`, `methods: list[str]` [`ENC:`/`INTEG:`/`KE:`/`AKE1: ML-KEM 1024.`], IP-literal `peer_gateway`, `peer_gateway_attr`, `cookiei`/`cookier`, and `srckeyid`/`dstkeyid` + `ike_ids` on Auth, while `blade:"IPsec VPN"` returns `0` and `blade:"VPN-1 & FireWall-1"` Encrypt/Decrypt records remain intact; `total_vpn_ike_logs: 20`). ClusterXL Active-Up fidelity (Dataset `v1.5.6`, `EA-049`): the 3 Perimeter PQC records carry the active cluster-member hostname `orig: "perim-edge-1a"` instead of the parent `perim-edge-cluster` object name, and their `srckeyid`/`dstkeyid` align with the built-in `vpn tu tlist` responder SPIs (`0x0211aa01`/`0x0222bb01`) for the same domain.
  - Firewall, `VPN-1 & FireWall-1`, IPS, Application Control, and Audit logs (`18` total Audit logs) cross-referenced to real policy-enforcing gateways and dataset rules.
- **Paginated plural gateway & cluster reads (`show-simple-gateways`, `show-simple-clusters`)**: Supported across `v1.9`..`v2.2` with `limit`, `offset`, `details-level` (`uid`/`standard`/`full`), `filter`, `order` (`ASC`/`DESC` by `name`), `overlay_dirs`, `seed_domain_object`, and `patch_gateway_attributes`.
- **Declarative `logs/` overlays**: Place `logs/<domain>.json` or `logs/all.json` inside any `overlay_dirs` directory using either a JSON list `[...]` (append/upsert by `id`) or `{"logs": [...], "__replace__": true}` (replace lower layers for that domain). Explicit `"time"` fields are preserved verbatim while participating in time-window filtering.
- **Programmatic & HTTP seeding**: Use `mock.seed_logs(domain, entries, replace=False)` and `mock.set_log_reference_time("2026-12-16T15:00:00Z")` in Python, or `POST /__testing__/seed` with `{"domain": "Branch", "logs": [...], "replace": false, "reference_time": "2026-12-16T15:00:00Z"}` behind `enable_test_control=True` and `X-Arodonata-Test-Token`. All log state, active cursors, and `reference_time` are isolated across `snapshot_state()`, `restore_state()`, and `reset()`.
