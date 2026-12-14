# Unified Gateway Execution & Async SSH

**Version:** 2.8.1 · **Capability:** `gateway-execution` · **Status:** Stable

Arodonata v2 provides a unified, transport-agnostic engine (`GatewayExecutionService`) to compile declarative read-only CLI bundles and execute them across Check Point gateways, cluster members, VSX virtual systems, ElasticXL/Maestro Single Management Objects (SMOs), non-SIC appliances (e.g., Gaia Log/Event Servers or Management HA peers), and ad-hoc SSH targets.

## 1. Declarative Command Bundles

Use `GatewayCommand` and `GatewayCommandBundle` to define named commands with explicit shell, SGM, and Virtual System scopes:

```python
from arodonata import ArodonataClient, ArodonataSettings, GatewayCommand, GatewayCommandBundle

bundle = GatewayCommandBundle(
    name="health-and-cert-audit",
    description="Collect Gaia version, CPHA state, and certificate status across SGMs",
    commands={
        "fw_ver": GatewayCommand(command="fw ver", vs_scope="vs0"),
        "cpha": GatewayCommand(command="cphaprob state", sgm_scope="all_sgms", vs_scope="vs0"),
        "routes": GatewayCommand(command="ip route show", vs_scope="all"),
    },
)

compiled_bash = client.compile_gateway_command_bundle(bundle, gexec_timeout=30)
```

### Zero-Arg Compiler & Marker Protocol

`compile_gateway_command_bundle(bundle, gexec_timeout=...)` compiles the bundle into a deterministic, zero-argument bash script guarded by strict validation:

- **Zero-Argument Portability:** Works identically over direct SSH (`bash -s`) and Check Point Script Repository (`cprid` `run-script` with `script-type="repository"` and empty `args`), avoiding `eval "$1"` RBAC issues.
- **Virtual System Name Allow-List (`REQ-GWEXEC-009`):** `vs_name` and string `vs_scope` entries are trimmed of surrounding whitespace and validated before script compilation or transport execution against `^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$` (1–64 ASCII letters, digits, `_`, `.`, `-`, and never starting with `-`). Any other input raises `ValidationError`.
- **Self-Detecting Environment:** Sources `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh` when available, enumerates active IPv4/IPv6/L3 Virtual Systems safely via `vsx stat -l` / `ip netns` (`vsenv <vsid>` or `ip netns exec CTX<vsid>` fallback), and never hardcodes platform assumptions.
- **Scalable Platform (`gexec`) Fan-Out:** Commands with `sgm_scope="all_sgms"` (or `shell="gexec"`) base64-encode an inner bash payload into `gexec [-a] -x <timeout> -c "echo <b64> | base64 -d | bash"` (bounded by `MAX_GEXEC_INNER_BYTES`), falling back cleanly to `local` execution on non-Scalable Platforms, while `sgm_scope="global"` commands emit inline in the global SGM section.
- **Structured Markers:** Emits `===ARODONATA_EXEC_BUNDLE_START===`, `===ARODONATA_SGM_START id=...===`, `===ARODONATA_VS_START vsid=... name=...===`, and `===ARODONATA_CMD_START <key>===` / `===ARODONATA_CMD_END <key> rc=<code>===` markers parsed into typed `GatewayExecutionOutcome -> NodeExecutionResult -> SgmExecutionResult -> VsExecutionResult -> CommandExecutionResult` models.

## 2. Executing Bundles & Ad-Hoc Scripts

```python
outcome = await client.collect_gateway_commands(
    bundle,
    mgmt_name="mds",
    domains=["Branch"],
    dedupe_sgms=True,
)

for node in outcome.nodes:
    for sgm_id, sgm in node.sgms.items():
        print(node.node_name, sgm_id, sgm.matching_sgm_ids, sgm.vs_results.keys())
```

Key capabilities on `ArodonataClient`:

- **Transport Cascade & Custom Transports:** Orders transports automatically (`["ssh", ...custom..., "cprid"]` when SSH or custom transports are registered; override per call via `transports=[...]`, `fallback=False`). Register pluggable `GatewayTransportPort` implementations with `client.set_gateway_transport(name, transport)`.
- **Independent Concurrency Limits:** `gateway_ssh_concurrency` (default `10`) and `gateway_cprid_concurrency` (default `0`, inheriting `concurrent_limit` for Management API `run-script`) run on independent semaphores so fast SSH execution never starves slower Management API `cprid` calls.
- **VSX/SMO Cross-Domain Coalescing:** Concurrent VS targets sharing a chassis or SMO execute one compiled bundle and slice per-VS results cleanly.
- **SGM Deduplication (`dedupe_sgms=True`):** Collapses identical SGM command outputs into representative SGM entries while preserving `matching_sgm_ids` (`["1_01", "1_02", ...]`) without re-serializing duplicate payloads.
- **Non-SIC & Raw SSH Targets:** Pass `include_non_sic=True` to target discovered non-SIC appliances over SSH (CPRID is skipped for non-SIC targets), or supply `raw_targets=[RawSshTarget(host="10.0.0.50", name="log-srv-01")]` without Management API login.
- **Ad-Hoc Scripts:** Run arbitrary bash scripts with `await client.run_gateway_script(script, wrap_vs_context=True, vs_scope="all")`.
- **SID & Secret Hygiene:** Every error, stderr, and raw output string is scrubbed against active Management SIDs, `gateway_ssh_password`, and `gateway_ssh_passphrase` via `redact_sid()`.

## 3. Built-In Async SSH Adapter (`arodonata[ssh]`)

Install the optional SSH extra (`asyncssh>=2.17.0`, dual-licensed `EPL-2.0 OR GPL-2.0-or-later`, used under `EPL-2.0`) to enable the built-in `AsyncSshGatewayCliAdapter`:

```bash
pip install "arodonata[ssh]"
```

When SSH credentials (`gateway_ssh_username` with `gateway_ssh_password` or `gateway_ssh_key_path`) are configured in `ArodonataSettings`, `ArodonataClient` wires `AsyncSshGatewayCliAdapter` automatically (using idle connection pooling and persistent `0600` host-key pinning).

Supported host-key verification policies (`SshHostKeyPolicy` / `ARODONATA_GATEWAY_SSH_HOST_KEY_POLICY`):

- `"known_hosts"` (default): Fail-closed match against pre-seeded entries in `gateway_ssh_known_hosts_path` (`~/.config/arodonata/ssh_known_hosts`), raising `UnknownServerCertificateError` or `CertificateMismatchError` (subclasses of `ServerIdentityError`) when a host is unknown or its key changes (`TrustStoreError` is raised for trust-store file I/O or permission/symlink errors).
- `"tofu"`: Trust on First Use persisted atomically (`0600`) to `gateway_ssh_known_hosts_path`, raising `CertificateMismatchError` (`ServerIdentityError`) on key mismatch and `TrustStoreError` on trust-store file errors.
- `"strict"`: Strict SHA-256 fingerprint match against pre-seeded `gateway_ssh_known_hosts_path` entries (or programmatic `StrictSshHostKeyVerifier(..., pinned_fingerprints=...)`), raising `UnknownServerCertificateError` / `CertificateMismatchError` (`ServerIdentityError`) on unknown or mismatched keys.

Custom verifiers can implement the `SshHostKeyVerifier` protocol and be passed directly to `AsyncSshGatewayCliAdapter(..., host_key_verifier=...)`.

## 4. Script Repository Lifecycle & Offline Bootstrap

For RBAC environments that restrict inline scripts in `cprid`:

- `await client.check_command_bundle_script(mgmt_name, bundle, domain=...)`: Read-only check returning `RepositoryScriptStatus` (`exists`, `matches_expected`).
- `await client.ensure_command_bundle_script(mgmt_name, bundle, domain=...)`: Idempotently provisions or updates the zero-arg compiled bundle script via `WriteSession`.
- `await client.delete_command_bundle_script(mgmt_name, bundle_or_name, domain=...)`: Removes the script cleanly.
- `client.build_mgmt_cli_bootstrap_script(bundle, domain_statuses)` / `client.build_mgmt_cli_cleanup_script(bundle_or_name, domains)`: Generates offline `mgmt_cli -r true` shell scripts (using safe Base64 payloads and POSIX escaping) for air-gapped or change-window provisioning.

## 5. Offline Replay Testing with `FileReplayCliMock`

Test multi-SGM clusters, ElasticXL chassis, and failure paths completely offline using `FileReplayCliMock`:

```python
from arodonata.testing import FileReplayApiMock, FileReplayCliMock

cli_mock = FileReplayCliMock()
cli_mock.set_sgm_command_output(
    "br-spb-gw-01",
    sgm_id="1_01",
    command_key="fw_ver",
    stdout="This is Check Point's software version R82\n",
    vsid=0,
    vs_name="VS0",
    exit_code=0,
)
cli_mock.set_bundle_stdout("perim-dmz-gw-01", "===ARODONATA_EXEC_BUNDLE_START===\n...")
```
