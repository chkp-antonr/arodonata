# Check Point Operational Automation & CLI Quirks

Operational rules and field-proven edge cases for building Check Point automation scripts on top of Arodonata v2, Gaia OS (`clish`, `python3`, `cpinfo`, `cplp`, `autoupdatercli`), Central Deployment Tool (CDT), and `arlogi`.

## 1. Asset, ClusterXL, VSX & Platform Boundaries

- **Native `Asset` Role, Platform & Relationship Classification**:
  - Arodonata's `Asset` model natively resolves ClusterXL (`CLUSTER_PARENT_TYPES` / `CLUSTER_MEMBER_TYPES`) and VSX (`VSX_PARENT_TYPES` / `VSX_CHILD_TYPES`) parent-child graphs, populating `parent_uid`, `parent_name`, `parent_id`, `parent_asset_id`, `member_uids`, `member_asset_ids`, `virtual_system_uids`, and `virtual_system_asset_ids`.
  - Every `Asset` also carries vendor-neutral classification fields computed deterministically from Check Point API metadata (`type`, `management_blades`, `network_security_blades`, `os_name`, `hardware`, and vendor `raw_data` keys — ignoring customer-controlled `name`, `comments`, or `tags`): `asset_role` (`AssetRole`: `"gateway"`, `"cluster"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster"`, `"vsx_cluster_member"`, `"virtual_system"`, `"virtual_switch"`, `"management_server"`, `"mds"`, `"log_server"`, `"interoperable_device"`, `"unknown"`), `platform_family` (`AssetPlatform`: `"gaia"`, `"gaia_embedded"`, `"maestro"`, `"elasticxl"`, `"cloudguard"`, `"open_server"`, `"unknown"`), `is_policy_target` (`POLICY_TARGET_ROLES`), and `is_execution_target` (`EXECUTION_TARGET_ROLES`). Note that `"virtual_switch"` (`VSID 500`, L2-only switches) and `*_dls` Domain Log Servers (`secondary=True`, `network-policy-management=False`) are excluded from policy targets.
  - Filter and group cached assets directly via `get_gateways(roles=..., platforms=...)`, `AssetRefreshService.get_assets(roles=..., platforms=...)`, or `query_objects(roles=..., platforms=..., is_policy_target=..., is_execution_target=..., group_by=["role", "platform"])` rather than re-implementing ad-hoc `Asset.type` or `raw_data` heuristics.
- **Documented API Types vs. `Cpmi*` Generic Objects**: Standard `show-gateways-and-servers` responses can surface simplified documented types (`simple-gateway`, `simple-cluster`, `cluster-member`), whereas `show-generic-objects` and VSX queries expose internal `Cpmi*` classes (`CpmiGatewayCluster`, `CpmiClusterMember`, `CpmiVsxNetobj`, `CpmiVsxClusterNetobj`, `CpmiVsNetobj`, `CpmiVsSlotObj`). `classify_asset_role()` normalizes both forms uniformly into `AssetRole`.
- **Cluster Member Hardware Inheritance**: Cluster member objects returned by Check Point APIs frequently omit `hardware`, `os_name`, or `version` fields on the member itself; `ClusterRelationshipManager.enrich()` automatically inherits missing `hardware`, `os_name`, and `version` from the parent cluster (`Asset.parent_uid`) without overwriting explicit member values, promotes VSX cluster members to `"vsx_cluster_member"`, and recomputes `platform_family`, `is_policy_target`, and `is_execution_target`.
- **Policy Targets vs. Physical Execution Targets**: Policy installation (`install-policy`) targets logical policy targets (`asset.is_policy_target == True`: `"gateway"`, `"cluster"`, `"virtual_system"`), whereas on-box CLI execution (`run-script`), hotfix checks, and upgrades target OS-backed execution hosts (`asset.is_execution_target == True`: `"gateway"`, `"cluster_member"`, `"vsx_gateway"`, `"vsx_cluster_member"`, `"management_server"`, `"mds"`, `"log_server"`). Never pass a logical cluster or VS object directly to per-blade OS commands expecting a physical host response.
- **MDS Active Server vs. Single-Domain SMS**:
  - On MDSM, `DomainInfo.active_ip` resolves from `servers[].active == True` (`parse_domain_entry`); standby MDS/CMA IPs remain in `DomainInfo.standby_ips`, and `DomainInfo.active_mds_ip` resolves from `show-domains` / `show-mdss` falling back to configured `endpoint.host` (never per-CMA `active_ip`) so per-MDS concurrency limits never shatter into per-CMA buckets.
  - Long multi-page `show-*` loops on busy MDS clusters can hit mid-stream chunked payload truncation (`TransferEncodingError` / `ServerDisconnectedError`) from Apache `httpd2`/`cpm`; Arodonata automatically retries strictly read-only `show-*` commands on a fresh non-pooled socket up to `ARODONATA_READONLY_TRANSPORT_RETRIES` (default `2`) while keeping C8 non-resend enforcement intact for all mutating and session-lifecycle commands.
  - Single-domain SmartCenter (SMS) deployments report domain `""` or `"SMC User"` in `show-domains` / session payloads; pass `domain=None` (or the configured SMS domain label) consistently.
- **Zero-Asset Failed-Scope Guard**: Never treat an empty `get_assets()` result after a failed or partially failed `refresh_assets()` (`RefreshOutcome.failed_domains` non-empty) as "zero gateways exist"—abort or report the failed domain scope before making inventory or cleanup decisions.
- **Maestro, ElasticXL, VSNext & Quantum Spark Platform Nuances**:
  - **Check Point Maestro**: Single Management Objects (`SMO`) and Security Group Members (`SGM`) use `gclish` and `asg_cp2blades` for multi-blade operations; non-interactive scripts invoked over `run-script` or SSH must source `/etc/profile.d/CP.sh` (or `$CPDIR/tmp/.CPprofile.sh`) so Check Point environment variables (`$CPDIR`, `$FWDIR`) are defined.
  - **ElasticXL & VSNext**:
    - Direct SSH port `22` to individual VSNext Virtual Gateway management IPs returns `Connection refused` because `sshd` runs only on the parent SMO chassis (`VS 0`). Connect to the SMO chassis (`VS 0`), source `/etc/profile.d/CP.sh` and `/etc/profile.d/vsenv.sh`, switch VS context outside pipeline subshells (`while ... <<EOF`), verify `$FWDIR` contains `CTX%05d`, restore `vsenv 0` in an `EXIT` trap, and skip `VSID 500` / Virtual Switches.
    - On Maestro and ElasticXL, a local `vsenv <vsid>` in the SMO shell does **not** propagate automatically to remote SGMs; switch `vsenv <vsid>` inside the remote script executed on each SGM.
    - SGMs in the same cluster (even within the same site) can diverge in local Gaia configuration (`show configuration`) and active per-VS dynamic routing (`routed`/BGP), and `gclish -c "show configuration"` can differ from local `clish -c "show configuration"`. Collect per-SGM outputs separately when auditing configuration or multi-SGM routing rather than assuming SMO-only `clish` or `gclish` reflects every blade.
  - **Quantum Spark / SMB (`Gaia Embedded`)**: Runs BusyBox POSIX `sh` with a restricted CLI and **no `python3`**; any script targeting SMB appliances must avoid bashisms, GNU-only flags, and Python dependencies.

## 2. On-Box Execution (`run-script`, `ScriptRepositoryService`, Gaia `python3`, `clish`)

- **Gaia Stdlib `python3` vs. Gaia Embedded `sh`**:
  - Standard Gaia (`R81.x` / `R82+`) ships a system `python3` interpreter (`~3.9` / `$CPDIR/Python/bin/python3`) containing only Python's standard library (no third-party PyPI packages). Using stdlib `python3` (`json`, `re`, `subprocess`, `xml.etree.ElementTree`) inside `run-script` or CDT helpers avoids brittle `awk`/`sed` quoting bugs when parsing structured outputs.
  - Reserve pure POSIX `sh` for minimal bootstrap wrappers or Quantum Spark (`Gaia Embedded`) targets where `python3` is absent.
- **`ScriptRepositoryService` Mechanics**:
  - Prefer `script-type="repository"` via `ScriptRepositoryService.ensure_repository_script()` and `ScriptRepositoryService.run_repository_script()` (or `ArodonataClient`'s repository script facade methods) over one-time inline scripts in restricted RBAC environments.
  - Execution sessions used by `ScriptRepositoryService` operate cleanly without requiring a destructive `publish` of policy changes; keep repository script registration (`add-repository-script` / `set-repository-script`) separated from read-only target execution when possible.
  - Check Point encodes `run-script` output inside Base64 `responseMessage` fields (and R82+ `show-repository-script` encodes script contents in `script-body`); Arodonata's `decode_base64_task_message()` and `ScriptRepositoryService` handle this decoding automatically.
  - Omit `"args"` completely from `run-script` payloads when arguments are empty—sending `args=""` triggers RBAC permission errors on accounts that lack one-time-script execution privileges.
- **`clish` Automation Rules**:
  - Execute configuration commands line-by-line via `clish -c "<cmd>" < /dev/null` (redirecting stdin from `/dev/null` prevents `clish` from hanging on interactive prompts or consuming heredoc input).
  - Always run `clish -c "lock database override" < /dev/null` before mutating commands: treat `CLICMD0201` (already locked by the current context) as benign, but **abort immediately** on `CLINFR0771` (database locked by another active administrator/session).
  - Issue a single trailing `clish -c "save config" < /dev/null` after all `set`/`add`/`delete` commands succeed rather than saving after every line.
  - Watch for Gaia `R81.x` vs. `R82+` `clish` grammar differences (for example, NTP server syntax errors returning `CLINFR0329` and stricter multi-line MOTD/banner quoting on R82+).
  - **Never** run `clish -c "show route"` on gateways carrying large BGP/OSPF routing tables (`>10,000` routes)—`clish` serialization can stall management CPU (`confd`); use kernel `ip route` / `vtysh` or Arodonata's `TopologyService` (`collect_gateway_routes`) instead.
- **SSH vs. CPRID (`run-script`) Performance & Concurrency**:
  - Direct SSH over a pooled or multiplexed connection (`10+` concurrent hosts, zero MDS load) is roughly `8x` faster than Management API CPRID (`~3.5 s` vs. `~28 s` across 9 gateways).
  - CPRID saturates around `2–3` concurrent tasks per MDS (higher concurrency grows CPM/FWM queues with minimal throughput gain) and is bounded by `task_waiter` polling floors. Maintain separate concurrency limits for SSH (`10+`) vs. CPRID (`2–3` per MDS) and treat CPRID as a fallback when SSH is blocked or keys are unavailable.
- **Zero-Argument Repository Scripts (Security & RO Execution)**:
  - Never deploy generic `eval "$1"` wrappers into Check Point Script Repository (arbitrary command execution risk for any caller). Instead, compile fixed, self-detecting, zero-argument bash bundles (omitting `args` on `run-script`), provision them idempotently once under RW credentials (`ensure_repository_script()` or offline `mgmt_cli -r true` bootstrap), and execute the exact same script body over SSH (fast path) or CPRID `repository` (RO API key fallback).
- **Multi-SGM Fan-Out (`gexec` vs. `g_all` vs. `gclish` vs. `asg_route`)**:
  - Prefer `gexec [-a] [-x TMO] -c "echo <b64> | base64 -d | bash" </dev/null` for parallel multi-SGM execution: Base64 wrapping eliminates remote shell quoting bugs, avoids `gclish` `tcgetattr()` errors and `g_all --vs` `CLINFR0139`/`CLINFR0771` races, and prefixes every line with `[<sgm_id>]` (e.g., `[1_01]`, `[2_01]`) for unambiguous demultiplexing. Note `-a` includes non-UP members (default without `-a` targets UP members only) and `-x <seconds>` caps waits on unresponsive blades.
  - Avoid unquoted `g_all` commands (arguments are re-split remotely; `g_all --vs 1,2` can trigger `CLINFR0139`/`CLINFR0771` lock/temp-file races), avoid `g_allc` for `show configuration` deduplication (per-blade hostname/timestamp headers always differ—deduplicate in Python instead), and avoid `asg_route --vs all` for bulk polling (`~40 s`, consumes `stdin` without `</dev/null`, IPv4-only unless `-6` is run separately, includes `VS 500`).

## 3. Software Inventory, Hotfixes & Central Deployment Tool (CDT, `sk111158`)

- **Single-Pass `cpinfo -y all`**: Run `cpinfo -y all` once and parse both `[FW1]` (major release and `Jumbo_Take`) and `[CPUpdates]` (installed hotfix bundles and Takes-less individual hotfixes) from that single output. Never invoke `cpinfo -y FW1` and `cpinfo -y CPUpdates` separately, as each invocation duplicates heavy package inspection overhead.
- **`cplp list` Live Patch Inventory**:
  - Invoke `/opt/cplp/bin/cplp list --json` (or `cplp list` with plain-text fallback when older builds lack `--json`).
  - Account for Check Point's `14`-day live patch retention/lifetime metadata when tracking temporary hotfixes that are not persisted across full Jumbo Hotfix Accumulator (JHA) upgrades.
- **`autoupdatercli show` Quirks**:
  - Parse `"repository-packages"` defensively: Check Point emits the literal string `"empty"` when no packages are present instead of an empty JSON array `[]`.
  - Parse boolean-looking fields defensively: Check Point frequently emits string literals `"true"` and `"false"` rather than JSON booleans.
- **CDT (`sk111158`) XML & CSV Constraints**:
  - Ensure all CDT pre/post/custom helper scripts carry `0700` executable permissions (`chmod 0700`) and Unix LF line endings (strip CRLF `\r\n` -> `\n` before bundling, as Windows line endings break `/bin/sh` shebangs on Gaia).
  - CDT `<execute_script>` XML elements are **non-parameterized**: pass configuration variations via distinct helper wrappers or environment/config files staged alongside the package rather than expecting parameterized XML attributes.
  - Interpret CDT script exit codes accurately: `0` means success with no reboot required, `222` means success requiring a gateway reboot/continuation step, and any other non-zero code signals failure.

## 4. Standalone CLI Lifecycle (`arodonata` SQLite Cache + `arlogi`)

- **Ephemeral `:memory:` vs. Persistent SQLite Cache**:
  - For single-shot read/check CLI scripts, omit `engine` (`engine=None`, defaulting to `sqlite+aiosqlite:///:memory:`) and wrap `ArodonataClient` in `async with` (which calls `await client.close(logout=True)` cleanly).
  - For multi-step human-in-the-loop CLI workflows (`plan` -> review -> `apply`), configure a file-backed SQLite URL (`ARODONATA_DATABASE_URL="sqlite+aiosqlite:///./state/arodonata_cache.db"`) so warm cache tables survive across invocations.
  - Never hold open SQLite write transactions across `api_call()` network I/O (`ArodonataClient` and `SqlCacheAdapter` keep DB reads/writes short and outside HTTP awaits to avoid `database is locked` contention).
- **Idiomatic `arlogi` CLI Logging**:
  - Initialize logging once at CLI startup with `arlogi.setup_logging(level="INFO", json_file_name="logs/cli.jsonl", json_file_only=False)` so human-readable logs appear on stderr/stdout while structured JSONL records are written to disk, and obtain module loggers via `arlogi.get_logger(__name__)`.
  - Pass structured metadata via keyword arguments (`logger.info("sync completed", domain=domain, count=total)`) and **never** pass `sid`, `api_key`, `password`, or raw auth headers in log messages or `extra` kwargs.
