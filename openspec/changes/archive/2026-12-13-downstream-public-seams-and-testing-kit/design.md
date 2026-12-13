# Design

## Context

See `proposal.md` for motivation and scope. Current codebase observations that shape this design:

- **Transport & Target Resolution**: `LoginCoordinator.resolve_pinned_target` (`src/arodonata/adapters/checkpoint/sessions.py`) resolves `endpoint.host` via `resolve_default_target_ips` (`src/arodonata/adapters/checkpoint/target_resolver.py`) using `loop.getaddrinfo(...)` *before* `ApiTransport.execute()` is called. Meanwhile, `ApiTransport._execute_with_aiohttp` (`src/arodonata/adapters/checkpoint/transport.py`) does not currently pass `server_hostname` to `session.post(...)`, so connecting by IP literal drops hostname SNI. Every retry/failover/cleanup boundary in `sessions.py`, `client.py`, `task_waiter.py`, `session_cleaner.py`, `target_resolver.py`, and `connector.py` already propagates `ServerIdentityError` immediately without retry.
- **Public Exports & Topology**: `ARODONATA_TABLE_NAMES`, `extract_task_ids`, `TaskWaiter`, `TrustPolicy`, and `TrustStore` are absent from `src/arodonata/__init__.py`. In `src/arodonata/core/services/topology/policy_matcher.py`, `find_affected_gateways()` already supports `source_types`, `include_annotations`, and `include_policy_inferred`; the sole remaining behavior forcing `FPCR_v2` to shallow-copy `client._topology_service` is filtering broad internal IPv4 supernets (`min_internal_prefix_len`) while preserving `external 0.0.0.0/0`.
- **Testing & Replay Mocks**: `FileReplayApiMock` (`src/arodonata/testing/replay_mock.py`) uses class-level defaults (`_profile`, `_contract_checker`, `_api_version`, `_enforce_api_contract`) so legacy subclasses skipping `super().__init__()` (such as `FPCR_v2`'s `CustomDatasetReplayApiMock`) remain safe. `ArodonataClient` already implements `__aenter__` / `__aexit__`, and `MMP_v2`'s `CPExecutionManager` takes a synchronous `client_factory`.
- **Shared-DB Lifecycle**: `DatabaseManager` (`src/arodonata/adapters/storage/database.py`) already scopes `_managed_tables(SQLModel.metadata)` to `ARODONATA_TABLE_NAMES` and detaches `_sqlite_connect_listener` in `close()`, but lacks a dedicated coexistence test against an external SQLite WAL `AsyncEngine` with foreign `app_*` tables.

## Goals / Non-Goals

**Goals:**

- Enforce SSRF / peer-IP protection and hostname-to-IP pinning inside `arodonata`'s own `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` while preserving hostname SNI, `TrustPolicy` pinning, `VerifiedConnectionPool`, `3xx` rejection, and `ADR-001` no-resend guarantees.
- Export the exact agreed downstream primitive set from top-level `arodonata` and add `min_internal_prefix_len` to `find_affected_gateways()`.
- Provide `make_replay_client`, `replay_client`, `FileReplayApiMock` command-override/seeding hooks, and `arodonata.testing.conformance` helpers without breaking legacy subclasses.
- Lock in shared-DB coexistence invariants via an automated test and codify the architectural boundary in `docs/adr/ADR-005-public-downstream-seams-and-testing-kit.md`.

**Non-Goals:**

- Adding a `static_only` shortcut flag on `find_affected_gateways()` (existing `source_types=STATIC_TOPOLOGY_SOURCES, include_annotations=False, include_policy_inferred=False` suffices without flag-conflict ambiguity).
- Adding a `full_transport` flag to `replay_client(...)` (`CheckPointReplayHttpServer` already covers full HTTPS wire tests).
- Exporting `split_top_level_csv` in the public API.
- Removing or breaking any existing imports in `arodonata.adapters.*` or `arodonata.client`.

## Decisions

### 1. `PeerAddressBlockedError` and `PeerAddressPolicy` (`src/arodonata/core/errors.py`, `src/arodonata/adapters/checkpoint/tls.py`)

- **Exception Hierarchy**: Define `PeerAddressBlockedError(ServerIdentityError)` in `arodonata.core.errors` (re-exported from `arodonata`), carrying optional `host`, `peer_ip`, and `port` attributes and passing all messages through `redact_sid(..., known_sids=known_sids)`. Subclassing `ServerIdentityError` guarantees fail-closed non-retryability and zero failover across `LoginCoordinator`, `AMgmtClient`, `TaskWaiter`, `SessionCleaner`, `target_resolver`, and `FingerprintTCPConnector` without modifying every retry clause.
- **Policy Value Object**: Define `PeerIpValidator = Callable[[str, str, int], bool | None]` and frozen, hashable `PeerAddressPolicy` in `src/arodonata/adapters/checkpoint/tls.py` (re-exported from `arodonata`, `arodonata.client`, and `arodonata.adapters.checkpoint`):
  - Fields: `peer_ip_validator: PeerIpValidator | None = None`, `pinned_ips: Mapping[str, Sequence[str]] = field(default_factory=dict)`, `require_pinned_hostnames: bool = False`, `require_pinned_ips: bool = False`.
  - **Construction-time Validation, IPv4-Mapped/Scope Normalization & Deep Immutability (`__post_init__`)**:
    - Reject non-callable, non-`None` `peer_ip_validator` with `ConfigurationError`.
    - Normalize each key in `pinned_ips` via `canonicalize_host(k)` (reject blank keys with `ConfigurationError`).
    - Reject `str`/`bytes` values (common mistake: `{"host": "10.0.0.1"}` instead of `["10.0.0.1"]`) and empty sequences with `ConfigurationError`.
    - For every IP entry in each sequence: strip any `%<scope>` zone suffix (e.g. `fe80::1%eth0` -> `fe80::1`), parse with `ipaddress.ip_address(...)` (rejecting hostnames, malformed tokens, and legacy numeric IPv4 forms with `ConfigurationError`), unwrap IPv4-mapped IPv6 (`addr.ipv4_mapped`, e.g. `::ffff:127.0.0.1` -> `127.0.0.1`), deduplicate while preserving resolution order into `tuple[str, ...]`, store internally as a hashable sorted `tuple[tuple[str, tuple[str, ...]], ...]`, and expose `pinned_ips` as a read-only `MappingProxyType[str, tuple[str, ...]]` (so `PeerAddressPolicy` is both deeply immutable and hashable).
    - Note on equality & hashing: `PeerAddressPolicy` instances compare equal and hash identically when `peer_ip_validator`, normalized pinned entries, `require_pinned_hostnames`, and `require_pinned_ips` are equal.
  - **Validation Semantics (`validate_peer_ip(peer_ip, *, host, port=443) -> str`)**:
    - Strip any `%<scope>` suffix, parse `peer_ip` with `ipaddress.ip_address(...)`, and unwrap IPv4-mapped IPv6 (`addr.ipv4_mapped`) to canonical IPv4 before all membership and validator checks; invalid literals raise `PeerAddressBlockedError`.
    - Normalize `canon_host = canonicalize_host(host)`. If `canon_host` is a non-IP hostname:
      - If `canon_host` is in `pinned_ips` and `canon_ip` is not in `pinned_ips[canon_host]`, raise `PeerAddressBlockedError` (prevents DNS rebinding / mismatched IP substitution).
      - If `canon_host` is not in `pinned_ips` and `require_pinned_hostnames=True`, raise `PeerAddressBlockedError`.
    - If `require_pinned_ips=True` and `canon_ip` is not in the union of all normalized IP values across `pinned_ips`, raise `PeerAddressBlockedError` (enables full IP-literal lockdown including dynamic MDS/CMA IPs even when `peer_ip_validator` is `None`; when `require_pinned_ips=False`, IP literals are governed by `peer_ip_validator`).
    - If `peer_ip_validator is not None`: call `allowed = peer_ip_validator(canon_ip, canon_host, int(port))`.
      - If `allowed is False`: raise `PeerAddressBlockedError`.
      - If `PeerAddressBlockedError` is raised: re-raise directly.
      - If any other `Exception` (such as a consumer's `SSRFValidationError` or `ValueError`) is raised: wrap in `PeerAddressBlockedError(..., host=canon_host, peer_ip=canon_ip, port=port) from exc` preserving `__cause__`.
      - `BaseException` (`asyncio.CancelledError`, `KeyboardInterrupt`) is never caught.
- **Policy Wiring & Conflict Detection**:
  - Add keyword-only `peer_address_policy: PeerAddressPolicy | None = None` to `TrustPolicy.__init__`, `ApiTransport.__init__`, `AMgmtClient.__init__`, and `ArodonataClient.__init__`.
  - Helper `resolve_peer_address_policy(...)`: if two sources specify non-`None` policies that differ (`policy_a != policy_b`) – e.g. `TrustPolicy(peer_address_policy=a)` combined with `ArodonataClient(peer_address_policy=b)` or `transport` carrying `a` combined with `peer_address_policy=b` – raise `ConfigurationError` fail-closed. Otherwise inherit the single non-`None` policy across `TrustPolicy`, `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator`.
  - When `AMgmtClient` / `ArodonataClient` builds a default `TrustPolicy` from settings and `peer_address_policy` was supplied, pass `peer_address_policy` into that `TrustPolicy` as well.

### 2. End-to-End Transport, Connector, SNI, and MDS Failover Enforcement

- **`target_resolver.py` & `LoginCoordinator` (`sessions.py`)**:
  - Pass `peer_address_policy = self._transport.peer_address_policy` into `resolve_default_target_ips`, `validate_explicit_server_ip`, `resolve_pinned_target`, and `resolve_internal_session_target`.
  - In `_resolve_target_pair` and `validate_explicit_server_ip`:
    - Check `policy.resolve_pinned_ips(raw_host)` first. When present, use strictly those pinned IPs without calling `_resolve_hostname_ips` (`loop.getaddrinfo`).
    - When absent and `policy.require_pinned_hostnames=True` and not `_is_ip_literal(raw_host)`, fail closed immediately with `PeerAddressBlockedError` before calling `getaddrinfo`.
    - When resolved via DNS, validate *every* returned candidate IP through `policy.validate_peer_ip(ip, host=raw_host, port=port)` before selecting the preferred IP (so split-horizon or rebinding DNS responses containing any forbidden IP fail closed immediately).
    - Always validate both the selected `target_ip` and `mds_ip` through `policy.validate_peer_ip(...)` – including IP literals returned dynamically by MDS `show-domains` (`active_ip`, `active_mds_ip`) or failover resolution. Because `PeerAddressBlockedError` subclasses `ServerIdentityError`, `LoginCoordinator` and `fetch_domain_topology_from_mds` propagate it immediately with zero retries and zero failover.
- **`ApiTransport` (`transport.py`) and `VerifiedConnectionPool` (`connection_pool.py`)**:
  - In `_execute_with_aiohttp`: compute `sni_host = tls_identity_host if (tls_identity_host and not is_ip_literal(tls_identity_host)) else (host if not is_ip_literal(host) else None)` and pass `server_hostname=sni_host` to `session.post(...)`. This preserves original hostname SNI on pinned-IP connections.
  - Store `tls_sni_host: str = ""` (canonical lowercase SNI hostname or `""`) on `PooledSocketEntry` and include it in `VerifiedConnectionPool`'s pool key `(host, port, scope, tls_sni_host)` (defaulting `tls_sni_host=""` for backward compatibility) so a keep-alive socket negotiated with SNI `"a.corp"` is never reused for `"b.corp"` or `sni_host=None` on the same IP.
  - In `_ensure_aiohttp_session`: pass `peer_address_policy=self._peer_address_policy` to `FingerprintTCPConnector`.
  - In `_execute_with_custom_sender`: enforce `self._peer_address_policy` (including `pinned_ips`, `require_pinned_hostnames`, `require_pinned_ips`, and `validate_peer_ip`) before checking `pooled_entry` or calling `peer_cert_getter` / `request_sender`.
- **`FingerprintTCPConnector` (`connector.py`)**:
  - When `peer_address_policy is not None`, pass `use_dns_cache=False` to `super().__init__(...)` so stale aiohttp DNS entries never bypass policy evaluation.
  - Override `_resolve_host(self, host, port, traces=None)`:
    - Determine `logical_host = call_ctx.tls_identity_host if (call_ctx and call_ctx.tls_identity_host) else host`.
    - Substitute `pinned_ips` directly into `ResolveResult` entries (setting `family` to `AF_INET6` or `AF_INET` per IP version) with zero DNS calls; reject unpinned hostnames if `require_pinned_hostnames=True`; otherwise resolve via `super()._resolve_host(...)`.
    - Validate every candidate `entry["host"]` via `policy.validate_peer_ip(entry["host"], host=logical_host, port=port)` before returning (fail-closed before any TCP socket opens).
  - In `_create_direct_connection`: immediately after `super()._create_direct_connection(...)` and *before* `verify_transport_peer_certificate_async`, inspect `transp.get_extra_info("peername")`. If missing or rejected by `policy.validate_peer_ip(str(peername[0]), host=logical_host, port=port)`, close `transp` immediately and raise `PeerAddressBlockedError`.
  - In `connect()` (pooled reuse path): before returning a `pooled` socket from `VerifiedConnectionPool`, extract `peername[0]` from `pooled.protocol.transport` (falling back to `host` if IP literal, else fail-closed) and validate via `policy.validate_peer_ip(...)`; on rejection, `pooled.close()` and raise `PeerAddressBlockedError`.

### 3. Public Re-Exports and `find_affected_gateways(..., min_internal_prefix_len=...)`

- Export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` from `src/arodonata/__init__.py` (sorted in `__all__`). Keep all existing submodule exports untouched.
- Add `min_internal_prefix_len: int | None = None` to `ClientTopologyMixin.find_affected_gateways`, `TopologyService.find_affected_gateways`, and `policy_matcher.find_affected_gateways`:
  - Fail closed with `ValidationError` if `isinstance(min_internal_prefix_len, bool)` or `not isinstance(min_internal_prefix_len, int)` or not `0 <= min_internal_prefix_len <= 32`.
  - After loading `topo_entries` and applying network exclusions, if `min_internal_prefix_len is not None`, filter out only entries where `str(entry.topology_zone).lower() == "internal"` and `entry.ip_version == 4` and `(entry.ip_last_int - entry.ip_first_int + 1) > (1 << (32 - min_internal_prefix_len))`. Evaluating strictly on the integer address span handles both CIDRs (e.g. `10.0.0.0/8`) and non-CIDR ranges (e.g. `10.0.0.0-10.255.255.255` where `GatewayTopologyEntry.prefix_len` defaults to `32`). External entries (`0.0.0.0/0`), non-internal zones, and IPv6 entries are untouched.

### 4. Consumer Testing Kit & Port Conformance Suite (`src/arodonata/testing/`)

- **`FileReplayApiMock` Extensions (`replay_mock.py`, `_replay_dispatch.py`, `_replay_state.py`, `_emulator_models.py`)**:
  - Class-level default `_command_overrides: dict[str, CommandOverrideHandler] | None = None` (safe for `CustomDatasetReplayApiMock` skipping `super().__init__()`).
  - `ReplayCallContext(mgmt_name, command, payload, domain, sid, wait_for_task, mock)` frozen dataclass (`slots=True`, with `sid: str | None = field(repr=False)` so session identifiers never appear in `repr()`).
  - `register_command_override(command, handler)`: normalizes `command` via `validate_command_name`, validates `callable(handler)` (else `TypeError`), initializes `self._command_overrides` on instance if `None`, and registers handler.
  - `clear_command_overrides(command=None)`: removes one command or clears all overrides on the instance.
  - Dispatch order in `dispatch_api_call`: (1) `ApiContractChecker` (when `_enforce_api_contract` is `True`) -> (2) `command_overrides` lookup (returning `ApiCallResult`, wrapping `Mapping` via `cp_ok(dict(...))`, falling through on `None`, raising `TypeError` on invalid return type) -> (3) standard emulator dispatch.
  - **Snapshot / Restore / Reset Isolation**:
    - `ReplayStateSnapshot` adds `command_overrides: dict[str, CommandOverrideHandler] = field(default_factory=dict)` (shallow dict copy of handler references, since callables/closures cannot be `copy.deepcopy`-ed).
    - `capture_snapshot` stores `dict(mock._command_overrides or {})`.
    - `apply_snapshot` restores `mock._command_overrides = dict(snapshot.command_overrides)`.
    - `reset_mock_state` clears `mock._command_overrides = {}` (matching `_cli_overrides.clear()` / `_bundle_overrides.clear()`) so runtime command overrides never leak across tests.
  - `seed_domain_object(domain, collection_command, obj)`: validates `collection_command` (`validate_command_name`, must start with `"show-"`), resolves `dom_name = self._normalize_domain(domain)` (rejecting unknown domains or `"System Data"` with `ValueError`), deep-copies `obj`, allocates `uid` if absent, upserts into `self._domain_data[dom_name][clean_cmd]["objects"]` (creating `{"objects": [], "from": 0, "to": 0, "total": 0}` bucket if needed), updates `_node_uid_to_name` for `show-gateways-and-servers`, calls `_mark_domain_mutated(dom_name)` so `reset()` and `snapshot_state()`/`restore_state()` revert cleanly, and returns a deep copy of the stored dict.
- **Replay Client Factory (`src/arodonata/testing/kit.py`)**:
  - `make_replay_client(*, profile=None, mgmt_name="mds", api_key="test-replay-key", dataset_dir=DEFAULT_DATASET_DIR, mock=None, command_overrides=None, enforce_api_contract=None, engine=None, settings_overrides=None) -> ArodonataClient`:
    - When `mock is None`: constructs `FileReplayApiMock(dataset_dir=dataset_dir, profile=profile or MDSM_DEFAULT, enforce_api_contract=True if enforce_api_contract is None else enforce_api_contract)`.
    - When `mock is not None`: fails closed with `ValueError` if caller also passed a conflicting `profile` or `enforce_api_contract` differing from `mock`.
    - Applies `command_overrides` via `register_command_override(...)`.
    - Constructs `ArodonataSettings(mgmt_names=[mgmt_name], mgmt_servers=["127.0.0.1"], api_keys=[api_key], tls_trust="lab-memory", database_url="sqlite+aiosqlite:///:memory:", persist_sid_cache=False, **(settings_overrides or {}))` and returns `ArodonataClient(settings=settings, api=eff_mock, gateway_cli=eff_mock.cli_mock, engine=engine)`.
  - `replay_client(...)` async context manager delegates to `make_replay_client(...)` and runs `async with client: yield client`.
- **Port Conformance Suite (`src/arodonata/testing/conformance.py`)**:
  - `SshHostKeyConformanceScenario` frozen dataclass with deterministic test host/port/key/fingerprint fixtures (generated using `compute_ssh_host_key_fingerprint`).
  - `assert_gateway_transport_port_conformance(factory, *, supported_target=None, unsupported_target=None, failing_factory=None, cancelling_factory=None, identity_error_factory=None) -> None`: supports both sync and async factories, validates `GatewayTransportPort` runtime protocol, non-empty `name`, `supports_target`, `GatewayCliResult` structure, fail-closed error behavior, unmodified propagation of `asyncio.CancelledError` and `ServerIdentityError`, idempotent `await close()`, and end-to-end execution through `GatewayExecutionService.collect_gateway_commands(...)` with a `RawSshTarget`.
  - `assert_ssh_host_key_verifier_conformance(factory, *, mode="strict") -> None`: validates `SshHostKeyVerifier` runtime protocol, valid key acceptance (`None`), fail-closed `ServerIdentityError` on key mismatch / key-type mismatch / unknown host (`strict`) or post-TOFU key drift (`tofu`).

### 5. Shared-DB Seam Test, `ADR-005`, and Documentation Bundles

- Add `tests/unit/test_shared_db_coexistence.py` exercising a file-based SQLite WAL `AsyncEngine` (`tmp_path / "shared.db"`), pre-populated `app_tenants` / `app_jobs` tables, `ARODONATA_TABLE_NAMES` parity assertion against SQLite `sqlite_master`, WAL preservation, and exact baseline restoration of `external_engine.sync_engine.dispatch.connect` listener count after repeated `ArodonataClient(engine=external_engine)` lifecycles.
- Author `docs/adr/ADR-005-public-downstream-seams-and-testing-kit.md` (`Status: Accepted`) with explicit `## Rejected Alternatives` (private `ApiTransport` wrappers, hand-rolled `ArodonataClientLike` fakes, and subclassing `FileReplayApiMock` to mutate `_domain_data`), register it in `docs/adr/README.md`, and rebuild `docs-notebooklm/` and synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`.

## External Assumptions

- **`EA-T1` (unverified):** When `PeerAddressPolicy` is active, Check Point Management API HTTPS servers and front-end proxies accept hostname TLS SNI (`server_hostname`) on pinned-IP connections and present the certificate expected by `TrustPolicy`. Hostname SNI on IP-targeted connections is gated strictly on `self._peer_address_policy is not None` so existing deployments without `PeerAddressPolicy` preserve prior wire TLS behavior; local client SNI handling is tested in `tests/unit/test_peer_address_policy.py`, while live Check Point / reverse-proxy SNI verification remains tracked as `EA-T1` in `openspec/external-assumptions.yaml`.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Malformed `pinned_ips` and conflicting `peer_address_policy` raise `ConfigurationError`; disallowed peer IPs, unpinned hostnames under `require_pinned_hostnames=True`, poisoned dynamic CMA IPs, missing `peername`, and rejected pooled sockets raise `PeerAddressBlockedError(ServerIdentityError)` before any HTTP bytes are sent, with zero retries/failover; `asyncio.CancelledError` propagates unmodified; invalid `min_internal_prefix_len` raises `ValidationError`. |
| Trust / Secret / Auth Boundary | `PeerAddressPolicy` normalizes IPv4-mapped IPv6 and `%scope` suffixes, enforces pre-connect SSRF/DNS-rebinding defense in `_resolve_host` (before TCP socket creation), and runs post-connect `peername` and pooled-reuse checks before any HTTP request bytes are sent, while preserving hostname SNI (`server_hostname`) and keying `VerifiedConnectionPool` by SNI host; all `PeerAddressBlockedError` messages pass through `redact_sid()` and `ReplayCallContext.sid` uses `repr=False`; `FileReplayApiMock` `command_overrides` run strictly after `ApiContractChecker`. |
| Concurrency / Cleanup / Idempotency | `PeerAddressPolicy` is deeply immutable (`MappingProxyType` + tuples); `FingerprintTCPConnector` disables aiohttp DNS caching when a policy is active and re-validates pooled sockets on reuse; `replay_client()` always closes client/engine on exit or error; `FileReplayApiMock.reset()` clears runtime `_command_overrides` and reverts seeded objects; `DatabaseManager.close()` removes external SQLite `connect` listeners cleanly across repeated client lifecycles. |
| Real Seam Verification | Tested against real `FingerprintTCPConnector` + local asyncio TLS server (SNI + peername + pool reuse + `3xx` rejection), real `AMgmtClient`/`LoginCoordinator` with poisoned `show-domains` CMA IP, real `ArodonataClient` via `make_replay_client`/`replay_client` across `MDSM_DEFAULT`/`STANDALONE_SMS`/`MDSM_R82_CHANGES`, real `GatewayExecutionService` + built-in transports/verifiers in conformance tests, and real file-based SQLite WAL `AsyncEngine` with `app_*` tables. |
| ADR Trigger | ADR-005 (`docs/adr/ADR-005-public-downstream-seams-and-testing-kit.md`, `Accepted`, updating `docs/adr/README.md` and rebuilding `docs-notebooklm/04-capabilities-db-mcp-and-openspec.md`). |

## Risks / Trade-offs

- **[`aiohttp` `_resolve_host` private hook coupling]** Overriding `TCPConnector._resolve_host` relies on aiohttp's internal resolver contract (`ResolveResult` dict shape). → Mitigation: keep the override minimal and guarded by both pre-connect (`_resolve_host`) and post-connect (`peername`) checks plus unit tests against real local TLS sockets so any aiohttp upgrade breakage is caught immediately in CI.
- **[DNS cache disabled when `PeerAddressPolicy` is active]** Setting `use_dns_cache=False` on `FingerprintTCPConnector` when a policy is configured performs fresh resolution for unpinned hostnames. → Mitigation: `LoginCoordinator` already pins `PinnedTarget` IPs for the lifetime of a session, and `pinned_ips` short-circuits DNS entirely with zero lookup overhead.
- **[`FileReplayApiMock` subclass compatibility]** Legacy downstream subclasses (`CustomDatasetReplayApiMock`, `MmpReplayApiMock`) skip `super().__init__()` or access private internals. → Mitigation: use immutable `None` class-level defaults for `_command_overrides`, lazy dict initialization in `register_command_override()`, and preserve all existing private attribute names and helper signatures.
