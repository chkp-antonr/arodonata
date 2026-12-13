# Proposal

## Why

Downstream consumers (`MMP`, `MMP_v2`, and `FPCR_v2`) currently rely on private `arodonata` internals and hand-rolled test doubles to solve four recurring integration needs: SSRF/peer-IP pinning (`MMP_v2`'s 187-line `pinned_transport.py` wrapping internal `ApiTransport`), importing core operational primitives (`ARODONATA_TABLE_NAMES`, `extract_task_ids`, `TaskWaiter`, `TrustPolicy`, `TrustStore`) from `arodonata.adapters.*`, shallow-copying `client._topology_service` in `FPCR_v2` to filter broad internal supernets, and building ad-hoc `ArodonataClientLike` fakes or subclassing `FileReplayApiMock` to mutate `_domain_data`. Establishing clean, supported public seams and an official Consumer Testing Kit in `arodonata_v2` removes private coupling and readies `MMP_v2` (and all consumers) to run strictly against public APIs without breaking existing editable consumers.

## What Changes

- **Public SSRF / Peer-IP Guard (`PeerAddressPolicy` and `PeerAddressBlockedError`)**:
  - Introduce `PeerAddressBlockedError(ServerIdentityError)` in `arodonata.core.errors` so peer-IP/SSRF rejections fail closed with zero retries and zero failover across `ApiTransport`, `FingerprintTCPConnector`, `LoginCoordinator`, `TaskWaiter`, and `SessionCleaner`.
  - Introduce frozen `PeerAddressPolicy(peer_ip_validator, pinned_ips, require_pinned_hostnames)` accepted by `TrustPolicy`, `ApiTransport`, `AMgmtClient`, and `ArodonataClient` (raising `ConfigurationError` on conflicting policy instances).
  - Enforce peer-IP validation and `pinned_ips` resolution inside `target_resolver.py` / `LoginCoordinator`, `FingerprintTCPConnector` (pre-connect `_resolve_host`, pooled-socket reuse check in `connect()`, and post-connect `peername` check), and `ApiTransport` (preserving original hostname SNI via `server_hostname` on `aiohttp` requests and running the policy check before `peer_cert_getter`/`request_sender` on custom senders).
  - Validate and normalize all IP literals inside `pinned_ips` at `PeerAddressPolicy` construction time, and block forbidden dynamic CMA/domain IPs returned by `show-domains` / MDS failover.
- **Public Downstream Re-Exports and Topology Supernet Filter**:
  - Officially export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` from top-level `arodonata` (`src/arodonata/__init__.py`).
  - Add optional `min_internal_prefix_len: int | None = None` to `find_affected_gateways` (`ArodonataClient`, `TopologyService`, and `policy_matcher.py`) to filter broad `internal` IPv4 supernets while preserving `external` (`0.0.0.0/0`) entries and existing behavior when omitted.
- **Consumer Testing Kit and Port Conformance Suite (`arodonata.testing`)**:
  - Add `make_replay_client(...) -> ArodonataClient` (sync factory) and `replay_client(...)` (async context manager yielding `ArodonataClient`) backed by `FileReplayApiMock`, in-memory SQLite, selectable `ServerProfile`, optional `command_overrides`, and `enforce_api_contract=True` by default.
  - Add public `FileReplayApiMock` extension hooks: `ReplayCallContext`, `register_command_override(command, handler)`, `clear_command_overrides(command=None)`, and `seed_domain_object(domain, collection_command, obj)` with safe class-level defaults (`_command_overrides = None`) preserving backward compatibility with legacy subclasses (`CustomDatasetReplayApiMock`, `MmpReplayApiMock`) and clean isolation across `reset()`, `snapshot_state()`, and `restore_state()`.
  - Add `arodonata.testing.conformance` (re-exported from `arodonata.testing`) with `assert_gateway_transport_port_conformance(...)` and `assert_ssh_host_key_verifier_conformance(...)`.
- **Shared-DB Coexistence Seam Verification and ADR-005**:
  - Add a dedicated shared-DB coexistence test verifying external SQLite WAL `AsyncEngine` sharing with foreign `app_*` tables, exact `ARODONATA_TABLE_NAMES` parity, and zero leaked SQLAlchemy `connect` event listeners after `client.close()`.
  - Author `docs/adr/ADR-005-public-downstream-seams-and-testing-kit.md` (`Accepted`) documenting why private `ApiTransport` wrappers and `ArodonataClientLike` fakes are rejected, update `docs/adr/README.md`, and rebuild `docs-notebooklm/` and synced plugin references.

## Capabilities

### New Capabilities

None – all additions extend existing durable SDK capabilities without introducing a duplicate spec domain.

### Modified Capabilities

- `transport-and-tls`: Add `PeerAddressPolicy`, `PeerAddressBlockedError`, pre-connect/post-connect/pooled-reuse peer-IP validation, `pinned_ips` resolution without DNS rebinding, hostname SNI preservation, and dynamic MDS/CMA IP blocking (`REQ-TRANS-016`).
- `client-and-facade`: Re-export downstream primitives (`ARODONATA_TABLE_NAMES`, `extract_task_ids`, `TaskWaiter`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, `PeerAddressBlockedError`) from top-level `arodonata` and wire `peer_address_policy` through `ArodonataClient` / `AMgmtClient` / `TrustPolicy` (`REQ-CLIENT-026`).
- `gateway-topology`: Add optional `min_internal_prefix_len` filtering to `find_affected_gateways` while preserving external `0.0.0.0/0` entries (`REQ-TOPO-036`).
- `integration-testing-and-examples`: Add `make_replay_client`, `replay_client`, `FileReplayApiMock` command override / object seeding hooks (`REQ-ITEST-047`), and the provider-supplied port conformance suite for `GatewayTransportPort` and `SshHostKeyVerifier` (`REQ-ITEST-048`).
- `cache-and-sync`: Formalize and verify shared-DB coexistence invariants on external SQLite WAL engines with foreign `app_*` tables, `ARODONATA_TABLE_NAMES` accuracy, and SQLAlchemy listener cleanup (`REQ-CACHE-035`).

## Impact

- **Affected modules**: `src/arodonata/__init__.py`, `src/arodonata/core/errors.py`, `src/arodonata/adapters/checkpoint/{tls.py,connector.py,transport.py,target_resolver.py,sessions.py,client.py,__init__.py}`, `src/arodonata/client/{__init__.py,_base.py,topology.py}`, `src/arodonata/core/services/topology/{service.py,policy_matcher.py}`, `src/arodonata/testing/{__init__.py,replay_mock.py,_replay_dispatch.py,_replay_state.py,_emulator_models.py,kit.py,conformance.py}`, `docs/adr/`, `docs-notebooklm/`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references/`.
- **Backward compatibility**: Strictly additive. All existing editable consumers (`MMP`, `FPCR_v2`) continue working without breaking imports, signatures, or `FileReplayApiMock` subclass defaults.
- **External assumptions**: `none` – all changes are internal SDK seams, transport guards, and testing infrastructure with no new Check Point server behavior assumptions.
