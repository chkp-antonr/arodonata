# ADR-005: Public Downstream Seams and Consumer Testing Kit

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-TRANS-016, REQ-CLIENT-026, REQ-TOPO-036, REQ-ITEST-047, REQ-ITEST-048, REQ-CACHE-035, ADR-001, ADR-002

## Context

Downstream Check Point automation consumers (`MMP`, `MMP_v2`, and `FPCR_v2`) repeatedly coupled to private `arodonata` internals and hand-rolled test doubles: wrapping internal `ApiTransport` with ad-hoc `httpx` / `open_connection` shims for SSRF IP pinning (losing `VerifiedConnectionPool` reuse, `3xx` redirect rejection, and `ADR-001` no-resend protection), importing operational primitives from `arodonata.adapters.*`, shallow-copying `client._topology_service` to filter broad internal supernets, and authoring `ArodonataClientLike` fakes or `FileReplayApiMock` subclasses that mutate private `_domain_data`.

## Decision

Provide narrow, strictly additive public seams and an official Consumer Testing Kit so downstream consumers never import or patch private `arodonata` internals:

- **Native SSRF / Peer-IP Guard (`PeerAddressPolicy`, `PeerAddressBlockedError(ServerIdentityError)`)**: wired directly into `TrustPolicy`, `ArodonataClient`, `AMgmtClient`, `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` / `target_resolver` (enforced in the connector/transport layers above `VerifiedConnectionPool`, which keys pooled sockets per `tls_sni_host`). Normalizes IPv4-mapped IPv6 and `%scope` suffixes, resolves `pinned_ips` with zero DNS lookup, preserves hostname SNI (`server_hostname`), enforces pre-connect (`_resolve_host`), pooled-reuse, and post-connect (`peername`) checks, and blocks poisoned dynamic CMA/failover IPs fail-closed with zero retries.
- **Top-Level Downstream Re-Exports & Topology Supernet Filter**: officially export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` from `arodonata`; add span-based `min_internal_prefix_len: int | None = None` to `find_affected_gateways()`.
- **Consumer Testing Kit & Port Conformance Suite (`arodonata.testing`)**: export `make_replay_client()`, `replay_client()`, `ReplayCallContext`, `FileReplayApiMock.{register_command_override, clear_command_overrides, seed_domain_object}` (preserving `None` class-level defaults for legacy subclasses and clean isolation across `reset()` / `snapshot_state()` / `restore_state()`), and `arodonata.testing.conformance.{assert_gateway_transport_port_conformance, assert_ssh_host_key_verifier_conformance}`.
- **Shared-DB Coexistence Verification**: formally lock in external SQLite WAL `AsyncEngine` coexistence (`ARODONATA_TABLE_NAMES` parity, untouched foreign `app_*` tables, zero leaked SQLAlchemy `connect` listeners on `close()`).

## Rejected Alternatives

- **Letting downstream consumers wrap private `ApiTransport` with custom `request_sender` / `httpx` shims**: duplicates TLS probing and connection management in every consumer, silently bypasses `VerifiedConnectionPool`, `max_response_bytes` streaming caps, `3xx` redirect rejection, and `ADR-001` no-resend invariants, and breaks whenever internal transport signatures evolve.
- **Accepting hand-rolled `ArodonataClientLike` fakes and `_domain_data`-mutating mock subclasses in downstream test suites**: hides schema drift (`ADR-002`), session-isolation bugs, and `ServerProfile` quirks until live lab deployment, while creating brittle coupling to private emulator internals.
- **Adding a `static_only` boolean shortcut alongside `source_types` / `include_annotations` / `include_policy_inferred`**: introduces overlapping flag combinations and conflict surface when `min_internal_prefix_len` alone closes the sole gap in `find_affected_gateways()`.

## Consequences

- Downstream consumers (starting with `MMP_v2`) can delete custom transport wrappers and `ArodonataClientLike` fakes while staying 100% on public `arodonata` APIs.
- Existing editable consumers (`MMP`, `FPCR_v2`) remain unaffected because all additions are strictly backward-compatible and `FileReplayApiMock` keeps immutable class-level defaults.
- Any third-party `GatewayTransportPort` or `SshHostKeyVerifier` adapter can now validate compatibility against `arodonata`'s own conformance suite in CI.
