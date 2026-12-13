# Spec Delta

## ADDED Requirements

### Requirement: Top-Level Downstream Seam Re-Exports and PeerAddressPolicy Wiring

**ID**: REQ-CLIENT-026\
**Intent**: Eliminate downstream imports from private `arodonata.adapters.*` modules by exporting frequently needed storage, task-polling, and TLS/SSRF primitives from top-level `arodonata` and wiring `peer_address_policy` cleanly through the client composition root.\
**Non-goals**: Removing existing imports from `arodonata.adapters.*` or `arodonata.client` (full backward compatibility for editable consumers MUST be preserved).

Top-level `arodonata` (`src/arodonata/__init__.py` and `__all__`) SHALL officially export `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError`. `ArodonataClient` and `AMgmtClient` SHALL accept keyword-only `peer_address_policy: PeerAddressPolicy | None = None`, inherit `trust_policy.peer_address_policy` when omitted, and reject conflicting policies with `ConfigurationError`.

#### Scenario: SCN-CLIENT-026-1 — Top-level arodonata exports downstream primitives in `__all__` without adapter imports

- **WHEN** a downstream consumer imports `ARODONATA_TABLE_NAMES`, `TaskWaiter`, `extract_task_ids`, `TrustPolicy`, `TrustStore`, `PeerAddressPolicy`, `PeerIpValidator`, and `PeerAddressBlockedError` directly from `arodonata`
- **THEN** every symbol SHALL resolve to its canonical implementation and appear in `arodonata.__all__`
- **AND** existing imports from `arodonata.client`, `arodonata.adapters.checkpoint`, and `arodonata.adapters.storage` SHALL remain unchanged and functional

#### Scenario: SCN-CLIENT-026-2 — ArodonataClient propagates peer_address_policy into TrustPolicy, ApiTransport, and LoginCoordinator

- **GIVEN** a `PeerAddressPolicy` passed either directly to `ArodonataClient(peer_address_policy=...)` or embedded in `TrustPolicy(peer_address_policy=...)`
- **WHEN** `ArodonataClient` constructs its default `AMgmtClient` and `ApiTransport`
- **THEN** the active `ApiTransport`, `FingerprintTCPConnector`, and `LoginCoordinator` SHALL share that exact `PeerAddressPolicy` instance without requiring callers to construct or inject a custom `ApiTransport`

#### Scenario: SCN-CLIENT-026-3 — ArodonataClient rejects conflicting peer_address_policy between client, trust_policy, and transport

- **GIVEN** two unequal `PeerAddressPolicy` instances `policy_a` and `policy_b`
- **WHEN** a caller constructs `ArodonataClient(trust_policy=TrustPolicy(..., peer_address_policy=policy_a), peer_address_policy=policy_b)` or passes an explicit `transport` carrying a differing `peer_address_policy`
- **THEN** `ArodonataClient.__init__()` SHALL raise `ConfigurationError` fail-closed
