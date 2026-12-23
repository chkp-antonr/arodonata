# Architecture Decision Records (ADRs)

**Status:** Active · **Scope:** Durable architectural decisions in Arodonata v2

This directory records architectural decisions that are expensive to reverse, define isolation boundaries, or reject an obvious simpler alternative. OpenSpec specifications under `openspec/specs/` remain the source of truth for behavior; ADRs record *why* a design boundary was chosen over simpler options.

## When to Write or Update an ADR

Create or update `docs/adr/ADR-NNN-<slug>.md` (and cite it in the `ADR Trigger` row of `design.md`) whenever a change:

1. Alters a public contract or architectural isolation boundary;
2. Rejects the obvious simpler solution;
3. Takes a decision that is expensive to roll back; or
4. Reverses a prior ADR (mark the replaced record `Superseded by ADR-NNN`).

## Status Grammar

- `Proposed` – design intent recorded ahead of implementation; excluded from knowledge bundles.
- `Accepted` – ratified and in force; automatically included in `docs-notebooklm/04-capabilities-db-mcp-and-openspec.md`.
- `Superseded by ADR-NNN` – replaced by a newer record (must name an existing `ADR-NNN`); excluded from knowledge bundles.

Validated in CI by `uv run python scripts/check_contracts.py`.

## Index

| ID | Title | Status |
| --- | --- | --- |
| [ADR-001](ADR-001-no-resend-after-request-sent.md) | No Resend After `request_sent=True` and the `LoginCoordinator` Exception | Accepted |
| [ADR-002](ADR-002-replay-schema-contract-gate.md) | `FileReplayApiMock` Schema Contract Gate and `ApiPort` Double Ratchet | Accepted |
| [ADR-003](ADR-003-server-kind-separate-from-domain-target.md) | Separating `ServerKind` from `DomainTarget` ADT | Accepted |
| [ADR-004](ADR-004-cache-query-isolation.md) | Cache Query Isolation via `ObjectQuery`, `ServiceQuery`, and `RawFilter` | Accepted |
| [ADR-005](ADR-005-public-downstream-seams-and-testing-kit.md) | Public Downstream Seams and Consumer Testing Kit | Accepted |
| [ADR-006](ADR-006-algebraic-transport-errors-and-strict-2xx-json.md) | Algebraic Transport Errors, Strict 2xx JSON Parsing, and Fast-Fail Task Polling | Accepted |
| [ADR-007](ADR-007-rulebase-hardening-and-cache-fail-closed.md) | Rulebase Algebraic Types, Fail-Closed Paging/Cache Policy, and Reference Filter Semantics | Accepted |
| [ADR-008](ADR-008-reports-hardening-and-contract-schema-v2.md) | Change Reports Hardening, Algebraic Types, `known_sids` Hygiene, and Contract Schema v2 | Accepted |
| [ADR-009](ADR-009-topology-ipv6-invariants-and-interval-algebra.md) | Topology IPv6 Invariants, Interval Algebra, and `TopologyService` Contract | Accepted |
| [ADR-010](ADR-010-gateway-exec-hardening-and-ssh-contracts.md) | Gateway Execution Hardening, Safe SSH Retry/TOFU Boundaries, and v2 Contracts | Accepted |
| [ADR-011](ADR-011-cpcrud-write-session-hardening-and-contracts.md) | CPCRUD and WriteSession Hardening, Algebraic Lifecycle, and v2 Contracts | Accepted |
| [ADR-012](ADR-012-topology-targeted-bfs-object-loading.md) | Targeted BFS Object Loading in `TopologyService` and Streaming Cache Hydration | Accepted |
| [ADR-013](ADR-013-shared-object-and-service-deduplication.md) | Cross-CMA Shared Object and Service Deduplication Storage | Accepted |
| [ADR-014](ADR-014-cross-domain-vsx-execution-domain-and-l2-switch-boundary.md) | Cross-Domain VSX CPRID Execution Domain Boundary and L2 Switch Classification | Accepted |
| [ADR-015](ADR-015-routing-defined-topology-semantics-and-hybrid-prediction.md) | Routing-Defined Topology Semantics and Hybrid Static+Live Prediction | Accepted |
| [ADR-016](ADR-016-zero-listener-external-sqlite-connection-init.md) | Zero-Listener Lazy Per-Connection Initialization on External SQLite Engines | Accepted |
| [ADR-017](ADR-017-standalone-replay-mock-boundary-overlays-and-hooks.md) | Standalone Replay Mock Boundary, Overlays, Transport Profiles, and Extension Hooks | Accepted |
| [ADR-018](ADR-018-resumable-sql-pushed-legacy-shared-cache-migration.md) | Resumable SQL-Pushed Legacy Shared-Cache Migration | Accepted |
| [ADR-019](ADR-019-dispatch-phase-gated-adhoc-fallback-and-bounded-streaming-refusal.md) | Dispatch-Phase-Gated Ad-Hoc Transport Fallback and Pre-Dispatch Bounded-Streaming Refusal | Accepted |

## Template (35–50 lines)

```markdown
# ADR-NNN: Short Decision Title

**Status:** Proposed · **Date:** YYYY-MM-DD · **Related:** REQ-..., EA-...

## Context

One short paragraph on the problem, constraint, or failure mode.

## Decision

Concrete boundary or invariant adopted.

## Rejected Alternatives

- **Simpler option A**: why it fails or leaks a hazard.
- **Simpler option B**: why it was rejected.

## Consequences

- Trade-offs, follow-up obligations, and enforcement gate.
```
