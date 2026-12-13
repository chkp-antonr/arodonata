# Design

## Context

<!-- Current state and constraints that shape the approach. See proposal.md for motivation - don't restate it -->

## Goals / Non-Goals

**Goals:**
<!-- What this design aims to achieve -->

**Non-Goals:**
<!-- What is explicitly out of scope -->

## Decisions

<!-- Key design decisions with rationale and alternatives considered -->

## External Assumptions

<!-- Register entries in openspec/external-assumptions.yaml, or state "None – this change relies on no Check Point server behavior." -->

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |

## Adversarial Checklist

<!-- Answer every axis in one line. ADR Trigger: "Not required" or one or more ADR-NNN identifiers (free-text notes allowed), each existing under docs/adr/. -->

| Axis | Answer |
| --- | --- |
| Fail-Closed | <!-- empty {}, "", errors, CancelledError mid-operation --> |
| Trust / Secret / Auth Boundary | <!-- str/repr/logs, TLS, RBAC, injection --> |
| Concurrency / Cleanup / Idempotency | <!-- locks, double discard, races --> |
| Real Seam Verification | <!-- which real contract/profile, not a home-made mock, proves it --> |
| ADR Trigger | <!-- ADR-NNN or Not required --> |

## Risks / Trade-offs

<!-- Known risks and trade-offs -->
