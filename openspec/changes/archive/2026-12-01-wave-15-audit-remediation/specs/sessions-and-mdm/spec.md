# Spec Delta

## ADDED Requirements

### Requirement: LoginGate Cooldown-Aware Lock TTL and Row-Scoped SID Eviction

**ID**: REQ-SESS-019\
**Intent**: Prevent distributed `LoginGate` locks from expiring mid-throttle cooldown and prevent legacy NULL-identity cache rows from wildcard-wiping other administrators' shared read-only SIDs.\
**Non-goals**: Login throttle backoff semantics (`REQ-SESS-006`) or concurrency slot FIFO queues (`REQ-SESS-007`).

`LoginGate` distributed lock TTL SHALL account for `login_throttle_window` alongside connection and login timeouts, and post-acquire cooldown waits SHALL NOT hold an expiring distributed gate lock across the throttle sleep. `evict_sid()` SHALL NEVER perform an implicit cross-identity wildcard delete when `auth_identity=None`; `auth_identity=None` SHALL delete only legacy `auth_identity IS NULL` rows, and session logout/keepalive/cleanup paths SHALL evict matched rows by primary key.

#### Scenario: SCN-SESS-019-1 — LoginGate lock TTL covers login_throttle_window and avoids expiring mid-cooldown

- **GIVEN** a client configured with an elevated `login_throttle_window` (e.g., `180s`) and a distributed `LockPort`
- **WHEN** `LoginGate` is constructed and a queued login encounters a post-acquire throttle cooldown
- **THEN** the `LoginGate` distributed lock TTL SHALL include `login_throttle_window` (distinct from request slot locks)
- **AND** any post-acquire cooldown wait SHALL release the distributed lock before sleeping and re-acquire within the remaining wait budget so concurrent workers cannot reclaim an expired gate lock mid-login

#### Scenario: SCN-SESS-019-2 — Evicting with auth_identity=None or a legacy NULL-identity row preserves sibling principals' cached SIDs

- **GIVEN** a domain's `sid_cache` containing both a legacy `auth_identity=None` row and identity-scoped rows for administrators `alice` and `bob`
- **WHEN** `evict_sid(mgmt_name, domain_name, auth_identity=None)` is called directly OR logout, keepalive failure, or cleanup failure evicts the legacy row's SID
- **THEN** eviction SHALL delete only the legacy `auth_identity IS NULL` / matched primary-key row rather than executing a domain-wide cross-identity wildcard delete
- **AND** `alice` and `bob`'s identity-scoped cached SIDs for the same domain SHALL remain intact
