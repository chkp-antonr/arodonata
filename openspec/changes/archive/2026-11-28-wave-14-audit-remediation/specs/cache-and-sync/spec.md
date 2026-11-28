# Spec Delta

## ADDED Requirements

### Requirement: Fail-Fast Non-Transient Lock Errors, Bounded Incremental Sync, Cooldown Preservation, and Multi-Domain Queries

**ID**: REQ-CACHE-023\
**Intent**: Prevent non-transient DB faults from causing 15-minute lock spin-waits, bound smart-fast show-changes polling, honor discovery failure cooldowns after invalidation, and honor domains filters in query_objects.\
**Non-goals**: Altering distributed lock table DDL (`REQ-CACHE-003`) or smart-fast object-type change detection rules (`REQ-CACHE-005`).

Distributed lock operations MUST re-raise non-transient database errors immediately instead of treating them as lock contention. Per-server domain invalidation MUST still honor the 5-second failure cooldown after a subsequent `show-domains` failure. `smart-fast` incremental sync MUST enforce a bounded `show-changes` page ceiling before falling back to full reload. `query_objects()` MUST apply `domains=[...]` across `aggregate="describe"` and multi-domain list/count queries.

#### Scenario: SCN-CACHE-023-1 — Non-transient lock DB errors fail fast and post-invalidation discovery errors honor cooldown

- **GIVEN** a non-transient database error on `arodonata_distributed_locks` or a failing `show-domains` call immediately following `invalidate_domain(mgmt_name, None)`
- **WHEN** `LockPort.lock()` runs or subsequent `smart` calls invoke `DomainService` within 5 seconds
- **THEN** non-transient lock database errors SHALL propagate immediately without spinning for `login_max_wait` or masking sync errors as `skipped_domains`
- **AND** `DomainListRefreshTracker` SHALL honor the 5-second failure cooldown even while the server was previously invalidated

#### Scenario: SCN-CACHE-023-2 — Smart-fast show-changes pagination enforces a page ceiling and falls back to full reload

- **GIVEN** a warm domain where concurrent publishing of untracked entities produces many `show-changes` pages keeping tracked delta count below `max_incremental_changes`
- **WHEN** `refresh_objects(..., mode="smart-fast")` or `refresh_services(..., mode="smart-fast")` runs
- **THEN** incremental sync SHALL abort pagination once the `show-changes` page cap is reached and fall back to an atomic type-scoped full reload

#### Scenario: SCN-CACHE-023-3 — query_objects honors domains filter in describe and when domain_name is also supplied

- **GIVEN** cached inventory across `"Domain1"`, `"Domain2"`, and `"Domain3"`
- **WHEN** `query_objects()` is called with `domains=["Domain1", "Domain2"]` and `aggregate="describe"`, or with `domain_name="Domain1", domains=["Domain1", "Domain2"]`
- **THEN** `describe` SHALL evaluate cold-cache state and aggregate totals strictly across `"Domain1"` and `"Domain2"`
- **AND** list/count queries SHALL return rows from both `"Domain1"` and `"Domain2"` rather than dropping sibling domains
