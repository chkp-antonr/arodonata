# Spec Delta

## ADDED Requirements

### Requirement: Fail-Closed VSX Enrichment, Strict Session Cleanliness Probe, and Consistent Rulebase Snapshot Reads

**ID**: REQ-CACHE-028\
**Intent**: Prevent incomplete VSX enrichment, fail-open `show-session` text bypasses, skipped lock-contended VSX reconciles, and torn multi-table rulebase reads from corrupting shared cache state.\
**Non-goals**: Changing `DomainSyncCoordinator` locking order (`REQ-CACHE-003`, `REQ-CACHE-004`).

VSX `show-generic-objects` enrichment SHALL ignore only explicit unsupported-class responses (propagating transport, auth, and server errors), cross-domain VSX reconciliation SHALL persist a pending marker when lock-contended, `verify_session_clean()` SHALL fail closed on every `show-session` failure, and `get_domain_rulebase()` reads SHALL execute inside a consistent snapshot transaction.

#### Scenario: SCN-CACHE-028-1 — Transient VSX generic-object failures do not commit status='ok' and contended VSX reconcile retries

- **GIVEN** a VSX domain where `show-generic-objects` encounters a transient timeout/5xx error (vs explicit unsupported-class response), OR cross-domain VSX reconcile hits `LockAcquisitionError`
- **WHEN** `refresh_assets()` runs across domains
- **THEN** transport, auth, and 5xx `show-generic-objects` failures SHALL propagate (recording `status="failed"` rather than `status="ok"`) while explicit unsupported-class responses remain tolerated
- **AND** lock-contended cross-domain VSX reconciliation SHALL record a per-management pending marker so a subsequent `refresh_assets()` executes reconciliation even when `wrote_any` is `False`

#### Scenario: SCN-CACHE-028-2 — verify_session_clean fails closed on command_not_found, unknown command, and not implemented errors

- **GIVEN** a `show-session` response returning `success=False` with `"command_not_found"`, `"unknown command"`, or `"not implemented"` error text
- **WHEN** `DomainSyncCoordinator` or topology refresh calls `verify_session_clean()` before writing shared cache tables
- **THEN** `verify_session_clean()` SHALL raise `DirtySessionError` with `sid`s redacted rather than returning silently

#### Scenario: SCN-CACHE-028-3 — Rulebase cache reads execute in a consistent snapshot transaction

- **GIVEN** concurrent `replace_domain_rulebase()` writes and `get_domain_rulebase()` / `get_domain_rulebase_packages()` reads
- **WHEN** the reader loads package layers, layers, sections, and rules
- **THEN** all `SELECT` statements SHALL run within one consistent snapshot transaction (`REPEATABLE READ` read-only on PostgreSQL / explicit `BEGIN` on SQLite) so mixed old/new rulebase snapshots cannot be returned
