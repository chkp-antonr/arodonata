# ADR-003: Separating ServerKind from DomainTarget ADT

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-SESS-026, EA-S1, EA-D1

## Context

Check Point login and routing previously inferred server topology from magic domain strings (`"System Data"`, `"SMC User"`, `"Global"`) and synthetic UID prefixes (`"smc:"`) scattered across `LoginCoordinator`, `session_credentials`, `target_resolver`, and `client`. That conflated *what kind of server we are talking to* (MDSM vs. standalone SMS) with *which domain context we are targeting*, causing a real collision: a customer CMA domain on an MDS named `"SMC User"` was misclassified as a standalone SMS and logged in without a `domain` field.

## Decision

Split the two concepts into explicit types in `arodonata.core.domain_target`:

- `ServerKind` (`StrEnum`: `MDS`, `SMS`) represents the server topology, inferred from cached domain rows (`server_kind()`).
- `DomainTarget` (`SystemData | GlobalDomain | Cma | SmsLocal` frozen dataclasses) represents the domain context, produced by one classifier (`classify_domain_info` / `classify_domain_key`).

Public and port signatures keep `str` and existing cache keys stay byte-identical; classification happens once at session/routing entry points and branches use exhaustive `match` with `assert_never`. An AST guard in `tests/unit/test_architecture_boundaries.py` forbids reintroducing raw string or `smc:` prefix comparisons in migrated modules.

## Rejected Alternatives

- **Single `DomainTarget` union without `ServerKind`**: still leaves `"SMC User"` ambiguous between a standalone SMS and an MDS customer domain of the same name.
- **`Literal` strings or a flat `Enum` with an optional name field**: loses type-checked payload association (`Cma.name`) and weakens `mypy --strict` exhaustiveness checking.
- **Persist a new `server_kind` column in SQLite/PostgreSQL**: triggers a schema migration and cache invalidation for zero behavioral gain over classifying existing domain rows once at entry.

## Consequences

- Adding a new domain target variant produces immediate `mypy --strict` errors at every `match` site.
- Cold-start before domain discovery remains the single explicit fallback where `"SMC User"` maps to `SmsLocal` (`SCN-SESS-026-2`).
