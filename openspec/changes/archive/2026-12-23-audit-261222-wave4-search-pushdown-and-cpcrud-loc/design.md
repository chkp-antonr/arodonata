# Design: Audit 261222 Wave 4 – Search SQL Pushdown & CPCRUD Module LOC Compliance

## Context

Wave 4 closes the two remaining confirmed findings of `docs/_audit_/2612221203-deep-audit.md`
(`DA-017`, `DA-018`) in the isolated worktree `_tmp/worktree-audit-261222-wave4` off
`master_v2 @ 01cd0c3`. Constraints: `REQ-CPCRUD-037` keeps the 700 LOC ceiling unchanged, no public
`SearchService`/`CPCRUDService`/`differ`/`expressions` signature may change, downstream `MMP_v2`,
`FPCR_v2`, and `MMP` imports must keep working, and the existing composite-identifier unit
expectations in `tests/unit/test_search_service.py` (`name_pattern="mds1:Corp:h-local-1"` matching
`object_id`, `"mds1:Corp:https"` matching `service_id`) must not regress.

## Decisions

### D1 – Always push structured predicates in `query_objects_impl()` (DA-017)

`query_objects_impl()` always builds one `ObjectQuery` and one `ServiceQuery` (instead of only when
`raw_filters` is set) and passes them via `query=`/`get_objects(query=...)` and
`get_services(query=...)`. Every pushed predicate MUST be a superset of (or identical to) the
Python predicate in `_apply_query_filters()` so the post-pushdown Python filter stays authoritative
and nothing that used to be returned can disappear:

- `types`, `mgmt_name`, `domain_name`/`domains`, `raw_filters`: already pushed (unchanged).
- `tags`: pushed only when non-empty (`tags=[]` is ignored by `_apply_query_filters` but would
  short-circuit the cache query to empty). `tags` forces `needs_post_filter=True`, so the cache
  stream evaluates `matches_object_query`/`matches_service_query` row-by-row and applies
  `offset`/`limit` after matching – the `scan_cap + 1` cap then counts only matching rows (no
  silent truncation, fail-closed preserved).
- `port`: pushed as `str(port).strip()` when `port is not None`; identical predicate to
  `_apply_query_filters` (exact string compare against `CPService.port`; SQL `NULL` and Python
  `None` both fail an equality test against any non-empty/empty string identically).
- `protocol`: pushed as `str(protocol).strip().lower()` only when the cleaned value is non-empty;
  SQL `LOWER(protocol) = :p` equals the Python `(protocol or "").lower() == p` for non-empty `p`.
  An empty cleaned value is skipped so rows with SQL `NULL` protocol (which
  `_apply_query_filters` keeps for `protocol=""`) are never under-fetched.
- `name_pattern`: the search-level predicate matches any of `name`, composite `id`, or composite
  `object_id`/`service_id` (case-insensitive substring or `*`/`?` glob), while the cache compiler
  previously matched `name` only. Pushing a name-only predicate would silently drop composite-ID
  matches (a regression already pinned by unit tests), so the cache layer gains identifier-column
  parity (D2) and `query_objects_impl()` pushes `name_pattern.strip()` only when it is non-empty
  AND does not contain `[` or `\` while also containing `*` or `?` (those patterns make SQL `LIKE`
  and `fnmatch` diverge; they keep today's Python-only behavior, which is already the
  fail-closed-cap behavior for non-pushable predicates).
- Multi-scope queries with `port`/`protocol`: `resolve_query_scopes()` already narrows the entity
  scopes; the asset branch is unchanged (assets keep the Python filters and the scan cap).
- WriteSession overlays: `apply_context_overlay()` still runs after the cache read, so staged items
  stay visible and are then filtered by `_apply_query_filters()` exactly as today; the scan cap
  bounds the DB scan only.
- Overlay base-row safety (Gate A F2, verified false positive): `SessionOverlay.apply_to_objects/
  apply_to_services` materialize every staged upsert through the trailing `_upserted_*` loop even
  when the SQL pushdown excluded the pre-edit base row, and staged entries are complete models
  (`record_object_upsert` stores the full `CPObject`/`CPService`), so the merged final state is
  identical with or without the stale base row, and `_apply_query_filters()` then evaluates the
  final state. A pinned regression covers edited staged items whose stale base is excluded by the
  pushed `port`/`tags` predicates.

### D2 – Identifier-column parity for cache `name_pattern`

Opt-in via a new `CacheQueryBase.match_identifiers: bool = False` field: existing
`ObjectQuery`/`ServiceQuery` consumers keep byte-identical `name_pattern` semantics (no public
behavior change, no ADR trigger); `query_objects()` sets `match_identifiers=True`.

`compile_object_query`/`compile_service_query` push `name_pattern` as
`LOWER(name) LIKE :p OR LOWER(id) LIKE :p OR LOWER(comp_id) LIKE :p` per branch (`comp_id` =
`object_id`/`service_id` on the local branch; on the shared branch, where the projection keeps
`object_id`/`service_id` empty, the concatenation
`COALESCE(mgmt_name, '') || ':' || COALESCE(domain_name, '') || ':' || COALESCE(name, '')`
reproduces the colon-joined composite the model recomputes on hydration (`format_composite_id`
is plain `":".join`; a pinned parity test runs every shared/Global-projected pattern case through
SQL and the evaluator). The SQLite non-ASCII fallback keeps `needs_post_filter=True`, and the pure-Python
evaluator `_matches_base_query()` checks the same candidate set (`name`, `id`, `object_id`/
`service_id`), keeping SCN-CACHE-033-1 1-to-1 parity; the property-oracle reference evaluator is
updated in lockstep. This is additive: every pattern that matched `name` before still matches, and
cache consumers gain the composite-ID matches the storage rows legitimately carry.

Pushdown-side case-folding guard (Gate A F3): Python `str.lower()` folds characters SQLite
`LOWER()` leaves intact (Kelvin sign, dotted capital I), so `query_objects()` pushes `name_pattern`
only when `name_pattern.strip().isascii()` (pattern-side folds like `İ` never reach SQL `LIKE`);
the residual data-side divergence (non-ASCII codepoints in entity names folding to ASCII) already
existed between the Python-only search filter and the cache evaluator for every SQLite
`name_pattern` query and is accepted and documented here rather than silently widened; PostgreSQL
`LOWER()` behavior additionally depends on ICU collation, which the search pushdown inherits the
same way raw `names`/`uids` pushdown already does.

`port`/`protocol` need no format validation before pushdown: `ServiceQuery` validators accept any
`str` (no numeric-range grammar), and the SQL equality predicate is exactly the Python
`item.port == p_clean` / `(item.protocol or "").lower() == proto_clean` predicate, including the
empty-string and `NULL` edge cases (Gate A F6 verified false positive).

### D3 – Scan-cap semantics preserved

`_enforce_scan_cap()` is unchanged. Pushed + post-filtered rows count toward `scan_cap + 1`, so
`> cap` genuinely matching rows still raise `ValidationError` fail-closed, while `> cap`
non-matching rows with one match now return the match (the `SCN-CACHE-024-2` contract the audit
found violated).

Post-filter streams (`tags`, non-ASCII SQLite `name_pattern`, `any_*` operators) remain the
spec-sanctioned pre-`limit` evaluation path (`SCN-CACHE-033-1`: "safe post-filtering prior to
offset/limit"), bounded in memory by streaming + per-row expunge (`INV-CACHE-004`). Because
`query_objects()` previously capped even the *examined* rows at `scan_cap + 1`, `query_objects()`
additionally sets a bounded examined-row budget on pushed queries so sparse-match scans fail
closed instead of scanning arbitrarily: `max_scanned_rows = (scan_cap + 1) * 50` (new optional
`CacheQueryBase` field; enforced inside the stream loop only when `needs_post_filter=True`;
existing consumers that leave it `None` keep today's unlimited stream semantics).

### D4 – CPCRUD decomposition with byte-identical public surface (DA-018)

`differ.py` keeps `compute_object_diff`, `compute_service_diff`, `compute_rule_diff`,
`validate_non_blank_rule_items`, `DiffSafetyError`, `resolve_member_reference`,
`parse_existing_member_entries`, and its exact `__all__`; helpers move to `_differ_members.py`
(member/`groups` parsing and member-delta diff), `_differ_objects.py` (host/network/range/
application-site/URL-list/common-metadata diffs), `_differ_rules.py` (rule cell list diff + blank
item guards), `_differ_policy_rules.py` (NAT/action/track/access/HTTPS/Threat specifics).
`expressions.py` keeps all eight public functions and its exact `__all__`; internals move to
`_expressions_common.py` (shared regexes/constants and custom-name/port/CSV/parenthesized-app-site/
bare-IPv6 guards), `_expressions_domains.py` (domain validation, wildcard normalization, app-site
parsing), `_expressions_ranges.py` (IPv4/IPv6 range tokens), `_expressions_services.py`
(service shorthand), `_expressions_objects.py` (object + inline group parsing kept in one module
because `expand_group_expression` and `parse_object_expression` are mutually recursive – splitting
them would require import cycles or function-level import hacks). Import direction is strictly
siblings inward (objects -> groups/domains/ranges/common), no cycles. Neither module uses `@traced`
or a logger today; no identity to preserve beyond function identity, which re-export keeps
byte-identical (`from arodonata.cpcrud._differ_members import resolve_member_reference as ...`).

### D5 – Dynamic LOC gate

`test_wave5_compat_imports_logger_traced_parity_and_loc_limits()` replaces the static cpcrud file
list with `sorted((_SRC_ROOT / "cpcrud").glob("*.py"))`, asserts every module is `<= 700` LOC,
keeps the existing `rulebase/` and `reports/` lists, and adds `is`-identity assertions for
`differ`/`expressions` re-exports through `arodonata.cpcrud`. The ceiling stays 700 (`<= 650`
target achieved: every new sibling is well under 400 LOC).

## Risks & Mitigations

- Cache `name_pattern` widening changes cache-level query results for patterns matching composite
  identifiers (strictly more rows; documented by `REQ-CACHE-040`). Property oracle + compiler/
  evaluator parity tests guard 1-to-1 equivalence.
- `needs_post_filter` streams lose SQL `LIMIT` by design (stream stops at `limit` matched rows);
  memory stays bounded by streaming + expunge (`INV-CACHE-004`).
- Decomposition drift: identity assertions + full existing differ/expressions suites run unchanged.

## External Assumptions

None (`check_external_assumptions.py` remains green). This change touches no Check Point API
command, payload, response shape, session mode, or live-lab behavior; it is a local cache-query
pushdown and an internal module decomposition. No new `EA-*` registry entries are required.

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | Scan cap still raises `ValidationError` for `> cap` genuinely matching rows; new `max_scanned_rows` budget fails closed on sparse post-filter scans; every pushdown guard (`tags` non-empty, `port` string pass-through, `protocol` non-empty cleaned, `name_pattern` ASCII + no `fnmatch` class/backslash divergence) under-filters only, never under-fetches, and `_apply_query_filters()` stays authoritative. |
| Trust / Secret / Auth Boundary | No secrets, SIDs, or auth surfaces touched; query predicates never enter logs or spans beyond existing attribute names. |
| Concurrency / Cleanup / Idempotency | No new locks or shared state; `WriteSession` overlay stays task-local via `contextvars`; staged upserts materialize without their pre-pushdown base rows (verified false positive, pinned by regression); streams closed via `shielded_best_effort` as today. |
| Real Seam Verification | SQLite real-seam unit tests with `max_cache_scan_rows=100`, `> cap` non-matching rows, single matches for each predicate, fail-closed overflow, composite-ID parity, overlay merge; property oracle keeps SQL vs Python 1-to-1 parity; PostgreSQL parity via the compiler unit tests. |
| ADR Trigger | Not required – no public contract or isolation boundary is altered: the `name_pattern` identifier widening is gated behind the new opt-in `match_identifiers` field (default `False` keeps byte-identical behavior for every existing `ObjectQuery`/`ServiceQuery` consumer), the obviously simpler alternative (unconditional widening) was rejected precisely to preserve the public cache contract, the cpcrud decomposition preserves all public exports and import boundaries, nothing is expensive to roll back, and no ADR is reversed. |
