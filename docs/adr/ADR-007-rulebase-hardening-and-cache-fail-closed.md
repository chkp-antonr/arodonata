# ADR-007: Rulebase Algebraic Types, Fail-Closed Paging/Cache Policy, and Reference Filter Semantics

**Status:** Accepted · **Date:** 2026-12-13 · **Related:** REQ-RULE-018, REQ-RULE-019, REQ-RULE-020, EA-008, EA-015, EA-019, EA-022, EA-R1, ADR-005

## Context

Audit of `src/arodonata/rulebase/` uncovered unconstrained literal strings and `# type: ignore` overrides (`RulebaseType`, `RuleFormat`, `LocationContext`), ad-hoc `(is_cidr, parsed)` IP query tuples, `bool`-as-`int` and non-`dict` HTTP `2xx` gaps in `pager.py`, false IP substring matches in `filter.py`, silent swallowing of `RefreshOutcome.failed_domains` in `CachedRulebaseSource`, and a 2-line margin below the Wave-5 `<= 700 LOC` cap in `collector.py` (698 LOC).

## Decision

Enforce closed algebraic rulebase types, fail-closed pagination and cache refresh semantics, SmartConsole reference-matching filter semantics, and Wave-5 module bounds:

- **Closed `StrEnum`s and `IpFilterQuery` ADT**: Define `RulebaseKind(StrEnum)`, `RuleFormatKind(StrEnum)`, and `LocationContext(StrEnum)` alongside backward-compatible `Literal` union aliases (`RulebaseType`, `RuleFormat`), eliminating `# type: ignore[arg-type]` in `numbering.py`. Model IP filter queries as `IpFilterQuery = IpAddressQuery | IpCidrQuery | IpRangeQuery` dispatched via exhaustive `match` + `assert_never`.
- **Fail-closed rulebase paging**: Reject `bool` `limit` with `ValidationError`, ignore `bool` pagination bounds, fail closed with SID-redacted `RuntimeError` on non-`dict` `2xx` responses, allow trailing-probe `total: 0` empty-section pages only when `offset >= total_reported` (still ingesting trailing headers), fail closed on cross-section `rule_uid` drift, stitch unnamed split sections strictly on server `uid` or positive contiguous `from`/`to` split signals, and preserve richer `objects-dictionary` records.
- **`CachedRulebaseSource` Variant A failure policy**: Capture cache warmth (`pre_state.synced_at is not None`) before invoking refresh. Under `cache_mode="force"`, non-empty `RefreshOutcome.failed_domains` (or post-refresh `status == "failed"`) raises a SID-redacted `RuntimeError`. Under `cache_mode="smart"` or `"smart-fast"`, cold caches (including concurrent single-flight followers) fail closed with `RuntimeError`, while warm caches fall back to stale local data with `sync_status="failed"`.
- **SmartConsole reference semantics & Wave-5 helper split**: Preserve reference search semantics in `rule_matches_filter` (`Any` does not match arbitrary IPs; `*_negate` does not invert reference search), normalize `[]` / `ANY_UID` for explicit `Any` queries, render `NOT (...)` in `format_rules_model_friendly`, eliminate all IP substring fallbacks when an IP query parses, and extract collector parsing helpers into `rulebase/_helpers.py` (`<= 700 LOC` in `collector.py` and `refresh.py`).

## Rejected Alternatives

- **Always raising in `smart`/`smart-fast` on warm caches**: Breaks graceful offline degradation parity with `ObjectService` when cached rulebases already exist.
- **Switching `rule_matches_filter` to packet-evaluation semantics (`Any` matches all IPs; `*_negate` inverts matches)**: Floods every IP search with cleanup/`Any` rules and breaks SmartConsole parity (`SCN-RULE-014-1` and `test_rulebase_branch_coverage.py`).
- **Keeping `CachedRulebaseSource` silent on `failed_domains` or expanding `collector.py` in place**: Either masks `force`/cold-cache failures as empty `idle` rulebases or violates the Wave-5 `<= 700 LOC` gate.

## Consequences

- Downstream consumers retain 100% `str` / `Literal` compatibility while gaining closed enum validation and precise IPv4/IPv6 CIDR and range filtering.
- Enforced by `openspec/contracts/CachedRulebaseSource.yaml`, `openspec/contracts/RulebaseRefreshService.yaml`, `scripts/check_contracts.py`, Wave-5 LOC assertions, and three Hypothesis property oracle suites (`pager`, `numbering`, `filter`).
