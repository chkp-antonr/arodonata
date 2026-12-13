# Proposal

## Why

As Wave 2A of the four-layer hardening initiative on `arodonata_v2` (following `transport-hardening-and-contracts`, with `reports/` deferred to Wave 2B), auditing `src/arodonata/rulebase/` uncovered unconstrained literal strings and `# type: ignore` overrides (`RulebaseType`, `RuleFormat`, `LocationContext`), ad-hoc IP query tuples in `filter.py`, `bool`-as-`int` and non-`dict` HTTP `2xx` edge cases in `pager.py`, false trailing-probe `total` drift, cross-section duplicate rule attribution and unnamed split-section fragmentation, destructive `objects-dictionary` stub overwrites, permissive `nat-policy` and unguarded `position` parsing in `collector.py`, inconsistent synthetic Global layer classification in `numbering.py`, false IP substring matches and missing IPv6 CIDR/range parsing in `filter.py`, and silent swallowing of `RefreshOutcome.failed_domains` in `CachedRulebaseSource`. Meanwhile, `src/arodonata/rulebase/collector.py` sits at 698 LOC – only 2 lines below the Wave-5 `<= 700 LOC` ceiling enforced by `tests/unit/test_wave5_domain_engines.py`.

## What Changes

- **Closed algebraic types and strict enums:**
  - Introduce `RulebaseKind(StrEnum)` (`"access"`, `"nat"`, `"https"`, `"threat"`) in `src/arodonata/core/models/rulebase.py`, plus `RuleFormatKind(StrEnum)` (`"markdown"`, `"model_friendly"`, `"raw"`, `"cpcrud"`) and `LocationContext(StrEnum)` (`"package"`, `"layer"`) in `src/arodonata/rulebase/models.py`, preserving 100% `str` / `Literal` backward compatibility (`RulebaseType`, `RuleFormat`) for downstream consumers (`MMP`, `MMP_v2`, `FPCR_v2`) while removing both `# type: ignore[arg-type]` suppressions in `numbering.py`.
  - Define closed `IpFilterQuery = IpAddressQuery | IpCidrQuery | IpRangeQuery` in `src/arodonata/rulebase/filter.py` dispatched via exhaustive `match` + `typing.assert_never`, supporting IPv4/IPv6 addresses, bracketed and unbracketed IPv6 CIDRs (`[2001:db8::]/32`, `[2001:db8::/32]`), and `first-last` IPv4/IPv6 ranges.
- **Confirmed bug-class closures in `src/arodonata/rulebase/`:**
  - `pager.py`: reject `bool` `limit` with `ValidationError`, ignore `bool` in `from`/`to`/`to_index`, fail closed with SID-redacted `RuntimeError` on non-`dict` `2xx` `res.data`, fix false `total` drift on trailing-probe pages (`offset == total`) carrying empty section headers with `total: 0`, enforce single-section rule ownership so duplicate `rule_uid`s cannot belong to two sections, stitch unnamed split sections across consecutive page boundaries, and preserve richer cached `objects-dictionary` records against sparse stubs.
  - `_helpers.py`, `collector.py`, & `numbering.py`: extract parsing helpers to private `src/arodonata/rulebase/_helpers.py` (preserving compatibility re-exports in `collector.py` and `refresh.py` and keeping `collector.py` and `refresh.py` well under the Wave-5 `<= 700 LOC` bound); fix `_has_nat_policy` (`"false"`, `{"enabled": False}` -> `False`); parse layer `position` without accepting `bool` or raising `ValueError` on non-numeric strings; harden `_is_global_layer` and reuse it in `_SnapshotNumberingIndex._ensure_synthetic_layer` and `number_package_rulebase` over `pl.raw_data` and `snapshot.domain_name`.
  - `source.py`: enforce Variant A fail-closed handling of `RefreshOutcome.failed_domains` across `CachedRulebaseSource` – `cache_mode="force"` always raises a SID-redacted `RuntimeError`, while `cache_mode="smart"` / `"smart-fast"` fails closed on cold caches (no prior successful sync) and preserves warm-cache fallback with `sync_status="failed"`.
  - `filter.py`: support bracketed IPv6 CIDRs and IPv4/IPv6 `first-last` ranges; eliminate false IP substring matches (`10.0.0.1` matching `Host_10.0.0.10` or `"Allow 10.0.0.10"`) across object matching, qualified `src`/`dst`, and unqualified queries; keep SmartConsole reference-matching semantics (`Any` does not match arbitrary IPs; `*_negate` does not invert reference search), normalize `[]` / `ANY_UID` for explicit `Any` queries, and render `NOT (...)` in `format_rules_model_friendly`.
- **Class contracts and Hypothesis property oracles:**
  - Add `openspec/contracts/CachedRulebaseSource.yaml` (`INV-RULE-001..003`) and `openspec/contracts/RulebaseRefreshService.yaml` (`INV-RREF-001..003`) enforcing hexagonal layer boundaries (`forbidden_imports`) and fail-closed / SID-hygiene invariants.
  - Add `tests/property/test_rulebase_pager_oracle.py`, `tests/property/test_rulebase_numbering_oracle.py`, and `tests/property/test_rulebase_filter_oracle.py` linked via `@pytest.mark.invariant(...)` and `@pytest.mark.spec(...)`.

## Capabilities

### New Capabilities

*(None)*

### Modified Capabilities

- `rulebase-and-numbering`: Add closed rulebase enums and `IpFilterQuery` union (`REQ-RULE-018`), fail-closed pagination, collector/numbering metadata normalization, and precise local IP/Any/negated filtering (`REQ-RULE-019`), and `CachedRulebaseSource` fail-closed `failed_domains` policy, hexagonal class contracts, and Hypothesis oracle suites (`REQ-RULE-020`).

## Impact

- **Affected modules:** `src/arodonata/core/models/{__init__,rulebase}.py`, `src/arodonata/rulebase/{__init__,_helpers,collector,filter,models,numbering,pager,refresh,source}.py`, `src/arodonata/__init__.py`.
- **Contracts, ADR, & tests:** `docs/adr/ADR-007-rulebase-hardening-and-cache-fail-closed.md`, `openspec/contracts/{CachedRulebaseSource,RulebaseRefreshService}.yaml`, `tests/property/test_rulebase_{pager,numbering,filter}_oracle.py`, `tests/unit/test_rulebase_{pager,refresh,numbering,filter,branch_coverage}.py`.
- **External assumptions:** `EA-008`, `EA-015`, `EA-019`, `EA-022`, `EA-R1`.
