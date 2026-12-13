# Design

## Context

See [proposal.md](proposal.md) for motivation and affected files. `src/arodonata/rulebase/` implements rulebase pagination (`pager.py`), raw multi-domain/single-package collection (`collector.py`), atomic snapshot sync (`refresh.py`), SmartConsole hierarchical numbering (`numbering.py`), cached introspection (`source.py`), and local search/export (`filter.py`). Audit of `rulebase/` identified real bug classes in enum/query typing, `bool`-as-`int` coercion, trailing-probe `total` drift, cross-section rule duplication, unnamed split-section fragmentation, destructive `objects-dictionary` overwrites, permissive `nat-policy` / `position` / synthetic `is_global` classification, IPv6 CIDR/range gaps, IP substring false positives, silent `RefreshOutcome.failed_domains` swallowing in `CachedRulebaseSource`, and a 2-line margin below the Wave-5 `<= 700 LOC` cap in `collector.py` (698 LOC).

## Goals / Non-Goals

**Goals:**

- Replace raw literal strings and `(is_cidr, parsed)` query tuples in `rulebase` with closed `StrEnum`s (`RulebaseKind`, `RuleFormatKind`, `LocationContext`) and `IpFilterQuery` dispatched via `match` + `assert_never`, preserving 100% `str` / `Literal` backward compatibility (`MMP`, `MMP_v2`, `FPCR_v2`) and removing `# type: ignore[arg-type]` in `numbering.py`.
- Close every confirmed bug class in `pager.py`, `collector.py`, `numbering.py`, `source.py`, and `filter.py` while keeping `collector.py` and `refresh.py` strictly `<= 700 LOC` via a private `src/arodonata/rulebase/_helpers.py` module.
- Enforce Variant A fail-closed `RefreshOutcome.failed_domains` handling in `CachedRulebaseSource` (`force` and cold-cache `smart`/`smart-fast` raise SID-redacted `RuntimeError`; warm-cache `smart`/`smart-fast` falls back with `sync_status="failed"`).
- Codify `CachedRulebaseSource` (`INV-RULE-001..003`) and `RulebaseRefreshService` (`INV-RREF-001..003`) class contracts under `openspec/contracts/` backed by three Hypothesis oracle suites (`pager`, `numbering`, `filter`).

**Non-Goals:**

- Hardening `src/arodonata/reports/` (deferred to Wave 2B).
- Changing `RulebaseRefreshService.refresh_package_rulebase()`'s own `RefreshOutcome` return contract for missing packages (`SCN-RULE-013-3`) or altering Check Point `rule_to_cpcrud_operation()` validation rules (`REQ-RULE-016`, `REQ-RULE-017`).
- Switching `rule_matches_filter()` from SmartConsole reference-search semantics to firewall packet-simulation semantics (where `Any` matches all IPs or `*_negate` inverts matches).

## Decisions

### 1. Closed Algebraic Rulebase Enums and `IpFilterQuery` Union

- **Enums with `Literal` compatibility:**
  - Define `RulebaseKind(StrEnum)` (`ACCESS = "access"`, `NAT = "nat"`, `HTTPS = "https"`, `THREAT = "threat"`) in `src/arodonata/core/models/rulebase.py`, and `RulebaseType = RulebaseKind | Literal["access", "nat", "https", "threat"]` so existing string literal annotations and downstream type checks remain valid while Pydantic validates strictly against the 4 values.
  - Define `RuleFormatKind(StrEnum)` (`MARKDOWN = "markdown"`, `MODEL_FRIENDLY = "model_friendly"`, `RAW = "raw"`, `CPCRUD = "cpcrud"`) and `LocationContext(StrEnum)` (`PACKAGE = "package"`, `LAYER = "layer"`) in `src/arodonata/rulebase/models.py`, with `RuleFormat = RuleFormatKind | Literal["markdown", "model_friendly", "raw", "cpcrud"]`.
  - Update `RuleLocation.context` and `LayerPrefixLocation.context` to `LocationContext = LocationContext.PACKAGE` (note `StrEnum` compares equal to `"package"` / `"layer"` and serializes identically), update `_record_layer_prefixes_from_rules(..., context: LocationContext)` and `_record_rulebase_locations(..., context: LocationContext)` in `numbering.py` to accept `LocationContext`, and pass `LocationContext.PACKAGE` / `LocationContext.LAYER` so both `# type: ignore[arg-type]` overrides at `numbering.py:903` and `numbering.py:989` are removed cleanly.
  - Re-export `RulebaseKind`, `RuleFormatKind`, and `LocationContext` from `core/models/__init__.py`, `rulebase/__init__.py`, and `arodonata/__init__.py`.
- **`IpFilterQuery` ADT (`src/arodonata/rulebase/filter.py`):**
  - Define three `@dataclass(frozen=True, slots=True)` variants:
    - `IpAddressQuery(address: ipaddress.IPv4Address | ipaddress.IPv6Address)`
    - `IpCidrQuery(network: ipaddress.IPv4Network | ipaddress.IPv6Network)`
    - `IpRangeQuery(ip_version: Literal[4, 6], lo: int, hi: int)`
  - Bind `IpFilterQuery = IpAddressQuery | IpCidrQuery | IpRangeQuery`.
  - Replace `(is_cidr, parsed)` and `assert isinstance(...)` in `_parse_ip_query` / `_object_matches_ip_or_subnet` with `match eff_query:` + `assert_never(eff_query)` against `object_ip_bounds(obj)`.

### 2. Fail-Closed Rulebase Pagination (`src/arodonata/rulebase/pager.py`)

- **Strict integer bounds (`bool` rejection):**
  - Add `_as_strict_int(val: Any) -> int | None` returning `val` only when `isinstance(val, int) and not isinstance(val, bool)`.
  - At `fetch_paged_rulebase` entry (`limit`): raise `ValidationError("Rulebase pagination 'limit' must be an integer, not bool.")` when `isinstance(limit, bool)` before clamping `page_limit = max(1, min(int(limit), MAX_RULEBASE_PAGE_LIMIT))`.
  - Apply `_as_strict_int` to section `from` / `to` (`L558-561`) and page `to` (`to_index` at `L920`, `L942`).
- **Fail-closed non-`dict` HTTP `2xx` payloads (`L866`):**
  - Replace `data = res.data if isinstance(res.data, dict) else {}` with explicit fail-closed check: if `not isinstance(res.data, dict)`, raise `_redacted_runtime_error(..., sid=sid)` rather than silently returning an empty 0-rule `PagedRulebaseResult`.
- **Trailing-probe `total: 0` with empty sections (`L870`):**
  - When Check Point returns `offset >= total_reported` on a trailing probe, `data["rulebase"]` may contain empty section headers (`[{"uid": "sec-tail", "type": "access-section", "rulebase": []}]`) alongside `"total": 0`. Replace `not data.get("rulebase")` with `offset >= total_reported and not _page_has_rule_items(data.get("rulebase"))`, where `_page_has_rule_items` returns `True` only when at least one non-section rule node or section child rule exists in `data.get("rulebase")`. This ensures empty-section pages at `offset < total_reported` still trigger incomplete-pagination/drift handling, while `acc.ingest_page(...)` at `L888` still ingests and preserves the trailing empty section headers before the loop breaks at `L940`.
- **Single-section rule ownership (`L610-614`) & split sections (`L556`):**
  - Track `self.seen_rule_section: dict[str, str]` alongside `seen_rule_uids`. If an already-seen `dedup_key` reappears under the *same* section (`sec_uid == prev_sec_uid`, e.g., page-boundary overlap), ignore idempotently; if it appears under a *different* section (`sec_uid != prev_sec_uid`), fail closed with a SID-redacted `RuntimeError` reporting mid-fetch cross-section rule drift (`INV-RREF-002`) rather than silently dropping or duplicating section attribution.
  - Key section identity on server `uid` (first) or non-empty `name` (second) when present. For truly `uid`-less AND `name`-less section dicts, assign synthetic UIDs `sec:<n>` and stitch a leading unnamed section on page $k+1$ onto the trailing unnamed section of page $k$ **only when a positive split signal is present** (so two distinct adjacent unnamed sections that happen to straddle a page boundary are never erroneously merged across `page_size` values):
    1. The trailing unnamed section on page $k$ declared an explicit `to_rule` (`sec_to`) whose span was unclosed on page $k$ (`max_seen_rule_pos < sec_to` or `next_sec_from == prev_sec_to + 1` with matching `sec_from == prev_sec_from`), OR
    2. Both the trailing unnamed section on page $k$ and the leading unnamed section on page $k+1$ declare the exact same explicit `(from, to)` span (`sec_from is not None and sec_from == prev_sec_from and sec_to == prev_sec_to`).
    Without a positive split signal, distinct `uid`-less/`name`-less sections keep separate synthetic UIDs regardless of `page_size`.
- **Non-destructive `objects-dictionary` merging (`L524-529`):**
  - Replace direct overwrite `self.combined_obj_dict[uid] = obj_item` with `_merge_obj_dict_entry(existing, incoming)`: never overwrite a non-empty existing field (such as `"name"`, `"type"`, `"ipv4-address"`, `"subnet4"`, etc.) with a missing, `None`, or empty `""` value from a later sparse stub `{uid, name: ""}`, while adding newly populated fields from richer later pages.

### 3. Wave-5 Helper Extraction, Metadata Parsers, and Synthetic Global Layers (`_helpers.py`, `collector.py`, `numbering.py`)

- **Wave-5 `<= 700 LOC` boundary (`src/arodonata/rulebase/_helpers.py`):**
  - Because `collector.py` is currently 698 LOC (`test_wave5_domain_engines.py` enforces `<= 700 LOC`), move `_extract_ordered_layers_from_package`, `_has_nat_policy`, `_is_global_layer`, `_parse_layer_position`, and `_find_layer_dict_in_package_raw` into a new private module `src/arodonata/rulebase/_helpers.py` and import/re-export them in `collector.py` (and `refresh.py`) so all existing callers and test imports remain 100% compatible while dropping `collector.py` comfortably below ~660 LOC.
- **Strict `_has_nat_policy` & `_parse_layer_position`:**
  - `_has_nat_policy(pkg)`:
    - Inspect `"nat-policy"` (then `"nat_policy"`):
      - `bool` -> return directly;
      - `str` -> `s.strip().lower()` in `{"true", "1", "yes", "on", "enabled"}` -> `True`; in `{"", "false", "0", "no", "off", "disabled", "none"}` -> `False`; otherwise `False`;
      - `int` / `float` -> `val != 0`;
      - `dict` -> if `"enabled"` or `"is-enabled"` key is present, recurse on that flag; else `bool(val)` (so `{}` -> `False`, `{"enabled": False}` -> `False`, `{"enabled": True}` -> `True`).
  - `_parse_layer_position(raw_pos: Any, default: int) -> int`:
    - If `isinstance(raw_pos, bool)` or `raw_pos is None`: return `default`.
    - If `isinstance(raw_pos, int)`: return `raw_pos` if `raw_pos > 0` else `default`.
    - If `isinstance(raw_pos, str)`: strip; return `int(s)` if `s.isdigit()` and `int(s) > 0` else `default`.
    - Otherwise return `default` (never raises `ValueError` or coerces `True` -> `1`).
- **Consistent `_is_global_layer` & synthetic layer attribution (`_helpers.py`, `numbering.py`):**
  - Harden `_is_global_layer(raw_layer: Mapping[str, Any], domain_name: str) -> bool`:
    - If `domain_name.strip().lower() == "global"`: return `True`.
    - Check `"is-global"`, `"is_global"`: handle `bool` directly and string `"true"` / `"false"` (case-insensitive).
    - Check `"domain"`: support both `dict` (`domain-type` / `type` / `name`, checking `"global"` case-insensitively) and `str` (`"global"` / `"global domain"` -> `True`, any non-empty non-global string such as `"Corp"` -> `False`).
    - Fallback: `str(raw_layer.get("name") or "").strip().lower().startswith("global")` (preserving `SCN-RULE-012-2`).
  - Use the exact same derivation in both `_SnapshotNumberingIndex._ensure_synthetic_layer` and `number_package_rulebase` (`numbering.py:791`): `_is_global_layer(_find_layer_dict_in_package_raw(pl.raw_data, rt, pl.layer_uid, pl.layer_name) or {"name": pl.layer_name}, snapshot.domain_name)` so synthetic and explicit layer classification never diverge on `EA-022` same-name Global/Local layers.

### 4. `CachedRulebaseSource` Variant A Fail-Closed Policy (`src/arodonata/rulebase/source.py`)

- **Shared `failed_domains` key helper (`_helpers.py`):** Define `failed_domain_key(mgmt_name: str, domain_name: str) -> str` returning `f"{mgmt_name}:{domain_name}"` and use it in both `refresh.py` and `source.py` (alongside `SYSTEM_DOMAIN_KEY` `"__system__"` discovery failures emitted by `DomainSyncCoordinator`). When `requested_domains` are provided, treat `outcome.failed_domains` as relevant if it contains `failed_domain_key(mgmt_name, d)` for any `d`, `failed_domain_key(mgmt_name, SYSTEM_DOMAIN_KEY)`, bare `mgmt_name`, or any non-empty `failed_domains` entry whose key does not clearly belong to an unrelated domain.
- **Pre-refresh warmth capture & single-flight follower safety:**
  - Capture `was_warm` **before** invoking `self._refresh_service.refresh_*` by checking persisted `DomainSyncState` (`pre_state is not None and pre_state.synced_at is not None`, indicating at least one completed prior sync) so a partial write or failed state written mid-refresh never makes a cold cache appear warm.
  - Inspect BOTH `RefreshOutcome.failed_domains` (when `isinstance(outcome, RefreshOutcome)`) AND post-refresh `DomainSyncState` (`post_state is not None and post_state.status == "failed" and (mode == "force" or not was_warm)`), so concurrent single-flight followers joining an `in-flight` refresh (`DomainSyncCoordinator`) that failed or exited on lock contention never return a silent empty rulebase on a cold cache.
  - **`_raise_if_refresh_failed(outcome, *, mgmt_name, domains, mode, was_warm, post_state=None)`:**
    - Under `cache_mode="force"`: any relevant `failed_domains` entry or post-refresh `status == "failed"` raises `RuntimeError(redact_sid(...))`.
    - Under `cache_mode in ("smart", "smart-fast")`: if `not was_warm` (cold cache), raise `RuntimeError(redact_sid(...))`; if `was_warm` (warm cache), return `True` so callers fall back to the previously synced local cache while forcing returned `sync_status = "failed"` (never `"idle"` or stale `"ok"`).
  - **Scope coverage:** Apply consistently across `ensure_and_load_snapshot`, `_ensure_and_load_package_snapshot`, `get_policy_packages`, and `_resolve_domain_for_target` (if cold cache refresh fails and still yields no target match, raise `RuntimeError(redact_sid(...))` instead of `DomainNotFoundError`).
  - **Compatibility:** Preserve `RulebaseRefreshService.refresh_package_rulebase()` returning `RefreshOutcome(failed_domains=...)` directly (`SCN-RULE-013-3`) and guard `isinstance(outcome, RefreshOutcome)` for `AsyncMock` unit doubles.

### 5. Local Rulebase Filtering Precision (`src/arodonata/rulebase/filter.py`)

- **IPv6 bracketed CIDR, range parsing, and edge cases in `_parse_ip_query`:**
  - Strip matching brackets around `[addr]` or `[addr]/prefix` or `[addr/prefix]` (e.g., `[2001:db8::]/32` -> `2001:db8::/32`; `[2001:db8::/32]` -> `2001:db8::/32`).
  - Reject IPv6 zone IDs (`"%" in clean` -> return `None`).
  - Handle `first-last` ranges with optional whitespace around `-` (`10.0.0.1 - 10.0.0.10`, `2001:db8::1-2001:db8::10`, `[2001:db8::1]-[2001:db8::10]`): parse both sides as `ipaddress.ip_address` (rejecting zone IDs and stripping optional `[...]` per endpoint); reject mixed IPv4/IPv6 (`ip1.version != ip2.version` -> `None`); normalize `lo = min(int(ip1), int(ip2))`, `hi = max(int(ip1), int(ip2))` into `IpRangeQuery`.
  - Use `match query:` + `assert_never(query)` in `_object_matches_ip_or_subnet` and in a shared `_interval_matches_ip_query(iv: IPInterval, query: IpFilterQuery) -> bool` helper.
- **Eliminate IP substring false positives across all 3 code paths:**
  - `_build_matching_object_identifiers`: when `parsed_query is not None`, match ONLY via `term_lower == obj.uid.lower()` or `_object_matches_ip_or_subnet(obj, term_clean, parsed_query=parsed_query)` (removing `term_lower in obj.name.lower()`, including exact name spoofing when an object's IP differs; callers wanting name lookup use `name:<term>`).
  - `rule_matches_filter` (`src`/`source`, `dst`/`destination`, and unqualified branch): precompute `parsed_ip = _parse_ip_query(val)`.
    - When `parsed_ip is not None`:
      - Do NOT run `v_low in r` substring checks on rule cell names/UIDs (`src`/`dst`), and do NOT run `v_low in part` on `rule.name`/`comments`/`section_name`/etc. in the unqualified branch.
      - Match a cell token `r` only if `r in obj_ids` OR `_cell_matches_ip_query(r, parsed_ip)` (which parses literal IP/CIDR/range strings embedded directly in rule cells via `parse_ip_interval` and checks AF-matching overlap).
- **Explicit `Any` normalization & `format_rules_model_friendly` `NOT (...)`:**
  - In `_rule_ref_values(rule, field)`: if the effective references for `source` / `destination` / `service` (non-NAT lists or NAT `original_*` fields) are empty (`[]` or `None`) or contain `"any"` / `ANY_UID.lower()`, append both `"any"` and `ANY_UID.lower()` to returned tokens. Leave `_object_matches_ip_or_subnet` / `_cell_matches_ip_query` strictly non-matching for `"any"` (preserving `SCN-RULE-014-1`), and keep reference-matching behavior on `*_negate` unchanged (preserving `test_rulebase_branch_coverage.py`).
  - In `format_rules_model_friendly`: wrap `src`, `dst`, `svc` in `NOT (...)` when `r.source_negate`, `r.destination_negate`, `r.service_negate` are `True`, matching `format_rules_markdown`.

### 6. Class Contracts & Hypothesis Property Oracle Suites

- **`openspec/contracts/CachedRulebaseSource.yaml`:**
  - `symbol: arodonata.rulebase.source.CachedRulebaseSource`, `adr: [ADR-005, ADR-007]`
  - `boundaries.forbidden_imports`: `[arodonata.adapters, arodonata.client, arodonata.cpcrud, arodonata.reports, arodonata.mcp, sqlalchemy, aiohttp]`
  - `public_contracts`: `get_policy_packages`, `get_package_rulebase`, `get_layer_rulebase`, `locate_rules`, `filter_rulebase` (`fail_mode: raise`)
  - `invariants`: `INV-RULE-001` (Variant A fail-closed `force` + cold-cache `smart` + concurrent single-flight followers, and warm-cache `sync_status="failed"`), `INV-RULE-002` (domain resolution ambiguity `AmbiguousLayerName` / `DomainNotFoundError` and `Any`/`IPv6`/`substring` filter parity), `INV-RULE-003` (SID-redacted errors across refresh/resolve failures).
  - `assumptions: [EA-015, EA-019, EA-022]`
- **`openspec/contracts/RulebaseRefreshService.yaml`:**
  - `symbol: arodonata.rulebase.refresh.RulebaseRefreshService`, `adr: [ADR-005, ADR-007]`
  - `boundaries.forbidden_imports`: `[arodonata.adapters, arodonata.client, arodonata.cpcrud, arodonata.reports, arodonata.mcp, sqlalchemy, aiohttp]`
  - `public_contracts`: `refresh_rulebases`, `refresh_policy_packages`, `refresh_package_rulebase` (`fail_mode: raise` / `typed_error` via `RefreshOutcome`)
  - `invariants`: `INV-RREF-001` (dirty-session fail-closed when `changes != 0` or `locks != 0`, preserving cached snapshot and recording `status="failed"`), `INV-RREF-002` (incomplete/non-dict/drift rulebase pagination fails closed without committing truncated snapshots as `"ok"`), `INV-RREF-003` (known SIDs redacted in `DomainSyncState.last_error` and `RefreshOutcome.failed_domains`).
  - `assumptions: [EA-008, EA-R1]`
- **Hypothesis oracle & invariant suites (`tests/property/`):**
  - `test_rulebase_pager_oracle.py`: arbitrary section trees (empty leading/middle/trailing sections, split named & `uid`/span-marked unnamed sections, distinct adjacent unnamed sections, cross-section duplicate UID drift, `place-holder`, fragmented `objects-dictionary`) verifying `fetch_paged_rulebase` invariance across `page_size in 1..100` vs unpaginated oracle + fail-closed on incomplete `total` / non-dict `2xx` / drift / `bool` `limit` + zero SID leaks (`INV-RREF-001..003`).
  - `test_rulebase_numbering_oracle.py`: snapshots with Global layers (including `EA-022` same-name Global/Local layers across both synthetic and package-numbering paths), `place-holder` rules, multi-level inline layers (including cycles and empty sub-layers), empty sections -> no infinite recursion, `expand_placeholders=False` fidelity, `locate_rules_in_snapshot` vs full numbering parity, monotonic `range_label` (`INV-RULE-002`).
  - `test_rulebase_filter_oracle.py`: `CPObject` graphs (IPv4/IPv6 hosts, CIDRs, ranges, cyclic groups) + rules -> `filter_numbered_rulebase` vs `rule_matches_filter` parity, strict IPv4/IPv6 isolation, `[ipv6]/prefix` + ranges, zero `10.0.0.1` vs `10.0.0.10` substring false positives (`INV-RULE-002`).
  - `test_cached_rulebase_source_invariants.py`: focused property/concurrent suite verifying `CachedRulebaseSource` Variant A (`force` vs cold/warm `smart`, pre-refresh warmth capture, concurrent single-flight cold callers, discovery failure `__system__` keys) and SID redaction (`INV-RULE-001`, `INV-RULE-003`).

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-008 | `show-session` exposes uncommitted change count in `changes` so `DomainSyncCoordinator` can fail closed when a read session is dirty. | unverified | `none` – Dirty-session fail-closed invariant verified offline by `test_rulebase_refresh.py` and `test_rulebase_pager_oracle.py`; shared lab suites do not leave dirty read sessions. |
| EA-015 | Access rules initialize empty source/destination/service cells at sentinel `Any` (`97aeb369-9aea-11d5-bd16-0090272ccb30`) and NAT rules additionally normalize `Original` (`85c0f50f-6d8a-4528-88ab-5fb11d8fe16c`). | unverified | `none` – Verified against fixture datasets and offline unit/property filter tests (`test_rulebase_filter_oracle.py`). |
| EA-019 | `show-nat-rulebase` and `add-nat-rule` are scoped by policy package (required `package` parameter) and accept no `layer` parameter. | schema-verified | `ApiReferenceEngine.default()` confirms `add-nat-rule` requires `package` and omits `layer` across v1.9..v2.2. |
| EA-022 | Domains with an assigned Global Policy expose both local and Global access layers named `Network`, requiring UID or `domain-type` disambiguation. | unverified | `none` – Modeled in `_is_global_layer` / `_SnapshotNumberingIndex` and exercised offline by `test_rulebase_numbering_oracle.py`. |
| EA-R1 | Check Point `show-*-rulebase` pagination can return trailing-probe pages at `offset == total` carrying empty section headers with `total == 0`, split section headers (including unnamed sections) across consecutive pages, sparse `objects-dictionary` stubs on later pages, and non-dict error wrappers only when upstream proxies interfere. | unverified | `none` – Modeled from live R81.x/R82.x rulebase pagination behavior and verified offline by `test_rulebase_pager_oracle.py`. |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `fetch_paged_rulebase` raises `ValidationError` on `bool` `limit` and SID-redacted `RuntimeError` on non-`dict` `2xx` `res.data`, incomplete `total`, or mid-fetch `total` drift; `CachedRulebaseSource` raises SID-redacted `RuntimeError` on `force` or cold-cache `smart`/`smart-fast` refresh failures and sets `sync_status="failed"` on warm fallback; `RulebaseRefreshService` aborts on dirty sessions (`changes != 0` or `locks != 0`); `IpFilterQuery` rejects mixed-AF ranges. |
| Trust / Secret / Auth Boundary | All `RuntimeError`, `DomainSyncState.last_error`, and `RefreshOutcome.failed_domains` paths scrub `known_sids` via `redact_sid`; `CachedRulebaseSource` and `RulebaseRefreshService` contracts enforce `forbidden_imports` (`adapters`, `client`, `cpcrud`, `reports`, `mcp`, `sqlalchemy`, `aiohttp`); IP filter matching eliminates substring leakage (`10.0.0.1` vs `Host_10.0.0.10`) and enforces strict AF isolation. |
| Concurrency / Cleanup / Idempotency | Single-flight coordination and per-domain distributed locks remain managed by `DomainSyncCoordinator`; `_merge_obj_dict_entry` and unnamed split-section stitching are deterministic across arbitrary `page_size` chunks; `_SnapshotNumberingIndex` tracks `visited` sets to prevent infinite recursion on cyclic inline/placeholder layer graphs and cyclic `CPObject` group memberships. |
| Real Seam Verification | Exercises real `CachedRulebaseSource`, `RulebaseRefreshService` + `DomainSyncCoordinator` + `SqlCacheAdapter`/`DatabaseManager` (`sqlite+aiosqlite:///:memory:`), real `fetch_paged_rulebase`, `number_package_rulebase`/`locate_rules_in_snapshot`, `filter_numbered_rulebase`, `scripts/check_contracts.py` (`INV-RULE-001..003`, `INV-RREF-001..003`), and Wave-5 LOC assertions (`<= 700 LOC`). |
| ADR Trigger | ADR-007 (create `docs/adr/ADR-007-rulebase-hardening-and-cache-fail-closed.md` as `Proposed` during planning and promote to `Accepted` during apply, alongside `ADR-005`). |

## Risks / Trade-offs

- **[Cold-cache `smart` calls raising `RuntimeError` on refresh failure]** Callers previously receiving an empty `PackageRulebase` / `NumberedLayerRulebase` (`sync_status="idle"`) when `refresh_*` failed on a cold cache now receive `RuntimeError` (consistent with fail-closed `Variant A`). → Mitigation: Warm caches continue returning cached snapshots with `sync_status="failed"`, and `RulebaseRefreshService.refresh_package_rulebase()` preserves `RefreshOutcome(failed_domains=...)` directly for callers inspecting outcomes.
- **[Unqualified IP filter removing substring fallback]** Searches like `filter_query="10.0.0.1"` no longer match rules solely because `rule.name` or `comments` contain `"10.0.0.10"`. → Mitigation: Callers wanting text search on rule metadata use `name:10.0.0.1` or `comment:10.0.0.1`.
- **[Wave-5 `collector.py` 700 LOC limit]** `collector.py` is at 698 LOC. → Mitigation: Extract metadata parsers into `src/arodonata/rulebase/_helpers.py` and re-export compatibility symbols in `collector.py` and `refresh.py`.
