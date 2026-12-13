# Design

## Context

See [proposal.md](proposal.md) for motivation and affected files. `src/arodonata/reports/` collects read-only Check Point session change evidence (`collector.py`, `_collector_changes.py`, `_collector_diffs.py`), synthesizes dry-run plans (`plan_report.py`), computes SmartConsole hierarchical rule numbers (`placement.py`), formats object summaries (`_object_summary.py`), and renders reports offline into HTML, Markdown, JSON, and Landscape A4 PDF (`renderer.py`, `_renderer_formatting.py`, `_renderer_html.py`, `_renderer_markdown.py`, `_renderer_pdf.py`). `collector.py` sits at 678 LOC (22 lines under the Wave-5 `<= 700 LOC` ceiling enforced by `tests/unit/test_wave5_domain_engines.py`), while `MMP`, `MMP_v2`, and `FPCR_v2` rely on module-level entry points and `OwnedSession.sid` `str` compatibility. Meanwhile, `scripts/check_contracts.py` validates class contracts (`openspec/contracts/*.yaml`) without v2 `guarantees`, `enforces`, `concurrency`, or `check_kind` test-location rules.

## Goals / Non-Goals

**Goals:**

- Introduce closed `StrEnum`s (`ChangeOp`, `ReportFormatKind`, `NumberingSource`, `ReportWarningCode` with 13 codes including `range_bounds_inverted`) plus `PlacementDecision` and `RangeBounds` unions dispatched via `match` + `assert_never`, while keeping `WarningCode` flat for `get_args(WarningCode)` and preserving 100% downstream compatibility (`MMP`, `MMP_v2`, `FPCR_v2`).
- Expose a thin `ChangeReportService` facade in `src/arodonata/reports/service.py` (re-exported from `arodonata.reports` and `arodonata`) backed by `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`), without altering module-level `@traced` span names or `ArodonataClient` delegation.
- Close all confirmed PDF, Markdown, collector, diff, `plan_report`, and placement bugs, propagate `known_sids` end-to-end across collection, placement, and all 4 renderers, and keep `collector.py` well under `<= 700 LOC` via `src/arodonata/reports/_collector_range.py`.
- Extend `scripts/check_contracts.py` backward-compatibly for `guarantees`, `enforces`, `concurrency`, and `check_kind` test-directory checks (with unit tests and exemplar updates in `LoginCoordinator.yaml` and `ApiTransport.yaml`).
- Deliver two Hypothesis property/oracle suites (`test_reports_renderer_invariants.py`, `test_reports_range_oracle.py`) and make `test_transport_invariants.py` 100% deterministic.

**Non-Goals:**

- Splitting `_renderer_pdf.py` (861 LOC, outside Wave-5 LOC gate) into multiple files.
- Refactoring `ArodonataClient`'s report mixin (`src/arodonata/client/rulebase_reports.py`) or changing `OwnedSession` construction semantics (`MMP` monkey-patches `OwnedSession.__init__`, `SessionScope.__init__`, `ChangeReport.to_html`/`to_markdown`).
- Making `guarantees`, `enforces`, or `concurrency` mandatory on existing Wave 1/2A contracts.

## Decisions

### 1. Closed Algebraic Report Enums, Decision Unions, and `ChangeReportService`

- **Enums with 100% `Literal` and `str` compatibility (`src/arodonata/reports/models.py`):**
  - Define four `StrEnum` classes:
    - `ChangeOp(StrEnum)`: `"added"`, `"modified"`, `"deleted"`, `"moved"`.
    - `ReportFormatKind(StrEnum)`: `"html"`, `"json"`, `"markdown"`, `"pdf"`.
    - `NumberingSource(StrEnum)`: `"owned_session"`, `"live_published"`, `"cache"`, `"unnumbered"`, `"not_applicable"`.
    - `ReportWarningCode(StrEnum)`: all 12 existing codes plus `"range_bounds_inverted"` (13 total).
  - Keep `ChangeOperation`, `ReportFormat`, and `WarningCode` as flat `Literal[...]` aliases (with `"range_bounds_inverted"` added to `WarningCode`) so `typing.get_args(WarningCode)` in `test_change_reports.py` and downstream callers continues returning raw strings.
  - Type model fields as `ChangeOperation | ChangeOp` (defaulting safely), `ReportWarning.code: ReportWarningCode | WarningCode | str` (retaining `| str` for backward-compatible deserialization while all internal report emitters construct warnings with `ReportWarningCode` members), and `SessionChangeReport.numbering_source: NumberingSource | Literal[...] = NumberingSource.CACHE`.
  - Preserve `OwnedSession.sid: str` without altering its constructor signature or rejecting `str` subclasses (`MMP` compatibility) and preserve `@traced` module-level functions.
  - Re-export `ChangeOp`, `ReportFormatKind`, `NumberingSource`, `ReportWarningCode`, `ChangeReportService`, `PlacementDecision`, and `RangeBounds` in `arodonata.reports` and `arodonata`.
- **Closed `PlacementDecision` union (`src/arodonata/reports/placement.py`):**
  - Define `@dataclass(frozen=True, slots=True)` variants containing no secret SID fields (preserving `test_secret_canary.py` model discovery):
    - `OwnedUnpublishedLive(session_uid: str, ts_str: str)`
    - `OwnedPostPublishClean(session_uid: str, ts_str: str)`
    - `CachedSnapshot(last_session_uid: str | None, last_published_at: datetime | None)`
    - `LivePublishedFallback(ts_str: str)`
    - `Unnumbered()`
  - Bind `PlacementDecision = OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered`.
  - Resolve placement numbering outcome via a pure helper `_decide_placement_result(...) -> tuple[PlacementDecision, DomainRulebaseSnapshot | None]` and dispatch the resulting decision using exhaustive `match decision:` + `assert_never(decision)` to apply locations, `numbering_basis`, and `numbering_source = NumberingSource.*`.
- **Closed `RangeBounds` union (`src/arodonata/reports/_collector_range.py`):**
  - Define `@dataclass(frozen=True, slots=True)` variants:
    - `DateRange(from_date: datetime | None, to_date: datetime | None)`
    - `SessionRange(from_session: str | None, to_session: str | None)`
    - `HybridRange(from_date: datetime | None, to_date: datetime | None, from_session: str | None, to_session: str | None)`
  - Bind `RangeBounds = DateRange | SessionRange | HybridRange` and derive it via `_classify_range_bounds(scope: RangeScope) -> RangeBounds`.
  - Dispatch early-stop pagination (`_build_range_stop_predicate`) and range filtering (`_filter_range_sessions`) via `match bounds:` + `assert_never(bounds)`: only `DateRange` with non-`None` `from_date` enables early-stop pagination; `SessionRange` and `HybridRange` always paginate fully.
- **Thin `ChangeReportService` facade (`src/arodonata/reports/service.py`):**
  - Stateless service class exposing `collect(...)`, `render(...)`, `build(...)`, `from_plan(...)`, and `apply_placement(...)`, delegating directly to the module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`) and accepting optional keyword-only `known_sids: Sequence[str] | None = None`.

### 2. PDF Renderer Hardening (`_renderer_pdf.py`, `_renderer_formatting.py`)

- **Pre-escape symbol transliteration (`L83-93, L227-233, L393-396`):**
  - Remove `_prepare_pdf_text(...)` from `_p(xml_markup, style, fonts)`. Calling `_prepare_pdf_text` on assembled XML corrupted `<a href="...">` and ReportLab tags when `unicode_symbols=False` replaced `"▾"` -> `">"` and `"→"` -> `"->"`.
  - Apply `_prepare_pdf_text` **before** XML escaping inside `_esc_pdf(val, *, is_unicode=..., unicode_symbols=...)` and inside `render_safe_inline_markdown_pdf(..., is_unicode=..., unicode_symbols=...)` on raw plain-text fragments/labels (leaving `href` URLs ASCII-safe without tag corruption).
  - Construct per-render `_PdfTextConfig` (or bind `_esc` closure in `_make_pdf_formatter(is_unicode=..., unicode_symbols=...)`) so `fonts.is_unicode` and `fonts.unicode_symbols` govern plain-text transliteration prior to `_xml_escape`. Keep `_esc_pdf(val)` default-compatible for existing direct callers.
- **Safe `KeepTogether` sizing (`_renderer_pdf.py:488-489`):**
  - `Table(..., splitByRow=1, splitInRow=1)` and `styles.h4.keepWithNext=True` already split single huge cells across Landscape A4 pages; replace `if len(diffs) <= 12:` with `_can_keep_field_diffs_together(diffs)`: wrap in `KeepTogether` only when `len(diffs) <= 8` AND total rendered text/item length across all diffs is `<= 800` characters AND no single diff exceeds 15 items (`added_items` + `removed_items`) or 3 newlines (`\n`), preventing `KeepTogether` overflow `LayoutError`s on multi-row/large `FieldDiff` blocks while letting `splitInRow=1` handle extreme single cells.
- **Footer newline sanitization (`_renderer_pdf.py:831-838`):**
  - Normalize `footer_left` (and `clean_title` / `doc.title`) with `.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")` before `canvas.drawString(...)`.

### 3. Markdown Inline Code & Object Summary Escaping (`_renderer_formatting.py`, `_object_summary.py`)

- **Token-first split & `escape_markdown_code` (`_renderer_formatting.py:71-101`):**
  - Run `_INLINE_TOKEN_RE.split(text)` **before** collapsing `\r\n`/`\r`/`\n` to spaces. Because `_INLINE_TOKEN_RE` rejects `\r`/`\n` inside `` `...` ``, `**...**`, `*...*`, and `[...](...)`, multiline tokens like `` `line1\n<script>alert(1)</script>` `` fall through to the plain-text branch where newlines become spaces and `<script>` / `[` / `]` / `\` are escaped (`SCN-REPORT-006-3` stays green).
  - For valid single-line inline code spans `` `...` ``, emit `` f"`{escape_markdown_code(part[1:-1])}`" `` so `|` is escaped (`\|`) for GFM tables without mangling `&` -> `&amp;` or `<` -> `&lt;`.
- **Escaped brackets in Markdown object summaries (`_object_summary.py:235, 252`):**
  - Add `list_brackets: tuple[str, str] = ("[", "]")` to `render_object_details_with_diffs(...)`.
  - Pass `list_brackets=(r"\[", r"\]")` from `_MD_FMT` / Markdown detail rendering while keeping `("[", "]")` for HTML and PDF, preventing `members=[foo]` / `url-list=[bar]` followed by `(url)` from forming unintended Markdown links.

### 4. Collector, Diffs, `plan_report`, and Placement Bug Closures + Wave-5 LOC Split

- **Exact / token `_rulebase_type_from_obj_type` (`_collector_diffs.py:101-109`, `plan_report.py:97-105`):**
  - Split `obj_type.strip().lower()` on non-alphanumeric delimiters (`re.split(r"[^a-z0-9]+", low)`) and check exact token membership: `"nat"` (or `low in ("nat", "nat-rule", "nat_rule", "nat-policy")`) -> `"nat"`, `"https"` -> `"https"`, `"threat"` -> `"threat"`, else `"access"`. Reuse the shared helper from `_collector_diffs.py` inside `plan_report.py` so `"destination"` never misclassifies as `"nat"`.
- **Full-page monotone descending check in `_build_range_stop_predicate` (`_collector_range.py`, `collector.py:64-86`):**
  - Under `EA-025`, `show-sessions` returns published sessions sorted in descending `publish-time` order across paginated offsets by default. Collect parseable timestamps `dts` on the page; require `len(dts) >= 2`, `dts[0] > dts[-1]`, AND `all(dts[i] >= dts[i + 1] for i in range(len(dts) - 1))`, and `dts[-1] < cutoff` so a non-monotone jitter page `[T10, T12, T8]` never triggers a premature early stop.
- **Explicit `range_bounds_inverted` warning and bound UID resolution in `_filter_range_sessions` (`_collector_range.py`, `_collector_changes.py:558-576`):**
  - `_discover_target_sessions` resolves `SessionRange`/`HybridRange` `from_session`/`to_session` UIDs to UTC timestamps via `uid_to_dt` (`parse_cp_publish_timestamp`): missing bound UIDs emit `range_session_not_found`, existing bound UIDs lacking parseable timestamps emit `range_session_timestamp_missing`, and both fail closed (`[]`).
  - `_discover_target_sessions` MUST always pass `warnings=warnings, mgmt_name=mgmt_name, domain=dom_name or None` into `_filter_range_sessions(...)` (keeping `warnings=None` optional only for legacy direct unit test calls). After resolving effective `from_bound_dt` and `to_bound_dt` via `RangeBounds`, if `from_bound_dt is not None and to_bound_dt is not None and from_bound_dt > to_bound_dt`, append `ReportWarning(code=ReportWarningCode.RANGE_BOUNDS_INVERTED, ...)` and return `[]`.
- **Safe bool-string parsing, case-insensitive move check, and safe `locks`/`changes` int parsing:**
  - Add shared `_parse_bool_flag(val: Any, *, default: bool) -> bool` (reusing `_parse_bool_diff_val` semantics: `"false"`, `"0"`, `"no"`, `"off"`, `"disabled"`, `""` -> `False`; `"true"`, `"1"`, `"yes"`, `"on"`, `"enabled"` -> `True`) and apply to `enabled` and `*_negate` fields in `_collector_changes.py:334, 340-342`, `_collector_diffs.py:309-313`, and `plan_report.py:254, 260-262`.
  - Update `_collector_changes.py:312-317` to use `_parse_bool_flag(raw.get("moved"), default=False)` and `d.field_name.strip().lower() in ("rule-number", "position")` for `moved`.
  - Add `_parse_nonneg_int(val: Any, *, default: int = 0) -> int` that rejects `bool` (`isinstance(val, bool)`) and catches `(TypeError, ValueError)` on non-numeric strings, applied to `locks` and `changes_count` in `collector.py:640-645` and `changes` / `locks` / `number-of-published-changes` in `placement.py:252-254`.
- **Contextual `matched_locs` filtering in `placement.py:83-87`:**
  - Because `RuleChangeEntry.layer_uid` defaults to `""` (not `None`), filter `matched_locs` using strict **truthiness** checks (`if rc.package_uid:`, `if rc.package_name:`, `if rc.layer_uid:`), never `is not None`:
    1. Filter by `rc.package_uid` (matching `loc.package_uid`) if truthy and yielding non-empty matches;
    2. Else/then filter by `rc.package_name` (case-insensitive against `loc.package_name`) if truthy and yielding non-empty matches;
    3. Filter by `rc.layer_uid` (matching `loc.layer_uid`) if truthy and yielding non-empty matches;
    4. Prefer `context == LocationContext.PACKAGE` within the narrowed candidates.
- **Wave-5 `<= 700 LOC` helper extraction (`src/arodonata/reports/_collector_range.py`):**
  - Move `RangeBounds`, `_classify_range_bounds`, `_build_range_stop_predicate`, `_supports_stop_when`, `_collect_scope_known_sids`, `_parse_nonneg_int`, and `_filter_range_sessions` into `_collector_range.py` (re-exporting compatibility aliases in `collector.py` and `_collector_changes.py`), dropping `collector.py` well below 640 LOC.

### 5. End-to-End `known_sids` Hygiene

- **Propagation path:**
  - Normalize all `known_sids` once via a shared helper (`strip`, drop empty entries and entries shorter than 4 chars matching `redact_sid`, deduplicate longest-first) so short tokens never corrupt arbitrary report text.
  - Collect all `OwnedSession.sid` values across all `SessionScope` entries plus optional caller-supplied `known_sids: Sequence[str] | None = None` into a deduplicated `all_known_sids` tuple in `collect_change_report`, `build_change_report`, and `ChangeReportService`.
  - Pass `all_known_sids` into `_discover_target_sessions`, `_OwnedSessionContext` (so even other sessions' SIDs are scrubbed in single-session errors), `_parse_rule_and_object_changes` (`raw_data = sanitize_mapping(..., known_sids=known_sids)` and `FieldDiff`/entry strings), `ReportWarning` / `RawResponse` construction (sanitizing `details`, `message`, `payload`, `response` with `known_sids=all_known_sids`), and `apply_session_rule_placement(..., known_sids=all_known_sids)`.
  - Accept optional keyword-only `known_sids: Sequence[str] | None = None` in `render_change_report` and `build_change_report` (plus `ChangeReportService.render`/`build`), and apply `redact_sid(..., known_sids=norm_sids)` / `sanitize_mapping(..., known_sids=norm_sids)` across **all 4 renderers**:
    - HTML, Markdown, and PDF: sanitize `report.title`, `report.header_fields`, `options.title`, `options.header_fields`, warnings, session metadata, rule/object cells, and `field_diffs` via normalized `known_sids` before formatting.
    - JSON: when normalized `known_sids` is non-empty, serialize via `json.dumps(sanitize_mapping(report.model_dump(mode="json"), known_sids=norm_sids), indent=2)` so nested `raw_responses` and `resolved_names` are sanitized completely, round-trip `ChangeReport.model_validate_json(...)` parity holds, and the caller's `ChangeReport` instance is never mutated.

### 6. Contract Schema v2 (`scripts/check_contracts.py`) & `ChangeReportService.yaml`

- **Backward-compatible v2 extensions in `scripts/check_contracts.py`:**
  - Add `"concurrency"` to `ALLOWED_CONTRACT_KEYS` (optional top-level mapping requiring non-empty string `model` and `cancel_cleanup` keys when present).
  - Support optional `guarantees` (list of non-empty strings) and `enforces` (list of `INV-*` IDs) on each `public_contracts[]` entry; validate that every `INV-*` ID in `enforces` is declared in that contract's `invariants:` list.
  - Validate `check_kind` test placement across `@pytest.mark.invariant(...)` usages:
    - `check_kind == "property"`: at least one marked test must reside under `tests/property/`.
    - `check_kind == "canary"`: at least one marked test must reside strictly in `tests/property/test_secret_canary.py`.
  - Add unit tests for every new v2 rule in `tests/unit/test_check_contracts.py`.
- **Contract YAMLs:**
  - Add compact `concurrency`, `enforces`, and `guarantees` entries (3–5 lines each) to `openspec/contracts/LoginCoordinator.yaml` and `openspec/contracts/ApiTransport.yaml`.
  - Create `openspec/contracts/ChangeReportService.yaml` (`symbol: arodonata.reports.service.ChangeReportService`, `adr: [ADR-005, ADR-008]`, `assumptions: [EA-009, EA-010, EA-025, EA-S5]`, `forbidden_imports`: `[arodonata.adapters, arodonata.client, arodonata.mcp, sqlalchemy, aiohttp]`) with `INV-REP-001..004` (`check_kind: property`; note `OwnedSession` and `SessionScope` `repr()`/`str()`/`logging` canary checks already live in `tests/property/test_secret_canary.py`, while `INV-REP-004` verifies end-to-end `known_sids` redaction across rendered outputs via Hypothesis):
    - `INV-REP-001` (`property`): All 4 renderers escape hostile markup/table delimiters, keep PDF valid without XML/layout failures, and preserve JSON round-trip parity without mutating caller models.
    - `INV-REP-002` (`property`): Under `EA-025` cross-page descending order, `RangeScope` early-stop pagination never drops any valid session relative to a full-scan oracle; non-monotone/equal/missing pages continue full pagination; and inverted bounds emit `range_bounds_inverted`.
    - `INV-REP-003` (`property`): Rulebase type classification, snapshot diff synthesis, safe bool/int parsing, and contextual placement preserve exact SmartConsole semantics without substring misclassification.
    - `INV-REP-004` (`property`): Known and pattern-matched SIDs never leak into `ChangeReport`, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF, or logs.

### 7. Hypothesis Property / Oracle Suites & Transport Determinism

- **`tests/property/test_reports_renderer_invariants.py` (`INV-REP-001`, `INV-REP-004`):**
  - Fuzz `ChangeReport`, `RenderOptions`, `RawResponse`, `ReportWarning`, `RuleChangeEntry`, and `ObjectChangeEntry` with hostile strings (`<script>`, `&`, `>`, `"`, `|`, `\r\n`, `\`, `[x](javascript:...)`, `▾`, `→`, Cyrillic, 120+ item diffs, and `CANARY_SID`) across HTML, Markdown, JSON, and PDF (`unicode_symbols` True and `force_builtin_fonts=True`).
  - Assert: 0 unescaped `<script` / `javascript:` outside single-line inline code spans, exact GFM pipe column counts per row in Markdown tables, valid `%PDF-` bytes without ReportLab parse/layout errors, idempotent JSON round-trip (`ChangeReport.model_validate_json`) leaving caller `ChangeReport` unmutated, and 0 `CANARY_SID` leaks in any output or captured logs.
- **`tests/property/test_reports_range_oracle.py` (`INV-REP-002`, `INV-REP-003`):**
  - Fuzz `show-sessions` page streams under `EA-025` cross-page descending order (including equal timestamps, missing timestamps, single-item pages, and `from_date`/`to_date`/`from_session`/`to_session` bounds) comparing early-stop pagination vs. an independent full-scan oracle: early-stop never drops any valid session.
  - Separately test negative/non-monotone safety properties: a non-monotone page `[T10, T12, T8]` where `T8 < cutoff`, single-item pages, or equal-timestamp pages NEVER stop pagination prematurely; inverted bounds emit `range_bounds_inverted`; and exact rulebase-type / bool-string / `locks` parsing invariants hold.
- **`tests/property/test_transport_invariants.py`:**
  - Before `if fault == "connect_refused":`, advance `now_box[0] += 11.0` (exceeding `max_idle_seconds=10.0`) so any previously pooled socket expires cleanly inside `VerifiedConnectionPool.acquire()` and `transport.execute()` reaches `_cert_getter` -> `PreConnectFailure` 100% deterministically.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-009 | `show-sessions` accepts only `filter`, `limit`, `offset`, `order`, `view-published-sessions`, and `details-level` and rejects `from` or `to` parameters. | schema-verified | `ApiReferenceEngine.default()` confirms `show-sessions` omits `from` and `to` across v1.9..v2.2. |
| EA-010 | `show-changes` date fallback requires `Z`-suffixed UTC ISO-8601 strings, and bare deleted or modified object UIDs may require snapshot or `objects-dictionary` backfill. | unverified | `none` – Exercised offline by `test_change_reports.py` and `test_reports_range_oracle.py`; live MDSM verification sits in integration bucket b1. |
| EA-025 | Check Point `show-sessions` returns published sessions sorted in descending `publish-time` order across paginated offsets by default (the `order` parameter only accepts `name`). | unverified | `none` – Bundled schema v1.9..v2.2 confirms `show-sessions.order` defaults to descending publish-time; cross-page descending behavior is modeled in `tests/property/test_reports_range_oracle.py`. |
| EA-S5 | R82+ `show-changes` tasks wrap changed objects inside `new-object` and `old-object` directly under `changes[i]` without an intermediate `operations` object. | unverified | `none` – Exercised offline by `test_change_reports.py` and `test_reports_range_oracle.py`; live R82 parsing runs in integration bucket b5. |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | `RangeScope` inverted bounds emit `range_bounds_inverted` and return `[]`; non-monotone `show-sessions` pages continue full pagination instead of truncating; non-bool integer and safe bool-string parsing avoid `bool("false")`/`ValueError` corruptions; invalid `PlacementDecision` or `RangeBounds` states raise via `assert_never`; `scripts/check_contracts.py` fails on undeclared `enforces` or misplaced `property`/`canary` markers. |
| Trust / Secret / Auth Boundary | `known_sids` propagates end-to-end across discovery, `_OwnedSessionContext`, `RawResponse`, `ReportWarning`, `placement`, `ChangeReportService`, and all 4 renderers (`html`, `markdown`, `json`, `pdf`); pre-escape PDF transliteration and token-first Markdown escaping eliminate XML/HTML/Markdown table and link injection (`javascript:` / `<script>`). |
| Concurrency / Cleanup / Idempotency | `ChangeReportService` is stateless and delegates cleanly without caching mutable SIDs; `_collector_range` / `apply_session_rule_placement` remain strictly read-only (`CachePort` never written by `arodonata.reports`); `LoginCoordinator.yaml` and `ApiTransport.yaml` document cancellation/socket cleanup under `concurrency`; `test_transport_invariants.py` expires pooled entries deterministically before `connect_refused`. |
| Real Seam Verification | Exercises real `collect_change_report`, `apply_session_rule_placement`, `build_change_report_from_plan`, `render_change_report` (real ReportLab PDF generation in both Unicode and `force_builtin_fonts=True` modes, real `ChangeReport.model_validate_json`), real `scripts/check_contracts.py` AST/YAML validation, and Wave-5 `<= 700 LOC` assertions. |
| ADR Trigger | ADR-008 (`docs/adr/ADR-008-reports-hardening-and-contract-schema-v2.md`, `Proposed` -> `Accepted` during apply) and ADR-005. |

## Risks / Trade-offs

- **[Adding `range_bounds_inverted` to `WarningCode`]** Downstream consumers inspecting `get_args(WarningCode)` observe 13 codes instead of 12. → Mitigation: Keep `WarningCode` as a flat `Literal[...]` alongside `ReportWarningCode(StrEnum)` so existing `get_args(WarningCode)` checks remain valid while callers gain exhaustive warning typing.
- **[Strict pre-escape PDF transliteration and `KeepTogether` sizing]** Very small multi-row `FieldDiff` tables exceeding 8 rows or 800 chars can split across page breaks instead of staying together. → Mitigation: `repeatRows=1` keeps headers repeated on continuation pages and avoids `LayoutError` crashes on 120-item diffs.
- **[`check_contracts.py` `check_kind` test-directory enforcement]** Future contracts marking an invariant `property` with only a `unit/` test will fail CI. → Mitigation: Audited all 26 existing contract invariants (0 mismatches), and added clear error messages naming the invariant and expected `tests/property/` path.
