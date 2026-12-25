# Auditable Session Change Report Specification

## Purpose

Defines read-only collection (`collect_change_report`), rulebase placement numbering (`apply_session_rule_placement`), dry-run CPCRUD plan conversion (`build_change_report_from_plan`), and multi-format rendering (`render_change_report`, `build_change_report`) of Check Point policy session change evidence (`ChangeReport`) across explicit session UIDs (`SessionScope`) and published session/date ranges (`RangeScope`).

## Requirements

### Requirement: Scope Validation and Read-Only Change Collection

**ID**: REQ-REPORT-001\
**Intent**: Collect auditable Check Point session change evidence safely in read-only mode while bounding UID resolution calls and validating scopes.\
**Non-goals**: Synthesizing field diffs or filtering background `"System"` maintenance noise (`REQ-REPORT-002`).

`collect_change_report(api, cache, scopes, ...)` SHALL validate `SessionScope` and `RangeScope` inputs strictly (raising `pydantic.ValidationError` or `ChangeReportInputError` on invalid bounds or naive datetimes), bind unkeyed `OwnedSession` only to single-session scopes, query `show-changes` strictly read-only without mutating `CachePort` tables, deduplicate sessions, and record partial failures as `ReportWarning` entries.

#### Scenario: SCN-REPORT-001-1 — Single-session change collection via to-session query and container filtering

- **GIVEN** a `SessionScope` requesting changes for explicit `session_uids`
- **WHEN** `collect_change_report` queries Check Point `show-changes`
- **THEN** it SHALL pass `{"to-session": s_uid, "details-level": "full"}` (omitting `from-session: s_uid` because `from-session` is exclusive in Check Point)
- **AND** it SHALL filter returned `changes[]` containers to the matching `session-uid`
- **AND** it SHALL classify `modified-objects` entries containing `new-object` without `old-object` as `"added"`

#### Scenario: SCN-REPORT-001-2 — Timezone-aware date range conversion, early-stop descending pagination, and exact publish-time filtering

- **GIVEN** a `RangeScope` with timezone-aware `from_date` and/or `to_date`
- **WHEN** `collect_change_report` queries published sessions in the range
- **THEN** it SHALL omit unsupported `from` and `to` server date parameters from `show-sessions`
- **AND** it SHALL convert bounds to UTC and filter returned sessions client-side by exact UTC publish timestamp
- **AND** when `from_date` is set without `from_session` or `to_session`, it SHALL stop descending `show-sessions` pagination early once a confirmed descending page drops older than `from_date` minus a 5-minute safety margin, while continuing full pagination on ascending/unparsed pages or session-bounded ranges

#### Scenario: SCN-REPORT-001-3 — Reference UID name resolution with bounded show-object lookups

- **GIVEN** `show-changes` returning bare UIDs in `new-object` or `old-object` snapshots (including removed `group.members`, removed rule cell references, `layer`, or NAT fields) not yet named
- **WHEN** `collect_change_report` resolves referenced object names
- **THEN** it SHALL recursively index nested `{uid, name}` dictionaries across `old-object` and `new-object`
- **AND** it SHALL resolve up to `200` (`MAX_UID_LOOKUPS`) distinct remaining bare UIDs per report via cache first and read-only `show-object` calls second
- **AND** it SHALL substitute resolved names into rule fields, object summaries, `FieldDiff` values (`old_value`, `new_value`, `added_items`, `removed_items`), and `RuleChangeEntry.layer_name` (when `layer_uid` resolves)
- **AND** it SHALL emit a `names_unresolved` `ReportWarning` if the lookup cap is exceeded or a lookup fails

#### Scenario: SCN-REPORT-001-4 — Multi-session scope does not bind an unkeyed OwnedSession across multiple sessions

- **GIVEN** a `SessionScope` listing multiple UIDs in `session_uids` with an unkeyed `OwnedSession` (`session_uid` empty/`None`), or an `OwnedSession` whose `mgmt_name`/`domain` disagrees with the scope
- **WHEN** `SessionScope.resolve_owned_session` resolves the owned session for a target session
- **THEN** it SHALL NOT match that unkeyed or mismatched `OwnedSession` to arbitrary sessions in the scope

### Requirement: Snapshot-Based Field Diff Synthesis and System Noise Filtering

**ID**: REQ-REPORT-002\
**Intent**: Provide accurate rule and object diffs from `show-changes` snapshots while hiding noisy `"System"` maintenance records by default.\
**Non-goals**: Live or cached rulebase numbering (`REQ-REPORT-003`) or output format rendering (`REQ-REPORT-005`).

When collecting modified rules and objects from `show-changes`, the collector SHALL synthesize `FieldDiff` entries (`old_value`, `new_value`, `added_items`, `removed_items`) from `old-object` and `new-object` snapshots for any changed tracked fields not already covered by explicit `field-changes`, enrich object summaries, and omit background `"System"` maintenance non-rule objects unless `RenderOptions.include_system_objects` is `True`.

#### Scenario: SCN-REPORT-002-1 — Rule list cell partial removal and sole-member Any replacement

- **GIVEN** `show-changes` returning a modified rule with `old-object` and `new-object` snapshots and no explicit `field-changes`
- **WHEN** items are removed from a multi-item list field (`source`, `destination`, `service`), or a sole remaining member is replaced with `Any` alongside disabling the rule
- **THEN** `RuleChangeEntry.field_diffs` SHALL populate `removed_items` (and `Any` in `added_items` when replaced by `Any`) plus scalar diffs (`enabled`, `comments`)
- **AND** it SHALL NOT report false-positive cell diffs when an unchanged referenced group has internal member edits

#### Scenario: SCN-REPORT-002-2 — Explicit field-changes merge cleanly with snapshot diffs

- **GIVEN** a `modified-objects` entry providing explicit `field-changes` for a subset of modified fields alongside `old-object` and `new-object` snapshots with additional changed fields
- **WHEN** the collector builds `field_diffs`
- **THEN** it SHALL preserve explicit `field-changes` entries and append synthesized `FieldDiff` entries only for changed tracked fields absent from `field-changes`

#### Scenario: SCN-REPORT-002-3 — Non-rule object member diffs and enriched object summaries

- **GIVEN** `show-changes` returning modified, added, or deleted non-rule objects (`group`, `host`, `network`, `address-range`, `service-*`)
- **WHEN** the collector processes those entries
- **THEN** it SHALL compute `FieldDiff` entries (`added_items`/`removed_items` for `members`, and before/after values for `comments` and address/service attributes)
- **AND** it SHALL populate `ObjectChangeEntry.summary_fields` and `summary` with IPv4/IPv6 addresses, CIDR subnets, ranges, service ports/protocols, resolved `members`, and `comments`

#### Scenario: SCN-REPORT-002-4 — Background Check Point System maintenance objects excluded by default

- **GIVEN** a non-`"System"` user session whose `show-changes` includes non-deleted (`added`/`modified`) non-rule objects with post-change `meta-info.last-modifier == "System"`
- **AND** internal records such as `IpsProtectionUserSettings`, `cp-trusted-ca-certificate`, or `TrustedCaPackageConf`
- **WHEN** the collector builds `SessionChangeReport.object_changes`
- **THEN** it SHALL exclude those `"System"` non-rule entries by default without emitting a `ReportWarning` (logging the filtered count at `DEBUG`)
- **AND** it SHALL never exclude `deleted` objects or filter by `old-object.meta-info.last-modifier`, and SHALL include them when `RenderOptions.include_system_objects` is `True`
- **AND** it SHALL preserve the complete sanitized `show-changes` payload in `ChangeReport.raw_responses`

### Requirement: Owned Session Live Numbering and Cached Snapshot Fallback

**ID**: REQ-REPORT-003\
**Intent**: Attach SmartConsole-accurate rule numbers to change reports without ever leaking SIDs or performing unsafe cache writes.\
**Non-goals**: Coordinator-managed rulebase cache synchronization (`REQ-CACHE-012`, `REQ-CLIENT-013`).

The change report builder SHALL number added, modified, moved, and deleted rules according to SmartConsole hierarchy using a verified `OwnedSession` in-memory snapshot, the domain's cached rulebase snapshot, or a coordinator-delegated / in-memory published rulebase fallback when the cache is cold, skipping placement for object-only sessions and NEVER calling `CachePort.replace_domain_rulebase` directly from `arodonata.reports`.

#### Scenario: SCN-REPORT-003-1 — Object-only session skips rulebase placement and omits numbering banner

- **GIVEN** a `SessionChangeReport` containing zero `rule_changes`
- **WHEN** `apply_session_rule_placement` runs
- **THEN** it SHALL return immediately without calling `show-session`, `collect_domain_rulebase_snapshot`, or `CachePort.get_domain_rulebase`
- **AND** it SHALL set `numbering_source = "not_applicable"` and `numbering_basis = ""`, and HTML/Markdown output SHALL omit the numbering basis banner/line

#### Scenario: SCN-REPORT-003-2 — Read-only live numbering via OwnedSession with strict SID hygiene

- **GIVEN** a `SessionScope` supplying an `OwnedSession` matching an unpublished session with rule changes
- **WHEN** `apply_session_rule_placement` verifies ownership and domain via `show-session`
- **THEN** it SHALL read `show-packages` and `show-*-rulebase` strictly read-only into memory without publishing, discarding, logging out, or calling `CachePort` writes
- **AND** it SHALL label the session `"Numbering read live in the owned session at <time> UTC"` (`numbering_source = "owned_session"`)
- **AND** it SHALL NEVER include or log the `sid` in `ChangeReport`, `RawResponse`, HTML, JSON, Markdown, or `repr()`

#### Scenario: SCN-REPORT-003-3 — Post-publish live numbering via clean OwnedSession before logout

- **GIVEN** a `SessionScope` supplying an `OwnedSession` bound to an already-published session (`session_uid` or single-session scope, matching `mgmt_name`/`domain`)
- **AND** `show-session` confirms a non-discarded session on the expected domain with `changes == 0`, `locks == 0`, and `number-of-published-changes == 0`
- **WHEN** `apply_session_rule_placement` numbers the session's rules
- **THEN** it SHALL read the published rulebase live in memory without calling `CachePort.replace_domain_rulebase` or emitting `owned_session_not_used`
- **AND** it SHALL set `numbering_source = "live_published"` and basis `"Numbering read live after publish at <time> UTC"`

#### Scenario: SCN-REPORT-003-4 — Graceful fallback when OwnedSession is already published or expired

- **GIVEN** an `OwnedSession` that fails `show-session`, is `discarded`, targets a different domain, omits `changes`/`locks`, reports non-zero activity on a post-publish session, or mismatches an unpublished UID
- **WHEN** `apply_session_rule_placement` runs
- **THEN** it SHALL record an `owned_session_not_used` or `owned_session_error` warning
- **AND** it SHALL fall back to numbering from the domain's cached rulebase snapshot (or cold-cache fallback)

#### Scenario: SCN-REPORT-003-5 — Cold-cache on-demand live published rulebase fallback

- **GIVEN** a session with rule changes where no usable `OwnedSession` handled numbering and `CachePort.get_domain_rulebase` is empty
- **WHEN** invoked via `ArodonataClient`
- **THEN** `ArodonataClient` SHALL delegate cache warming to `RulebaseRefreshService` / `DomainSyncCoordinator` (enforcing distributed locks and `DomainSyncState` stamps) before reading cache
- **AND** when called standalone without coordinator warming (no `refresh_rulebase_fn` executed), it SHALL attempt read-only in-memory `collect_domain_rulebase_snapshot` without writing to `CachePort` or double-fetching after coordinator sync
- **AND** that live fallback SHALL set `numbering_source = "live_published"` and basis `"Numbering read live from published rulebase at <time> UTC"`
- **AND** only if live collection fails or is empty SHALL it fall back to `"Numbering from cached rulebase snapshot (unavailable)"` (`numbering_source = "unnumbered"`)

### Requirement: Offline Dry-Run ChangeReport Synthesis from CPCRUD Plan

**ID**: REQ-REPORT-004\
**Intent**: Allow operators to preview and archive dry-run CPCRUD plans in the exact same evidence report format as live sessions.\
**Non-goals**: Live `show-changes` collection (`REQ-REPORT-001`) or executing a `Plan` (`REQ-CPCRUD-010`).

`arodonata.reports` SHALL provide `build_change_report_from_plan(plan, ...)` to convert a CPCRUD `Plan` offline into a `ChangeReport` compatible with `render_change_report()`, capturing object, group, and rule creates, deletes, and field-level add/remove diffs without opening Check Point sessions.

#### Scenario: SCN-REPORT-004-1 — Dry-run ChangeReport renders HTML and JSON offline with added and removed item diffs

- **GIVEN** a multi-action `Plan` containing object creates (`Outcome.CREATE`), group member deltas (`Outcome.UPDATE` with `add`/`remove`), and incremental rule cell diffs (`Outcome.UPDATE` on `source`/`destination`/`service`)
- **WHEN** `build_change_report_from_plan(plan)` converts the plan and `render_change_report(report, formats=["html", "json"])` renders it
- **THEN** `build_change_report_from_plan` SHALL produce a valid `ChangeReport` with zero Check Point API calls
- **AND** it SHALL populate `ObjectChangeEntry.field_diffs` and `RuleChangeEntry.field_diffs` (`added_items` and `removed_items`)
- **AND** `render_change_report` SHALL emit self-contained SmartConsole-styled HTML and round-trippable JSON containing no `sid`s or errors

### Requirement: Multi-Format Evidence Rendering and Safe Markup Escaping

**ID**: REQ-REPORT-005\
**Intent**: Render portable, XSS-safe HTML, JSON, Markdown, and PDF change reports offline with complete SmartConsole visual fidelity.\
**Non-goals**: Querying live Check Point APIs during rendering (`REQ-REPORT-001`) or PDF pagination and font-fallback layout rules (`REQ-REPORT-013`).

`render_change_report(report, formats, options)` SHALL render a `ChangeReport` offline (without Check Point access) into any requested subset of `"html"`, `"json"`, `"markdown"`, and `"pdf"` (raising `UnsupportedFormat` for unrecognized formats), escaping all Check Point strings in every format while allowing safe inline markdown (`**bold**`, `*italic*`, `` `code` ``, `[text](http/https/mailto)`) in `RenderOptions.title` and `header_fields`.

#### Scenario: SCN-REPORT-005-1 — Self-contained HTML evidence output

- **GIVEN** a `ChangeReport` with rule changes, section context, object changes, and field diffs
- **WHEN** `render_change_report(report, formats=["html"], options=...)` (or `formats=["md"]`) runs
- **THEN** it SHALL return a `RenderedReportBundle` (normalizing `"md"` to `"markdown"`) whose `.html` attribute contains a self-contained UTF-8 HTML document (`bytes`) with inline CSS, zero `<script>` tags, and zero external network assets
- **AND** the HTML SHALL render SmartConsole-styled dark-blue headers (`#253245`), yellow section banner rows (`<tr class="section-row">` on `#eee8aa` with `▾ <section_name> (<section_range>)`), and shaded `.col-num` rule cells
- **AND** it SHALL display change badges (`NEW`, `DELETED`, `MODIFIED`, `MOVED`), disabled `✗` markers, and `Accept`/`Drop` action indicators
- **AND** it SHALL show inline `- <name>` / `+ <name>` / `before → after` cell diffs, plus `Field Diffs` tables when `RenderOptions.include_field_diffs=True`
- **AND** all Check Point object/rule strings SHALL be HTML-escaped while safe inline markdown in `title` and `header_fields` is rendered

#### Scenario: SCN-REPORT-005-2 — Inline diff markers in Markdown rule and object tables

- **GIVEN** a `ChangeReport` containing modified rules or objects with `field_diffs`
- **WHEN** `render_change_report(report, formats=["markdown"], ...)` runs
- **THEN** it SHALL render removed items (`[-<name>]`), added/replacement items (`[+<name>]`), and scalar `before -> after` transitions inline in `Rule Changes` (including `Track`) and `Object Changes` cells
- **AND** when `RenderOptions.include_field_diffs=True`, it SHALL emit detailed Markdown `Field Diffs` tables for both rule changes and object changes symmetrically to HTML
- **AND** it SHALL escape pipe characters, newlines, and raw HTML tags in Check Point strings

#### Scenario: SCN-REPORT-005-3 — Round-trip JSON serialization with format_version check

- **GIVEN** a `ChangeReport` serialized to `"json"`
- **WHEN** it is reloaded via `ChangeReport.model_validate_json(...)`
- **THEN** it SHALL re-render into identical HTML or Markdown without network access
- **AND** it SHALL reject JSON payloads whose `format_version` is newer than supported by the installed library

### Requirement: Fail-Closed Range Bounds, Safe Inline Markup, and Accurate Placement/Diff Reporting

**ID**: REQ-REPORT-006\
**Intent**: Prevent unbounded session history leaks, HTML/Markdown injection via inline markup or CR/CRLF splits, false `MOVED` flags, and spurious empty field diffs in change reports.\
**Non-goals**: Base scope validation (`REQ-REPORT-001`) or offline plan synthesis (`REQ-REPORT-004`).

`collect_change_report()` SHALL return empty matches with a `ReportWarning` when `RangeScope.from_session` or `to_session` UID is absent, verify `OwnedSession` liveness/domain with shared read-only fallback (`sid=None`), prefix nested `old_rule_number` values accurately, omit empty `FieldDiff`s for reordered unordered lists, preserve dotted `rule_number` strings in dry-run plan reports, and sanitize inline Markdown links, backtick spans, and CR/CRLF characters.

#### Scenario: SCN-REPORT-006-1 — Missing RangeScope UID fails closed and OwnedSession falls back cleanly

- **GIVEN** a `RangeScope` referencing a nonexistent `from_session` or `to_session` UID, OR an expired/wrong-domain `OwnedSession`
- **WHEN** `ArodonataClient.get_change_report()` collects session changes
- **THEN** a missing `RangeScope` UID SHALL return zero matched sessions with a `ReportWarning` instead of falling back to full domain history
- **AND** an unusable `OwnedSession` SHALL fall back to the shared read-only session (`sid=None`) with a warning while preserving report evidence

#### Scenario: SCN-REPORT-006-2 — Nested rule placement, order-only list diffs, and dotted plan rule numbers remain accurate

- **GIVEN** modified rules inside inline or Global-placeholder layers, unordered list fields whose items were only reordered, or dry-run `plan_report` actions with dotted `rule_number` strings (e.g., `"2.1"`)
- **WHEN** change reports or dry-run plan reports are synthesized
- **THEN** nested in-place edits SHALL NOT be falsely flagged as `MOVED` and deleted rules SHALL preserve layer prefixes
- **AND** reordered unordered Check Point list fields SHALL produce zero empty `FieldDiff`s and dotted `rule_number` strings SHALL be preserved

#### Scenario: SCN-REPORT-006-3 — Inline Markdown links, multiline code spans, and CR/CRLF comments are safely escaped

- **GIVEN** Check Point object names, comments, or descriptions containing multiline backtick code spans, unsafe `href` characters/schemes, or `\r`/`\r\n` line breaks
- **WHEN** `render_safe_inline_markdown_md` or Markdown/HTML report renderers format evidence
- **THEN** multiline inline tokens, unsafe `href` targets, and raw HTML tags SHALL be neutralized and `\r`/`\n` normalized so table rows and headings cannot be broken or injected

### Requirement: Canonical Object Summary Schema Across Diffs, Plans, and Renderers

**ID**: REQ-REPORT-007\
**Intent**: Prevent modified-object detail tables and dry-run plan reports from dropping Check Point attributes due to diverged duplicate summary formatters.\
**Non-goals**: Base report layout structure (`REQ-REPORT-002`) or inline Markdown escaping rules (`REQ-REPORT-006`).

`collect_change_report()` and `build_change_report_from_plan()` SHALL use a single canonical object summary field registry across summary construction, summary token splitting, and HTML/Markdown cell rendering so `ip-protocol`, `icmp-type`, `icmp-code`, `primary-category`, `urls-defined-as-regular-expression`, `url-list`, `description`, `subnet6`, `mask-length6`, and `ipv6-address-first/last` are preserved uniformly on created, modified, deleted, and planned objects.

#### Scenario: SCN-REPORT-007-1 — Unified object summary formatter preserves protocol, ICMP, URL, description, and IPv6 fields

- **GIVEN** modified or planned `service-icmp`, `service-other`, `application-site`, `network`, or `address-range` objects carrying `icmp-type`/`icmp-code`, `ip-protocol`, `primary-category`, `urls-defined-as-regular-expression`, `url-list`, `description`, or IPv6 subnet/range fields
- **WHEN** `build_change_report()`, `build_change_report_from_plan()`, or `render_change_report()` renders object summaries and `Details` cells
- **THEN** all present canonical attributes SHALL be emitted in plain summaries, dry-run plan summaries, and both HTML and Markdown modified-object `Details` cells without silent field loss
- **AND** `_SUMMARY_SPLIT_RE` token parsing SHALL recognize every emitted canonical key consistently across collectors and renderers

### Requirement: Fail-Closed Timestamp Bounds, Validated Owned-Session Forwarding, and Nested Markdown Escaping

**ID**: REQ-REPORT-008\
**Intent**: Prevent unparsed bound sessions from leaking full domain history, avoid reusing invalidated `OwnedSession` instances or unredacted `known_names`, and block nested Markdown links/images inside bold/italic spans.\
**Non-goals**: Dry-run plan report field summaries (`REQ-REPORT-007`).

`collect_change_report()` SHALL fail closed when a requested `from_session`/`to_session` lacks a parseable timestamp, omit invalidated `OwnedSession` instances from downstream resolution/placement, redact substituted `known_names`, and neutralize nested Markdown links and images inside `**bold**` and `*italic*` spans.

#### Scenario: SCN-REPORT-008-1 — Unparsed range bounds fail closed, invalidated OwnedSession stops propagating, and known_names are redacted

- **GIVEN** a `RangeScope(from_session=...)` whose bound session exists without a parseable timestamp, or a `SessionScope` whose `OwnedSession` fails `show-session`/`show-changes` while `show-object` resolves a name containing a SID
- **WHEN** `collect_change_report()` filters sessions, resolves bare UIDs, and runs rule placement
- **THEN** the unparsed range bound SHALL fail closed with a warning and empty session set instead of returning full domain history
- **AND** invalidated `OwnedSession` instances SHALL NOT be forwarded to bare-UID lookup/placement, and substituted names SHALL pass `redact_sid(..., known_sids=...)`

#### Scenario: SCN-REPORT-008-2 — render_safe_inline_markdown_md blocks nested javascript: links and external images inside bold/italic spans

- **GIVEN** Markdown `title` or `header_fields` strings containing `**[label](javascript:alert(1))**` or `*![beacon](https://example.invalid/x.png)*`
- **WHEN** `render_safe_inline_markdown_md()` renders the Markdown report
- **THEN** nested `[` and `]` characters inside `**...**` and `*...*` spans SHALL be escaped so no active Markdown links or external image beacons are emitted

### Requirement: RangeScope Target Session Date Omission, Warning Schema Parity, and Single-Warning OwnedSession Context

**ID**: REQ-REPORT-009\
**Intent**: Ensure `to_session`-bounded ranges omit server-side date filters symmetrically with `from_session`, keep `WarningCode` aligned with emitted codes, and centralize `OwnedSession` invalidation cleanly.\
**Non-goals**: Unparsed timestamp fail-closed behavior (`REQ-REPORT-008`) or inline Markdown escaping (`REQ-REPORT-008`).

`RangeScope` SHALL always omit unsupported `from` and `to` server date parameters on `show-sessions` (including when `to_session` is paired with `from_date`/`to_date`), `WarningCode` SHALL include `"range_session_not_found"`, and `_OwnedSessionContext` SHALL track and disable failing `OwnedSession` credentials cleanly with a single warning.

#### Scenario: SCN-REPORT-009-1 — RangeScope to_session server-date omission, range_session_not_found schema parity, and single-disable OwnedSession context

- **GIVEN** a `RangeScope(to_session=..., from_date=..., to_date=...)` alongside a `SessionScope` whose `OwnedSession` fails on initial `show-session`
- **WHEN** `collect_change_report()` discovers target sessions and collects metadata/changes/UIDs
- **THEN** `show-sessions` SHALL omit `from` and `to` parameters when `to_session` is set, `WarningCode` SHALL validate `"range_session_not_found"`, and `_OwnedSessionContext` SHALL disable the failing `OwnedSession` once with a single warning so subsequent calls never reuse it

### Requirement: Backslash-Safe Markdown Escaping, Owned-Session Fallback, and Partial-Slice Warming

**ID**: REQ-REPORT-010\
**Intent**: Prevent Markdown table/link escape bypasses, keep healthy `OwnedSession` instances active across single `show-object` 404s, warm partial rulebase slices, and align `WarningCode`.\
**Non-goals**: Changing HTML report styling or Check Point `show-changes` task polling intervals.

Markdown cell and inline sanitizers across reports and rulebase filters MUST escape literal backslashes before delimiter characters via shared core helpers. Single `show-object` 404 errors MUST fall back read-only without disabling healthy `OwnedSession` contexts, partial single-package slices MUST trigger full-domain warming, and `WarningCode` MUST include `"range_session_timestamp_missing"`.

#### Scenario: SCN-REPORT-010-1 — Backslash-safe Markdown cell and inline escaping

- **GIVEN** Check Point rule or object fields containing backslashes followed by `[`, `]`, `|`, or backticks
- **WHEN** change reports or filtered rulebase Markdown tables render those fields
- **THEN** shared escaping helpers SHALL escape literal backslashes prior to Markdown delimiters so active links and GFM table column splits are prevented
- **AND** inline code spans SHALL preserve ordinary backslashes without breaking table cells

#### Scenario: SCN-REPORT-010-2 — OwnedSession 404 recovery, partial-slice warming, and WarningCode completeness

- **GIVEN** an unpublished `OwnedSession` encountering a single `show-object` 404, a cached domain holding only a partial `package:<type>:<uid>` rulebase slice without `item_type="*"`, or a `RangeScope` session missing timestamps
- **WHEN** `collect_change_report()` resolves UIDs, places rule numbers, or emits `ReportWarning` codes
- **THEN** a single `show-object` 404 SHALL retry read-only without disabling `OwnedSession` for subsequent lookups or live numbering
- **AND** missing full-domain sync state (`sync_state is None`) SHALL trigger coordinator warming and `WarningCode` SHALL declare `"range_session_timestamp_missing"`

### Requirement: Sanitized RenderOptions Title and Header Fields

**ID**: REQ-REPORT-011\
**Intent**: Ensure explicit RenderOptions overrides never re-introduce SIDs or secrets into HTML or Markdown change reports.\
**Non-goals**: Changing HTML/Markdown layout structure (`REQ-REPORT-003`).

`RenderOptions` MUST redact Check Point session identifiers (`sid`) from `title` and sanitize sensitive keys and values inside `header_fields` identically to `ChangeReport`. Both HTML and Markdown report renderers MUST also enforce title and header sanitization before rendering overrides.

#### Scenario: SCN-REPORT-011-1 — Explicit RenderOptions title and header_fields redact SIDs and secrets

- **GIVEN** a caller constructs `RenderOptions(title="Report sid=secret123", header_fields={"X-chkp-sid": "secret123", "Note": "sid=abc"})`
- **WHEN** `build_change_report()` or `render_change_report()` renders HTML or Markdown output
- **THEN** neither the rendered HTML nor Markdown document SHALL contain the raw SID or secret values
- **AND** `RenderOptions` fields themselves SHALL store the sanitized values upon instantiation

### Requirement: Change Report Rulebase Refresh Failure Live Fallback and Warning Visibility

**ID**: REQ-REPORT-012\
**Intent**: Ensure failed or skipped coordinator rulebase warming on a cold cache during change-report placement still attempts read-only live published-rulebase fallback and records SID-redacted warnings on failure.\
**Non-goals**: Changing placement numbering rules (`REQ-REPORT-003`) or HTML/Markdown escaping (`REQ-REPORT-002`).

When coordinator rulebase warming raises an exception, returns a `RefreshOutcome` with non-empty `failed_domains`, leaves `sync_state.status == "failed"` with an empty snapshot, or skips a cold cache via `skipped_domains` (`sync_state is None`, no cached rules), placement SHALL keep `warmed_via_coordinator` `False`, run read-only live published-rulebase fallback, and append SID-redacted `ReportWarning` entries for failures.

#### Scenario: SCN-REPORT-012-1 — Failed coordinator rulebase warming falls through to live published-rulebase fallback with ReportWarning

- **GIVEN** `get_change_report()` running against a cold cache where `refresh_rulebase_fn()` raises a non-identity error, returns `RefreshOutcome(failed_domains=...)`, leaves `sync_state.status == "failed"` with an empty snapshot, or returns `RefreshOutcome(skipped_domains=...)` on a cold unwarmed cache
- **WHEN** placement resolves rulebase numbering
- **THEN** `warmed_via_coordinator` SHALL remain `False` so `collect_domain_rulebase_snapshot()` still executes as a read-only live fallback
- **AND** SID-redacted `ReportWarning` entries (`rulebase_refresh_failed` / `rulebase_fallback_failed`) SHALL be recorded in `report.warnings` for refresh and fallback failures (with `known_sids` scrubbed)

### Requirement: Offline Landscape A4 PDF Evidence Rendering

**ID**: REQ-REPORT-013\
**Intent**: Produce single-file, ticket-ready Landscape A4 PDF evidence offline with deterministic multi-session pagination, repeated table headers, and SID/markup safety.\
**Non-goals**: PNG image rasterization, headless-browser HTML-to-PDF conversion, or returning binary PDF blobs from the MCP `change_report` tool.

`render_change_report()` and `build_change_report()` SHALL accept `"pdf"` (case-insensitive) and populate `RenderedReportBundle.pdf` (`bytes`, accessible via `bundle["pdf"]` and `"pdf" in bundle`) with a valid Landscape A4 PDF rendered offline, starting each subsequent session on a new page, repeating rule and object table headers across page breaks, escaping markup safely, and redacting all SIDs while leaving default `formats` unchanged.

#### Scenario: SCN-REPORT-013-1 — Valid Landscape A4 PDF bundle with multi-session pagination and SmartConsole tables

- **GIVEN** a multi-session `ChangeReport` spanning multiple domains with added, modified, deleted, and moved rules, section headers, object changes, field diffs, warnings, and safe inline markdown in `title` and `header_fields`
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the report offline
- **THEN** `RenderedReportBundle.pdf` SHALL contain valid PDF bytes (`%PDF-` header, `bundle["pdf"] == bundle.pdf`, `"pdf" in bundle`) with Landscape A4 page dimensions (`841.89 x 595.28 pt` within 1 pt tolerance) and at least one page per session
- **AND** extracted PDF text SHALL contain the report title, header fields, session metadata, rule numbers and status badges, inline diffs, object details, and warnings without failing on large multi-item rules

#### Scenario: SCN-REPORT-013-2 — Markup escaping, SID redaction, and Unicode/fallback PDF rendering

- **GIVEN** a `ChangeReport` and `RenderOptions` containing XML/HTML metacharacters (`<script>`, `&`, `<font>`), unsafe `javascript:` links, SID-like strings, and non-ASCII Unicode text (such as Cyrillic comments and `→`/`✗`/`✓` markers)
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` renders the PDF both with a Unicode TrueType font and under the built-in Helvetica fallback path
- **THEN** rendering SHALL succeed without XML parser errors or active markup injection
- **AND** raw SID values SHALL NOT appear anywhere in the generated PDF bytes or extracted text

#### Scenario: SCN-REPORT-013-3 — Dry-run plans, JSON round-trip, default formats compatibility, and unknown format errors

- **GIVEN** a `ChangeReport` synthesized via `build_change_report_from_plan(plan)` or reloaded via `ChangeReport.model_validate_json(...)`
- **WHEN** rendered with default `formats`, explicit `formats=("pdf",)`, or an unrecognized format (such as `"docx"`)
- **THEN** default `formats` SHALL keep `RenderedReportBundle.pdf` as `None` (`"pdf" not in bundle`)
- **AND** explicit `"pdf"` SHALL produce valid Landscape A4 PDF bytes offline while unrecognized formats SHALL raise `UnsupportedFormat`

### Requirement: PDF Large-Rule/Multi-Warning Resilience, Strictly-Descending Early-Stop Pagination, and WarningCode Parity

**ID**: REQ-REPORT-014\
**Intent**: Prevent ReportLab PDF rendering hangs/crashes on large section-first rules or warning bursts, prevent premature `RangeScope` early-stop truncation on equal-timestamp or single-item pages, ensure `WarningCode` typing parity, and unify duplicated renderer cell/header logic.\
**Non-goals**: Changing default non-PDF `formats=("html", "markdown", "json")` behavior (`REQ-REPORT-005`).

PDF change report rendering SHALL avoid `NOSPLIT` + `splitInRow=1` layout deadlocks on oversized section-first rules and render warnings as individually splittable table rows (`splitByRow=1, splitInRow=1`); `RangeScope` early-stop pagination SHALL require `len(dts) >= 2 and dts[0] > dts[-1]`; `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`; and HTML/Markdown/PDF renderers SHALL share header and row-cell preparation helpers.

#### Scenario: SCN-REPORT-014-1 — PDF renderer handles 120-object section-first rule and 80+ warnings without loop or LayoutError

- **GIVEN** a `ChangeReport` containing a section whose first rule references 120 host objects (exceeding one Landscape A4 page) and 80+ `ReportWarning` entries
- **WHEN** `render_change_report(..., formats=("pdf",))` generates the PDF
- **THEN** ReportLab SHALL complete cleanly in bounded pages without entering an infinite page-split loop or raising `LayoutError`
- **AND** ASCII transliteration fallback SHALL emit `"-"` for bullet characters (`\u2022`) cleanly

#### Scenario: SCN-REPORT-014-2 — RangeScope early-stop ignores single-item and equal-timestamp pages

- **GIVEN** a multi-page `show-sessions` stream whose page 1 contains a single item or equal publish timestamps older than `from_date` followed by newer sessions on page 2
- **WHEN** `RangeScope(from_date=...)` evaluates the early-stop predicate
- **THEN** pagination SHALL continue until a page has at least two parseable timestamps in strictly descending order (`dts[0] > dts[-1]`) before stopping early

#### Scenario: SCN-REPORT-014-3 — WarningCode includes rulebase refresh/fallback warnings and shared renderer avoids UID highlight collisions

- **GIVEN** rulebase refresh or fallback errors emitted by `placement.py`, or multiple rules sharing a UID across different `(rulebase_type, layer)` contexts
- **WHEN** `ReportWarning(code=...)` is type-checked or HTML/Markdown/PDF renderers highlight `field_diffs`
- **THEN** `WarningCode` SHALL include `'rulebase_refresh_failed'` and `'rulebase_fallback_failed'`
- **AND** shared formatting helpers SHALL compute `changed_f` per rule change without cross-rule UID dict collisions

### Requirement: Closed Report Algebraic Types, Decision Unions, and ChangeReportService Facade

**ID**: REQ-REPORT-015\
**Intent**: Replace unconstrained report string literals and implicit placement/range states with closed algebraic types and a contract-checked `ChangeReportService` facade while preserving 100% downstream compatibility.\
**Non-goals**: Changing `OwnedSession.sid` `str` compatibility or removing existing module-level report functions (`REQ-REPORT-001`, `REQ-REPORT-003`).

Report operations (`ChangeOp`), output formats (`ReportFormatKind`), numbering sources (`NumberingSource`), and warning codes (`ReportWarningCode`, including `range_bounds_inverted`) SHALL be modeled as closed `StrEnum`s alongside flat `Literal` aliases, `PlacementDecision` and `RangeBounds` unions SHALL dispatch via exhaustive `match` + `assert_never`, and `ChangeReportService` SHALL expose the same report API with full backward compatibility.

#### Scenario: SCN-REPORT-015-1 — Closed report StrEnums preserve str/Literal compatibility and flat get_args(WarningCode)

- **GIVEN** `ChangeOp`, `ReportFormatKind`, `NumberingSource`, and `ReportWarningCode` exported from `arodonata.reports` alongside `ChangeOperation`, `ReportFormat`, and `WarningCode`
- **WHEN** callers construct `ChangeReport`, `RuleChangeEntry`, `ObjectChangeEntry`, `SessionChangeReport`, or `ReportWarning` using either enum members or legacy string literals, or inspect `typing.get_args(WarningCode)`
- **THEN** enum members SHALL compare equal to their string values, `get_args(WarningCode)` SHALL retain all 13 flat warning code literals including `"range_bounds_inverted"`, and `OwnedSession.sid` SHALL remain compatible with `str` subclasses used by downstream patches

#### Scenario: SCN-REPORT-015-2 — PlacementDecision, RangeBounds, and ChangeReportService dispatch cleanly with module-level parity

- **GIVEN** `PlacementDecision` (`OwnedUnpublishedLive | OwnedPostPublishClean | CachedSnapshot | LivePublishedFallback | Unnumbered`), `RangeBounds` (`DateRange | SessionRange | HybridRange`), and `ChangeReportService`
- **WHEN** callers invoke `ChangeReportService` methods (`collect`, `render`, `build`, `from_plan`, `apply_placement`) or existing module-level functions (`collect_change_report`, `render_change_report`, `build_change_report`, `build_change_report_from_plan`, `apply_session_rule_placement`)
- **THEN** `PlacementDecision` and `RangeBounds` SHALL resolve every case via exhaustive `match` + `assert_never`
- **AND** `ChangeReportService` SHALL produce identical outputs and preserve existing `@traced` span names and function signatures on module-level entry points

### Requirement: PDF/Markdown Hardening, Accurate Collector/Placement Logic, and End-to-End known_sids Hygiene

**ID**: REQ-REPORT-016\
**Intent**: Eliminate ReportLab XML corruption, PDF layout crashes, Markdown inline-code/table escapes, false NAT classifications, premature range early-stops, silent inverted range bounds, unsafe bool/int coercions, ambiguous rule/prefix placement, and incomplete SID redaction.\
**Non-goals**: Splitting the PDF renderer module or changing Check Point `show-changes` polling intervals (`REQ-REPORT-013`, `REQ-REPORT-014`).

PDF rendering SHALL transliterate symbols before XML escaping, avoid overflowing `KeepTogether`, and strip footer newlines; Markdown SHALL split inline tokens before flattening and escape pipes/brackets; collectors and placement SHALL use exact rulebase tokens, monotone early-stop, `range_bounds_inverted` warnings, safe bool/int parsing, package/layer-filtered rule and prefix placement, and `known_sids` redaction across mapping keys and values.

#### Scenario: SCN-REPORT-016-1 — PDF renderer preserves valid XML markup, avoids KeepTogether LayoutError, and strips footer newlines

- **GIVEN** a `ChangeReport` with safe inline links (`[link](https://example.test)`), `▾`/`→` symbols, multi-line titles/headers, and a `FieldDiff` containing 120+ items or many rows rendered with `force_builtin_fonts=True` or Unicode fonts
- **WHEN** `render_change_report(report, formats=["pdf"], options=...)` generates Landscape A4 PDF bytes
- **THEN** ASCII symbol transliteration SHALL run strictly before XML escaping so `<a href="...">` and ReportLab tags never fail parsing
- **AND** oversized `FieldDiff` blocks SHALL NOT trigger `KeepTogether` `LayoutError`, and PDF footer text SHALL strip `\r`/`\n` characters

#### Scenario: SCN-REPORT-016-2 — Markdown inline code and object-summary cells escape pipes and brackets safely without entity mangling

- **GIVEN** `RenderOptions.title` / `header_fields` containing single-line code spans with pipes and ampersands (`` `a | b & c` ``) or multiline backticks, plus `ObjectChangeEntry` summaries with `members` or `url-list`
- **WHEN** `render_safe_inline_markdown_md()` or Markdown report rendering formats the document
- **THEN** inline tokens SHALL be split before newline flattening so multiline backticks are escaped as plain text while single-line code spans use `escape_markdown_code` (`\|` escaped, no `&amp;`/`&lt;` mangling)
- **AND** Markdown object-summary lists (`members=\[...\]`, `url-list=\[...\]`, and extra list diffs) SHALL escape `[` and `]` delimiters

#### Scenario: SCN-REPORT-016-3 — Collector, plan_report, and placement fix NAT misclassification, non-monotone early-stop, inverted bounds, bool/int parsing, and location filtering

- **GIVEN** objects/rules named `"destination"`, non-monotone `show-sessions` pages (`[T10, T12, T8]`), inverted `RangeScope` bounds (`from_session` newer than `to_session`), string `"false"` or `bool` `locks`, uppercase `"Rule-Number"` diffs, or multi-package shared-layer `locate_rules_in_snapshot` matches and `layer_prefixes`
- **WHEN** `collect_change_report()`, `build_change_report_from_plan()`, or `apply_session_rule_placement()` executes
- **THEN** exact/token rulebase matching SHALL classify `"destination"` as `"access"` (never `"nat"`), `_build_range_stop_predicate()` SHALL require non-increasing timestamps across the whole page before stopping early, and inverted `RangeScope` bounds SHALL emit a `range_bounds_inverted` warning on all internal collection paths
- **AND** string booleans (`"false"`) SHALL parse to `False`, non-numeric/`bool` `locks` SHALL default safely without crashing, move detection SHALL match `rule-number`/`position` case-insensitively, and placement SHALL filter both `matched_locs` and `layer_prefixes` by `package_uid`/`package_name`/`layer_uid` (preferring `LocationContext.PACKAGE`) so deleted and modified top-level/inline shared-layer rules receive accurate prefixes, package attribution, and `moved` flags

#### Scenario: SCN-REPORT-016-4 — End-to-end known_sids redaction covers warnings, raw responses, placement, and all 4 output formats

- **GIVEN** caller-supplied `known_sids` (via `SessionScope.owned_sessions` or explicit `known_sids=...`) or pattern-matched `sid=...` tokens embedded inside dictionary keys or values of session errors, `RawResponse` payloads, placement errors, `RenderOptions`, or `ChangeReport` fields
- **WHEN** `collect_change_report()`, `apply_session_rule_placement()`, `render_change_report()`, or `build_change_report()` runs across `"html"`, `"markdown"`, `"json"`, and `"pdf"`
- **THEN** none of the `known_sids` or pattern-matched SID tokens SHALL appear in `ChangeReport` model keys or values, `ReportWarning`, `RawResponse`, HTML, Markdown, JSON, PDF bytes/text, or logs

### Requirement: ChangeReportService Class Contract and Hypothesis Renderer/Range Oracles

**ID**: REQ-REPORT-017\
**Intent**: Lock down `ChangeReportService` boundaries and safety/correctness invariants with a machine-checked class contract and Hypothesis property/oracle suites.\
**Non-goals**: Modifying `ApiTransport` runtime semantics outside stabilizing the transport property test (`REQ-TRANS-019`).

`ChangeReportService` SHALL declare `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004`) checked by `scripts/check_contracts.py`, `collector.py` SHALL remain `<= 700 LOC`, and Hypothesis property/oracle suites SHALL verify all 4 renderers under adversarial inputs, `RangeScope` early-stop equivalence against a full-scan oracle, and deterministic pooled-socket expiry in transport property tests.

#### Scenario: SCN-REPORT-017-1 — ChangeReportService contract and Wave-5 LOC bounds pass gate checks

- **GIVEN** `openspec/contracts/ChangeReportService.yaml` (`INV-REP-001..004` with `enforces` and `guarantees`) and `src/arodonata/reports/`
- **WHEN** `scripts/check_contracts.py` and Wave-5 LOC assertions run
- **THEN** `ChangeReportService` SHALL satisfy all forbidden-import boundaries and invariant marker checks (`INV-REP-001..004`)
- **AND** `src/arodonata/reports/collector.py` and all Wave-5 report modules SHALL remain `<= 700 LOC`

#### Scenario: SCN-REPORT-017-2 — Hypothesis renderer, range early-stop oracle, and transport property suites pass deterministically

- **GIVEN** adversarial `ChangeReport` / `RenderOptions` inputs (`<script>`, `|`, `\r\n`, `\`, `[x](javascript:...)`, `▾`, `→`, Cyrillic, 120+ diffs, `CANARY_SID`) and `show-sessions` page sequences (cross-page descending per `EA-025` with equal/missing/single-item pages, plus single-page non-monotone jitter and `from_session`/`to_session` bounds)
- **WHEN** Hypothesis property suites execute across HTML/Markdown/JSON/PDF renderers, `RangeScope` early-stop vs. full-scan oracle, and `test_transport_invariants.py` (with deterministic pool expiry before `connect_refused`)
- **THEN** renderers SHALL emit 0 unescaped HTML/JS outside inline code, exact Markdown table column counts, valid `%PDF-` bytes without `LayoutError`/`ParseError`, idempotent JSON round-trips without mutating caller models, and 0 `CANARY_SID` leaks
- **AND** under `EA-025` cross-page descending order, early-stop range collection SHALL never drop any valid session relative to the full-scan oracle while non-monotone/equal/missing pages continue full pagination, and `test_transport_invariants.py` SHALL run 100% deterministically
