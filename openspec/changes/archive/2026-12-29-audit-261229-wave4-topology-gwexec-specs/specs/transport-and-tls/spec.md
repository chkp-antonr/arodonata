# Spec Delta: transport-and-tls

## MODIFIED Requirements

### Requirement: Continuity-Verified Object Listing Pagination

**ID**: REQ-TRANS-006\
**Intent**: Guarantee gap-free and duplicate-free multi-page Check Point object listings even under concurrent SmartConsole mutations.\
**Non-goals**: Rulebase section-merge pagination (`REQ-RULE-001`).

`AMgmtClient.api_query()` SHALL page object listings in chunks (default 300/max 500), taking a per-MDS slot per page, verifying `from`/`to`/`total` continuity and UID uniqueness. For task queries lacking stable `uid`/`id`, dedup identity SHALL use positional identity from each item's absolute server-side offset (`__idx_{absolute_offset+idx}`, consistent across both passes) instead of `(type, name)`, so duplicated `(type, name)` entries cannot cause false `paging_inconsistent` failures.

#### Scenario: SCN-TRANS-006-1 — Boundary swap duplicate UID recovery

- **WHEN** Check Point reorders two equal-name objects across a page boundary, producing a duplicate UID on the new page
- **THEN** `api_query` SHALL drop the duplicate and re-read a small boundary window (up to 10 objects on each side) in one request to recover the displaced object without restarting the full listing

#### Scenario: SCN-TRANS-006-2 — Total count change or continuity break triggers single restart

- **WHEN** `total` changes mid-listing, `from`/`to` continuity breaks, or the distinct UID count disagrees with `total`
- **THEN** `api_query` SHALL restart once from the initial offset, and if the second pass also fails continuity checks, return a failed `ApiQueryResult` with `code="paging_inconsistent"` instead of silent gaps or duplicates

#### Scenario: SCN-TRANS-006-3 — Task-based query commands paged through show-task polling

- **WHEN** `api_query` executes a task-based query command (one of `show-changes`, `show-gateways-and-servers-task`, `show-unused-objects`, or `where-used`)
- **THEN** each page SHALL run via `api_call` (`show-task` polling unpacking `tasks[].task-details[]`) until `to >= total`, failing the entire query if any page fails or stops advancing
- **AND** `show-logs` SHALL NOT be treated as a task query: per `EA-044`/`EA-045` it executes synchronously via `api_call()` returning a `ShowLogsReply` paginated with `new-query`/`query-id` cursors and rejects `offset`/`limit`/`details-level`

#### Scenario: SCN-TRANS-006-4 — Optional early-stop predicate halts descending pagination safely

- **WHEN** `paginate_objects(..., stop_when=...)` (or `api_query(..., stop_when=...)`) completes boundary-swap recovery on a page and `stop_when(items)` returns `True`
- **THEN** pagination SHALL stop cleanly without fetching remaining older pages and SHALL return `success=True` with the collected pages and server `total` without triggering a final-count `paging_inconsistent` error

#### Scenario: SCN-TRANS-006-5 — Task-query items without stable uid keep duplicate (type, name) entries

- **GIVEN** a task-query collection served across multiple pages where two distinct entries share the same `(type, name)` and carry no `uid` or `id`
- **WHEN** `paginate_objects()` deduplicates items across pages
- **THEN** both entries SHALL be collected under distinct positional identities derived from each item's absolute server-side offset (`__idx_{absolute_offset+idx}` at both the main pass and any boundary-window re-read) and the final distinct count SHALL match `total` without raising `paging_inconsistent`
- **AND** an overlapping boundary-window re-read SHALL reproduce the same positional identity for already-collected rows (never double-counting), and entries carrying stable `uid`/`id` SHALL keep UID-based deduplication and boundary-window recovery unchanged

#### Scenario: SCN-TRANS-006-6 — Malformed, contradictory, or missing pagination metadata fails closed

- **GIVEN** a page payload with `total`, `from`, `to`, or boundary-recovery `total` carrying non-integer, `dict`/`list`, `bool`, fractional float, or negative values, or with `total == 0` alongside a non-empty `objects` list, or with `total` absent while `from`/`to` markers are present, pagination is mid-listing, or the first page is full (`len(objects) == limit`)
- **WHEN** `paginate_objects()` inspects the page metadata
- **THEN** it SHALL treat the page as a continuity violation (restart once, then `code="paging_inconsistent"`) instead of raising uncaught `ValueError`/`TypeError` or returning `success=True` with coerced booleans, truncated floats, or an incomplete object list
- **AND** the non-paginated single-shot fast return SHALL apply only on the first page with no established expected total, no `from`/`to` markers present, and a non-full page
- **AND** a legitimate empty listing (`total == 0` with no items) SHALL still return `success=True, objects=[], total=0`, and typed full cache reloads SHALL never receive a successful incomplete set that could prune valid cache rows
