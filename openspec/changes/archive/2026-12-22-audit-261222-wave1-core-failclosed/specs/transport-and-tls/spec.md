# Spec Delta: Audit Wave 1 – Exact Task-ID Coverage and Fail-Closed Pagination Metadata

## MODIFIED Requirements

### Requirement: Self-Managed Asynchronous Task Polling

**ID**: REQ-TRANS-005\
**Intent**: Handle long-running Check Point async operations reliably without blocking event loops or misclassifying partial task failures as success.\
**Non-goals**: Paging over task-based query results (`REQ-TRANS-006`).

`AMgmtClient` SHALL execute Check Point Web API commands asynchronously without blocking worker threads and poll any returned `task-id` / `tasks` entries via `show-task` using exponential backoff (`2s` up to `10s`) under the separate `task_timeout` budget. Success requires exact coverage of every requested task ID.

#### Scenario: SCN-TRANS-005-1 — Successful task completion returns final show-task response

- **WHEN** an API command (`publish`, `install-policy`, `revert-to-revision`, `assign-global-assignment`, etc.) returns a task identifier
- **THEN** `AMgmtClient` SHALL poll `show-task` until all tasks reach terminal state and return `success=True` only when every task's status is in the explicit success allowlist (`succeeded`)

#### Scenario: SCN-TRANS-005-2 — Failed or partially succeeded task returns success=False without raising

- **WHEN** a polled server task finishes with `failed` or `partially succeeded`
- **THEN** `api_call` SHALL return `ApiCallResult(success=False, ...)` with the raw `show-task` payload and error message rather than raising an exception

#### Scenario: SCN-TRANS-005-3 — Tolerance of transient poll failures

- **WHEN** individual `show-task` polls fail or time out transiently fewer than 5 consecutive times within `task_timeout`
- **THEN** polling SHALL continue until completion, or raise `TaskPollError` on 5 consecutive poll failures or `TaskTimeoutError` (`TimeoutError` subclass) if `task_timeout` expires

#### Scenario: SCN-TRANS-005-4 — All-succeeded responses without exact requested task-ID coverage never return success

- **GIVEN** requested task IDs `[a, b]` and a `show-task` response whose entries all carry `status="succeeded"` but omit one requested ID (duplicate entries for one ID, or unrelated task IDs)
- **WHEN** `TaskWaiter.wait_for_tasks()` evaluates the response
- **THEN** it SHALL NOT return `success=True` while any requested ID is missing from the succeeded entries, continuing to poll and failing closed via `TaskTimeoutError` when coverage never materializes
- **AND** for a single requested ID, a returned entry carrying a `task-id` that differs from the requested ID SHALL NOT satisfy the wait, while legacy single-item responses omitting `task-id` remain accepted
- **AND** the 404 fast-fail and `task_partial_failure_indeterminate` semantics of `INV-TASK-001` remain unchanged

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

- **WHEN** `api_query` executes a task-based query command (such as `show-changes` or `show-logs`)
- **THEN** each page SHALL run via `api_call` (`show-task` polling unpacking `tasks[].task-details[]`) until `to >= total`, failing the entire query if any page fails or stops advancing

#### Scenario: SCN-TRANS-006-4 — Optional early-stop predicate halts descending pagination safely

- **WHEN** `paginate_objects(..., stop_when=...)` (or `api_query(..., stop_when=...)`) completes boundary-swap recovery on a page and `stop_when(items)` returns `True`
- **THEN** pagination SHALL stop cleanly without fetching remaining older pages and SHALL return `success=True` with the collected pages and server `total` without triggering a final-count `paging_inconsistent` error

#### Scenario: SCN-TRANS-006-5 — Task-query items without stable uid keep duplicate (type, name) entries

- **GIVEN** a task-query collection served across multiple pages where two distinct entries share the same `(type, name)` and carry no `uid` or `id`
- **WHEN** `paginate_objects()` deduplicates items across pages
- **THEN** both entries SHALL be collected under distinct positional identities derived from each item's absolute server-side offset (`__idx_{absolute_offset+idx}` at both the main pass and any boundary-window re-read) and the final distinct count SHALL match `total` without raising `paging_inconsistent`
- **AND** an overlapping boundary-window re-read SHALL reproduce the same positional identity for already-collected rows (never double-counting), and entries carrying stable `uid`/`id` SHALL keep UID-based deduplication and boundary-window recovery unchanged

#### Scenario: SCN-TRANS-006-6 — Malformed, contradictory, or missing pagination metadata fails closed

- **GIVEN** a page payload with `total` present but non-integer, `bool`, or negative, or with `total == 0` alongside a non-empty `objects` list, or with `total` absent while `from`/`to` markers are present, pagination is mid-listing, or the first page is full (`len(objects) == limit`)
- **WHEN** `paginate_objects()` inspects the page metadata
- **THEN** it SHALL treat the page as a continuity violation (restart once, then `code="paging_inconsistent"`) instead of returning `success=True` with an empty or truncated object list
- **AND** the non-paginated single-shot fast return SHALL apply only on the first page with no established expected total, no `from`/`to` markers present, and a non-full page
- **AND** a legitimate empty listing (`total == 0` with no items) SHALL still return `success=True, objects=[], total=0`, and typed full cache reloads SHALL never receive a successful incomplete set that could prune valid cache rows
