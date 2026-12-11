# Spec Delta

## MODIFIED Requirements

### Requirement: Continuity-Verified Paginated Queries with Boundary-Swap Recovery

**ID**: REQ-TRANS-006\
**Intent**: Guarantee gap-free and duplicate-free multi-page Check Point object listings even under concurrent SmartConsole mutations.\
**Non-goals**: Rulebase section-merge pagination (`REQ-RULE-001`).

`AMgmtClient.api_query()` SHALL page object listings in chunks (default 300, max 500), acquiring and releasing a per-MDS concurrency slot per page so short API calls can interleave between pages, and verifying `from`, `to`, `total`, and object UID uniqueness across pages.

#### Scenario: SCN-TRANS-006-4 — Optional early-stop predicate halts descending pagination safely

- **WHEN** `paginate_objects(..., stop_when=...)` (or `api_query(..., stop_when=...)`) completes boundary-swap recovery on a page and `stop_when(items)` returns `True`
- **THEN** pagination SHALL stop cleanly without fetching remaining older pages and SHALL return `success=True` with the collected pages and server `total` without triggering a final-count `paging_inconsistent` error
