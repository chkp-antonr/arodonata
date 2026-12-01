# Backlog

Tracked follow-up engineering items deferred for future design or OpenSpec changes.

## Transport & Client

### Cumulative deadline option for read-only transport retries

- **Source**: External Claude Code review (`docs/_audit_/2612011841.md`, finding #1) on commit `8da3133`.
- **Context**: `AMgmtClient._execute_with_readonly_retry()` (`src/arodonata/adapters/checkpoint/client.py`) currently passes the full `call_budget` (`timeout or settings.api_timeout`) to each fresh-socket retry attempt. With the default `readonly_transport_retries=2`, a repeatedly truncated `show-*` call can take up to `3 × call_budget + backoff`.
- **Trade-off**: Giving each retry attempt a fresh read budget prevents a page that truncates at ~80% of `api_timeout` from immediately hitting `ApiTimeoutError` on retry, while callers passing an explicit `timeout=` may expect a strict cumulative wall-clock cap.
- **Proposed follow-up**: Decide whether to enforce a cumulative monotonic deadline when callers pass an explicit `timeout=` (or add a dedicated total-call deadline knob) and record the exact contract in `REQ-TRANS-012`.
