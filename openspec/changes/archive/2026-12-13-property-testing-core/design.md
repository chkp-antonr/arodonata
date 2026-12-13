# Design

## Context

See `proposal.md` for motivation. Relevant current state on `master_v2 @ 7a2d1ea`:

- No property-based testing library is installed; `tests/` has no top-level `conftest.py` (only `tests/integration/conftest.py`). `asyncio_mode = "auto"`.
- `adapters/storage/cache/mappers.py` and `rulebase_mappers.py` contain 16 model/row mapper pairs. `_cp_object_to_row()` rebuilds several fields into `raw_data`, and `_record_to_cp_object()` reads `description`, `groups`, and the `application-site` fields back from `raw_data` rather than from columns — the shape behind `DA-037`.
- `_UNSAFE_VS_TOKEN_RE` in `core/models/gateway_exec.py` is a deny-list (`[\s\x00-\x1f\x7f'"\\$`;&|<>()\[\]{}*?!~]`). It accepts`#`,`%`,`=`,`,`,`:`,`/`, a leading`-`, and non-ASCII characters. After`DA-001` the value is emitted quoted, so no exploit is known; the deny-list is still an unbounded promise.
- `FileReplayApiMock` issues session identifiers of the form `mock-sid-<domain>-<n>`; that literal occurs once in `tests/`.
- `VsxNodeCoalescer` (165 lines) and the write-session lifecycle run on a single event loop.

## Goals / Non-Goals

**Goals:**

- Six high-yield generated-input tests, each tied to a past audit finding class.
- No flakiness in the mandatory unit gate.
- Reusable generators for domain models so later changes add properties cheaply.

**Non-Goals:**

- Mutation testing. Recommended follow-up limited to small pure modules (`redact_sid`, VS token validation, mappers, `pager.py`); it needs its own runtime budget.
- TLA+/Quint models. The protocols in question are small enough for the stateful test here; revisit only if lifecycle defects recur after it lands.
- Raising the branch-coverage gate.

## Decisions

### D1. Hypothesis, dev-only, deterministic in CI

Hypothesis is the only mature Python library offering strategies, shrinking, and rule-based state machines together. It ships a built-in `ci` settings profile (derandomized, no deadline, no example database, prints a reproduction blob) that activates when the `CI` environment variable is set, which satisfies `REQ-ITEST-039` without custom machinery. `tests/conftest.py` additionally registers a `thorough` profile (`max_examples` raised tenfold) selected through `HYPOTHESIS_PROFILE`, and sets `deadline=None` for the default local profile because SQLite-backed properties vary in duration.

Alternative considered: hand-rolled randomized loops with seeds. Rejected: no shrinking, so failures arrive as unreadable inputs.

The dependency is added only after the license check in task 1.1 (organization policy: no GPL in proprietary modules; `hypothesis 6.173.2` verified `MPL-2.0` and installed strictly in `[dependency-groups].dev`).

### D2. Layout

`tests/property/` with `strategies.py` (shared generators: names, UIDs, domain names, `CPObject`, `CPService`, `Asset`, rule entries) and one module per property family. Tests carry `@pytest.mark.property` plus the relevant `@pytest.mark.spec(...)`. They are part of the default selection (`-m "not integration"`), so `./pytest.sh` runs them.

Generators build models through their public constructors with constrained field strategies instead of `st.from_type`, so generated values respect each model's validators and the failure output stays readable.

### D3. Async code under generated inputs

Property tests are synchronous functions that run coroutines through a small helper owning a fresh event loop per example. This avoids function-scoped async fixtures being reused across generated examples (a Hypothesis health-check failure) and keeps each example isolated. SQLite-backed properties create an in-memory database per example.

### D4. The six tests

| # | Test | Oracle | Finding class |
|---|---|---|---|
| P1 | Store/load for all 16 mapper pairs | field equality on caller-settable fields; second store equals first | `DA-037` |
| P2 | VS token validation and script compilation | accepted ⇒ matches allow-list; compiled script passes `bash -n`; `shlex` tokenization shows the token only as a whole word or inside quotes | `DA-001` |
| P3 | `limit` under overlay | `query(limit=n) == query(limit=None)[:n]` | `DA-021` |
| P4 | `persist_sid_cache` differential | same results, error types, and messages in both modes; no identifier in either | `DA-019` |
| P5 | CPCRUD state machine | invariants in `REQ-CPCRUD-032` after every rule | `DA-025`, `DA-027`, `DA-032` |
| P6 | SID leak guard + `redact_sid` property | no known identifier in captured logs or redacted text | `DA-030`, `DA-040` |

P1 excludes fields with documented normalization (`updated_at`, `id`/`object_id` defaults, `original_domain` default). Each exclusion is listed in the test with the reason, so the exclusion list itself is reviewable.

P2's `bash -n` check runs only where `bash` is available and is skipped with a visible reason otherwise; the allow-list and tokenization oracles always run.

### D5. Allow-list for Virtual System names

`validate_vs_token()` switches to `fullmatch` on `[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}`; `_UNSAFE_VS_TOKEN_RE` is removed. The allow-list is deliberately narrower than what Check Point may permit in object names (`EA-P1`): task 3.1 checks every VS name in the replay dataset and in the lab inventory against it before the change is merged, and widens the pattern by specific characters if real names fail. Widening is done by adding characters to the allow-list, never by reverting to a deny-list.

Alternative considered: keep the deny-list and rely on quoting. Rejected: quoting protects the current call sites only; the next snippet builder that interpolates the token unquoted reintroduces `DA-001`.

### D6. Suite-wide SID leak guard

An autouse fixture in `tests/conftest.py` requests `caplog` and, at teardown, searches every captured record's rendered message and exception text for the prefixes in `SID_CANARY_PREFIXES` (initially `("mock-sid-",)`). `@pytest.mark.sid_visible("reason")` exempts a test; a collection hook rejects the marker without a reason.

The fixture is cheap because it relies on a recognizable prefix instead of tracking issued identifiers. Hand-written doubles that issue other identifier formats are not covered; they can opt in by using the canary prefix. Whether `arlogi` loggers propagate to the root logger that `caplog` observes is verified in task 5.1; if they do not, the fixture attaches a capture handler to the `arodonata` logger namespace directly.

### D7. Stateful test after a spike

`RuleBasedStateMachine` rules are synchronous. The spike (task 6.1) confirmed that one `RuleBasedStateMachine` instance owning a dedicated event loop, `FileReplayApiMock`, and `ArodonataClient` completes two 50-step runs in `1.96s` (~`0.98s` per 50-step run) cleanly without event-loop or health-check friction; therefore P5 uses `RuleBasedStateMachine`.

Rules: add/set/delete host, add/set/delete access rule, publish, discard, and "fail the next call to command X". Invariants read mock state directly (work-session state and `locked_uids`) and compare it with the flags the SDK reports.

### D8. Findings policy

A property that fails on existing code is a finding. Fixes confined to the mapper, validator, or cleanup function under test land in this change with the property as the regression test. Anything wider is recorded in `BACKLOG.md` with the minimal failing input and the property marked `xfail(strict=True)` referencing the backlog item, so it turns red when fixed.

## External Assumptions

| ID | Statement | Status | Evidence |
|---|---|---|---|
| EA-P1 | Virtual System names on real VSX/VSNext gateways use only ASCII letters, digits, `_`, `.`, `-`. | unverified | All 57 VS/VSX names in `tests/fixtures/enterprise_raw_dataset/` match `^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$`, and official Check Point VSX docs ([R82 VSX Administration Guide](https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_VSX_AdminGuide/index.htm), [sk40179](https://support.checkpoint.com/results/sk/sk40179), [sk131473](https://support.checkpoint.com/results/sk/sk131473)) confirm spaces are forbidden in Virtual System gateway names; live bucket-8 inventory check pending lab run |
| EA-P2 | `FileReplayApiMock` lock and session-state bookkeeping matches the server closely enough for the P5 invariants to be meaningful. | live-verified | `tests/integration/b3/test_publish_revert.py::test_write_session_overlay_discard_on_exception` |

## Risks / Trade-offs

- [Unit gate becomes slower] → default `max_examples` kept modest for SQLite-backed properties; task 7.2 measures the added wall time and tunes per-test settings to stay within an agreed budget.
- [Flaky failures erode trust] → derandomized in CI; no deadlines; no shared state between examples.
- [Allow-list rejects a legitimate VS name in production] → `EA-P1` check before merge; `ValidationError` message names the offending value and the allowed characters; CHANGELOG marks the change as breaking.
- [Property reveals a large defect and blocks the change] → D8 policy.
- [The state machine tests the mock more than the SDK] → invariants compare SDK-reported flags against mock state, so a disagreement is a finding in one of the two; `EA-P2` records the dependence.

## Open Questions

- Wall-time budget for `tests/property/` in the default gate (proposed: at most 60 seconds added locally).
