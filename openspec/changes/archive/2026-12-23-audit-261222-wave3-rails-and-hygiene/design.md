# Design: Audit 261222 Wave 3 – P2 Verification Rails, Mock Server, Session Guard & Governance Hygiene

## Context

Wave 3 remediates the seven confirmed P2 findings of `docs/_audit_/2612221203-deep-audit.md`
(`DA-001`, `DA-014`, `DA-019`, `DA-020`, `DA-021`, `DA-022`, `DA-023`) inside the
`integration-testing-and-examples` capability. All work happens in the isolated worktree
`_tmp/worktree-audit-261222-wave3` off `master_v2 @ 332df1e`. `DA-017` and `DA-018` are explicitly out
of scope. Hard constraints: `src/arodonata/testing/mock_server.py` stays `<= MAX_MODULE_LOC = 650` LOC
(currently 613) under the ADR-017 Option 3 AST boundary, and `src/arodonata/testing/contract.py` (367
LOC) keeps the same boundary (stdlib-only additions).

## Decisions

### D1 – Fail closed on unusable baseline snapshots in `examples/_session_guard.py` (DA-001)

- `_last_published_session()` raises `RuntimeError` when `show-last-published-session` is unsuccessful,
  returns a non-dict payload, or yields a missing/empty `uid` – it never degrades to
  `{"uid": "", ...}` again. Error text names the domain and the Check Point error code/message but no
  secrets or SIDs.
- Because both `guarded_session()` branches and the `_main()` CLI capture the baseline through this
  function before `_write_state_file()`/`yield`, a failed capture aborts before any state is persisted
  or example code runs (mirrors `SCN-ITEST-005-2` semantics for the integration fixture).
- `_restore_to_baseline()` raises on an empty `target_uid` instead of `continue`-ing, so teardown can
  never silently skip a domain; since `_restore_to_baseline()` runs as the first statement of the
  `finally` block, a raise there skips `STATE_FILE.unlink()` and preserves crash-recovery state for the
  next run.
- The refusal raises a dedicated `BaselineRestoreRefused(RuntimeError)` subclass so recovery call sites
  can distinguish a deterministic corrupt-baseline refusal (legacy state file written by a pre-fix guard
  version) from a transient `_last_published_session()` capture failure. Without this distinction a
  legacy empty-`uid` state file would wedge the guard permanently: restore refuses, `STATE_FILE` is never
  unlinked, and every subsequent run re-enters the same recovery branch (Gate A BLOCKER 1).
- Escape hatch for the deterministic refusal: both recovery call sites (`guarded_session()` recovery
  branch and `_main()` recovery path) catch `BaselineRestoreRefused`, **quarantine** `STATE_FILE` by
  renaming it to `session_guard_state.failed-<UTCstamp>-<pid>.json` (preserving forensic content – this
  is a rename, never an unlink, so the mission invariant "never unlink STATE_FILE without a valid
  baseline" holds), and re-raise with a message naming the quarantined path and the offending domains.
  The next run then starts from a fresh fail-closed capture. Transient capture failures during restore
  (plain `RuntimeError` from the drift check, including mid-restore after some domains were already
  reverted) propagate **without** quarantine: partially reverted domains stay reverted, `STATE_FILE` is
  preserved, and the next run retries recovery; the error text names the failing domain and hints that
  deleting the state file discards the baseline.
- Regressions (tagged `SCN-ITEST-025-3`): failed call, non-dict payload, missing/empty `uid`, abort
  before yield with no `STATE_FILE` created, restore refusal preserving `STATE_FILE` content via
  quarantine-then-raise, and a partial-restore abort (one domain reverted, drift-check capture fails on
  the next domain) preserving `STATE_FILE` without quarantine.

### D2 – HTTP 400 for malformed / non-object JSON bodies in `mock_server.py` (DA-014)

- `_read_json_dict()` keeps normalizing genuinely empty bodies (`""`/whitespace → `{}`) but raises a new
  private `_InvalidJsonBodyError` for undecodable text, malformed JSON, or non-object JSON (array,
  scalar, string, bool). Error messages carry the exception text/type name only – never the body
  content, preserving the no-secret-leak hygiene.
- A single `@web.middleware` converts `_InvalidJsonBodyError` into
  `400 {"code": "generic_err_invalid_parameter", ...}` for every route (`/web_api/{command}` and all
  `/__testing__/*` POSTs). The middleware wraps handler execution, so in-handler authorization still
  runs first (unauthenticated + malformed body stays `401`), and rejection happens before any
  `self._api_mock.api_call` dispatch – zero state mutation. `@traced` re-raises after span scrubbing,
  so the middleware still observes the exception.
- LOC budget: the change adds ~20 LOC (error class, middleware, raise sites) keeping the module at
  ~634 LOC `<= 650`; no new imports cross the ADR-017 boundary (only stdlib `json` already imported).
- Regressions (tagged `SCN-ITEST-008-3`): malformed JSON, JSON array, and JSON scalar posted to
  `publish` over real HTTPS with a valid SID return `400` with unchanged `snapshot_state()`; `{}` and
  empty-body `publish` still commit.

### D3 – Per-class API-contract double detection with class-granular baseline (DA-019)

- The scanner keeps detecting every `ClassDef` with an `api_call` member but now evaluates wrapping
  evidence per class: a class is covered when its name appears (directly or via a same-function local
  variable assigned from `ClassName(...)`/`ClassName`) inside the argument subtree of a
  `contract_checked(...)`, `ContractCheckingApiPort(...)`, or `wrap_api_double(...)` call. Module-wide
  import/fixture presence no longer exempts anything.
- Exact AST matching rules (Gate A NOTE 5): (1) *direct evidence* – every `ast.Name.id` /
  `ast.Attribute.attr` inside the argument subtree of a call whose `func` resolves (Name or Attribute)
  to one of the three wrapper names counts; (2) *indirect evidence* – within the **same enclosing
  function scope only**, an `ast.Assign`/`ast.AnnAssign` whose target is a bare `ast.Name` and whose
  value is `ast.Call(func=ast.Name(id=ClassName))` or bare `ast.Name(id=ClassName)` binds that local
  variable to the class name, and wrapper-call argument subtrees in the same function resolve such
  variable names back to the bound classes; (3) attribute access on doubles (`self.api`,
  `wrapper.inner`), return-value indirection (`def mk(): return Double()`), and cross-function passing
  are **not** tracked – a module relying on them stays a finding (baseline or direct wrap required),
  which is the conservative fail-closed direction. A smoke drill asserts helper-function indirection is
  rejected as unwrapped.
- Findings become `tests/<path>::<ClassName>` entries. The baseline migrates from schema v1
  (`unwrapped_modules: [str]`) to schema v2 (`entries: [{module, double, justification}]`), loaded
  fail-closed (unknown `schema_version` or malformed entries raise). Stale detection shrinks per class:
  an entry is stale when its class no longer exists in the module or is now verifiably wrapped.
- Tree validation (probed before implementation): the 34 grandfathered v1 modules keep exactly their
  currently-unwrapped classes as v2 entries with a uniform grandfathered justification (shrink-only);
  nine non-baselined modules surface classes that the module-wide loophole masked. Of those, several
  classes are actually wrapped through local-variable indirection (e.g. `_CannedApiDouble`,
  `_FailUidApi`, `_SweepFakeApi`, `_FakeGuardClient` sweep variant) and become covered automatically;
  the remainder (e.g. `_NoopApi`, `_FakeGuardClient` guard variant, `_ControllableAuthMock`,
  `_SlowStagedApi`, `_TreePagedApi`, `FailureInjectingApiPort`, and a handful of fault-injection fakes
  that intentionally receive schema-invalid traffic or subclass `FileReplayApiMock` with its built-in
  checker) get explicit per-class baseline entries with individual written justifications – no silent
  waivers.
- Regression (tagged `SCN-ITEST-037-3`): a mixed module with one wrapped and one unwrapped double class
  (not baselined) is rejected, naming the unwrapped class only.

### D4 – Process-wide strong-ref registry + autouse teardown guard for `ContractCheckingApiPort` (DA-020)

- `contract.py` gains a **strictly module-level** thread-safe registry (Gate A WARNING 2): a
  `threading.Lock` guarding a module-private list of **strong references** – never per-instance
  attributes, so `ContractCheckingApiPort.__setattr__` (which delegates unknown attributes to the inner
  double) is untouched and no new allow-list entries are needed. `ContractCheckingApiPort.__init__`
  registers `self` via `register_active_contract_port(self)`; `active_contract_ports()` returns the
  registered instances in registration order. **Strong refs are deliberate (implementation amendment):**
  the original weakref plan was disproved by the SCN-ITEST-037-1 subprocess drill – function-local
  ports are garbage collected before fixture teardown runs, so weakref entries die invisible to the
  audit (the drill passed with exit 0 under weakrefs). Retention is **bounded per test**: the autouse
  guard prunes freshly registered ports from the registry immediately after auditing them
  (`prune_active_contract_ports()`), so test-owned doubles and their parsed schema caches never
  accumulate across a session (a CI performance regression showed unbounded session retention
  slows timing-sensitive tests); ports created in module/session-scoped fixtures keep their entries
  for their whole lifetime. The registry lives only in `arodonata.testing` (test infrastructure,
  never a production runtime). A regression asserts `port.any_attr = value` still delegates to the
  inner double while the registry stays intact, and a paired producer/observer test asserts
  registration during the test and pruning after the audit.
- `tests/conftest.py` adds an autouse function-scoped `contract_violation_teardown_guard` fixture: it
  snapshots `{port: violation_count}` at fixture setup – which pytest orders before all non-autouse
  setup fixtures and the test body, so every port constructed by the owning test (fixture-wrapped or
  direct) is captured as "new" – and, at teardown, fails on any port constructed during the test with
  violations or any pre-existing port whose violation count grew. This covers directly constructed
  instances (e.g. `ContractCheckingApiPort(_InterruptPublishApi())`) whose
  `ApiContractViolationError` the SDK may swallow, without cascading failures from untouched leaked
  ports of earlier tests.
- **Single-reporter ownership (Gate A WARNING 3):** the autouse guard is the sole failure owner for ALL
  `ContractCheckingApiPort` instances, fixture-wrapped included. The `contract_checked` fixture keeps
  its exact public call signature but becomes a pure constructor wrapper with **no** teardown assertion
  (its private `wrapped` list and finalizer are removed), so exactly one component can fail a test for
  recorded violations – no double teardown failures and no silent drop path.
- `ContractCheckingApiPort.acknowledge_violations()` drains and returns recorded violations – the
  explicit escape hatch for the wrapper's own intentional-violation self-tests (existing
  `pytest.raises(ApiContractViolationError)` tests keep passing and stay clean; enforcement for SDK
  tests is unchanged).
- `tests/unit/_mock_helpers.py` `FailureInjectingApiPort` keeps constructing its inner wrapper directly;
  its traffic now rides the global guard automatically.
- Regressions (tagged `SCN-ITEST-037-1`): a subprocess pytest run with a directly constructed
  `ContractCheckingApiPort` whose violation is swallowed exits non-zero with the violation listed;
  in-process self-tests drain via `acknowledge_violations()`/`violations.clear()` and stay green.

### D5 – Star-import rejection in the outbound-boundary gate (DA-021)

- In `_scan_file()`, any `from <mod> import *` alias in a non-allowlisted `src/arodonata/` file is an
  immediate finding (fail closed regardless of source module). Verified: the tree currently contains
  zero star imports, and allowlisted files (`adapters/checkpoint/`, `adapters/ssh/`,
  `testing/mock_server.py`) return before scanning, so their behavior is unchanged. This is strictly
  stronger than a forbidden-module list because a star import can smuggle any future forbidden symbol.
- `from subprocess import *` also trips the existing forbidden-module base check; both diagnostics fire
  and the gate fails – acceptable redundancy for the drill.
- Smoke drills added to `tests/unit/test_check_outbound_boundary.py` (tagged `SCN-ITEST-050-2`):
  `from os import *\nsystem("id")` and `from subprocess import *\nrun(["id"])`.

### D6 – Collision-free named-profile lock files (DA-022)

- `resolve_lock_file()` appends `.{sha256(lab)[:8]}` (hex) of the raw normalized (stripped) profile
  name: `integration.<sanitized>.<digest8>.lock` for non-empty profiles; `integration.lock` unchanged
  for empty/None. Distinct raw names always produce distinct digests, so `"lab with spaces"` and
  `"lab_with_spaces"` no longer alias; resolution stays deterministic across runs and processes.
- Existing lock files are simply unused (no migration); `IntegrationRunLock` consumes the resolved path
  opaquely. The existing `SCN-ITEST-004-3` unit test is updated to the digest-suffixed expectations and
  gains a distinctness + determinism regression.

### D7 – `EA-051` stale task path (DA-023)

- Update the `EA-051` evidence note to reference
  `openspec/changes/archive/2026-12-20-audit-wave2-testing-and-quirks/tasks.md` (task 6.1). Status stays
  `unverified` and `evidence.none` stays `true` – no live evidence exists, and the gate
  `scripts/check_external_assumptions.py` continues to pass.

## External Assumptions

No new live-lab assumptions are introduced. `EA-051` is touched by this change (evidence-note path fix
only; its deferred live-lab verification remains unchecked task 6.1 in the archived wave-2 change).

| ID | Assumption touched | Verification |
| --- | --- | --- |
| EA-051 | Note updated to the archived task path `openspec/changes/archive/2026-12-20-audit-wave2-testing-and-quirks/tasks.md` (task 6.1); statement and `unverified` status unchanged | Deferred live-lab `mds6` multi-target `run-script` pass (archived task 6.1) remains the verification path; `scripts/check_external_assumptions.py` runs in final verification |

## Adversarial Checklist

| Axis | Assessment |
| --- | --- |
| Fail-Closed | Session guard raises before yield/persist on any unusable baseline, never unlinks state without a valid restore, and quarantines (renames, never deletes) a deterministically refused legacy baseline so recovery cannot wedge permanently; mock server rejects malformed/non-object JSON with 400 before dispatch; contract-double gate rejects per-class unwrapped doubles and unknown baseline schemas; outbound gate rejects all star imports outside allowlists; registry guard fails closed on swallowed violations. |
| Trust / Secret / Auth Boundary | Mock-server 400 messages carry parser text/type names only – never request body content, SIDs, or credentials; guard error text names domains and Check Point error codes only; the contract registry stores object references, never payloads; middleware runs after in-handler authorization so auth ordering is preserved. |
| Concurrency / Cleanup / Idempotency | Contract-port registry mutates only under `threading.Lock` with strong refs pruned by the teardown guard after each test's audit (test-only infrastructure); lock-file digest is a pure deterministic function (idempotent across runs); guard teardown compares violation counts to avoid cascading failures from leaked ports; `mock_server` middleware adds no per-request state. |
| Real Seam Verification | Regressions run on real seams: real HTTPS `CheckPointReplayHttpServer` with `aiohttp` client and `snapshot_state()` no-mutation proofs; subprocess pytest runs for teardown enforcement; the real `tests/` tree and `scripts/api_contract_baseline.json` validated by the upgraded scanner; synthetic `src/arodonata/core/` trees for star-import drills; `resolve_lock_file()` on `tmp_path`. |
| ADR Trigger | Not required – no public contract or isolation boundary is altered (all changes are additive test-infrastructure enforcement, stricter validation of malformed input, or tooling granularity); the obviously simpler alternatives are not rejected on architectural grounds (middleware vs per-handler try/except and module- vs class-level baseline are LOC/granularity choices documented here); nothing is expensive to roll back and no ADR is reversed. ADR-017's `MAX_MODULE_LOC = 650` and AST boundary are preserved (`mock_server.py` ~634 LOC, `contract.py` ~410 LOC, stdlib-only imports). |

## Risks & Migration

- **Baseline schema v2 migration** is mechanical and reviewable in one diff: `--write-baseline`
  regenerates per-class entries, then individual justifications are written for the newly surfaced
  legacy doubles. The gate fails closed on v1 input, so a stale v1 file cannot slip through.
- **Autouse teardown guard false positives**: pre-existing ports keep their baseline violation counts;
  only new constructions or count growth fail. Intentional-violation self-tests use
  `acknowledge_violations()`/`violations.clear()`. The full `./pytest.sh cov` run is the verification.
- **Mock-server 400 on previously tolerated bodies**: downstream callers that (incorrectly) sent
  malformed JSON now see an explicit `400` instead of a silent `{}` dispatch – the intended
  fail-closed behavior change; valid `{}`/empty-body flows (including `publish={}`) are regression-proven.
- **Lock-name change**: old digest-less profile lock files are abandoned (not deleted); concurrent
  old/new runs during rollout cannot collide because names differ – worst case is the pre-existing
  conservative behavior of separate locks, which the audit already classified as fail-safe.
