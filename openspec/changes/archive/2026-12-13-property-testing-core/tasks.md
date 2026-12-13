# Tasks

## 1. Dependency and harness setup

- [x] 1.1 Confirm the `hypothesis` license is compatible with organization policy and record the result (license name, version checked) in the PR description; do not proceed to 1.2 until confirmed.
- [x] 1.2 Add `hypothesis` to the `dev` dependency group with `uv add --dev`, add `.hypothesis/` to `.gitignore`, and register the `property` and `sid_visible(reason)` markers in `pyproject.toml`; verify `uv sync` succeeds and `uv run pytest --markers` lists both.
- [x] 1.3 Create `tests/conftest.py` (or extend it if `api-contract-gate` already created it) registering the `thorough` profile selected by `HYPOTHESIS_PROFILE` and a no-deadline local default; verify `@pytest.mark.spec("SCN-ITEST-039-1")`, `("SCN-ITEST-039-2")`, and `("SCN-ITEST-039-3")` tests pass.
- [x] 1.4 Add `tests/property/__init__.py`, `tests/property/strategies.py` with generators for names, UIDs, domains, `CPObject`, `CPService`, `Asset`, and rulebase entries, and a coroutine-runner helper with one event loop per example; verify a smoke property building 100 instances of each model passes.
- [x] 1.5 Document the property suite, profiles, replay of failures, and the findings policy in `docs/development/testing.md`; verify the documented commands run as written.

## 2. Mapper store/load properties (P1)

- [x] 2.1 Add `tests/property/test_mapper_round_trip.py` covering all 16 mapper pairs with explicit, commented exclusion lists; verify `@pytest.mark.spec("SCN-CACHE-031-1")` and `("SCN-CACHE-031-2")` run.
- [x] 2.2 Fix every field loss the properties reveal inside `mappers.py` / `rulebase_mappers.py`, or apply the findings policy for wider defects; verify the properties pass and `BACKLOG.md` lists any deferred item with its minimal failing input.

## 3. Virtual System name allow-list (P2)

- [x] 3.1 Check every VS name in the generated replay dataset and in the lab gateway inventory against `[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}`; verify the result is recorded against `EA-P1` in `design.md` and the pattern is widened by named characters if any real name fails.
- [x] 3.2 Replace `_UNSAFE_VS_TOKEN_RE` with allow-list `fullmatch` validation in `validate_vs_token()` and every caller that used the deny-list; verify `@pytest.mark.spec("SCN-GWEXEC-009-1")` and `("SCN-GWEXEC-009-3")` pass and existing gateway-execution tests stay green.
- [x] 3.3 Add `tests/property/test_gateway_script_safety.py` with the allow-list, `bash -n`, and `shlex` tokenization oracles over `compile_gateway_command_bundle()`, `compile_adhoc_vs_wrapped_script()`, and the route-collection script builders; verify `@pytest.mark.spec("SCN-GWEXEC-009-2")` passes.
- [x] 3.4 Add a breaking-change entry to `CHANGELOG.md` and update the gateway-execution user docs with the accepted character set; verify `markdownlint` passes.

## 4. Metamorphic and differential properties (P3, P4)

- [x] 4.1 Add `tests/property/test_limit_overlay.py` generating cache contents, overlay operations, filters, and `n` for object, service, and asset queries; verify `@pytest.mark.spec("SCN-CACHE-031-3")` passes.
- [x] 4.2 Add `tests/property/test_persist_sid_cache_parity.py` running generated operation sequences (reads, invalid-credential eviction, cleanup, known-SID collection) against two clients differing only in `persist_sid_cache`; verify `@pytest.mark.spec("SCN-ITEST-038-4")` passes or findings are handled per policy.

## 5. Session-identifier leak guard (P6)

- [x] 5.1 Determine whether `arlogi` loggers propagate to the root logger seen by `caplog`; verify with a test that logs through an `arodonata.*` logger and inspects `caplog.records`, and record the outcome in the fixture's docstring.
- [x] 5.2 Add the autouse leak-guard fixture and `SID_CANARY_PREFIXES` to `tests/conftest.py`, plus the collection hook rejecting `sid_visible` without a reason; verify `@pytest.mark.spec("SCN-ITEST-038-1")` and `("SCN-ITEST-038-2")` pass (using `pytester` or an equivalent sub-run).
- [x] 5.3 Run the full unit gate with the guard enabled and resolve every hit by fixing the leak or adding a justified `sid_visible` marker; verify `./pytest.sh` passes and the count of `sid_visible` markers is stated in the PR description.
- [x] 5.4 Add `tests/property/test_redaction.py` for `redact_sid()` and the gateway-execution and topology scrub helpers; verify `@pytest.mark.spec("SCN-ITEST-038-3")` passes.

## 6. CPCRUD state machine (P5)

- [x] 6.1 Spike: build a minimal `RuleBasedStateMachine` owning an event loop, a `FileReplayApiMock`, and a client, with two rules and one invariant; verify a 50-step run completes and record the measured time and the chosen approach (state machine or list-of-operations fallback) in `design.md` D7.
- [x] 6.2 Add failure injection for a named next command to the test harness (wrapper around the mock, not a change to SDK code); verify a unit test shows the injected failure surfaces as a failed `ApiCallResult` exactly once.
- [x] 6.3 Implement `tests/property/test_cpcrud_state_machine.py` with add/set/delete host and access-rule rules, publish, discard, and failure injection, and the three invariants; verify `@pytest.mark.spec("SCN-CPCRUD-032-1")`, `("SCN-CPCRUD-032-2")`, and `("SCN-CPCRUD-032-3")` pass or findings are handled per policy.

## 7. Final verification

- [x] 7.1 Run `uv run ruff check`, `uv run mypy src`, `./pytest.sh`, and `./pytest.sh cov`; verify all pass and branch coverage is at or above `85.00%`.
- [x] 7.2 Measure the wall time `tests/property/` adds to `./pytest.sh` and tune per-test settings to meet the agreed budget; verify the measured figure is recorded in `docs/development/testing.md`.
- [x] 7.3 Run `openspec validate --specs --strict --no-interactive` and `uv run python scripts/check_spec_traceability.py`; verify both exit `0`.

## Workflow follow-up

- Archive the change after review.
- Propose selective mutation testing for `redact_sid`, VS token validation, mappers, and `pager.py` as a separate change.
