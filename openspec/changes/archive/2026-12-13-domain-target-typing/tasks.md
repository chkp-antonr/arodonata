# Tasks

## 1. Target types and classifier

- [x] 1.1 Add `src/arodonata/core/domain_target.py` with `ServerKind`, `SystemData`, `GlobalDomain`, `Cma`, `SmsLocal`, `DomainTarget`, `classify_domain_info()`, `classify_domain_key()`, and `server_kind()` per D1–D2; verify new `tests/unit/test_domain_target.py` covers every rule in D2, legacy `smc:` rows named after the management server, and synthesized `global:` rows, and `uv run mypy src` is clean.
- [x] 1.2 Add a test asserting SID-cache keys, login-lock keys, and sync-state keys built for each of the four target kinds equal today's string-derived keys; verify it passes before any module is migrated (baseline) and keep it for the rest of the change.

## 2. Session layer migration

- [x] 2.1 Change `build_login_payload()` in `session_credentials.py` to take a `DomainTarget`, remove `omit_domain`, and derive the `domain` field through an exhaustive `match` with `assert_never`; update its callers and tests; verify `@pytest.mark.spec("SCN-SESS-025-2")` still passes and `uv run mypy src` is clean.
- [x] 2.2 Classify once per login in `LoginCoordinator` from the cached domains, delete the `smc:` prefix check and the sentinel tuple, and pass the target down; verify `@pytest.mark.spec("SCN-SESS-026-1")`, `("SCN-SESS-026-2")`, and existing `tests/unit/test_sessions.py` pass.
- [x] 2.3 Replace the remaining system-sentinel branches in `sessions.py` (session reuse, eviction, keepalive paths) with target matching; verify `tests/unit/test_sessions.py` and `tests/spec/test_spec_sessions_and_mdm.py` pass.
- [x] 2.4 Migrate `target_resolver.py` (Global routing, cold-cache substitution) and the four target-IP decisions in `client.py`; verify `@pytest.mark.spec("SCN-SESS-026-4")` passes and the existing Global-routing and failover tests are green.

## 3. Discovery migration

- [x] 3.1 Route Global and synthetic-row detection in `domain_service.py` and `_domain_discovery.py` through `classify_domain_info()`, keeping row synthesis unchanged; verify `@pytest.mark.spec("SCN-SESS-025-1")` and `tests/unit/test_domain_service.py` pass.
- [x] 3.2 Add an end-to-end test that discovery and login agree on server kind for a standalone server and for an MDS (using the standalone replay profile if `external-assumptions-and-server-profiles` has landed, otherwise a hand-written double); verify `@pytest.mark.spec("SCN-SESS-026-3")` passes.

## 4. Guards, documentation, and verification

- [x] 4.1 Add the AST test to `tests/unit/test_architecture_boundaries.py` forbidding reserved-literal comparisons and `.startswith("smc:")` in the six migrated modules, and a runtime test that each `match` site handles all four kinds; verify both pass and that reintroducing a `== "Global"` comparison in a migrated module makes the AST test fail.
- [x] 4.2 Update `docs/troubleshooting/checkpoint-api-quirks.md` section 4 and the architecture docs to describe target classification, and add a `CHANGELOG.md` fix entry for the `SMC User` name collision; verify `markdownlint` passes.
- [x] 4.3 Check `EA-D1` on an MDS lab (can a customer domain be named `SMC User`, and does its login need `domain`?) and re-read the status of `EA-S1`; verify both rows in `design.md` are updated with the outcome or the recorded reason they remain `unverified`.
- [x] 4.4 Run `uv run ruff check`, `uv run mypy src`, `./pytest.sh`, and `./pytest.sh cov`; verify all pass and branch coverage is at or above `85.00%`.
- [x] 4.5 Run `openspec validate --specs --strict --no-interactive` and `uv run python scripts/check_spec_traceability.py`; verify both exit `0`.

## Workflow follow-up

- Archive the change after review.
- Decide, based on how the migration went, whether to extend target typing to `cpcrud/`, `rulebase/`, and topology in a later change.
