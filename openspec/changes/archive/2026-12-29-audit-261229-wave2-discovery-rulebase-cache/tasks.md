# Tasks: Audit Remediation Wave 2 – Discovery Fail-Closed, Rulebase Slice & Cache Filters

## 1. Domain Discovery Fail-Closed (`DA-002`, `DA-023`)

- [x] 1.1 Relocate the `discovery.is_partial` short-circuit in `src/arodonata/core/services/domain_service.py::_discover_server_domains()` ahead of the standalone `SMC User` and fallback `Global` synthesis blocks so partial discovery never persists synthetic rows and never issues `show-global-domain` (`DA-002`).
- [x] 1.2 Rewrite `extract_mds_cluster_ips()` in `src/arodonata/core/services/_domain_discovery.py` to build a case-insensitive `mds_lookup` and resolve every server entry through `_extract_server_mds_ip()` with canonicalized results (`DA-023`).
- [x] 1.3 Add regression tests in `tests/unit/test_domain_service.py` under `@pytest.mark.spec("SCN-SESS-021-4")` (contradictory empty `{"total": 5, "objects": []}` page keeps `MDS` server kind, zero `smc:` rows, failed sync state) and `@pytest.mark.spec("SCN-SESS-020-4")` (`ip-address`, `ipv6-address`, string-name, and flat-IP server variants).

## 2. Discovery Failure Visibility in Sync Streams (`DA-018`, `DA-010`)

- [x] 2.1 Gate the placeholder synthesis block in `src/arodonata/core/services/sync/probe.py::resolve_target_domains()` with `mode == "cache"` and exclude synthesized `domain:{mgmt}:{name}` rows from `matched_dom_names` in `collect_discovery_failures()` (`DA-018`).
- [x] 2.2 Add a thin `collect_discovery_failures()` delegation to `DomainSyncCoordinator` (`src/arodonata/core/services/sync/coordinator.py`) and invoke it in both full-fresh fast-path branches of `stream_refresh_policy_packages()` in `src/arodonata/rulebase/refresh.py`, yielding failure events, merging them into `details["failed_domains"]`, and emitting the outer `SyncStartedEvent` in the mixed branch (`DA-010`).
- [x] 2.3 Add regression tests in `tests/unit/test_sync_coordinator.py` under `@pytest.mark.spec("SCN-CACHE-030-1")` (cold smart resolves zero domains, cache mode still synthesizes placeholders, synthesized rows cannot mask failures, genuinely resolved explicit domains still silence the check) and in `tests/unit/test_rulebase_refresh.py` under `@pytest.mark.spec("SCN-RULE-002-3")` (all-fresh and mixed fast-path event brackets and merged System Data failures).
- [x] 2.4 Update `tests/unit/test_branch_cov_sync_rulebase_topology.py` and the two targeted-package API-count assertions in `tests/unit/test_rulebase_refresh.py` / `tests/unit/test_rulebase_numbering.py` for the new coordinator delegation and the single `show-access-layers` slice-enrichment listing.

## 3. Rulebase Source Fail-Closed Policy (`DA-019`)

- [x] 3.1 In `src/arodonata/rulebase/source.py::get_policy_packages()` (domainless branch), inspect post-refresh `item_type="packages"` sync states for every resolved target domain on `force`/cold reads and pass the first failed `last_error` as `post_failed_error` into `_handle_refresh_failure()`.
- [x] 3.2 In `_ensure_and_load_package_snapshot()`, rank a `failed` targeted `package:<type>:<uid>` slice above a newer warm `item_type="*"` row when `cache_mode == "force"` or the read was cold, preserving warm smart masking.
- [x] 3.3 Add a regression test in `tests/unit/test_rulebase_numbering.py` under `@pytest.mark.spec("SCN-RULE-020-1")` covering the skip-only `RefreshOutcome` behind a persisted failed `packages` state (raise + SID redaction), the healthy catalog control, the failed slice behind a newer warm `*` (force raises), and the unchanged warm smart masking.

## 4. Rulebase Slice Enrichment & Inline Parenting Guards (`DA-012`, `DA-030`)

- [x] 4.1 In `src/arodonata/rulebase/collector.py::collect_package_rulebase_slice()`, fetch `show-<rulebase_type>-layers` once via `list_collection_with_fallback(strict=False)`, index by UID, and `_merge_layer_meta()` into each ordered-link stub (compact `EA-052` stub shapes) before `_is_global_layer()` and `pkg_domain_layers` construction; keep `collector.py <= 700 LOC` (`DA-012`).
- [x] 4.2 In `_traverse_rulebase_layers()`, add the `ar.inline_layer_uid != eff_uid` guard and delete both unconditional parent-mutation blocks so attribution runs exclusively through the guarded `_enqueue_layer()` (`DA-030`).
- [x] 4.3 Add regression tests in `tests/unit/test_rulebase_refresh.py` under `@pytest.mark.spec("SCN-RULE-012-4")` (single `show-access-layers` fetch, enriched `is_global`/`shared`/`implicit_cleanup_action`, hidden Global layer detected, placeholder resolves to the domain layer) and `@pytest.mark.spec("SCN-RULE-012-3")` (self-referencing inline skipped, shared inline layer keeps first parent through an already-materialized entry).

## 5. Asset SQL Filter Self-Heal Admission (`DA-015`)

- [x] 5.1 Add `_VS_CHILD_RECORD_TYPES_LOWER` and `_vs_child_candidate_pred()` in `src/arodonata/adapters/storage/cache/inventory.py` and OR them into the `roles=["virtual_switch"]` and `is_policy_target=False` SQL predicates of `get_assets()` with `_matches_hydrated()` as the authoritative filter (`DA-015`).
- [x] 5.2 Add a regression test in `tests/unit/test_asset_classification.py` under `@pytest.mark.spec("SCN-CACHE-029-4")` covering the four-filter matrix (`roles=["virtual_switch"]`, `roles=["virtual_system"]`, `is_policy_target=False`, `is_policy_target=True`) plus combined filters on a pre-upgrade legacy row beside a genuine minimal VS stub.

## 6. Verification & Archival

- [x] 6.1 Run all deterministic quality rails (NotebookLM bundle sync + diff gate, ruff check/format, markdownlint, mypy, pytest + branch-coverage gate, openspec schema/strict validation, spec traceability, external assumptions, contracts, api contract doubles, outbound boundary).
- [x] 6.2 Sync delta specs and archive `audit-261229-wave2-discovery-rulebase-cache`, then re-verify NotebookLM docs, markdownlint, `openspec validate --all --strict`, and `check_spec_traceability.py`.
