## 1. Implementation

- [ ] 1.1 Fix `DA-005` in `src/arodonata/mcp/security.py` (standalone `expires_at` rejection + `subject`/issuer binding) and add tests in `tests/unit/test_mcp_security.py`
- [ ] 1.2 Fix `DA-006`, `DA-017`, and `DA-025` by adding `prepare_mcp_scope_and_quota(...)` in `src/arodonata/mcp/tools/_cache.py`, fixing multi-MDS shared-domain freshness and `domain`+`domains` handling, charging force fan-out quota in `show_rulebase`/`locate_rules`, and delegating `objects.py`, `admin.py`, `rulebase.py`, `topology.py`, `lookup.py`
- [ ] 1.3 Fix `DA-014` in `src/arodonata/mcp/tools/_cpcrud_registry.py` and `src/arodonata/mcp/tools/admin.py` using `shielded_best_effort(...)` and propagating `ServerIdentityError`
- [ ] 1.4 Fix `DA-001` in `src/arodonata/client/lifecycle.py` with `ws_ref` + `try ... finally:` invalidation for `PUBLISHED`/`PUBLISH_INDETERMINATE`
- [ ] 1.5 Fix `DA-011` in `src/arodonata/adapters/checkpoint/connector.py` and `src/arodonata/adapters/checkpoint/transport.py` with normalized `canon_peer_ip` + `identity_host`
- [ ] 1.6 Fix `DA-016` in `src/arodonata/core/errors.py` by adding `authorization` to `_KEY_EXPR` with `_BEARER_RE` precedence
- [ ] 1.7 Fix `DA-013` in `src/arodonata/core/config.py` by adding `NoDecode` and blank/JSON handling to `vsnext_smo_map`, `cpcrud_naming_prefixes`, and `topology_confidence_weights`

## 2. Verification & Governance

- [ ] 2.1 Add targeted unit/regression tests for all 9 findings with `@pytest.mark.spec("SCN-...")`
- [ ] 2.2 Run all 12 deterministic quality rails (ruff, mypy, markdownlint, openspec, traceability, EA, contracts, API contract doubles, outbound boundary, NotebookLM bundle, pytest + branch coverage)
- [ ] 2.3 Archive change `audit-261229-wave1-mcp-tls-sessions` and run PR review gate
