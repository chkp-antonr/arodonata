# Tasks

## 1. Traceability Schema, Ports, Models & Configuration

- [x] 1.1 Register `GWEXEC` (`gateway-execution`) capability prefix in `scripts/check_spec_traceability.py` and `openspec/schemas/arodonata/schema.yaml`, and verify `openspec schema validate arodonata` exits 0
- [x] 1.2 Add `GatewayTransportPort` and `SshHostKeyVerifier` pure typing protocols in `src/arodonata/core/ports/__init__.py` and core execution models (`GatewayCommand`, `GatewayCommandBundle`, `GatewayExecutionOutcome`, `NodeExecutionResult`, `SgmExecutionResult`, `VsExecutionResult`, `CommandExecutionResult`) in `src/arodonata/core/models/gateway_exec.py`; verify validation and serialization with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-001-2")`
- [x] 1.3 Add `gateway_ssh_concurrency`, `gateway_cprid_concurrency`, `gateway_ssh_connect_timeout`, `gateway_ssh_pool_idle_ttl`, `gateway_gexec_timeout`, and optional SSH credential/host-key settings with `SecretStr` masking to `src/arodonata/core/config.py`; verify defaults, bounds, and redaction with unit tests tagged `@pytest.mark.spec("SCN-CONFIG-015-1")` and `@pytest.mark.spec("SCN-CONFIG-015-2")`

## 2. Deterministic Bundle Compiler, Multi-SGM `gexec` + Base64 & Output Parser

- [x] 2.1 Implement deterministic zero-arg `compile_gateway_command_bundle()` in `src/arodonata/core/services/gateway_exec/compiler.py` (`CP.sh`/`vsenv.sh`, non-piped `while ... <<EOF`, `CTX%05d` check, `EXIT` trap `vsenv 0`, `VSID 500` skip, `</dev/null`, `gexec -a -x <tmo>` with `include_down_sgms=True` default, `gclish` global mode, Base64 inner payload wrapping, size guard); verify determinism and shell contracts with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-001-1")`, `@pytest.mark.spec("SCN-GWEXEC-002-1")`, `@pytest.mark.spec("SCN-GWEXEC-002-2")`, and `@pytest.mark.spec("SCN-GWEXEC-002-3")`
- [x] 2.2 Implement `[<sgm_id>]` demultiplexer, VS/command marker parser, optional `dedupe_sgms=True` collapsing, and `redact_sid()` credential/SID scrubbing in `src/arodonata/core/services/gateway_exec/parser.py`; verify per-SGM drift preservation, deduplication, and redaction with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-003-1")`, `@pytest.mark.spec("SCN-GWEXEC-003-2")`, and `@pytest.mark.spec("SCN-GWEXEC-003-3")`

## 3. Unified Target Resolution, Pluggable Transport Orchestrator & Bundle Lifecycle

- [x] 3.1 Extract shared target resolution (`gateway`, `cluster_member`, cross-domain VSX parent, VSNext SMO, non-SIC `management_server`/`mds`/`log_server`/`mho`/raw host, `virtual_switch` exclusion) into `src/arodonata/core/services/gateway_exec/resolver.py`; verify cross-domain coalescing targets and `non_sic_requires_ssh` handling with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-004-1")` and `@pytest.mark.spec("SCN-GWEXEC-004-2")`
- [x] 3.2 Implement `GatewayExecutionService` orchestrator in `src/arodonata/core/services/gateway_exec/orchestrator.py` supporting pluggable `GatewayTransportPort` fallback chains, independent SSH/CPRID semaphores, SSH+CPRID VSX/SMO bundle coalescing, `collect_gateway_commands()`, and `run_gateway_script(..., wrap_vs_context=...)`; verify with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-005-1")`, `@pytest.mark.spec("SCN-GWEXEC-005-2")`, and `@pytest.mark.spec("SCN-GWEXEC-005-3")`
- [x] 3.3 Implement fixed bundle Script Repository lifecycle (`check_command_bundle_script`, `ensure_command_bundle_script`, `delete_command_bundle_script`) and offline `mgmt_cli -r true` bootstrap/cleanup script generators in `src/arodonata/core/services/gateway_exec/lifecycle.py`; verify RO safety, RW idempotency, and shell escaping with unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-006-1")` and `@pytest.mark.spec("SCN-GWEXEC-006-2")`

## 4. Optional Pooled `AsyncSshGatewayCliAdapter` (`arodonata[ssh]`)

- [x] 4.1 Add optional dependency extra `ssh = ["asyncssh>=2.17.0"]` (and include in `all` and `dev`) in `pyproject.toml`, and expose `AsyncSshGatewayCliAdapter` lazily in `src/arodonata/__init__.py` without requiring `asyncssh` on base import; verify with unit test tagged `@pytest.mark.spec("SCN-CLIENT-024-2")`
- [x] 4.2 Implement `AsyncSshGatewayCliAdapter` and host-key verifiers (`known_hosts`, `tofu`, `strict`) in `src/arodonata/adapters/ssh/asyncssh_adapter.py` with per-`(host, port, username)` multiplexed pooling, idle TTL cleanup, `close()`, and stale-socket evict+retry on SMO VIP failover; verify with mocked `asyncssh` unit tests tagged `@pytest.mark.spec("SCN-GWEXEC-007-1")`, `@pytest.mark.spec("SCN-GWEXEC-007-2")`, and `@pytest.mark.spec("SCN-GWEXEC-007-3")`

## 5. Topology Route Collection Refactor, Replay Harness, Client Facade & Docs

- [x] 5.1 Wire `TopologyService.collect_gateway_routes()` and `src/arodonata/core/services/topology/route_{scripts,executor,collection}.py` to shared target resolution, independent SSH/CPRID semaphores, and SSH VSX/SMO coalescing while preserving `arodonata-collect-routes-v1` and `GatewayCliPort`/`GatewayCliCallable` DI; verify with unit tests tagged `@pytest.mark.spec("SCN-TOPO-034-1")` and `@pytest.mark.spec("SCN-TOPO-034-2")`
- [x] 5.2 Add additive `ArodonataClient` facade methods (`collect_gateway_commands`, `run_gateway_script`, `compile_gateway_command_bundle`, `check_command_bundle_script`, `ensure_command_bundle_script`, `delete_command_bundle_script`, `build_mgmt_cli_bootstrap_script`, `build_mgmt_cli_cleanup_script`, `set_gateway_transport`) and extend `FileReplayCliMock` for multi-SGM/bundle replay testing; verify facade delegation with unit tests tagged `@pytest.mark.spec("SCN-CLIENT-024-1")`
- [x] 5.3 Update SDK documentation (`docs/CAPABILITIES.md`, `docs/user-guide/`, `docs/configuration/`, `docs/troubleshooting/checkpoint-ops-quirks.md`, `plugins/arodonata-aibuilder/skills/arodonata-aibuilder/SKILL.md`), regenerate `docs-notebooklm/` and synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py`, and verify `npx markdownlint-cli` and `uv run pytest tests/unit/test_aibuilder_docs_and_packaging.py` pass

## 6. Final Integration & Quality Gate Verification

- [x] 6.1 Run full Python quality gates (`uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`, `./pytest.sh cov` enforcing `>= 90%` combined and `>= 85%` pure branch coverage) and confirm zero failures
- [x] 6.2 Run OpenSpec & doc sync gates (`openspec schema validate arodonata`, `openspec validate --all --strict --no-interactive`, `uv run python scripts/check_spec_traceability.py`, `git diff --exit-code docs-notebooklm plugins/arodonata-aibuilder/skills/arodonata-aibuilder/references`, and `npx markdownlint-cli "**/*.md" --ignore node_modules --ignore .venv`) and confirm zero errors
- [ ] 6.3 Optionally execute a read-only smoke probe against `sgsin-vsn8220-78` when lab network is available to confirm live 3-member `AsyncSshGatewayCliAdapter` + `GatewayCommandBundle` execution

## Workflow follow-up

- Archive the change via `/openspec-archive-change` after implementation and review gates pass.
- Verify main specs in `openspec/specs/` and `git diff --exit-code` after archival.
