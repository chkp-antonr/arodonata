# Spec Delta: gateway-execution

## MODIFIED Requirements

### Requirement: Deterministic Bundle Framing, Sentinel Separation, and N-Squared Fan-Out Guard

**ID**: REQ-GWEXEC-010\
**Intent**: Ensure non-`gexec` `all_sgms` fallbacks, non-newline outputs, duplicate/unresolvable VS markers, `gexec` partial failures, ad-hoc outputs, and nested global wrappers behave deterministically and fail closed.\
**Non-goals**: Introducing randomized runtime nonces that break deterministic compilation (`REQ-GWEXEC-001`) or altering `arodonata-collect-routes-v1` markers (`REQ-TOPO-030`).

`compile_gateway_command_bundle()` SHALL run non-`gexec` fallback `bash` without `</dev/null`, emit `\n` before static end markers, use `vsid=-1` (`unresolved:<name>`) for unresolvable VSs, order sections `global` then `local` then `all_sgms`, and reject static global wrappers inside `all_sgms`/`gexec` with `ValidationError`. `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` SHALL keep errors, bypass `global`-only slicing, and skip unwrapped parsing.

#### Scenario: SCN-GWEXEC-010-1 — Non-gexec fallback executes piped bash and preserves non-newline command output

- **GIVEN** a bundle with `sgm_scope="all_sgms"` and a command lacking a trailing newline (`printf "ok"`) executed in an environment without `gexec`
- **WHEN** the compiled script executes its `else`-branch directly under `bash` and stdout is passed to `parse_bundle_stdout()`
- **THEN** the piped Base64 inner script SHALL execute in full without `</dev/null` truncation and emit `===ARODONATA_CMD_END ... rc=0===` on its own line
- **AND** `parse_bundle_stdout()` SHALL return `success=True`, `exit_code=0`, and `stdout="ok"` while preserving byte-identical compilation across repeated calls

#### Scenario: SCN-GWEXEC-010-2 — Unresolvable VS sentinel, duplicate VS error preservation, and partial-SGM gexec failures

- **GIVEN** an unresolvable VS name in explicit `vs_scope`, duplicate `vs_key` slices where the first failed, or `gexec` emitting partial `[1_01]` lines followed by `===ARODONATA_GEXEC_ERROR rc=7===`
- **WHEN** `compile_gateway_command_bundle()` and `parse_bundle_stdout()` process the script and stdout
- **THEN** unresolvable VS names SHALL emit `vsid=-1` (`unresolved:<name>`) without colliding with `VS0`, duplicate VS merges SHALL retain prior `error`, `raw_stdout`, and `success=False`, and `gexec_errors` SHALL fail closed even when `gexec_saw_sgm=True`

#### Scenario: SCN-GWEXEC-010-3 — Strict gexec line regex, fail-closed VS slicing, global-only bypass, and ad-hoc parsing

- **GIVEN** `[FW1]`/`[CPUpdates]`/`[ERROR]` lines in stdout, a multi-SGM bundle where one SGM failed or lacks the requested VS, a `global`-only bundle on a VS target, or `run_gateway_script()` with `wrap_vs_context=False` vs. `True`
- **WHEN** `parse_bundle_stdout()`, `slice_sgms_for_vs()`, and `run_gateway_script()` execute
- **THEN** `_GEXEC_LINE_RE` SHALL NOT misclassify `[FW1]`/`[CPUpdates]`/`[ERROR]` as SGM IDs, `slice_sgms_for_vs()` SHALL fail closed (`overall_ok=False`) on failed or missing SGMs while `global`-only bundles bypass VS slicing, `wrap_vs_context=False` SHALL skip `parse_bundle_stdout()`, and `wrap_vs_context=True` SHALL collect `VsExecutionResult.error`

#### Scenario: SCN-GWEXEC-010-4 — Deterministic global-local-all_sgms ordering and static N-squared misuse guard

- **GIVEN** a bundle combining `global`, `local`, and `all_sgms` commands, plus a command invoking `g_cppcap`, `g_fw`, `g_tcpdump`, `g_all`, `gexec`, or `gclish` directly at command position or inside `bash -c`/`sh -c`/`eval`/`$(...)`/backticks/`xargs` within `sgm_scope="all_sgms"` or `shell="gexec"` vs. harmless text arguments (`echo g_all`, `command -v gexec`)
- **WHEN** `GatewayCommand` / `compile_gateway_command_bundle()` validates and compiles the bundle
- **THEN** valid mixed bundles SHALL emit sections strictly in `global` then `local` then `all_sgms` order, statically detected global wrappers inside `all_sgms`/`gexec` SHALL raise `ValidationError`, and non-command mentions (`echo`, `grep`, `command -v`, file paths) SHALL remain accepted

#### Scenario: SCN-GWEXEC-010-5 — Healthy Virtual System slicing survives broken sibling VS on a coalesced chassis

- **GIVEN** a coalesced VSX/VSNext bundle where the matched Virtual System succeeded but an unrelated sibling VS in `vs_results` failed (`sgm.success=False` from the all-VS conjunction) while `sgm.error` is `None` and every top-level SGM command succeeded
- **WHEN** `slice_sgms_for_vs()` slices the coalesced result down to the healthy Virtual System
- **THEN** the SGM slice SHALL stay `success=True` with `overall_ok=True` because SGM-level health is decoupled from unrelated sibling VS failures
- **AND** SGM-level `error`, failed top-level SGM commands, missing Virtual Systems, and manually constructed failed `SgmExecutionResult` objects without sibling VS failures SHALL still fail closed
