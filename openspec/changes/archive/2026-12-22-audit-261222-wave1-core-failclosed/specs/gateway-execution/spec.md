# Spec Delta: Audit Wave 1 – Known-SID Scrubbing of Repository Script Outcome Args

## MODIFIED Requirements

### Requirement: Strict Numeric/String Input Validation and Unconditional Secret/SID Hygiene

**ID**: REQ-GWEXEC-013\
**Intent**: Block `bool`-to-`int` coercion, `NaN`/`inf`, non-positive limits, NUL bytes, port-blind target deduplication, and silent SID/SSH credential leaks even when `known_sids` is empty.\
**Non-goals**: Rejecting outer whitespace in `SCN-GWEXEC-009-3` or altering `AsyncSshGatewayCliAdapter._password` / `_passphrase` test attributes.

Numeric, boolean, and string inputs across gateway execution, `ScriptRepositoryService`, and `AsyncSshGatewayCliAdapter` SHALL reject `bool`, `NaN`/`inf`, non-positive bounds/ports, and NUL bytes with `ValidationError` (preserving `SCN-GWEXEC-009-3`), keep `ssh_port` in `RawSshTarget` dedupe, apply regex `redact_sid()` even when `known_sids` is empty, collect SSH secrets, scrub `vs_name`/`sgm_id`/`args`/exceptions, and mask secrets in `AsyncSshGatewayCliAdapter` `repr`/`str`.

#### Scenario: SCN-GWEXEC-013-1 — Bool coercion, invalid bounds, NUL bytes, and port-distinct RawSshTarget deduplication

- **GIVEN** `bool` (`True`/`False`), `<= 0`, `NaN`/`inf`, or NUL byte inputs to `RawSshTarget`, `GatewayCommand`, `GatewayCommandBundle`, `validate_vs_token`, `compile_adhoc_vs_wrapped_script`, `compile_gateway_command_bundle`, `GatewayExecutionService`, `ScriptRepositoryService`, `AsyncSshGatewayCliAdapter`, or two `RawSshTarget` entries sharing a host with different ports
- **WHEN** validation or target resolution executes
- **THEN** invalid inputs SHALL raise `ValidationError` while `SCN-GWEXEC-009-3` trimmed strings remain valid, and distinct `(host, port)` `RawSshTarget` entries SHALL NOT collapse into one target

#### Scenario: SCN-GWEXEC-013-2 — Unconditional regex SID redaction, adapter secret collection, and safe repr/str

- **GIVEN** regex-patterned SIDs when `known_sids` is `None`/empty, SSH secrets on an `AsyncSshGatewayCliAdapter` instance, sensitive tokens in `vs_name`/`sgm_id`/`RepositoryScriptExecutionOutcome.args`/`TaskGroup` errors, or `repr(adapter)` / `str(adapter)`
- **WHEN** scrubbers, orchestrator error propagation, or `test_secret_canary.py` run
- **THEN** regex `redact_sid()` SHALL redact patterned SIDs unconditionally, `_collect_known_secrets()` SHALL include adapter secrets, `vs_name`/`sgm_id`/`args`/`TaskGroup` exceptions SHALL be scrubbed, and `AsyncSshGatewayCliAdapter` SHALL pass `test_secret_canary.py` leak checks

#### Scenario: SCN-GWEXEC-013-3 — Bare explicit SIDs are scrubbed from RepositoryScriptExecutionOutcome.args on every decode path

- **GIVEN** a `run-script` invocation whose formatted `args` string embeds a bare explicit session identifier from `known_sids` that matches no `redact_sid()` regex pattern, passed positionally or as `--sid <explicit>`
- **WHEN** `_decode_run_script_tasks()` builds `RepositoryScriptExecutionOutcome` on the empty-`target_results` path or the normal path
- **THEN** the `args` value SHALL be scrubbed with `redact_sid(args, known_sids=known_sids)` before construction so `outcome.args`, its `repr()`, and any report derived from it never contain the raw SID
- **AND** every other `RepositoryScriptExecutionOutcome` construction site SHALL pass only pre-scrubbed `args`
