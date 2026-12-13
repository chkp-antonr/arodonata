# Spec Delta

## ADDED Requirements

### Requirement: Allow-List Validation of Virtual System Names and Scope Tokens

**ID**: REQ-GWEXEC-009\
**Intent**: Make shell safety of Virtual System names a positive guarantee that holds for every possible input rather than a list of known-bad characters.\
**Non-goals**: Changing quoting of validated values in generated scripts (`REQ-GWEXEC-008`) or the handling of numeric VSIDs.

`vs_name` and string `vs_scope` items passed to `collect_gateway_commands()`, `run_gateway_script()`, and gateway topology collection SHALL be accepted only when they consist of ASCII letters, digits, `_`, `.`, and `-`, are 1–64 characters long, and do not start with `-`. Any other value SHALL raise `ValidationError` before a script is compiled or a transport is contacted.

#### Scenario: SCN-GWEXEC-009-1 — Names outside the allow-list are rejected before execution

- **GIVEN** a `vs_name` or `vs_scope` item containing `#`, `%`, `=`, a non-ASCII character, or a leading `-`
- **WHEN** a gateway command bundle or ad-hoc script is requested
- **THEN** `ValidationError` SHALL be raised naming the offending value
- **AND** no SSH or CPRID transport call SHALL be made

#### Scenario: SCN-GWEXEC-009-2 — Every accepted name appears in the script only as inert data

- **GIVEN** any string accepted by Virtual System name validation
- **WHEN** a gateway script is compiled with it
- **THEN** the compiled script SHALL parse without syntax errors under `bash -n`
- **AND** shell tokenization of the script SHALL yield the name only as a complete word or inside a quoted string

#### Scenario: SCN-GWEXEC-009-3 — Conventional Virtual System names remain accepted

- **GIVEN** names such as `VS_1`, `vs-edge-01`, `DMZ.vsx`, and `VS0`
- **WHEN** they are validated
- **THEN** each SHALL be accepted unchanged apart from surrounding whitespace removal
