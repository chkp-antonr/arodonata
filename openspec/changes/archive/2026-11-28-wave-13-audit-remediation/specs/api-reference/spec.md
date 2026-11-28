# Spec Delta

## ADDED Requirements

### Requirement: Fail-Closed Root Payload Type Validation

**ID**: REQ-APIREF-005\
**Intent**: Reject non-dictionary API payloads cleanly instead of coercing them into empty dicts and performing unused nested schema copies.\
**Non-goals**: Implementing recursive deep validation of nested object payloads (`REQ-APIREF-004`).

`ApiReferenceEngine.validate_payload()` MUST return `valid=False` with an `invalid_type` issue when `payload` is neither `None` nor a `dict`, and MUST skip unused recursive nested-object and enum deep-copying during payload validation.

#### Scenario: SCN-APIREF-005-1 — Non-dict payloads fail validation with invalid_type

- **GIVEN** a caller invokes `validate_payload("show-hosts", ["not-a-dict"])` or passes a string/integer payload
- **WHEN** `ApiReferenceEngine.validate_payload()` evaluates the payload
- **THEN** the result SHALL return `valid=False` with an `"invalid_type"` validation issue rather than coercing to `{}` and reporting `valid=True`
