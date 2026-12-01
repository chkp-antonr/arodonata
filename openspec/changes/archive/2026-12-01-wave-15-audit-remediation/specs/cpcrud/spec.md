# Spec Delta

## ADDED Requirements

### Requirement: Fail-Closed Staged UID Recovery, Real-Rule Traffic-Tuple Isolation, and Per-Domain Plan Resolutions

**ID**: REQ-CPCRUD-023\
**Intent**: Prevent untrackable orphaned staged sessions, prevent named `present` rule specs from hijacking differently-named published rules via traffic-tuple fallback, and prevent cross-domain name-resolution collisions in multi-domain plans.\
**Non-goals**: Staged session owner isolation (`REQ-CPCRUD-021`) or virtual rule overlay namespacing (`REQ-CPCRUD-022`).

CPCRUD staging SHALL fail closed by discarding and logging out any staged session whose `session_uid` cannot be recovered, and SHALL emit `StagedSessionEvent` before propagating mid-batch aborts on registered staged sessions. Traffic-tuple rule matching for explicitly-named `present` specs SHALL skip existing real rules carrying a different non-empty name. Multi-domain `Plan` instances SHALL retain per-domain name resolutions and apply canonical domain-key normalization consistently.

#### Scenario: SCN-CPCRUD-023-1 — Unrecoverable staged session_uid fails closed and mid-batch abort surfaces StagedSessionEvent

- **GIVEN** a staged CPCRUD execution (`no_publish=True, keep_session=True`) where `ws.session_uid` is absent and `show-session` fails or omits `"uid"`, OR where a mid-batch `BaseException` unwinds after staged registration succeeded
- **WHEN** the domain execution pass handles registration or unwinds
- **THEN** an unrecoverable `session_uid` SHALL trigger shielded discard and logout and report an explicit failure instead of returning an untrackable `session_uid=None` entry
- **AND** a mid-batch abort after registration SHALL still emit `StagedSessionEvent` carrying the registered `session_uid` before re-raising

#### Scenario: SCN-CPCRUD-023-2 — Named present rule spec does not hijack a differently-named published real rule via traffic tuple

- **GIVEN** a published real access or NAT rule named `"Legacy Allow"` matching a traffic tuple and a `present` rule spec named `"New App Allow"` with the same traffic tuple
- **WHEN** `CPCRUDService.plan()` matches rules in the layer
- **THEN** traffic-tuple fallback SHALL skip `"Legacy Allow"` because it carries a different non-empty name and plan a new rule instead of emitting `set-*` with `new-name`
- **AND** unnamed real rules (`name == ""`) SHALL still match by traffic tuple to preserve `SCN-CPCRUD-003-1` idempotency

#### Scenario: SCN-CPCRUD-023-3 — Multi-domain plans isolate per-domain name resolutions and canonicalize domain keys

- **GIVEN** a multi-domain CPCRUD plan where the same `requested_name` resolves to different existing objects across two domains under conflict policy `"reuse"`
- **WHEN** `CPCRUDService.plan()` builds the `Plan` and `build_change_report_from_plan()` renders per-domain dry-run sections
- **THEN** each domain section SHALL display only its own domain's resolved name mapping without last-writer-wins cross-domain overwrite
- **AND** planner domain bucketing and domain stamps SHALL normalize blank/`None` domains consistently via `normalize_domain_key()` without aliasing `"Top"` to `""`
