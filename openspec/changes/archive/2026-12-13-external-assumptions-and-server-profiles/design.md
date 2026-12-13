# Design

## Context

See `proposal.md` for motivation. Current state on `master_v2 @ 7a2d1ea`:

- The project uses a custom OpenSpec schema (`openspec/schemas/arodonata/`) with its own `schema.yaml` instructions and templates. `openspec/config.yaml` holds only `schema` and `context`; it has no `rules`.
- `scripts/check_spec_traceability.py` (about 800 lines) gates requirement/scenario format and test linkage, runs in `.github/workflows/specs.yml` with `uv run --no-project`, and uses a JSON baseline.
- `docs/troubleshooting/checkpoint-api-quirks.md` lists roughly 25 server behaviors in four sections, each citing `REQ-*`/`SCN-*` IDs but with no indication of how the behavior was established.
- `FileReplayApiMock` behavior relevant here: `handle_login()` returns `404` for any domain outside the dataset; `_normalize_domain()` maps empty input to `System Data`; `show-domains`, `show-global-domain`, and `show-mdss` are always served; `show-objects` is always served; `_emulator_changes.py` produces one `show-changes` shape.
- `REQ-SESS-025` states that a standalone SMS returns either an empty `show-domains` list or a command-not-found error. Both are treated as possible.

## Goals / Non-Goals

**Goals:**

- One registry consumed by three parties: change designs (what a change assumes), the quirks document (what operators read), and mock profiles (what tests run against).
- Profiles are data; adding a quirk does not add a mock subclass.
- The default profile is byte-for-byte today's behavior.

**Non-Goals:**

- Response-schema validation for all commands.
- Retroactively adding assumption sections to archived changes.
- Running the whole unit suite once per profile.

## Decisions

### D1. Registry format and location

`openspec/external-assumptions.yaml`, a flat list:

```yaml
- id: EA-012
  statement: show-sessions accepts only filter, limit, offset, order, view-published-sessions, details-level.
  status: schema-verified
  evidence:
    schema: {command: show-sessions, absent_fields: [from, to], versions: [v1.9, v2, v2.1, v2.2]}
  quirks_doc: "2. Clean-Session Gate, Incremental Sync & Pagination"
  refs: [REQ-REPORT-014]
```

Evidence kinds: `schema` (resolved through `ApiReferenceEngine`: command exists / field present / field absent, per version), `live` (pytest node id under `tests/integration/`), `none` with a mandatory `note`. `live` evidence is resolved statically — the file and test function must exist — because the gate cannot reach a lab.

Located under `openspec/` because it is a specification-process artifact reviewed with changes. Task 1.1 confirms the OpenSpec CLI ignores an unknown file there; if it does not, the fallback location is `docs/troubleshooting/external-assumptions.yaml` with no other design change.

Alternative considered: keep assumptions only inside each change's design. Rejected: they would be archived with the change and lost to later authors, which is how the same wrong belief gets re-made.

### D2. Design section and what the gate reads

`templates/design.md` gains:

```markdown
## External Assumptions

| ID | Statement | Status | Evidence |
|---|---|---|---|
```

Rows either reference an existing registry ID or introduce a new one (which the change must also add to the registry). A change relying on no external behavior writes the single line `None — this change relies on no Check Point server behavior.` under the heading. The gate parses the section by heading and table shape only.

`schema.yaml` instructions change in two places: the `design` artifact stops being optional when the change touches any Check Point command, payload, or server-mode behavior, and the `tasks` artifact instruction requires a task naming every `unverified` ID. `openspec/config.yaml` gains `rules.design` and `rules.tasks` restating both in one sentence each, so they reach authors through `openspec instructions`. The `proposal.md` template gains one `Impact` bullet, `External assumptions: <IDs or none>`, for visibility at proposal-review time.

### D3. Separate gate script

New `scripts/check_external_assumptions.py` rather than extending `check_spec_traceability.py`. The schema-evidence check imports `arodonata.api_reference`, so it must run inside the project environment (`uv run python ...`), while the traceability script runs with `--no-project`. Keeping them separate preserves the fast no-install job.

Checks, in order: registry shape and unique IDs; evidence resolution per kind; every active change design has the section; every `unverified` ID used by an active change is named in that change's `tasks.md`; every `ServerQuirk` member is referenced by at least one entry; every `EA-*` token in the quirks document exists in the registry.

Archived changes are not scanned.

### D4. Seeding the registry honestly

Each bullet in `checkpoint-api-quirks.md` becomes an entry. Status is assigned by what can be shown today, not by confidence:

- `schema-verified` only where the bundled schema proves the statement (parameter sets, command existence per version).
- `live-verified` only where an existing test under `tests/integration/b1..b8` asserts the behavior; the node id is recorded.
- `unverified` otherwise, with a `note` saying where the belief came from (for example a fix commit). Seeded `unverified` entries do not block anything by themselves; they block only when an active change relies on them.

Timing behaviors (the `70s` login throttle window) and failover semantics are expected to end up `unverified` or `live-verified`; the schema cannot speak to them.

### D5. Server profile model

`arodonata.testing.profiles`:

- `ServerKind`: `MDS`, `SMS`.
- `ServerQuirk` (enum): `NO_UNIVERSAL_SHOW_OBJECTS`, `WRAPPED_SHOW_CHANGES`, `SMS_SHOW_DOMAINS_NOT_FOUND` (default for `SMS` is an empty list).
- `ServerProfile` (frozen dataclass): `name`, `kind`, `api_version`, `quirks: frozenset[ServerQuirk]`, and for `SMS` the dataset domain that backs the local database.
- Named instances: `MDSM_DEFAULT`, `STANDALONE_SMS`, `STANDALONE_SMS_NO_SHOW_DOMAINS`, `MDSM_NO_SHOW_OBJECTS`, `MDSM_R82_CHANGES`, and `ALL_PROFILES`.

`FileReplayApiMock(..., profile: ServerProfile = MDSM_DEFAULT)`. The `api_version` parameter added by `api-contract-gate` remains as a shorthand that derives a profile and is rejected when both are passed with conflicting versions.

Alternative considered: subclasses (`StandaloneSmsReplayMock`). Rejected: quirks combine (a standalone server on an older API version), and subclasses do not.

### D6. Where profile behavior hooks into the mock

A single `apply_profile_gate(mock, clean_cmd, req)` runs in `dispatch_api_call()` before command routing and returns an early error for commands the profile does not have (`show-global-domain`, `show-mdss` under `SMS`; `show-objects` under `NO_UNIVERSAL_SHOW_OBJECTS`). Three behaviors need more than an early return and are handled where the data is produced:

- `SMS` login: `handle_login()` rejects `domain`, and binds the session to the profile's backing dataset domain.
- `SMS` domain normalization: `_normalize_domain()` maps empty input, `System Data`, and `SMC User` to the backing domain; `Global` does not exist.
- `WRAPPED_SHOW_CHANGES`: the `show-changes` projection in `_emulator_changes.py` emits the wrapped shape.

Profile state is immutable and therefore not part of `snapshot_state()` / `restore_state()`.

### D7. Journey matrix

`tests/unit/test_server_profile_matrix.py` parametrizes four journeys over `ALL_PROFILES`. A meta-test asserts the parametrization covers `ALL_PROFILES` exactly, so a new profile without coverage fails. Journeys that do not apply to a kind (Global assignment under `SMS`) are skipped with an explicit reason string, and the meta-test counts skips so a journey cannot be skipped for every profile.

Running only these journeys per profile, not the whole suite, keeps the gate time roughly flat.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-S1 | A standalone SMS rejects `login` carrying `domain`. | unverified | Basis: fix `b1e2819`. Offline pass without standalone SMS lab; exact wire code/message capture deferred |
| EA-S2 | A standalone SMS answers `show-domains` with an empty list or a command-not-found error. | unverified | Basis: `REQ-SESS-025`. Offline pass without standalone SMS lab; release-by-release wire response deferred |
| EA-S3 | A standalone SMS does not serve `show-global-domain` and `show-mdss`. | unverified | Offline pass without standalone SMS lab; exact command-not-recognized payload capture deferred |
| EA-S4 | Some Management API versions lack universal `show-objects` and answer `generic_err_command_not_recognized`. | unverified | Task 2.3 probed `ApiReferenceEngine.default()` across `v1.9`–`v2.2`: `show-objects` is present in all four bundled versions; kept `unverified` for older/RBAC-restricted servers |
| EA-S5 | R82+ `show-changes` wraps objects in `new-object` / `old-object` directly under `changes[i]`. | unverified | Basis: `checkpoint-api-quirks.md` section 2. Checked `tests/integration/b5/test_change_report_session.py`, which parses change reports end-to-end without asserting raw `new-object` wrapping |

## Risks / Trade-offs

- [The standalone profile encodes a wrong belief and gives false confidence] → every profile behavior is tied to an `EA-S*` entry whose status is visible; `unverified` entries carry a verification task in this change.
- [The registry becomes a formality filled with `unverified`] → `unverified` is allowed but costs a task in every change that relies on it, which creates pressure to verify once.
- [Authors skip the design to avoid the section] → the schema instruction makes the design mandatory for changes touching server behavior, and the proposal template surfaces the assumption IDs.
- [Gate false positives block unrelated work] → the gate scans active changes only; the section parser accepts the explicit "None" form.
- [No standalone SMS lab is available] → `EA-S1`..`EA-S3` stay `unverified` with the reason recorded; the profile still ships, labeled as unverified in its docstring and in the testing docs.

## Migration Plan

1. Land the registry, gate script, and template/instruction changes with the gate in report-only mode for one PR to see what active changes need.
2. Add the assumptions section to any change active at that time (the three sibling changes already carry one).
3. Switch the gate to enforcing in CI.
4. Land profiles and the matrix; default behavior is unchanged, so no existing test moves.
5. Rollback: remove the CI step; profiles default to `MDSM_DEFAULT`.

## Open Questions

- Whether a standalone SMS lab profile exists among `.env.lab.*` for task 3.2; if not, which release to stand up.
