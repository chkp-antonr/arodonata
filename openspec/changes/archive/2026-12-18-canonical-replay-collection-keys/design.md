# Design: Canonical Replay Collection-Key Resolution (Dataset v1.5.4)

## Context

See proposal.md – Why. The `FileReplayApiMock` resolves collection keys with a fixed tuple order (`"objects"` first, then domain-specific keys). The dataset generator redundantly duplicates package/access-layer items under both canonical and `"objects"` keys. The real Check Point Management API uses domain-specific keys (`"packages"`, `"access-layers"`, `"https-layers"`, `"threat-layers"`) for these commands, never `"objects"`.

## Goals / Non-Goals

**Goals:**

- Align `FileReplayApiMock` collection-key resolution with real Check Point API semantics
- Prevent split-brain duplicate keys in replay reads, overlays, and seeding
- Remove redundant `"objects"` duplication from generated fixtures
- Bump `DATASET_VERSION` to `"1.5.4"` with all manifest counts preserved
- Maintain 100% backward compatibility with legacy third-party datasets (`arodonata-pro`, `FPCR_v2`)

**Non-Goals:**

- Modifying production SDK code (`adapters/`, `core/`, `rulebase/`, `client/`, `mcp/`, `reports/`)
- Changing `pyproject.toml` version, `CHANGELOG.md`, or publishing to PyPI
- Adding a new ADR (not triggered – canonical keys already consumed by `rulebase/collector.py`)

## Decisions

### Decision 1: Collection-Key Priority Order

**Decision**: Reorder `candidate_key` tuple to `("packages", "access-layers", "https-layers", "threat-layers", "nat-rules", "sessions", "objects")`.

**Rationale**: Domain-specific Check Point keys MUST precede generic `"objects"` so a legacy dual-key file like `{"packages": [...], "objects": [...]}` serves `"packages"` (matching real Check Point behavior). The real Check Point Management API returns `"packages"` for `show-packages`, never `"objects"`.

**Alternatives considered**:

- Keep `"objects"` first: Would serve stale duplicate data from legacy files, breaking Check Point parity.
- Remove `"objects"` entirely: Would break backward compatibility with `"objects"`-only datasets.

### Decision 2: Empty-Domain Fallbacks for show-packages and show-access-layers

**Decision**: Add empty-collection fallbacks `{"packages": [], "from": 0, "to": 0, "total": 0}` and `{"access-layers": [], ...}` alongside existing `show-https-layers` / `show-threat-layers` fallbacks.

**Rationale**: Brand-new overlay domains without those JSON files currently return HTTP 400. Real Check Point returns empty collections for valid commands on empty domains.

### Decision 3: Split-Brain Prevention in merge_collection_payload()

**Decision**: When `collection_key != "objects"`, pop any stale `"objects"` key from output and fall back to `base.get("objects")` / `overlay.get("objects")` when the canonical key is not a list.

**Rationale**: Prevents split-brain where both `"packages"` and `"objects"` coexist after merge. Legacy `"objects"`-only overlays MUST merge cleanly onto canonical bases and vice versa.

**Alternatives considered**:

- Always copy `"objects"` from overlay: Would perpetuate split-brain.
- Reject dual-key files: Would break backward compatibility with third-party datasets.

### Decision 4: Split-Brain Prevention in seed_domain_object()

**Decision**: When `col_key != "objects"`, pop legacy `"objects"` from bucket and initialize `bucket[col_key]` from `legacy_objs` when the canonical key is not a list.

**Rationale**: Seeding on a legacy dual-key or `"objects"`-only bucket MUST preserve existing items and eliminate split-brain `"objects"` after seeding.

**LOC constraint**: `_replay_state.py` is at 642/650 LOC. Net delta MUST be `<= +4` lines.

### Decision 5: Dataset Cleanup and Version Bump

**Decision**: Remove `"objects": pkgs` from `show-packages.json` and `"objects": layers` from `show-access-layers.json` in `_dataset_writer.py`. Bump `DATASET_VERSION` to `"1.5.4"`.

**Rationale**: The `"objects"` duplication is redundant (same items as canonical key). Removing it reduces fixture size. Version bump signals the structural change.

## External Assumptions

None – this change relies on no Check Point server behavior. Canonical Check Point response keys `packages`/`access-layers` are already consumed by `rulebase/collector.py` and `pager.py`.

## Red-Zone Threat Model

Not applicable – no auth, secrets, TLS, SSRF, RBAC, or gateway execution changes.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Empty `{}`, `""`, errors, `CancelledError` mid-operation: Empty-domain fallbacks return canonical empty collections instead of HTTP 400; merge/seed operations are idempotent and preserve items. |
| Trust / Secret / Auth Boundary | str/repr/logs, TLS, RBAC, injection: No secrets or auth boundaries touched; replay mock is offline-only. |
| Concurrency / Cleanup / Idempotency | locks, double discard, races: Snapshot/restore/reset isolate all state; seeding is atomic per-domain. |
| Real Seam Verification | which real contract/profile, not a home-made mock, proves it: `rulebase/collector.py` and `pager.py` already consume canonical keys; unit tests verify fixture shape and backward compatibility. |
| ADR Trigger | Not required – canonical keys already consumed by production code; no public contract or isolation boundary altered. |

## Risks / Trade-offs

- [Risk] Legacy third-party datasets with `"objects"`-only shape may see different behavior if they rely on `"objects"` being served first.
  → Mitigation: `"objects"` remains last in priority order and is still served when no canonical key is present; `"objects"`-only datasets work unchanged.

- [Risk] `_replay_state.py` LOC budget is tight (642/650).
  → Mitigation: Net delta `<= +4` lines enforced; changes are minimal (pop + fallback).

- [Risk] Dataset regeneration may introduce nondeterminism.
  → Mitigation: `DEFAULT_SEED` is fixed; all 9 legacy + 10 M2 + 4 M3 counts verified byte-for-byte.

## Migration Plan

1. Implement code changes in `_replay_reads.py`, `_overlays.py`, `_replay_state.py`, `_dataset_writer.py`, `_dataset_common.py`.
2. Regenerate `tests/fixtures/enterprise_raw_dataset/` via `generate_enterprise_raw_dataset(..., force=True)`.
3. Verify all manifest counts preserved.
4. Update unit tests and add targeted spec tests.
5. Update documentation and rebuild `docs-notebooklm/*` + plugin references.
6. Run all quality rails until green.

Rollback: Revert commit; no external state affected.
