# Proposal: Canonical Replay Collection-Key Resolution and Split-Brain Prevention (Dataset v1.5.4)

## Why

The `FileReplayApiMock` currently resolves collection keys with `"objects"` first, then domain-specific keys (`"packages"`, `"access-layers"`, etc.). This means a legacy dual-key file like `show-packages.json` containing both `"packages"` and `"objects"` would incorrectly serve `"objects"` instead of `"packages"`. Additionally, the dataset generator redundantly duplicates package and access-layer items under both canonical and `"objects"` keys, increasing fixture size without adding value.

## What Changes

- **Collection-key priority**: Reorder `candidate_key` tuple in `_replay_reads.py` and `COLLECTION_KEYS` in `_overlays.py` so domain-specific Check Point keys (`"packages"`, `"access-layers"`, `"https-layers"`, `"threat-layers"`) precede generic `"objects"`.
- **Empty-domain fallbacks**: Add `show-packages` and `show-access-layers` empty-collection fallbacks in `_replay_reads.py` alongside existing `show-https-layers` and `show-threat-layers` fallbacks.
- **Split-brain prevention**: In `merge_collection_payload()` (`_overlays.py`) and `seed_domain_object()` (`_replay_state.py`), when the resolved `collection_key` is not `"objects"`, pop any stale `"objects"` key and merge canonical/legacy items cleanly.
- **Dataset cleanup**: Remove redundant `"objects"` duplication from `show-packages.json` and `show-access-layers.json` in `_dataset_writer.py`.
- **Version bump**: Increment `DATASET_VERSION` from `"1.5.3"` to `"1.5.4"`.
- **Backward compatibility**: Ensure legacy third-party dual-key or `"objects"`-only datasets (e.g., `arodonata-pro`, `FPCR_v2`) continue to work unchanged.

## Capabilities

### New Capabilities

None – this is a behavioral fix within an existing capability.

### Modified Capabilities

- `integration-testing-and-examples`: Add `REQ-ITEST-064` (SCN-ITEST-064-1..4) covering canonical collection-key priority, empty-domain fallbacks, overlay cross-merging, and backward-compatibility regression. Update `REQ-ITEST-059` and `REQ-ITEST-061` to reference `DATASET_VERSION = "1.5.4"`.

## Impact

- **Source files**: `_replay_reads.py`, `_overlays.py`, `_replay_state.py`, `_dataset_writer.py`, `_dataset_common.py`
- **Test fixtures**: `tests/fixtures/enterprise_raw_dataset/` (regenerated)
- **Tests**: Unit tests asserting `"packages"` / `"access-layers"` keys and dataset version
- **Documentation**: `docs/guides/enterprise-replay-mock-server.md`, `docs-notebooklm/*`, plugin references
- **External assumptions**: None (canonical Check Point response keys already consumed by `rulebase/collector.py` and `pager.py`)
