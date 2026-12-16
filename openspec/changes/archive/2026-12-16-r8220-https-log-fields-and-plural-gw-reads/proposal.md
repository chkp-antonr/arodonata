# Proposal: Align HTTPS Inspection Log Schema to R82.20 & Add Plural `show-simple-gateways` / `show-simple-clusters`

## Why

During `MMP_v2` Wave M4 validation against a live Check Point R82.20 (`mds6`) lab, two mock fidelity gaps were discovered in `FileReplayApiMock` and the enterprise raw dataset:

1. **HTTPS Inspection log field names and `type` values**: Live R82.20 SmartLog entries emit plural `client_to_gateway_ciphers` / `gateway_to_server_ciphers` and `client_to_gateway_group` / `gateway_to_server_group` (replacing `*_cipher` and `*_key_exchange`), `type: "Connection"` for `Inspect` and `Inspect` TLS-failure logs, and `type: "Session"` for `Bypass` logs (while keeping `type: "Control"` for the control entry).
2. **Missing plural gateway/cluster read endpoints**: `FileReplayApiMock` currently serves singular `show-simple-gateway` / `show-simple-cluster` and `show-gateways-and-servers`, but does not handle paginated plural `show-simple-gateways` or `show-simple-clusters` reads.

## What Changes

- **HTTPS Inspection log fixtures & filter (`v1.5.1`)**:
  - Update `src/arodonata/testing/_dataset_logs.py` to emit `client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`, `type: "Connection"` on `Inspect` and TLS-failure entries, and `type: "Session"` on `Bypass` entries (keeping `type: "Control"` on the control entry).
  - Update `FREE_TEXT_FIELDS` in `src/arodonata/testing/_replay_log_filter.py` to index the new R82.20 field names.
  - Bump `DATASET_VERSION` from `"1.5.0"` to `"1.5.1"` in `src/arodonata/testing/_dataset_common.py`, regenerate `tests/fixtures/enterprise_raw_dataset/`, and update exact version assertions in unit tests.
- **Paginated plural `show-simple-gateways` & `show-simple-clusters`**:
  - Add `show-simple-gateways` and `show-simple-clusters` handlers in `handle_domain_read_command()` (`src/arodonata/testing/_replay_reads.py`) supporting `limit`, `offset`, `details-level` (`uid`/`standard`/`full`), `filter`, `order` (`[{"ASC": "name"}]` / `[{"DESC": "name"}]`), `overlay_dirs`, `seed_domain_object`, `patch_gateway_attributes`, and empty domains (`Global`), passing `enforce_api_contract=True` across `v1.9`..`v2.2`.
- **Documentation & Spec Sync**:
  - Update `openspec/specs/integration-testing-and-examples/spec.md` (`REQ-ITEST-061`, add `REQ-ITEST-063`), `openspec/external-assumptions.yaml` (`EA-044`, add `EA-046`, `EA-047`), `docs/guides/enterprise-replay-mock-server.md`, `docs/guides/mock-testing-scenarios.md`, and rebuild `docs-notebooklm/*` + plugin references.

## Non-Goals

- No `pyproject.toml` version bump, `CHANGELOG.md` release entry, or PyPI publish.
- No edits to near-ceiling files (`_replay_logs.py`, `replay_mock.py`, `_replay_dispatch.py`, `_emulator_projection.py`, `_replay_cli.py`, `_replay_sessions.py`).
- No changes to `pager.py`, `TASK_QUERY_COMMANDS`, `EA-011`, or any of the 9 legacy + 10 Wave M2 + 3 Wave M3 `manifest["counts"]` totals.
- No expansion of `scripts/check_outbound_boundary.py` allowlists.

## External Assumptions

- `EA-044` (updated `unverified` with manual R82.20 `mds6` observation; open live-lab verification task tracked in `tasks.md`).
- `EA-046` (`schema-verified` for `show-simple-gateways` across `v1.9`, `v2`, `v2.1`, `v2.2`).
- `EA-047` (`schema-verified` for `show-simple-clusters` across `v1.9`, `v2`, `v2.1`, `v2.2`).
