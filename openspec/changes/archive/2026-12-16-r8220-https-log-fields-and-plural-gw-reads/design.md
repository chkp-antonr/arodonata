# Design: Align HTTPS Inspection Log Schema to R82.20 & Add Plural `show-simple-gateways` / `show-simple-clusters`

## Architecture & Module Boundaries

All changes remain strictly inside `src/arodonata/testing/`, `openspec/`, `docs/`, and `tests/`, preserving the hexagonal boundary and the Option 3 AST extraction boundary (`check_outbound_boundary.py`), as well as the `<= 650` LOC cap per module in `src/arodonata/testing/`.

### 1. R82.20 HTTPS Inspection Log Schema (`_dataset_logs.py`, `_replay_log_filter.py`, `_dataset_common.py`)

- In `src/arodonata/testing/_dataset_logs.py`:
  - Update the 8 `Inspect` entries to use `type: "Connection"` and rename `client_to_gateway_cipher` -> `client_to_gateway_ciphers`, `client_to_gateway_key_exchange` -> `client_to_gateway_group`, `gateway_to_server_cipher` -> `gateway_to_server_ciphers`, `gateway_to_server_key_exchange` -> `gateway_to_server_group`.
  - Update the 2 `Bypass` entries to use `type: "Session"`.
  - Update the 1 TLS validation/failure alert (`https_inspection_action: "Inspect"`) to use `type: "Connection"`.
  - Keep the 1 `Control` record as `type: "Control"` so `blade:"HTTPS Inspection" AND NOT type:Control` continues to return 11 entries per PQC-active domain.
- In `src/arodonata/testing/_replay_log_filter.py`:
  - Replace the 4 old field names in `FREE_TEXT_FIELDS` with `client_to_gateway_ciphers`, `client_to_gateway_group`, `gateway_to_server_ciphers`, `gateway_to_server_group`.
- In `src/arodonata/testing/_dataset_common.py`:
  - Bump `DATASET_VERSION` to `"1.5.1"` and regenerate `tests/fixtures/enterprise_raw_dataset/`.

### 2. Paginated Plural Gateway & Cluster Reads (`_replay_reads.py`)

- In `handle_domain_read_command()` (`src/arodonata/testing/_replay_reads.py`):
  - Handle `clean_cmd in ("show-simple-gateways", "show-simple-clusters")` (including `Global` domain, which routes to `handle_domain_read_command()` with empty gateway buckets and returns `objects=[], from=0, to=0, total=0`).
  - Build a deterministic `uid`-deduplicated list of objects for the active domain in merge-precedence order so `patch_gateway_attributes` updates are never overwritten:
    1. Start with any objects in the explicit plural bucket `dom_files.get(clean_cmd, {}).get("objects", [])` (e.g., from `overlay_dirs` or `seed_domain_object`).
    2. Upsert/overlay values from the singular detail store `dom_files.get("show-simple-gateway", {})` (for `show-simple-gateways`) or `dom_files.get("show-simple-cluster", {})` (for `show-simple-clusters`, which covers both `simple-cluster` and `CpmiGatewayCluster`), so patched detail-store attributes always win.
    3. Append any additional matching-type objects (`type == "simple-gateway"` or `type in ("simple-cluster", "CpmiGatewayCluster")`) from `dom_files.get("show-gateways-and-servers", {}).get("objects", [])` not already present by `uid` (summary-only objects without a detail entry are returned as-is). Note: `patch_gateway_attributes` targets objects present in `show-gateways-and-servers` / detail stores.
  - Apply case-insensitive substring `filter` on string fields (`name`, `uid`, `ipv4-address`, `ipv6-address`, `comments`, `version`, `hardware`, `os-name`) and on `tags` (matching each tag dict's `name` or string item), skipping `None`/missing values.
  - Validate `order`: accept `None`, `[]`, or a list of one-key dicts `[{"ASC": "name"}]` / `[{"DESC": "name"}]`; return `cp_error("generic_err_invalid_parameter", ..., status_code=400)` for malformed or unsupported `order` values.
  - Paginate using `mock._paginate_list(filtered, req, collection_key="objects")`, which honors `limit`, `offset`, `details-level` (`uid`/`standard`/`full`), and returns `objects=[], from=0, to=0, total=0` for empty domains.

## External Assumptions

| ID | Statement | Status | Evidence |
| --- | --- | --- | --- |
| EA-044 | `show-logs` synchronous `ShowLogsReply` pagination and R82.20 HTTPS Inspection dual-leg fields | unverified | Manual R82.20 `mds6` observation; open live-lab task 4.1 in `tasks.md` |
| EA-046 | `show-simple-gateways` defines `filter`, `limit`, `offset`, `order`, `details-level` across `v1.9`..`v2.2` | schema-verified | `openspec/external-assumptions.yaml` |
| EA-047 | `show-simple-clusters` defines `filter`, `limit`, `offset`, `order`, `details-level` across `v1.9`..`v2.2` | schema-verified | `openspec/external-assumptions.yaml` |

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Empty domains (`Global`) return `objects=[]`, `from=0`, `to=0`, `total=0`; invalid `limit`/`offset` or `details-level` handled by `_paginate_list()` and `enforce_api_contract=True`. |
| Trust / Secret / Auth Boundary | No credentials, `sid`, or external network calls are introduced; all changes are confined to offline mock fixtures and read handlers. |
| Concurrency / Cleanup / Idempotency | `generate_enterprise_raw_dataset()` and `uid`-deduplicated plural reads are pure/deterministic and idempotent across repeated invocations. |
| Real Seam Verification | Verified over `CheckPointReplayHttpServer` HTTPS transport seam with `enforce_api_contract=True` across `v1.9` and `v2.2`. |
| ADR Trigger | Not required (covered by `ADR-017`). |
