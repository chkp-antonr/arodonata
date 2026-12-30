# Proposal: Audit 261229 Wave 5 – Core Context Split, Cache Overlay Limit Parity, and Boolean Flag Parsing

## Why

Audit 261229 Wave 5 identified four internal maintainability and correctness improvements:

- `DA-027`: `SearchService` with `service_cache=None` could push `limit` to SQL before applying an active `WriteSession` overlay.
- `DA-032`: `src/arodonata/core/context.py` concentrated auth, overlay, `WriteSession` FSM, and cancel-resilient cleanup in one module, and `run_write_session_lifecycle()` duplicated shielded-discard + exception capture + `ws.overlay.clear()` blocks four times.
- `DA-033`: Cache asset persistence helpers needed extraction into `src/arodonata/adapters/storage/cache/assets.py`.
- `DA-034`: Rulebase flag parsing used `bool(...)` directly on string values where `"false"`, `"0"`, or `"none"` evaluate truthy in Python.

## What Changes

- Unified overlay pagination / limit-after-overlay parity when `SearchService` runs with `service_cache=None` (`DA-027`).
- Decomposed `src/arodonata/core/context.py` into `src/arodonata/core/_context/` (`auth.py`, `overlay.py`, `write_session.py`, `lifecycle.py`) with a compatibility facade in `src/arodonata/core/context.py` and a single `_guarded_discard_capture()` helper in `lifecycle.py` (`DA-032`).
- Extracted asset cache helpers into `src/arodonata/adapters/storage/cache/assets.py` (`DA-033`).
- Standardized Check Point boolean flag parsing via `arodonata.core.primitives.parse_bool_flag` across `rulebase/collector.py`, `rulebase/pager.py`, and `rulebase/_helpers.py` (`DA-034`).
- Added targeted regression tests for `DA-027` (`SCN-CACHE-030-2`, `SCN-CACHE-031-3`) and `DA-034` (`SCN-RULE-001-3`).

## Capabilities

### New Capabilities

None – purely internal refactoring and bug hardening (`skip_specs: true`).

### Modified Capabilities

None.

## Impact

- Affected modules: `core/context.py`, `core/_context/*`, `adapters/storage/cache/assets.py`, `adapters/storage/cache/inventory.py`, `core/primitives.py`, `core/services/_overlay_pagination.py`, `core/services/search/service.py`, `rulebase/_helpers.py`, `rulebase/collector.py`, `rulebase/pager.py`.
- No public API breaking changes; `arodonata.core.context` re-exports all previously imported symbols.
