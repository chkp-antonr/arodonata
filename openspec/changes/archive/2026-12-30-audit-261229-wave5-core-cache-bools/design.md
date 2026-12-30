# Design: Audit 261229 Wave 5 – Core Context Split, Cache Overlay Limit Parity, and Boolean Flag Parsing

## Context

This change records the internal refactoring and correctness fixes from Audit 261229 Wave 5 (`DA-027`, `DA-032`, `DA-033`, `DA-034`). Existing OpenSpec specifications remain unchanged (`skip_specs: true`).

## Decisions

1. **Facade & Submodule Decomposition (`DA-032`):** Split `src/arodonata/core/context.py` into `arodonata.core._context.{auth,overlay,write_session,lifecycle}` while keeping `arodonata.core.context` as the canonical import and monkeypatch facade.
2. **Single Guarded Discard Helper (`DA-032`):** Unify all four shielded-discard blocks inside `run_write_session_lifecycle()` through `_guarded_discard_capture()`, preserving historical precedence for `pending_cancel` and `pending_identity_err` and always calling `ws.overlay.clear()` in `finally`.
3. **Asset Cache Extraction (`DA-033`):** Move asset-specific cache methods into `src/arodonata/adapters/storage/cache/assets.py` while keeping `inventory.py` clean.
4. **Canonical Boolean Parsing (`DA-034`):** Reuse `arodonata.core.primitives.parse_bool_flag` in `rulebase/collector.py`, `rulebase/pager.py`, and `rulebase/_helpers.py` so falsy strings (`"false"`, `"0"`, `"none"`) never evaluate as `True`.
5. **Limit-After-Overlay Parity (`DA-027`):** Ensure `SearchService` with `service_cache=None` enforces `limit` only after applying active `WriteSession` overlay tombstones and upserts.

## Adversarial Checklist

| Risk | Mitigation | Verification |
| --- | --- | --- |
| Broken imports or monkeypatch targets after splitting `context.py` | Re-export every public and internal symbol in `src/arodonata/core/context.py` | `uv run mypy src`, full `pytest` suite |
| Double-counted or swallowed `CancelledError` / `ServerIdentityError` in discard helper | `_guarded_discard_capture()` skips recapturing the caller's `suppressing_exc` and always clears `ws.overlay` | Existing lifecycle tests + full `pytest` suite |
| `SearchService(service_cache=None)` truncates before overlay tombstone | Defer `limit` until after overlay application | `test_search_service_no_service_cache_limit_after_overlay_parity` |
| Falsy string flags (`"false"`, `"0"`, `"none"`) treated as `True` | Parse via `parse_bool_flag(..., default=...)` | `test_rulebase_bool_flags_parse_falsy_strings` |
| `rulebase/collector.py` grows past 700 LOC | Keep diff minimal | `wc -l src/arodonata/rulebase/collector.py` (`700`) |
