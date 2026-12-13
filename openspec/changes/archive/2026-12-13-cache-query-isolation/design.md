# Design

## Context

See `proposal.md` for motivation and scope. Currently:

- `ObjectCachePort.get_objects` and `ServiceCachePort.get_services` (`src/arodonata/core/ports/__init__.py`) expose identical flat optional kwargs (`mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `limit`).
- `InventoryCacheMixin` (`src/arodonata/adapters/storage/cache/inventory.py`) translates those flat args into `select(CPObjectRecord)` / `select(CPServiceRecord)` with fixed `order_by(name, uid)` and no `offset`, `tags`, `name_pattern`, `raw_filters`, `port`, or `protocol` pushdown.
- In `src/arodonata/adapters/storage/tables.py`, `raw_data` and `tags` are declared as `Column(JSON, nullable=False)` (PostgreSQL `json`, not `jsonb`). Changing column types would alter `arodonata_schema_version` and trigger table recreation.
- `WriteSession` overlays live in `core` (`ObjectService`, `ServiceCacheService`, `SearchService`), not inside `SqlCacheAdapter`. Today, `ObjectService.get_objects` and `ServiceCacheService.get_services` defer `limit` when `has_matching_write_overlay(...)` is `True`, merge the overlay, and slice `[:limit]`.

## Goals / Non-Goals

**Goals:**

- Isolate all SQLite/PostgreSQL SQL compilation inside `src/arodonata/adapters/storage/cache/query_compiler.py` while keeping `arodonata.core` free of SQLAlchemy imports.
- Guarantee 1-to-1 behavioral parity between SQLite pushdown, PostgreSQL SQL compilation semantics, `WriteSession` overlay post-filtering, and an independent pure-Python reference oracle.
- Enforce fail-closed validation on `RawFilter`, `ObjectQuery`, `ServiceQuery`, and conflicting `query=` + flat-kwarg invocations.
- Avoid any database table DDL or `arodonata_schema_version` hash change.

**Non-Goals:**

- Rulebase query abstraction (`RulebaseCachePort` is deferred to a dedicated change).
- Exposing arbitrary SQL, JSONPath wildcards, or `JSONB` schema migrations.
- Changing `SearchService.query_objects`'s existing `name_pattern` matching across `[name, id, object_id/service_id]`.

## Decisions

### 1. Frozen Core Query Models (`src/arodonata/core/models/query.py`)

- **`RawFilter(BaseModel, frozen=True)`:**
  - `path: str` validated against `^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, `len(path) <= 128`, segment count `<= 8`. Any violation raises `arodonata.core.errors.ValidationError` (not `pydantic.ValidationError` – since `arodonata.core.errors.ValidationError` subclasses `ArodonataError(Exception)` rather than `ValueError`, Pydantic v2 propagates it unmodified from `@model_validator`).
  - `op: Literal["eq", "ne", "contains", "icontains", "in", "exists", "any_eq", "any_contains", "any_icontains"]`.
  - Value-type contract (fail-closed `ValidationError` on mismatch):
    - `eq`, `ne`: `str | int | float | bool | None` (reject non-finite `float` `NaN`/`Inf`).
      - `eq(None)` matches when the path is missing or its JSON value is `null`.
      - `ne(None)` matches when the path exists and its JSON value is not `null`.
      - `ne(x)` for non-`None` `x` matches only when the path exists (not `null`) and its value strictly differs from `x` (matching SQL `!=` semantics and avoiding false positives on unrelated object types lacking the field).
    - `contains`, `icontains`: non-empty `str` (matches only when extracted JSON value is a `str`).
    - `in`: `Sequence[str | int | float | bool]` (reject `str`/`bytes` and non-scalar elements; coerced to `tuple`; empty sequence matches nothing).
    - `exists`: `bool` (default `True`; `True` = path exists and value is not `null`; `False` = path missing or value is `null`).
    - `any_eq`: scalar `str | int | float | bool` (matches when extracted JSON value is a `list` containing an element strictly equal to `value`, distinguishing `bool` from `int`/`float`).
    - `any_contains`, `any_icontains`: non-empty `str` (matches when extracted JSON value is a `list` containing a `str` element containing `value`, case-sensitive for `any_contains` and case-insensitive for `any_icontains`).
- **`CacheQueryBase(BaseModel, frozen=True)` -> `ObjectQuery`, `ServiceQuery`:**
  - Shared fields: `mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `tags`, `name_pattern`, `exclude_global: bool = False`, `raw_filters: tuple[RawFilter, ...] = ()`, `limit: int | None = None`, `offset: int = 0`, `order_by: tuple[str, ...] = ("name", "uid")`.
  - `ServiceQuery` adds `port: str | None = None` (exact match) and `protocol: str | None = None` (case-insensitive match).
  - Conflict & bounds validation (fail-closed `ValidationError`):
    - Reject simultaneous `domain_name` and `domains`.
    - Reject `limit < 0` or `offset < 0`.
    - Validate every `order_by` entry against allow-list `{"name", "uid", "type", "domain_name", "mgmt_name", "updated_at"}` with optional leading `"-"` for `DESC`; empty `order_by` defaults to `("name", "uid")` or is rejected? Default `("name", "uid")` when omitted; reject empty sequence if explicitly passed.
- **Pure-Python Evaluator (`src/arodonata/core/models/query.py`):**
  - Provide `matches_raw_filter(raw_data, rf)`, `matches_object_query(obj, query)`, `matches_service_query(svc, query)`, and `sort_entities_by_order(items, order_by)` in `core/models/query.py` with zero SQLAlchemy imports. Used both by `adapters/storage` for post-filtering (`tags`, `any_*`) and by `ObjectService` / `ServiceCacheService` after `WriteSession` overlay merging.
  - Note: Property tests in `tests/property/test_cache_query_oracle.py` will implement a **separate, independent** reference oracle so the evaluator is never tested solely against itself.

### 2. Dialect-Aware SQL Compilation (`src/arodonata/adapters/storage/cache/query_compiler.py`)

- **Scalar Column Pushdown:** `mgmt_name`, `domain_name`, `domains`, `types`, `names`, `uids`, `exclude_global`, `port` (exact), `protocol` (`func.lower(CPServiceRecord.protocol) == protocol.lower()`), and `order_by` (always appending `uid` as deterministic tie-breaker if not already in `order_by`, matching both SQL and Python sort stability).
- **Safe `name_pattern` Pushdown (`LIKE ... ESCAPE '\'`):**
  - Escape literal `\`, `%`, `_` first (`\` -> `\\`, `%` -> `\%`, `_` -> `\_`).
  - If `*` or `?` is present in `name_pattern`, translate `*` -> `%` and `?` -> `_` (anchored glob); otherwise wrap as `%{escaped}%` (substring match).
  - Compile to `func.lower(table.name).like(bindparam, escape="\\")` with `pattern.lower()`.
- **Strict JSON Type Discrimination in `RawFilter` Pushdown:**
  - **SQLite (JSON1):**
    - Path formatting: every segment is quoted as `$."seg1"."seg2"` (safe because segments match `^[A-Za-z0-9_-]+$` and quoting handles hyphens like `ipv4-address` cleanly), passed as a bind parameter.
    - `json_type(raw_data, :path)` discriminates types (`"true"`/`"false"` for `bool`, `"integer"`/`"real"` for numbers, `"text"` for `str`, `"null"` for `null`, `NULL` for missing):
      - `eq(bool_val)`: `json_type(raw_data, :p) == ("true" if val else "false")`.
      - `eq(int/float)`: `json_type(raw_data, :p).in_(("integer", "real"))` AND `json_extract(raw_data, :p) == val`.
      - `eq(str)`: `json_type(raw_data, :p) == "text"` AND `json_extract(raw_data, :p) == val`.
      - `eq(None)` / `exists(False)`: `json_type(raw_data, :p).is_(None)` OR `json_type(raw_data, :p) == "null"`.
      - `ne(None)` / `exists(True)`: `json_type(raw_data, :p).is_not(None)` AND `json_type(raw_data, :p) != "null"`.
      - `ne(val)` (non-`None`): path exists & non-`null` AND `NOT (eq_expr(val))`.
      - `in(values)`: disjunction (`or_`) of per-value typed `eq` predicates (returns `false()` if empty).
      - `contains(s)` / `icontains(s)`: `json_type(raw_data, :p) == "text"` AND (for `contains`: `func.instr(json_extract(raw_data, :p), :s) > 0`; for `icontains`: `func.lower(json_extract(raw_data, :p)).like(:escaped_like, escape="\\")`). Using `instr` for `contains` avoids SQLite's case-insensitive ASCII `LIKE` default!
  - **PostgreSQL (JSONB via `cast(raw_data, JSONB)` – zero DDL change):**
    - Extract JSONB node with `func.jsonb_extract_path(cast(table.raw_data, JSONB), *bind_segments)` (each segment as a separate bind parameter or `op("#>")(cast(bindparam(segments), ARRAY(Text)))`).
    - Compare against typed JSONB literal bind parameter (`cast(bindparam(json.dumps(val)), JSONB)`): in PostgreSQL JSONB, `'true'::jsonb = '1'::jsonb` is `false` and `'true'::jsonb = '"true"'::jsonb` is `false`, giving exact JSON type discrimination natively!
    - For `exists(True)` / `ne(None)`: `node.is_not(None) & (func.jsonb_typeof(node) != "null")`.
    - For `exists(False)` / `eq(None)`: `node.is_(None) | (func.jsonb_typeof(node) == "null")`.
    - For `contains` / `icontains`: `(func.jsonb_typeof(node) == "string")` AND text extraction (`#>>`) with `LIKE` (`contains`, case-sensitive in PG) or `ILIKE` (`icontains`), using `ESCAPE '\'`.
- **Deferred Pagination & Post-Filter:**
  - When `query.tags` is non-empty, `query.raw_filters` contains any `any_eq` / `any_contains` / `any_icontains`, or a case-insensitive predicate (`name_pattern`, `icontains`) contains non-ASCII characters (`not value.isascii()`), the adapter omits `LIMIT`/`OFFSET` from the SQL statement (and defers non-ASCII case-insensitive predicates to Python), hydrates rows in SQL-sorted order, applies the Python post-filter, and slices `[offset : offset + limit]`.
  - When `ObjectService.get_objects` or `ServiceCacheService.get_services` detects `has_matching_write_overlay(...)`:
    - It strips `limit`, `offset`, `tags`, `name_pattern`, `raw_filters`, `port`, `protocol` (Wait: can an overlay edit a cached object so it *starts* matching a `raw_filter` or `tags`? Yes – and `ws.overlay.apply_to_objects` already injects all `ws.overlay` upserted items into the merged list! So we only need to defer `limit`/`offset` on the cache call, merge the overlay, then apply `matches_object_query` / `matches_service_query` to the merged list, sort via `sort_entities_by_order`, and slice `[offset : offset + limit]`!).
    - Double-check: what if a cached object matched the SQL `raw_filter` before being *edited* in the overlay so it no longer matches? It comes back from SQL, `apply_to_objects` replaces it with the edited version, and `matches_object_query` filters it out! What if it did *not* match SQL, was edited in the overlay so it *now* matches? `apply_to_objects` appends all overlay upserts that weren't in `cached_objects`, and `matches_object_query` keeps it! What if it was *deleted* in the overlay? `apply_to_objects` removes it before `matches_object_query` and before `offset`/`limit`! That satisfies `DA-021` 100% without forcing full-table scans when an overlay is active.

### 3. Backward-Compatible Signatures & Conflict Detection

- `ObjectCachePort.get_objects(..., *, query: ObjectQuery | None = None)` and `ServiceCachePort.get_services(..., *, query: ServiceQuery | None = None)`.
- `ObjectService.get_objects`, `ServiceCacheService.get_services`, `ArodonataClient.get_objects`, and `ArodonataClient.get_services` add `query: ObjectQuery | ServiceQuery | None = None` and `raw_filters: Sequence[RawFilter] | None = None`.
- Passing `query` together with any non-default flat filter argument (`mgmt_name`, `domain`/`domain_name`, `domains`, `types`, `names`, `uids`, `include_global=True`, `exclude_global=True`, `limit`, `raw_filters`) raises `ValidationError`.
- `ArodonataClient.query_objects` and `SearchService.query_objects` add `raw_filters: Sequence[RawFilter] | None = None`, forwarding `raw_filters` into `ObjectQuery`/`ServiceQuery` (preserving `scan_cap + 1`, `WriteSession` overlay parity, and `query_objects`'s existing `_apply_query_filters` semantics for `port`, `protocol`, `tags`, and `name_pattern` across `[name, id, object_id/service_id]`).

### 4. Governance, ADR-004 Promotion, & Class Contract

- Promote `docs/adr/ADR-004-cache-query-isolation.md` from `Proposed` to `Accepted` and update it with the finalized `ObjectQuery`, `ServiceQuery`, and 9-operator `RawFilter` contract.
- Create `openspec/contracts/InventoryCacheMixin.yaml` referencing `adr: [ADR-004]`, `symbol: arodonata.adapters.storage.cache.inventory.InventoryCacheMixin`, `boundaries.forbidden_imports: [aiohttp, arodonata.mcp, arodonata.cpcrud]`, `public_contracts` for `get_objects` and `get_services`, and three invariants (`INV-CACHE-001`, `INV-CACHE-002`, `INV-CACHE-003`) linked via `@pytest.mark.invariant(...)` to the Hypothesis property tests.
- Rebuild `docs-notebooklm/` and synced plugin references via `uv run python docs/scripts/build_notebooklm_docs.py` so `ADR-004` and `InventoryCacheMixin.yaml` appear in `docs-notebooklm/04-capabilities-db-mcp-and-openspec.md`.

## External Assumptions

None – this change relies on no Check Point server behavior.

## Adversarial Checklist

| Axis | Answer |
| --- | --- |
| Fail-Closed | Invalid `RawFilter.path` / `op` / `value` types, conflicting `ObjectQuery`/`ServiceQuery` scopes, non-allow-listed `order_by` columns, and mixed `query=` + flat-kwarg calls all raise `ValidationError` fail-closed before any SQL executes; empty `in` / `types` / `names` / `uids` sequences short-circuit to `[]` without touching DB; `asyncio.CancelledError` propagates cleanly out of async DB sessions. |
| Trust / Secret / Auth Boundary | `RawFilter.path` is restricted by regex allow-list (`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`, max 128 chars, max depth 8) and all filter values use SQLAlchemy bind parameters (zero SQL interpolation, verified by `st.text()` Hypothesis fuzzing); no SIDs or credentials enter query models, error messages, or OTel span attributes. |
| Concurrency / Cleanup / Idempotency | All cache queries are read-only statements inside managed `AsyncSession` context managers; `WriteSession` overlay reads are per-task `contextvars` isolated with `offset`/`limit` deferred until after overlay merge (`DA-021`), preventing partial-page races or mutation leaks. |
| Real Seam Verification | Hypothesis differential oracle tests run directly against real `DatabaseManager` + `SqlCacheAdapter` (aiosqlite SQLite JSON1) and real `ObjectService`/`ServiceCacheService` + `WriteSession` overlays, paired with PostgreSQL `postgresql.dialect()` SQLAlchemy compilation tests and `scripts/check_contracts.py` (`INV-CACHE-001..003`). |
| ADR Trigger | ADR-004 (promote from `Proposed` to `Accepted` in `docs/adr/ADR-004-cache-query-isolation.md` and rebuild `docs-notebooklm/04-capabilities-db-mcp-and-openspec.md`). |

## Risks / Trade-offs

- **[JSON vs JSONB column type on PostgreSQL]** `arodonata_objects.raw_data` and `arodonata_services.raw_data` remain `JSON` columns to preserve `arodonata_schema_version` compatibility; runtime `CAST(raw_data AS JSONB)` avoids a breaking table rebuild at a modest per-row cast cost on PostgreSQL. → Mitigation: scalar indexed columns (`mgmt_name`, `domain_name`, `type`, `name`, `uid`, `port`, `protocol`) narrow candidate rows first before `raw_data` predicates evaluate; future GIN/JSONB migration remains non-breaking behind `ObjectQuery`.
- **[Post-filter memory footprint for `tags` / `any_*`]** Array operators and `tags` skip SQL `LIMIT`/`OFFSET` and filter in Python. → Mitigation: scalar scope/type/name predicates still push down to SQL, bounding hydrated rows before Python post-filtering.
- **[SQLite ASCII `LIKE` vs Unicode case-folding]** SQLite `LOWER()` only case-folds ASCII by default. → Mitigation: Check Point object names and ASCII identifiers are covered identically; for `contains` (case-sensitive) we use `instr()` rather than SQLite `LIKE` to avoid SQLite's case-insensitive `LIKE` default.
