# Proposal

## Why

In multi-domain Check Point MDSM deployments (`EA-021`), `arodonata_objects` and `arodonata_services` store full copies of inherited `Global` (`global domain`) and built-in `Check Point Data` / `IPS Data` (`data domain`) entities inside every CMA domain, multiplying table rows, `raw_data` JSONB payloads (`72.7%–77.5%` of row bytes), and B-tree indexes across up to 23+ domains (`1,667,742` rows observed on `US-AZE-FWMDS-01`). At the same time, `InventoryCacheMixin.get_services()` still materializes full ORM result sets via `.scalars().all()` without chunked streaming (`INV-CACHE-004`), and `EA-021` / `EA-034` remain `unverified` in `openspec/external-assumptions.yaml` despite live MDSM confirmation.

## What Changes

- Introduce four additive SQLModel tables in `ARODONATA_TABLE_NAMES` (`18` → `22` tables) without altering or dropping `arodonata_objects` or `arodonata_services` DDL: `arodonata_shared_objects`, `arodonata_object_refs`, `arodonata_shared_services`, and `arodonata_service_refs`.
- Route both `global domain` (`"Global"`) and `data domain` (`"Check Point Data"`, `"IPS Data"`) objects and services into canonical `arodonata_shared_*` rows (`1x` payload + indexed scalar columns) linked via lightweight per-domain `arodonata_*_refs` rows, projecting identical `CPObject` / `CPService` attributes (`domain_name`, `id`, `object_id`/`service_id`, `original_domain`) and preserving `exclude_global` and `WriteSession` overlay semantics.
- Enforce `global_authoritative` vs `cma_inferred` auto-seed authority (never polluting `"Global"` domain presence on `include_global=False` CMA syncs), local-vs-ref mutual exclusion, PostgreSQL advisory-lock-serialized shared writes, and chunked orphan GC (`NOT EXISTS`).
- Add idempotent `LIMIT 5000` batched in-place migration in `DatabaseManager.initialize()` to deduplicate pre-existing legacy `arodonata_objects` and `arodonata_services` databases without `DROP TABLE` or resetting `arodonata_domain_sync_state`.
- Upgrade `InventoryCacheMixin.get_services()` to `1,000`-row chunked `stream_scalars` hydration with per-record `session.expunge()` and `shielded_best_effort(stream.close())` (`INV-CACHE-004`).
- Expand Hypothesis differential oracle tests to mixed local + shared object/service datasets, add read-only live B1 probes promoting `EA-021` and `EA-034` to `live-verified`, and document `data domain` duplication in `docs/troubleshooting/checkpoint-api-quirks.md`.

## Capabilities

### New Capabilities

### Modified Capabilities

- `cache-and-sync`: Add cross-CMA shared object and service deduplication (`REQ-CACHE-037`), auto-seed authority / mutual exclusion / orphan GC / in-place batched legacy migration (`REQ-CACHE-038`), extend `REQ-CACHE-036` to stream `ServiceCachePort.get_services()`, and update `REQ-CACHE-033` (`SCN-CACHE-033-4`) to emit parameterized JSONB queries across local and shared/ref tables while keeping existing `arodonata_objects` and `arodonata_services` DDL unchanged.

## Impact

- **Storage & Query Layer**: `src/arodonata/adapters/storage/tables.py`, `src/arodonata/adapters/storage/database.py`, `src/arodonata/adapters/storage/cache/{_base.py,mappers.py,query_compiler.py,inventory.py}`.
- **Contracts & Docs**: `openspec/contracts/InventoryCacheMixin.yaml`, `docs/adr/ADR-013-shared-object-and-service-deduplication.md`, `docs/adr/README.md`, `docs/architecture/database-schema.md`, `docs/troubleshooting/checkpoint-api-quirks.md`.
- **Tests & External Assumptions**: `tests/unit/`, `tests/property/test_cache_query_oracle.py`, `tests/integration/b1/test_external_assumptions_probe.py`, `openspec/external-assumptions.yaml`.
- **External assumptions**: `EA-021, EA-034`
