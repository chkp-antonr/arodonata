"""Database lifecycle manager and SHA-256 schema hash auto-migration (`DatabaseManager`)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from arlogi import get_logger
from sqlalchemy import Connection, DateTime, MetaData, Table, event, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool
from sqlmodel import SQLModel

from arodonata.adapters.storage import tables as _tables  # noqa: F401
from arodonata.adapters.storage._legacy_migration import (
    build_dialect_upsert_stmt,
    chunked_sequence,
    migrate_legacy_shared_table_batch_sync,
)
from arodonata.adapters.storage.tables import (
    ARODONATA_TABLE_NAMES,
    CPObjectRecord,
    CPServiceRecord,
    ObjectRefRecord,
    SchemaVersionRecord,
    ServiceRefRecord,
    SharedObjectRecord,
    SharedServiceRecord,
    TopologyNetworkExclusionRecord,
)
from arodonata.core.context import shielded_best_effort
from arodonata.core.errors import CacheError
from arodonata.core.models.common import utc_now
from arodonata.core.models.topology import build_default_topology_network_exclusions
from arodonata.core.primitives import ip_int_to_hex
from arodonata.core.telemetry import span_attrs, traced

logger = get_logger(__name__)

DEFAULT_MEMORY_SQLITE_URL = "sqlite+aiosqlite:///:memory:"
PG_ADVISORY_MIGRATION_LOCK_KEY = 7281940251839201
_LEGACY_MIGRATION_BATCH_SIZE = 5000

LEGACY_V1_TABLE_FINGERPRINTS: dict[str, frozenset[str]] = {
    "domains": frozenset({"mdm_dmn"}),
    "sid_cache": frozenset({"mgmt_dmn_key"}),
}

__all__ = [
    "DEFAULT_MEMORY_SQLITE_URL",
    "LEGACY_V1_TABLE_FINGERPRINTS",
    "PG_ADVISORY_MIGRATION_LOCK_KEY",
    "DatabaseManager",
    "build_dialect_upsert_stmt",
    "chunked_sequence",
    "compute_schema_hash",
]


@asynccontextmanager
async def _phase_transaction(conn: Any, dialect_name: str) -> AsyncIterator[None]:
    """Wrap one initialization phase or migration batch in an explicit dialect-appropriate transaction."""
    if dialect_name == "sqlite":
        await conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            with suppress(Exception):
                await conn.exec_driver_sql("ROLLBACK")
            raise
        else:
            await conn.exec_driver_sql("COMMIT")
    else:
        await conn.begin()
        try:
            yield
        except BaseException:
            if conn.in_transaction():
                with suppress(Exception):
                    await conn.rollback()
            raise
        else:
            await conn.commit()


def _resolve_sqlite_file_path(raw_db_path: str | None) -> Path | None:
    """Resolve a SQLite engine database string (including `file:` URIs) to a filesystem `Path`, or `None` for memory."""
    if not raw_db_path:
        return None
    cleaned = raw_db_path.strip()
    if not cleaned or cleaned == ":memory:":
        return None
    if cleaned.startswith("file:"):
        rest = cleaned[5:].split("?", 1)[0].split("#", 1)[0]
        if rest.startswith("///"):
            rest = rest[2:]
        elif rest.startswith("//localhost/"):
            rest = rest[len("//localhost") :]
        elif rest.startswith("//"):
            rest = "/" + rest.lstrip("/")
        rest = unquote(rest)
        if not rest or rest == ":memory:":
            return None
        return Path(rest)
    return Path(cleaned)


def _validate_sqlite_parent_dir(dir_path: Path) -> os.stat_result | None:
    """Validate symlink, directory type, ownership, and sticky-bit safety on an existing SQLite directory."""
    if not os.path.lexists(dir_path):
        return None
    try:
        pst = os.lstat(dir_path)
    except OSError as exc:
        raise CacheError(f"Failed to stat SQLite cache directory {str(dir_path)!r}: {exc}") from exc
    if stat.S_ISLNK(pst.st_mode):
        raise CacheError(f"Unsafe symlink SQLite cache directory {str(dir_path)!r}: symlinks are forbidden.")
    if not stat.S_ISDIR(pst.st_mode):
        raise CacheError(f"Unsafe SQLite cache directory {str(dir_path)!r}: expected directory.")
    if os.name != "nt" and hasattr(os, "geteuid"):
        euid = os.geteuid()
        if pst.st_uid not in (euid, 0):
            raise CacheError(
                f"Unsafe ownership on SQLite cache directory {str(dir_path)!r}: owned by uid {pst.st_uid}, "
                f"expected {euid}."
            )
        pmode = stat.S_IMODE(pst.st_mode)
        if not (pmode & stat.S_ISVTX) and (pmode & (stat.S_IWGRP | stat.S_IWOTH)) != 0:
            raise CacheError(
                f"Unsafe permissions {oct(pmode)} on SQLite cache directory {str(dir_path)!r}: "
                "non-sticky group or world write permissions are forbidden."
            )
    return pst


def _prepare_and_harden_sqlite_path(raw_db_path: str | None) -> None:
    """Harden parent directory (`0o700`), reject symlinks, and pre-create missing SQLite files (`0o600`)."""
    db_file = _resolve_sqlite_file_path(raw_db_path)
    if db_file is None:
        return
    parent = db_file.parent
    if os.path.lexists(parent):
        pst = _validate_sqlite_parent_dir(parent)
        if pst is not None and os.name != "nt" and hasattr(os, "geteuid") and hasattr(os, "chmod"):
            euid = os.geteuid()
            pmode = stat.S_IMODE(pst.st_mode)
            if pst.st_uid == euid and (pmode & (stat.S_IRWXG | stat.S_IRWXO)) != 0:
                os.chmod(parent, 0o700)
    else:
        missing_parents: list[Path] = []
        cur = parent
        while not os.path.lexists(cur) and cur != cur.parent:
            missing_parents.append(cur)
            cur = cur.parent
        _validate_sqlite_parent_dir(cur)
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt" and hasattr(os, "chmod"):
            for created_dir in missing_parents:
                os.chmod(created_dir, 0o700)

    if os.name != "nt":
        if os.path.lexists(db_file):
            _validate_and_harden_sqlite_file(db_file)
        else:
            try:
                fd = os.open(str(db_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
                finally:
                    os.close(fd)
            except FileExistsError:
                _validate_and_harden_sqlite_file(db_file)


def _validate_and_harden_sqlite_file(db_file: Path) -> None:
    """Verify POSIX symlink/regular-file/ownership safety and enforce `0o600` on an existing SQLite file."""
    if os.name == "nt" or not os.path.lexists(db_file):
        return
    try:
        st = os.lstat(db_file)
    except OSError as exc:
        raise CacheError(f"Failed to stat SQLite cache file {str(db_file)!r}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise CacheError(f"Unsafe symlink SQLite cache file {str(db_file)!r}: symlinks are forbidden.")
    if not stat.S_ISREG(st.st_mode):
        raise CacheError(f"Unsafe SQLite cache path {str(db_file)!r}: expected regular file.")
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    if euid is not None and st.st_uid not in (euid, 0):
        raise CacheError(
            f"Unsafe ownership on SQLite cache file {str(db_file)!r}: owned by uid {st.st_uid}, expected {euid}."
        )
    if (
        (euid is None or st.st_uid == euid)
        and (stat.S_IMODE(st.st_mode) & (stat.S_IRWXG | stat.S_IRWXO)) != 0
        and hasattr(os, "chmod")
    ):
        os.chmod(db_file, 0o600)


def _column_type_family(col_type: Any) -> str:
    """Normalize a SQLAlchemy column type into a coarse cross-dialect type family."""
    if isinstance(col_type, DateTime):
        return "datetime"
    type_name = type(col_type).__name__.upper()
    col_str = str(col_type).upper()
    if "BOOL" in type_name or "BOOL" in col_str:
        return "boolean"
    if "INT" in type_name or "INT" in col_str:
        return "integer"
    if "FLOAT" in type_name or "REAL" in type_name or "NUMERIC" in type_name or "DECIMAL" in type_name:
        return "float"
    if "JSON" in type_name or "JSON" in col_str:
        return "json"
    if "DATE" in type_name or "TIME" in type_name or "TIMESTAMP" in col_str:
        return "datetime"
    return "string"


def _managed_tables(metadata: MetaData) -> list[tuple[str, Table]]:
    """Return sorted `(table_name, table)` pairs managed by `DatabaseManager`.

    When `metadata` is the global `SQLModel.metadata`, only Arodonata's own tables
    (`ARODONATA_TABLE_NAMES`) are included so foreign host application tables sharing
    `SQLModel.metadata` are never hashed, created, or altered by Arodonata.
    """
    restrict_to_arodonata = metadata is SQLModel.metadata
    return [
        (name, metadata.tables[name])
        for name in sorted(metadata.tables.keys())
        if not restrict_to_arodonata or name in ARODONATA_TABLE_NAMES
    ]


def _is_benign_concurrent_ddl_error(exc: BaseException) -> bool:
    """Return `True` if `exc` is a duplicate column/table/index error from a concurrent worker."""
    msg = str(exc).lower()
    return any(
        token in msg
        for token in (
            "duplicate column",
            "already exists",
            "duplicate key",
            "unique constraint",
        )
    )


def _is_table_schema_incompatible(inspector: Any, table_name: str, table: Table) -> bool:
    """Return `True` if an existing Arodonata table is incompatible with the v2 `table` model.

    Detects:
    1. Primary key column mismatch.
    2. Orphaned legacy `NOT NULL` columns without a server default that no longer exist in v2.
    3. Legacy timezone-aware `TIMESTAMPTZ` columns where v2 expects naive UTC `DateTime(timezone=False)`.
    4. Column type family changes (e.g. `INTEGER` vs `VARCHAR`/`TEXT` vs `DATETIME`) (`I1`).
    5. Model `NOT NULL` columns missing from an existing table (or nullable in DB when model requires `NOT NULL`
       and table is an Arodonata cache table) (`I1`).
    """
    pk_info = inspector.get_pk_constraint(table_name) or {}
    existing_pk = set(pk_info.get("constrained_columns") or [])
    expected_pk = {col.name for col in table.primary_key.columns}
    if existing_pk != expected_pk:
        return True

    existing_cols = inspector.get_columns(table_name)
    existing_cols_by_name = {c["name"]: c for c in existing_cols}
    model_cols_by_name = {col.name: col for col in table.columns}

    for col_info in existing_cols:
        col_name = col_info["name"]
        model_col = model_cols_by_name.get(col_name)
        if model_col is None:
            # Orphaned column removed in v2: if NOT NULL without default, INSERTs would fail
            if not col_info.get("nullable", True) and col_info.get("default") is None:
                return True
            continue

        # Check TIMESTAMPTZ -> TIMESTAMP WITHOUT TIME ZONE mismatch
        if isinstance(model_col.type, DateTime) and not model_col.type.timezone:
            existing_tz = getattr(col_info.get("type"), "timezone", False)
            if existing_tz is True:
                return True

        # Check column type family mismatch (I1)
        existing_type = col_info.get("type")
        if existing_type is not None:
            expected_family = _column_type_family(model_col.type)
            actual_family = _column_type_family(existing_type)
            # In SQLite, JSON and BOOLEAN often map to TEXT/JSON or INTEGER/BOOLEAN
            if expected_family != actual_family and not (
                {expected_family, actual_family} <= {"json", "string"}
                or {expected_family, actual_family} <= {"boolean", "integer"}
            ):
                return True

        # Check nullable -> NOT NULL tightening on existing column
        if not model_col.nullable and not model_col.primary_key and col_info.get("nullable", True):
            return True

    # If a newly added model column is NOT NULL without a server default on an existing Arodonata table,
    # recreating the cache table ensures the NOT NULL constraint is enforced rather than relaxed to NULL (I1).
    if table_name in ARODONATA_TABLE_NAMES:
        for col in table.columns:
            if col.name not in existing_cols_by_name and not col.nullable and not col.primary_key:
                return True

    return False


def compute_schema_hash(metadata: MetaData | None = None) -> str:
    """Compute a deterministic SHA-256 hex digest over managed SQLModel tables, columns, and indexes."""
    target_meta = metadata if metadata is not None else SQLModel.metadata
    schema_repr: list[dict[str, Any]] = []

    for table_name, table in _managed_tables(target_meta):
        columns_info = [
            {
                "name": col.name,
                "type": str(col.type),
                "nullable": bool(col.nullable),
                "primary_key": bool(col.primary_key),
            }
            for col in sorted(table.columns, key=lambda c: c.name)
        ]
        indexes_info = [
            {
                "name": idx.name or "",
                "columns": [c.name for c in idx.columns],
                "unique": bool(idx.unique),
            }
            for idx in sorted(table.indexes, key=lambda i: i.name or "")
        ]
        schema_repr.append(
            {
                "table": table_name,
                "columns": columns_info,
                "indexes": indexes_info,
            }
        )

    serialized = json.dumps(schema_repr, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _sqlite_arodonata_lower(val: Any) -> Any:
    """Locale-independent Python str.lower() UDF for SQLite non-ASCII case-insensitive queries."""
    return val.lower() if isinstance(val, str) else val


def _register_sqlite_arodonata_lower(dbapi_connection: Any, connection_record: Any | None = None) -> None:
    """Register deterministic `arodonata_lower` UDF once per SQLite DBAPI connection."""
    if connection_record is not None and connection_record.info.get("_arodonata_lower_registered"):
        return
    if hasattr(dbapi_connection, "create_function"):
        try:
            dbapi_connection.create_function("arodonata_lower", 1, _sqlite_arodonata_lower, deterministic=True)
        except TypeError:
            dbapi_connection.create_function("arodonata_lower", 1, _sqlite_arodonata_lower)
    if connection_record is not None:
        connection_record.info["_arodonata_lower_registered"] = True


def _attach_sqlite_busy_timeout(engine: AsyncEngine, busy_timeout_ms: int) -> None:
    """Configure owned SQLite connections to enforce `PRAGMA busy_timeout` and register `arodonata_lower`."""
    target_ms = max(0, int(busy_timeout_ms))

    def _on_connect(dbapi_connection: Any, connection_record: Any) -> None:
        _register_sqlite_arodonata_lower(dbapi_connection, connection_record)
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(f"PRAGMA busy_timeout = {target_ms}")
        finally:
            cursor.close()

    event.listen(engine.sync_engine, "connect", _on_connect)


class DatabaseManager:
    """Manages SQLAlchemy AsyncEngine, sessions, and SHA-256 schema hash auto-migration."""

    def __init__(
        self,
        engine: AsyncEngine | str | None = None,
        *,
        busy_timeout_ms: int = 30000,
        metadata: MetaData | None = None,
    ) -> None:
        self._busy_timeout_ms = busy_timeout_ms
        self._metadata = metadata if metadata is not None else SQLModel.metadata
        self._initialized = False
        self._last_schema_hash: str | None = None
        self._migration_inspection_count = 0
        self._init_lock = asyncio.Lock()
        self._session_lock = asyncio.Lock()

        if engine is None:
            self._engine = self._create_engine(DEFAULT_MEMORY_SQLITE_URL, busy_timeout_ms=busy_timeout_ms)
            self._owns_engine = True
        elif isinstance(engine, str):
            self._engine = self._create_engine(engine, busy_timeout_ms=busy_timeout_ms)
            self._owns_engine = True
        else:
            self._engine = engine
            self._owns_engine = False

        self._serialize_sessions = self._engine.dialect.name == "sqlite"

        self._session_factory = async_sessionmaker(
            bind=self._engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    @staticmethod
    def _create_engine(url: str, *, busy_timeout_ms: int = 30000) -> AsyncEngine:
        """Create an `AsyncEngine` for SQLite or PostgreSQL."""
        if url.startswith("sqlite"):
            is_memory = ":memory:" in url or "mode=memory" in url
            connect_args: dict[str, Any] = {
                "check_same_thread": False,
                "timeout": max(1.0, busy_timeout_ms / 1000.0),
            }
            if is_memory:
                engine = create_async_engine(
                    url,
                    connect_args=connect_args,
                    poolclass=StaticPool,
                )
            else:
                db_path = make_url(url).database
                _prepare_and_harden_sqlite_path(db_path)
                engine = create_async_engine(url, connect_args=connect_args)
            _attach_sqlite_busy_timeout(engine, busy_timeout_ms)
            return engine

        return create_async_engine(url, pool_pre_ping=True)

    @property
    def engine(self) -> AsyncEngine:
        """Return the underlying `AsyncEngine`."""
        return self._engine

    @property
    def owns_engine(self) -> bool:
        """Return `True` if this `DatabaseManager` created and owns the `AsyncEngine`."""
        return self._owns_engine

    @property
    def is_in_memory(self) -> bool:
        """Return `True` when the bound `AsyncEngine` uses an ephemeral in-memory SQLite database."""
        if self._engine.dialect.name != "sqlite":
            return False
        db_part = (self._engine.url.database or "").strip()
        query_mode = str(self._engine.url.query.get("mode", "")).lower()
        return db_part in ("", ":memory:") or query_mode == "memory" or _resolve_sqlite_file_path(db_part) is None

    @property
    def is_initialized(self) -> bool:
        """Return `True` after `initialize()` has completed."""
        return self._initialized

    @property
    def migration_inspection_count(self) -> int:
        """Number of times full per-table column/index migration inspection ran."""
        return self._migration_inspection_count

    @traced
    async def initialize(self) -> str:
        """Initialize schema and apply missing tables/columns/indexes when `schema_hash` changes.

        Executes a 3-phase resumable flow (Phase 1 DDL -> Phase 2 per-batch SQL-pushed legacy shared
        migration -> Phase 3 `arodonata_schema_version` finalization) serialized across workers via
        session-level `pg_advisory_lock` (with fail-closed `pg_advisory_unlock` and `conn.invalidate()`)
        on PostgreSQL and per-batch `BEGIN IMMEDIATE` + in-process lock on SQLite.
        """
        schema_hash = compute_schema_hash(self._metadata)
        dialect_name = self._engine.dialect.name
        span_attrs(db_dialect=dialect_name, schema_hash=schema_hash[:12])

        async with self._init_lock:
            if dialect_name == "sqlite" and not self.is_in_memory:
                _prepare_and_harden_sqlite_path(self._engine.url.database)
            async with self._engine.connect() as conn:
                if dialect_name == "sqlite" and not self._owns_engine:
                    await conn.run_sync(self._ensure_sqlite_connection_ready_sync)

                pg_lock_attempted = False
                pg_lock_acquired = False
                try:
                    if dialect_name == "postgresql":
                        pg_lock_attempted = True
                        await conn.execute(text(f"SELECT pg_advisory_lock({PG_ADVISORY_MIGRATION_LOCK_KEY})"))
                        await conn.commit()
                        pg_lock_acquired = True

                    # Phase 1: Fast-path check + DDL evolution (committed before Phase 2; schema_hash not written yet)
                    async with _phase_transaction(conn, dialect_name):
                        await conn.run_sync(self._ensure_schema_version_table_sync)

                        existing = await conn.execute(
                            select(SchemaVersionRecord).where(
                                SchemaVersionRecord.schema_hash == schema_hash  # type: ignore[arg-type]
                            )
                        )
                        hash_recorded = existing.scalar_one_or_none() is not None
                        if hash_recorded:
                            all_tables_exist = await conn.run_sync(self._all_managed_tables_exist_sync)
                            if all_tables_exist:
                                self._initialized = True
                                self._last_schema_hash = schema_hash
                                span_attrs(schema_migrated=False)
                                return schema_hash

                        await conn.run_sync(self._apply_ddl_evolution_sync)
                        self._migration_inspection_count += 1

                        sv_table: Table = SchemaVersionRecord.__table__  # type: ignore[attr-defined]
                        marker_res = await conn.execute(
                            select(sv_table.c.schema_hash)
                            .where(sv_table.c.legacy_shared_migrated_at.is_not(None))
                            .limit(1)
                        )
                        legacy_already_migrated = marker_res.first() is not None
                        pending_legacy_tables = (
                            []
                            if legacy_already_migrated
                            else await conn.run_sync(self._non_empty_legacy_shared_table_specs_sync)
                        )

                    # Phase 2: Resumable per-batch SQL-pushed legacy shared migration
                    if not legacy_already_migrated and pending_legacy_tables:
                        for local_table, shared_table, ref_table in pending_legacy_tables:
                            global_migrated = await self._run_legacy_migration_pass(
                                conn,
                                dialect_name=dialect_name,
                                local_table=local_table,
                                shared_table=shared_table,
                                ref_table=ref_table,
                                global_pass=True,
                            )
                            cma_migrated = await self._run_legacy_migration_pass(
                                conn,
                                dialect_name=dialect_name,
                                local_table=local_table,
                                shared_table=shared_table,
                                ref_table=ref_table,
                                global_pass=False,
                            )
                            if global_migrated or cma_migrated:
                                logger.info(
                                    f"legacy_shared_cache_migrated table={local_table.name} "
                                    f"global_rows={global_migrated} cma_shared_rows={cma_migrated}"
                                )

                    # Phase 3: Finalize arodonata_schema_version (savepoint-guarded insert + fallback marker update)
                    async with _phase_transaction(conn, dialect_name):
                        now = utc_now()
                        inserted = False
                        if not hash_recorded:
                            try:
                                async with conn.begin_nested():
                                    await conn.execute(
                                        sv_table.insert().values(
                                            schema_hash=schema_hash,
                                            applied_at=now,
                                            legacy_shared_migrated_at=now,
                                        )
                                    )
                                inserted = True
                            except IntegrityError:
                                pass
                        if not inserted and not legacy_already_migrated:
                            await conn.execute(
                                sv_table.update()
                                .where(
                                    sv_table.c.schema_hash == schema_hash,
                                    sv_table.c.legacy_shared_migrated_at.is_(None),
                                )
                                .values(legacy_shared_migrated_at=now)
                            )
                finally:
                    if dialect_name == "postgresql" and pg_lock_attempted:
                        lock_released_cleanly = False
                        conn_invalidated = False

                        async def _release_pg_advisory_lock() -> None:
                            nonlocal lock_released_cleanly, conn_invalidated
                            try:
                                if conn.in_transaction():
                                    await conn.rollback()
                                unlock_res = await conn.execute(
                                    text(f"SELECT pg_advisory_unlock({PG_ADVISORY_MIGRATION_LOCK_KEY})")
                                )
                                unlocked = bool(unlock_res.scalar())
                                await conn.commit()
                                if pg_lock_acquired and not unlocked:
                                    logger.warning(
                                        "PostgreSQL advisory migration lock unlock returned False; "
                                        "invalidating pooled connection.",
                                        lock_key=PG_ADVISORY_MIGRATION_LOCK_KEY,
                                    )
                                    await conn.invalidate()
                                    conn_invalidated = True
                                    return
                                lock_released_cleanly = True
                            except Exception as unlock_exc:
                                logger.warning(
                                    f"PostgreSQL advisory migration lock cleanup failed "
                                    f"({type(unlock_exc).__name__}); invalidating pooled connection.",
                                    lock_key=PG_ADVISORY_MIGRATION_LOCK_KEY,
                                )
                                await conn.invalidate()
                                conn_invalidated = True

                        try:
                            await shielded_best_effort(
                                _release_pg_advisory_lock(),
                                label="database.pg_advisory_unlock",
                            )
                        finally:
                            if not lock_released_cleanly and not conn_invalidated:
                                await shielded_best_effort(
                                    conn.invalidate(),
                                    label="database.pg_conn_invalidate",
                                )

        self._initialized = True
        self._last_schema_hash = schema_hash
        span_attrs(schema_migrated=True)
        return schema_hash

    def _all_managed_tables_exist_sync(self, sync_conn: Connection) -> bool:
        """Return `True` if every managed table exists and no legacy v1 fingerprinted table remains."""
        inspector = inspect(sync_conn)
        existing_tables = set(inspector.get_table_names())
        for legacy_name, required_cols in LEGACY_V1_TABLE_FINGERPRINTS.items():
            if legacy_name in existing_tables:
                cols = {c["name"] for c in inspector.get_columns(legacy_name)}
                if required_cols <= cols:
                    return False
        return all(table_name in existing_tables for table_name, _ in _managed_tables(self._metadata))

    @staticmethod
    def _ensure_schema_version_table_sync(sync_conn: Connection) -> None:
        """Create `arodonata_schema_version`, evolve missing nullable columns, or recreate if v1-incompatible."""
        sv_table: Table = SchemaVersionRecord.__table__  # type: ignore[attr-defined]
        inspector = inspect(sync_conn)
        if sv_table.name in set(inspector.get_table_names()):
            if _is_table_schema_incompatible(inspector, sv_table.name, sv_table):
                with sync_conn.begin_nested():
                    sv_table.drop(sync_conn, checkfirst=True)
                    sv_table.create(sync_conn, checkfirst=True)
                return

            dialect = sync_conn.dialect
            preparer = dialect.identifier_preparer
            existing_col_names = {col["name"] for col in inspector.get_columns(sv_table.name)}
            for col in sv_table.columns:
                if col.name not in existing_col_names and col.nullable:
                    col_type_sql = col.type.compile(dialect=dialect)
                    quoted_table = preparer.quote(sv_table.name)
                    quoted_col = preparer.quote(col.name)
                    try:
                        with sync_conn.begin_nested():
                            sync_conn.execute(
                                text(f"ALTER TABLE {quoted_table} ADD COLUMN {quoted_col} {col_type_sql} NULL")
                            )
                    except DatabaseError as exc:
                        if not _is_benign_concurrent_ddl_error(exc):
                            raise
            return

        try:
            with sync_conn.begin_nested():
                sv_table.create(sync_conn, checkfirst=True)
        except DatabaseError as exc:
            if not _is_benign_concurrent_ddl_error(exc):
                raise

    def _apply_ddl_evolution_sync(self, sync_conn: Connection) -> None:
        """Create missing tables, drop positively fingerprinted legacy v1 tables, and add columns/indexes safely."""
        managed = _managed_tables(self._metadata)
        inspector = inspect(sync_conn)
        existing_tables = set(inspector.get_table_names())
        dialect = sync_conn.dialect
        preparer = dialect.identifier_preparer

        # Drop legacy v1 unprefixed tables ONLY when positive v1 column fingerprint matches (C5)
        for legacy_name, required_cols in LEGACY_V1_TABLE_FINGERPRINTS.items():
            if legacy_name in existing_tables:
                existing_legacy_cols = {c["name"] for c in inspector.get_columns(legacy_name)}
                if required_cols <= existing_legacy_cols:
                    quoted_legacy = preparer.quote(legacy_name)
                    with sync_conn.begin_nested():
                        sync_conn.execute(text(f"DROP TABLE IF EXISTS {quoted_legacy}"))
                    existing_tables.discard(legacy_name)

        for table_name, table in managed:
            if table_name not in existing_tables:
                try:
                    with sync_conn.begin_nested():
                        table.create(sync_conn, checkfirst=True)
                except DatabaseError as exc:
                    if not _is_benign_concurrent_ddl_error(exc):
                        raise
                if table_name == TopologyNetworkExclusionRecord.__tablename__:
                    self._seed_default_network_exclusions_sync(sync_conn, table)
                continue

            # If this is an Arodonata cache table with an incompatible schema, recreate it
            if table_name in ARODONATA_TABLE_NAMES and _is_table_schema_incompatible(inspector, table_name, table):
                with sync_conn.begin_nested():
                    table.drop(sync_conn, checkfirst=True)
                    table.create(sync_conn, checkfirst=True)
                    if table_name == TopologyNetworkExclusionRecord.__tablename__:
                        self._seed_default_network_exclusions_sync(sync_conn, table)
                continue

            existing_col_names = {col["name"] for col in inspector.get_columns(table_name)}
            for col in table.columns:
                if col.name not in existing_col_names:
                    col_type_sql = col.type.compile(dialect=dialect)
                    quoted_table = preparer.quote(table_name)
                    quoted_col = preparer.quote(col.name)
                    default_clause = ""
                    if not col.nullable and not col.primary_key:
                        default_clause = " NULL"
                    try:
                        with sync_conn.begin_nested():
                            sync_conn.execute(
                                text(
                                    f"ALTER TABLE {quoted_table} ADD COLUMN {quoted_col} {col_type_sql}{default_clause}"
                                )
                            )
                    except DatabaseError as exc:
                        if not _is_benign_concurrent_ddl_error(exc):
                            raise

            existing_idx_names = {idx["name"] for idx in inspector.get_indexes(table_name) if idx.get("name")}
            for idx in table.indexes:
                if idx.name and idx.name not in existing_idx_names:
                    try:
                        with sync_conn.begin_nested():
                            idx.create(sync_conn, checkfirst=True)
                    except DatabaseError as exc:
                        if not _is_benign_concurrent_ddl_error(exc):
                            raise

    def _non_empty_legacy_shared_table_specs_sync(self, sync_conn: Connection) -> list[tuple[Table, Table, Table]]:
        """Return `(local, shared, ref)` table triples present in metadata whose local table has at least one row."""
        table_map = self._metadata.tables
        specs: list[tuple[Table, Table, Table]] = []
        for local_name, shared_name, ref_name in (
            (CPObjectRecord.__tablename__, SharedObjectRecord.__tablename__, ObjectRefRecord.__tablename__),
            (CPServiceRecord.__tablename__, SharedServiceRecord.__tablename__, ServiceRefRecord.__tablename__),
        ):
            if {local_name, shared_name, ref_name} <= table_map.keys():
                local_table = table_map[local_name]
                if sync_conn.execute(select(local_table.c.id).limit(1)).first() is not None:
                    specs.append((local_table, table_map[shared_name], table_map[ref_name]))
        return specs

    @staticmethod
    async def _run_legacy_migration_pass(
        conn: Any,
        *,
        dialect_name: str,
        local_table: Table,
        shared_table: Table,
        ref_table: Table,
        global_pass: bool,
    ) -> int:
        """Execute one keyset-paginated migration pass (`Global` or CMA), committing each batch independently."""
        last_id: str | None = None
        total_migrated = 0
        batch_num = 0
        pass_label = "global" if global_pass else "cma"
        batch_size = _LEGACY_MIGRATION_BATCH_SIZE

        while True:
            async with _phase_transaction(conn, dialect_name):
                migrated_in_batch, next_last_id = await conn.run_sync(
                    migrate_legacy_shared_table_batch_sync,
                    local_table=local_table,
                    shared_table=shared_table,
                    ref_table=ref_table,
                    global_pass=global_pass,
                    last_id=last_id,
                    batch_size=batch_size,
                )
            total_migrated += int(migrated_in_batch)
            if migrated_in_batch:
                batch_num += 1
                logger.info(
                    f"legacy_shared_cache_batch_migrated table={local_table.name} pass={pass_label} "
                    f"batch={batch_num} rows={migrated_in_batch} total={total_migrated}"
                )
            if next_last_id is None:
                break
            last_id = next_last_id

        return total_migrated

    @staticmethod
    def _seed_default_network_exclusions_sync(sync_conn: Connection, table: Table) -> None:
        """Seed built-in default global network exclusions once upon initial table creation."""
        defaults = build_default_topology_network_exclusions()
        if not defaults:
            return
        rows = [
            {
                "id": item.id,
                "scope": item.scope,
                "mgmt_name": item.mgmt_name,
                "domain_name": item.domain_name,
                "gateway_uid": item.gateway_uid,
                "gateway_name": item.gateway_name,
                "ip_version": int(item.ip_version),
                "cidr_or_range": item.cidr_or_range,
                "ip_first_hex": ip_int_to_hex(item.ip_first_int),
                "ip_last_hex": ip_int_to_hex(item.ip_last_int),
                "ip_first_int": int(item.ip_first_int) if item.ip_version == 4 else None,
                "ip_last_int": int(item.ip_last_int) if item.ip_version == 4 else None,
                "enabled": bool(item.enabled),
                "comment": item.comment,
                "updated_at": item.updated_at,
            }
            for item in defaults
        ]
        try:
            with sync_conn.begin_nested():
                existing = sync_conn.execute(select(table.c.id).limit(1)).first()
                if existing is None:
                    sync_conn.execute(table.insert(), rows)
        except (IntegrityError, DatabaseError) as exc:
            if not _is_benign_concurrent_ddl_error(exc) and not isinstance(exc, IntegrityError):
                raise

    def _ensure_sqlite_connection_ready_sync(self, sync_conn: Connection) -> None:
        """Lazily register `arodonata_lower` and enforce non-downgrading `PRAGMA busy_timeout` on external SQLite connections."""
        fairy = sync_conn.connection
        conn_record = getattr(fairy, "_connection_record", None)
        dbapi_conn = getattr(fairy, "dbapi_connection", fairy)

        _register_sqlite_arodonata_lower(dbapi_conn, conn_record)

        target_ms = max(0, int(self._busy_timeout_ms))
        cached_ms = conn_record.info.get("_arodonata_busy_timeout_ms") if conn_record is not None else None
        if cached_ms is not None and int(cached_ms) >= target_ms:
            return

        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA busy_timeout")
            row = cursor.fetchone()
            current_ms = int(row[0]) if row and row[0] is not None else 0
            if current_ms < target_ms:
                cursor.execute(f"PRAGMA busy_timeout = {target_ms}")
                effective_ms = target_ms
            else:
                effective_ms = current_ms
        finally:
            cursor.close()

        if conn_record is not None:
            conn_record.info["_arodonata_busy_timeout_ms"] = effective_ms

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Provide a transactional `AsyncSession` scope."""
        if self._serialize_sessions:
            if not self._owns_engine:
                async with self._session_lock, self._engine.connect() as conn:
                    await conn.run_sync(self._ensure_sqlite_connection_ready_sync)
                    async with self._session_factory(bind=conn) as session:
                        yield session
            else:
                async with self._session_lock, self._session_factory() as session:
                    yield session
        else:
            async with self._session_factory() as session:
                yield session

    @traced
    async def close(self) -> None:
        """Dispose owned `AsyncEngine` (no-op for caller-supplied external engines)."""
        if self._owns_engine:
            await self._engine.dispose()
