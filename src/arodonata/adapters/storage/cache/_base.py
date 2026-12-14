"""Shared session execution and batched SQLite/PostgreSQL dialect helpers for `SqlCacheAdapter`."""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

from pydantic import SecretStr
from sqlalchemy import Table, and_, delete, exists, insert, literal, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import SQLModel

from arodonata.adapters.storage.cache.mappers import _sync_state_to_row
from arodonata.adapters.storage.database import DatabaseManager, build_dialect_upsert_stmt, chunked_sequence
from arodonata.adapters.storage.tables import DomainSyncStateRecord, _ensure_utc
from arodonata.core.errors import CacheError, ConfigurationError
from arodonata.core.models.domains import DomainSyncState

_BATCH_ROWS = 500
_SID_ENC_PREFIX = "v1:"
_ENTITY_LOCK_ORDER: tuple[str, ...] = ("objects", "services")


def shared_advisory_lock_key(mgmt_name: str, entity_kind: str) -> int:
    """Derive a deterministic 64-bit signed PostgreSQL advisory lock key for `(mgmt_name, entity_kind)`."""
    digest = hashlib.blake2b(f"arodonata:shared:{mgmt_name}:{entity_kind}".encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big", signed=True)


def partition_shared_rows(rows: Sequence[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deduplicate shared rows by PK (`global_authoritative > cma_inferred`, max `updated_at`) sorted by `id`."""
    winners: dict[str, tuple[tuple[int, datetime, int], dict[str, Any]]] = {}
    for idx, row in enumerate(rows):
        row_id = str(row["id"])
        is_global = 1 if row.get("source_authority") == "global_authoritative" else 0
        updated = _ensure_utc(row.get("updated_at")) or datetime.min
        prio = (is_global, updated, idx)
        prev = winners.get(row_id)
        if prev is None or prio >= prev[0]:
            winners[row_id] = (prio, row)

    ordered = [pair[1] for pair in sorted(winners.values(), key=lambda entry: str(entry[1]["id"]))]
    global_rows = [row for row in ordered if row.get("source_authority") == "global_authoritative"]
    cma_rows = [row for row in ordered if row.get("source_authority") != "global_authoritative"]
    return global_rows, cma_rows


class SqlCacheBase:
    """Shared base class holding `DatabaseManager` and batched SQL Core helpers."""

    def __init__(
        self,
        db: DatabaseManager,
        *,
        sid_cache_encryption_key: str | SecretStr | None = None,
    ) -> None:
        self._db = db
        raw_key = (
            sid_cache_encryption_key.get_secret_value()
            if isinstance(sid_cache_encryption_key, SecretStr)
            else sid_cache_encryption_key
        )
        self._sid_aesgcm: Any | None = None
        if raw_key:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            except ImportError as exc:
                raise ConfigurationError(
                    "sid_cache_encryption_key requires the 'cryptography' package (install arodonata[crypto])."
                ) from exc
            derived = hashlib.sha256(b"arodonata-v2-sid-aesgcm|" + raw_key.encode("utf-8")).digest()
            self._sid_aesgcm = AESGCM(derived)

    def _sid_aad(self, *, mgmt_name: str, domain_name: str, auth_identity: str | None) -> bytes:
        return f"{mgmt_name}:{domain_name}:{auth_identity or ''}".encode()

    def _encrypt_sid(self, sid: str, *, mgmt_name: str, domain_name: str, auth_identity: str | None) -> str:
        """Encrypt `sid` via AES-256-GCM when `sid_cache_encryption_key` is configured."""
        if self._sid_aesgcm is None or not sid:
            return sid
        nonce = os.urandom(12)
        aad = self._sid_aad(mgmt_name=mgmt_name, domain_name=domain_name, auth_identity=auth_identity)
        ct = self._sid_aesgcm.encrypt(nonce, sid.encode("utf-8"), aad)
        return (
            _SID_ENC_PREFIX
            + base64.urlsafe_b64encode(nonce).decode("ascii")
            + ":"
            + base64.urlsafe_b64encode(ct).decode("ascii")
        )

    def _decrypt_sid(self, stored: str, *, mgmt_name: str, domain_name: str, auth_identity: str | None) -> str:
        """Decrypt `stored` SID ciphertext fail-closed when `sid_cache_encryption_key` is configured."""
        if self._sid_aesgcm is None or not stored:
            return stored
        if not stored.startswith(_SID_ENC_PREFIX):
            raise CacheError("Failed to decrypt cached SID entry from arodonata_sid_cache.")
        parts = stored[len(_SID_ENC_PREFIX) :].split(":", 1)
        if len(parts) != 2:
            raise CacheError("Failed to decrypt cached SID entry from arodonata_sid_cache.")
        try:
            nonce = base64.urlsafe_b64decode(parts[0].encode("ascii"))
            ct = base64.urlsafe_b64decode(parts[1].encode("ascii"))
            aad = self._sid_aad(mgmt_name=mgmt_name, domain_name=domain_name, auth_identity=auth_identity)
            plaintext = self._sid_aesgcm.decrypt(nonce, ct, aad)
            return str(plaintext.decode("utf-8"))
        except Exception as exc:
            raise CacheError("Failed to decrypt cached SID entry from arodonata_sid_cache.") from exc

    @property
    def db(self) -> DatabaseManager:
        """Return the underlying `DatabaseManager`."""
        return self._db

    async def _acquire_shared_advisory_locks(
        self,
        session: AsyncSession,
        mgmt_names: Sequence[str],
        entity_kinds: Sequence[str] = ("objects",),
    ) -> None:
        """Acquire transaction-scoped PostgreSQL `pg_advisory_xact_lock` first in deterministic order."""
        if self._db.engine.dialect.name != "postgresql":
            return
        wanted_kinds = set(entity_kinds)
        ordered_kinds = [kind for kind in _ENTITY_LOCK_ORDER if kind in wanted_kinds]
        ordered_mgmts = sorted({m for m in mgmt_names if m})
        for mgmt in ordered_mgmts:
            for kind in ordered_kinds:
                key = shared_advisory_lock_key(mgmt, kind)
                await session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})

    async def _insert_rows_batched[T](
        self,
        session: AsyncSession,
        model_cls: type[SQLModel],
        items: Sequence[T],
        mapper: Callable[[T], dict[str, Any]],
    ) -> None:
        """Execute Core multi-row `INSERT` in `_BATCH_ROWS` chunks without ORM identity-map bloat."""
        if not items:
            return
        table: Table = model_cls.__table__  # type: ignore[attr-defined]
        for chunk in chunked_sequence(items, _BATCH_ROWS):
            batch = [mapper(item) for item in chunk]
            await session.execute(insert(table), batch)

    async def _dialect_upsert(
        self,
        session: AsyncSession,
        model_cls: type[SQLModel],
        values_list: Sequence[dict[str, Any]],
        *,
        where_factory: Callable[[Any], Any] | None = None,
        sort_by_pk: bool = False,
    ) -> None:
        """Execute a batched dialect-aware `INSERT ... ON CONFLICT DO UPDATE` upsert (`W21`)."""
        if not values_list:
            return
        table: Table = model_cls.__table__  # type: ignore[attr-defined]
        pk_cols = [c.name for c in table.primary_key.columns]
        dialect_name = self._db.engine.dialect.name

        # Deduplicate by primary key preserving the last occurrence so PostgreSQL multi-row
        # ON CONFLICT DO UPDATE never attempts to update the same target row twice in one statement.
        deduped_map: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row_vals in values_list:
            pk_key = tuple(row_vals.get(col_name) for col_name in pk_cols)
            deduped_map[pk_key] = row_vals
        deduped_rows = list(deduped_map.values())
        if sort_by_pk:
            deduped_rows.sort(key=lambda row_vals: tuple(str(row_vals.get(col_name) or "") for col_name in pk_cols))

        for batch in chunked_sequence(deduped_rows, _BATCH_ROWS):
            stmt = build_dialect_upsert_stmt(
                table,
                batch,
                dialect_name=dialect_name,
                where_factory=where_factory,
            )
            await session.execute(stmt)

    async def _upsert_shared_rows(
        self,
        session: AsyncSession,
        model_cls: type[SQLModel],
        rows: Sequence[dict[str, Any]],
    ) -> None:
        """Upsert canonical shared rows split by authority (`global_authoritative` unconditional first)."""
        if not rows:
            return
        global_rows, cma_rows = partition_shared_rows(rows)
        if global_rows:
            await self._dialect_upsert(session, model_cls, global_rows, sort_by_pk=True)
        if cma_rows:
            table: Table = model_cls.__table__  # type: ignore[attr-defined]
            await self._dialect_upsert(
                session,
                model_cls,
                cma_rows,
                where_factory=lambda excl: and_(
                    table.c.source_authority != "global_authoritative",
                    table.c.updated_at <= excl.updated_at,
                ),
                sort_by_pk=True,
            )

    async def _delete_by_column_chunked(
        self,
        session: AsyncSession,
        model_cls: type[SQLModel],
        col_name: str,
        values: Sequence[str],
        *,
        extra_filters: Sequence[Any] = (),
    ) -> int:
        """Delete rows matching `values` in `<= 500`-item chunks to stay below SQLite's bind ceiling."""
        unique_vals = sorted(set(values))
        if not unique_vals:
            return 0
        table: Table = model_cls.__table__  # type: ignore[attr-defined]
        target_col = table.c[col_name]
        deleted_total = 0
        for chunk in chunked_sequence(unique_vals, _BATCH_ROWS):
            stmt = delete(model_cls).where(*extra_filters, target_col.in_(list(chunk)))
            res = await session.execute(stmt)
            deleted_total += int(getattr(res, "rowcount", 0) or 0)
        return deleted_total

    async def _demote_unreferenced_global_authority_by_uids(
        self,
        session: AsyncSession,
        *,
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        mgmt_name: str,
        uids: Sequence[str],
    ) -> int:
        """Demote `global_authoritative` rows to `cma_inferred` when their `"Global"` ref is gone."""
        unique_uids = sorted(set(uids))
        if not unique_uids:
            return 0
        shared_table: Table = shared_cls.__table__  # type: ignore[attr-defined]
        ref_table: Table = ref_cls.__table__  # type: ignore[attr-defined]
        demoted = 0
        for chunk in chunked_sequence(unique_uids, _BATCH_ROWS):
            stmt = (
                update(shared_cls)
                .where(
                    shared_table.c.mgmt_name == mgmt_name,
                    shared_table.c.source_authority == "global_authoritative",
                    shared_table.c.uid.in_(list(chunk)),
                    ~exists(
                        select(literal(1)).where(
                            ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                            ref_table.c.uid == shared_table.c.uid,
                            ref_table.c.domain_name == "Global",
                        )
                    ),
                )
                .values(source_authority="cma_inferred")
            )
            res = await session.execute(stmt)
            demoted += int(getattr(res, "rowcount", 0) or 0)
        return demoted

    async def _demote_unreferenced_global_authority_by_types(
        self,
        session: AsyncSession,
        *,
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        mgmt_name: str,
        types: Sequence[str],
    ) -> int:
        """Demote `global_authoritative` rows of `types` whose `"Global"` ref was replaced/removed."""
        unique_types = sorted(set(types))
        if not unique_types:
            return 0
        shared_table: Table = shared_cls.__table__  # type: ignore[attr-defined]
        ref_table: Table = ref_cls.__table__  # type: ignore[attr-defined]
        demoted = 0
        for chunk in chunked_sequence(unique_types, _BATCH_ROWS):
            stmt = (
                update(shared_cls)
                .where(
                    shared_table.c.mgmt_name == mgmt_name,
                    shared_table.c.source_authority == "global_authoritative",
                    shared_table.c.type.in_(list(chunk)),
                    ~exists(
                        select(literal(1)).where(
                            ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                            ref_table.c.uid == shared_table.c.uid,
                            ref_table.c.domain_name == "Global",
                        )
                    ),
                )
                .values(source_authority="cma_inferred")
            )
            res = await session.execute(stmt)
            demoted += int(getattr(res, "rowcount", 0) or 0)
        return demoted

    async def _gc_orphaned_shared_by_uids(
        self,
        session: AsyncSession,
        *,
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        mgmt_name: str,
        uids: Sequence[str],
    ) -> int:
        """Delete `shared_cls` rows matching `uids` that have zero remaining rows in `ref_cls`."""
        unique_uids = sorted(set(uids))
        if not unique_uids:
            return 0
        shared_table: Table = shared_cls.__table__  # type: ignore[attr-defined]
        ref_table: Table = ref_cls.__table__  # type: ignore[attr-defined]
        deleted_total = 0
        for chunk in chunked_sequence(unique_uids, _BATCH_ROWS):
            stmt = delete(shared_cls).where(
                shared_table.c.mgmt_name == mgmt_name,
                shared_table.c.uid.in_(list(chunk)),
                ~exists(
                    select(literal(1)).where(
                        ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                        ref_table.c.uid == shared_table.c.uid,
                    )
                ),
            )
            res = await session.execute(stmt)
            deleted_total += int(getattr(res, "rowcount", 0) or 0)
        return deleted_total

    async def _gc_orphaned_shared_by_types(
        self,
        session: AsyncSession,
        *,
        shared_cls: type[SQLModel],
        ref_cls: type[SQLModel],
        mgmt_name: str,
        types: Sequence[str],
    ) -> int:
        """Delete orphaned `shared_cls` rows scoped by `(mgmt_name, type)` without giant UID `IN` lists."""
        unique_types = sorted(set(types))
        if not unique_types:
            return 0
        shared_table: Table = shared_cls.__table__  # type: ignore[attr-defined]
        ref_table: Table = ref_cls.__table__  # type: ignore[attr-defined]
        deleted_total = 0
        for chunk in chunked_sequence(unique_types, _BATCH_ROWS):
            stmt = delete(shared_cls).where(
                shared_table.c.mgmt_name == mgmt_name,
                shared_table.c.type.in_(list(chunk)),
                ~exists(
                    select(literal(1)).where(
                        ref_table.c.mgmt_name == shared_table.c.mgmt_name,
                        ref_table.c.uid == shared_table.c.uid,
                    )
                ),
            )
            res = await session.execute(stmt)
            deleted_total += int(getattr(res, "rowcount", 0) or 0)
        return deleted_total

    async def _upsert_sync_states_in_session(
        self,
        session: AsyncSession,
        states: Sequence[DomainSyncState],
    ) -> None:
        """Upsert one or more `DomainSyncState` rows inside an active `session` (`W19`, `W21`)."""
        if not states:
            return
        rows = [_sync_state_to_row(state) for state in states]
        await self._dialect_upsert(session, DomainSyncStateRecord, rows)
