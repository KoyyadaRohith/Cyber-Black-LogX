"""User-scoped Supabase PostgreSQL repository layer.

All queries explicitly scope by `user_id` (and `id` where applicable) so
authorization is enforced at both the backend service layer and Supabase RLS.
"""

import random
import time
from typing import Any
from database.supabase_client import get_supabase_client, reset_supabase_client


_TRANSIENT_PRE_SEND_TERMS = (
    "connect",
    "name resolution",
    "ssl",
    "connection refused",
    "connection reset",
    "reset by peer",
)

_TRANSIENT_NETWORK_TERMS = _TRANSIENT_PRE_SEND_TERMS + (
    "timeout",
    "timed out",
    "network",
    "remoteprotocolerror",
    "server disconnected",
    "eof",
)


class DatabaseUnavailableError(RuntimeError):
    """Raised when Supabase client is not configured or unreachable."""


class SupabaseRepository:
    """Reusable CRUD wrapper over Supabase PostgREST tables."""

    def __init__(self, client=None) -> None:
        self._injected_client = client

    @property
    def client(self):
        c = self._injected_client or get_supabase_client()
        if c is None:
            raise DatabaseUnavailableError(
                "Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY."
            )
        return c

    def _execute(self, query_or_factory: Any, table: str, *, idempotent: bool = True) -> Any:
        """Execute a PostgREST query with bounded backoff-jitter retries on transient errors.

        When `query_or_factory` is a callable `(client) -> query`, retries rebuild the
        query from a fresh `self.client` after `reset_supabase_client()`.
        Non-idempotent operations (`idempotent=False`) only retry pre-send connection
        errors and never retry ambiguous read timeouts.
        """
        is_factory = callable(query_or_factory)
        max_attempts = 3 if (self._injected_client is None or is_factory) else 1
        for attempt in range(max_attempts):
            try:
                query = query_or_factory(self.client) if is_factory else query_or_factory
                return query.execute()
            except DatabaseUnavailableError:
                raise
            except Exception as exc:
                msg = str(exc)
                code = getattr(exc, "code", None)
                lowered = msg.lower()
                if code == "42501" or "42501" in msg or "permission denied" in lowered:
                    raise DatabaseUnavailableError(
                        f"Database permission denied for table '{table}'. Run migration 010_role_grants_phase09.sql in Supabase SQL Editor."
                    ) from exc
                if code == "PGRST205" or "PGRST205" in msg or (
                    "could not find the table" in lowered and "schema cache" in lowered
                ):
                    raise DatabaseUnavailableError(
                        f"Database table '{table}' is not initialized. Apply pending Supabase migrations."
                    ) from exc
                if any(term in lowered for term in _TRANSIENT_NETWORK_TERMS):
                    retry_terms = _TRANSIENT_NETWORK_TERMS if idempotent else _TRANSIENT_PRE_SEND_TERMS
                    can_retry = any(term in lowered for term in retry_terms) and (attempt + 1 < max_attempts)
                    if can_retry:
                        if self._injected_client is None:
                            reset_supabase_client()
                        delay = (0.25 * (2 ** attempt)) + random.uniform(0, 0.15)
                        time.sleep(delay)
                        continue
                    raise DatabaseUnavailableError(
                        "Unable to reach Supabase database service. Please retry shortly."
                    ) from exc
                raise

    def insert_one(self, table: str, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._execute(
            lambda client: client.table(table).insert(payload),
            table,
            idempotent=False,
        )
        rows = getattr(resp, "data", None) or []
        if not rows:
            raise RuntimeError(f"Insert into '{table}' returned no data.")
        return rows[0]

    def insert_many(
        self,
        table: str,
        payloads: list[dict[str, Any]],
        batch_size: int = 200,
    ) -> list[dict[str, Any]]:
        if not payloads:
            return []
        inserted: list[dict[str, Any]] = []
        for idx in range(0, len(payloads), batch_size):
            chunk = payloads[idx : idx + batch_size]
            resp = self._execute(
                lambda client, batch=chunk: client.table(table).insert(batch),
                table,
                idempotent=False,
            )
            inserted.extend(getattr(resp, "data", None) or [])
        return inserted

    def get_by_id_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict[str, Any] | None:
        resp = self._execute(
            lambda client: (
                client.table(table)
                .select("*")
                .eq(id_col, record_id)
                .eq(user_col, user_id)
                .limit(1)
            ),
            table,
            idempotent=True,
        )
        rows = getattr(resp, "data", None) or []
        return rows[0] if rows else None

    def list_for_user(
        self,
        table: str,
        user_id: str,
        filters: dict[str, Any] | None = None,
        order_by: str = "created_at",
        desc: bool = True,
        limit: int = 20,
        offset: int = 0,
        user_col: str = "user_id",
        columns: str = "*",
    ) -> list[dict[str, Any]]:
        def _build(client):
            q = client.table(table).select(columns).eq(user_col, user_id)
            if filters:
                for col, val in filters.items():
                    if val is not None:
                        q = q.eq(col, val)
            return q.order(order_by, desc=desc).range(offset, offset + limit - 1)

        resp = self._execute(_build, table, idempotent=True)
        return getattr(resp, "data", None) or []

    def list_columns_for_user(
        self,
        table: str,
        user_id: str,
        columns: str,
        filters: dict[str, Any] | None = None,
        order_by: str = "created_at",
        desc: bool = True,
        limit: int = 20,
        offset: int = 0,
        user_col: str = "user_id",
    ) -> list[dict[str, Any]]:
        return self.list_for_user(
            table,
            user_id,
            filters=filters,
            order_by=order_by,
            desc=desc,
            limit=limit,
            offset=offset,
            user_col=user_col,
            columns=columns,
        )

    def update_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        updates: dict[str, Any],
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict[str, Any] | None:
        resp = self._execute(
            lambda client: (
                client.table(table)
                .update(updates)
                .eq(id_col, record_id)
                .eq(user_col, user_id)
            ),
            table,
            idempotent=True,
        )
        rows = getattr(resp, "data", None) or []
        return rows[0] if rows else None

    def bulk_update_for_user(
        self,
        table: str,
        record_ids: list[str],
        user_id: str,
        updates: dict[str, Any],
        id_col: str = "id",
        user_col: str = "user_id",
        batch_size: int = 200,
    ) -> int:
        """Update multiple user-owned rows sharing the same update payload in chunks."""
        if not record_ids:
            return 0
        updated_count = 0
        for idx in range(0, len(record_ids), batch_size):
            chunk = record_ids[idx : idx + batch_size]
            resp = self._execute(
                lambda client, ids=chunk: (
                    client.table(table)
                    .update(updates)
                    .in_(id_col, ids)
                    .eq(user_col, user_id)
                ),
                table,
                idempotent=True,
            )
            updated_count += len(getattr(resp, "data", None) or [])
        return updated_count

    def bulk_delete_for_user(
        self,
        table: str,
        record_ids: list[str],
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
        batch_size: int = 200,
    ) -> int:
        """Delete multiple user-owned rows matching an ID list in chunks."""
        if not record_ids:
            return 0
        deleted_count = 0
        for idx in range(0, len(record_ids), batch_size):
            chunk = record_ids[idx : idx + batch_size]
            resp = self._execute(
                lambda client, ids=chunk: (
                    client.table(table)
                    .delete()
                    .in_(id_col, ids)
                    .eq(user_col, user_id)
                ),
                table,
                idempotent=True,
            )
            deleted_count += len(getattr(resp, "data", None) or [])
        return deleted_count

    def delete_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> bool:
        resp = self._execute(
            lambda client: (
                client.table(table)
                .delete()
                .eq(id_col, record_id)
                .eq(user_col, user_id)
            ),
            table,
            idempotent=True,
        )
        rows = getattr(resp, "data", None) or []
        return len(rows) > 0

    def list_all_for_user(
        self,
        table: str,
        user_id: str,
        filters: dict[str, Any] | None = None,
        order_by: str = "created_at",
        desc: bool = True,
        batch_size: int = 500,
        max_rows: int = 50000,
        user_col: str = "user_id",
        columns: str = "*",
    ) -> list[dict[str, Any]]:
        """Paginate through all user-owned rows without silent 1,000-row truncation."""
        all_rows: list[dict[str, Any]] = []
        offset = 0
        page_size = max(1, min(int(batch_size), 1000))
        while len(all_rows) < max_rows:
            chunk = self.list_for_user(
                table,
                user_id,
                filters=filters,
                order_by=order_by,
                desc=desc,
                limit=page_size,
                offset=offset,
                user_col=user_col,
                columns=columns,
            )
            if not chunk:
                break
            all_rows.extend(chunk)
            if len(chunk) < page_size:
                break
            offset += page_size
        return all_rows[:max_rows]

    def call_rpc(self, function_name: str, params: dict[str, Any]) -> Any:
        """Invoke a PostgreSQL RPC function via Supabase PostgREST."""
        resp = self._execute(
            lambda client: client.rpc(function_name, params),
            table=f"rpc:{function_name}",
            idempotent=False,
        )
        return getattr(resp, "data", None)


def fetch_all_user_rows(
    repo: Any,
    table: str,
    user_id: str,
    *,
    filters: dict[str, Any] | None = None,
    order_by: str = "created_at",
    desc: bool = True,
    batch_size: int = 500,
    max_rows: int = 50000,
    user_col: str = "user_id",
    columns: str = "*",
) -> list[dict[str, Any]]:
    """Fetch all matching user rows, supporting both SupabaseRepository and mock InMemoryRepo."""
    if hasattr(repo, "list_all_for_user"):
        return repo.list_all_for_user(
            table,
            user_id,
            filters=filters,
            order_by=order_by,
            desc=desc,
            batch_size=batch_size,
            max_rows=max_rows,
            user_col=user_col,
            columns=columns,
        )
    all_rows: list[dict[str, Any]] = []
    offset = 0
    while len(all_rows) < max_rows:
        try:
            chunk = repo.list_for_user(
                table,
                user_id,
                filters=filters,
                order_by=order_by,
                desc=desc,
                limit=batch_size,
                offset=offset,
                user_col=user_col,
                columns=columns,
            )
        except TypeError:
            extra_kwargs = {"user_col": user_col} if user_col != "user_id" else {}
            chunk = repo.list_for_user(
                table,
                user_id,
                filters=filters,
                order_by=order_by,
                desc=desc,
                limit=batch_size,
                offset=offset,
                **extra_kwargs,
            )
        if not chunk:
            break
        all_rows.extend(chunk)
        if len(chunk) < batch_size:
            break
        offset += batch_size
    return all_rows[:max_rows]
