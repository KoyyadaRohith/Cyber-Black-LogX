"""Per-user Threat Intelligence cache and in-flight deduplication."""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Any

from database.repositories.supabase_repository import SupabaseRepository

logger = logging.getLogger("cyber_black_logx.threat_intel")


class IntelligenceCacheService:
    """Manages user-scoped Threat Intelligence cache lookups and concurrent deduplication."""

    TABLE = "threat_intelligence_lookups"

    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()
        self._inflight_lock = threading.Lock()
        self._inflight_events: dict[tuple[str, str], threading.Event] = {}

    def get_valid_cached(self, user_id: str, ip_address: str) -> dict[str, Any] | None:
        """Return the latest non-expired COMPLETED/PARTIAL lookup for this user and IP."""
        rows = self.repo.list_for_user(
            self.TABLE,
            user_id,
            filters={"ip_address": ip_address},
            limit=10,
            offset=0,
            order_by="queried_at",
            desc=True,
        )
        now_utc = datetime.now(timezone.utc)
        for row in rows:
            if row.get("lookup_status") not in ("COMPLETED", "PARTIAL"):
                continue
            expires_raw = row.get("expires_at")
            if not expires_raw:
                continue
            try:
                expires_dt = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
                if expires_dt.tzinfo is None:
                    expires_dt = expires_dt.replace(tzinfo=timezone.utc)
                if expires_dt > now_utc:
                    logger.info("ti_cache_hit ip=%s", ip_address)
                    return row
            except ValueError:
                continue
        logger.info("ti_cache_miss ip=%s", ip_address)
        return None

    def acquire_inflight_slot(self, user_id: str, ip_address: str) -> tuple[bool, threading.Event]:
        """Coordinate concurrent lookups for the same (user_id, ip_address)."""
        key = (user_id, ip_address)
        with self._inflight_lock:
            existing = self._inflight_events.get(key)
            if existing is not None:
                return False, existing
            evt = threading.Event()
            self._inflight_events[key] = evt
            return True, evt

    def release_inflight_slot(self, user_id: str, ip_address: str, evt: threading.Event) -> None:
        key = (user_id, ip_address)
        with self._inflight_lock:
            if self._inflight_events.get(key) is evt:
                self._inflight_events.pop(key, None)
        evt.set()
