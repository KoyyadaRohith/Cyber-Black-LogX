"""Base HTTP client for Threat Intelligence providers with timeouts, retries, and circuit breaker."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

logger = logging.getLogger("cyber_black_logx.threat_intel")


class ProviderRequestError(Exception):
    """Sanitized provider failure with HTTP status and retryability metadata."""

    def __init__(self, message: str, status_code: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class BaseThreatIntelProvider:
    """Shared resilient HTTPS client for external Threat Intelligence APIs."""

    provider_name: str = "provider"

    def __init__(
        self,
        api_key: str | None = None,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        backoff_base: float = 0.6,
        http_client: Any = None,
    ) -> None:
        self.api_key = (api_key or "").strip()
        self.timeout_seconds = float(timeout_seconds)
        self.max_retries = max(0, int(max_retries))
        self.backoff_base = float(backoff_base)
        self._http_client = http_client
        self._shared_client: httpx.Client | None = None
        self._lock = threading.Lock()
        self._cooldown_until: float = 0.0
        self._consecutive_failures: int = 0

    def _get_shared_client(self) -> httpx.Client:
        if self._shared_client is None:
            with self._lock:
                if self._shared_client is None:
                    timeout = httpx.Timeout(
                        connect=min(3.0, self.timeout_seconds),
                        read=self.timeout_seconds,
                        write=min(5.0, self.timeout_seconds),
                        pool=min(3.0, self.timeout_seconds),
                    )
                    self._shared_client = httpx.Client(timeout=timeout)
        return self._shared_client

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def _in_cooldown(self) -> bool:
        with self._lock:
            if time.monotonic() < self._cooldown_until:
                return True
        try:
            from database.supabase_client import get_supabase_client

            client = get_supabase_client()
            if client is not None and self._http_client is None:
                resp = (
                    client.table("ti_provider_state")
                    .select("cooldown_until")
                    .eq("provider_name", self.provider_name)
                    .limit(1)
                    .execute()
                )
                rows = getattr(resp, "data", None) or []
                if rows and rows[0].get("cooldown_until"):
                    dt = datetime.fromisoformat(str(rows[0]["cooldown_until"]).replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt > datetime.now(timezone.utc):
                        return True
        except Exception:
            pass
        return False

    def _persist_cooldown_state(self, cooldown_seconds: float, consecutive_failures: int) -> None:
        if self._http_client is not None:
            return
        try:
            from database.supabase_client import get_supabase_client

            client = get_supabase_client()
            if client is None:
                return
            until_iso = (
                (datetime.now(timezone.utc) + timedelta(seconds=cooldown_seconds)).isoformat()
                if cooldown_seconds > 0
                else None
            )
            client.table("ti_provider_state").upsert(
                {
                    "provider_name": self.provider_name,
                    "cooldown_until": until_iso,
                    "consecutive_failures": consecutive_failures,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                },
                on_conflict="provider_name",
            ).execute()
        except Exception:
            pass

    def _record_success(self) -> None:
        with self._lock:
            self._consecutive_failures = 0
            self._cooldown_until = 0.0
        self._persist_cooldown_state(0.0, 0)

    def _record_failure(self, cooldown_seconds: float | None = None) -> None:
        applied_cd = 0.0
        with self._lock:
            self._consecutive_failures += 1
            failures = self._consecutive_failures
            if cooldown_seconds and cooldown_seconds > 0:
                applied_cd = float(cooldown_seconds)
                self._cooldown_until = max(self._cooldown_until, time.monotonic() + applied_cd)
            elif self._consecutive_failures >= 3:
                applied_cd = 30.0
                self._cooldown_until = time.monotonic() + applied_cd
        if applied_cd > 0:
            self._persist_cooldown_state(applied_cd, failures)

    def _get_json(
        self,
        url: str,
        headers: dict[str, str],
        params: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not self.is_configured:
            raise ProviderRequestError(
                f"{self.provider_name} API key is not configured.",
                status_code=None,
                retryable=False,
            )

        if self._in_cooldown():
            logger.warning("ti_provider_cooldown provider=%s", self.provider_name)
            raise ProviderRequestError(
                f"{self.provider_name} is temporarily cooling down after rate limit or repeated errors.",
                status_code=429,
                retryable=False,
            )

        logger.info("ti_provider_request_started provider=%s", self.provider_name)
        last_exc: ProviderRequestError | None = None

        for attempt in range(self.max_retries + 1):
            try:
                if self._http_client is not None:
                    resp = self._http_client.get(
                        url,
                        headers=headers,
                        params=params,
                        timeout=self.timeout_seconds,
                    )
                else:
                    resp = self._get_shared_client().get(
                        url,
                        headers=headers,
                        params=params,
                    )

                status = int(resp.status_code)
                if status == 200:
                    self._record_success()
                    try:
                        payload = resp.json()
                    except ValueError as exc:
                        raise ProviderRequestError(
                            f"{self.provider_name} returned an invalid JSON response.",
                            status_code=status,
                            retryable=False,
                        ) from exc
                    logger.info("ti_provider_request_completed provider=%s status=200", self.provider_name)
                    return status, payload

                if status in (401, 403):
                    # Never retry invalid/unauthorized API keys
                    self._record_failure(cooldown_seconds=60.0)
                    logger.error("ti_provider_auth_error provider=%s status=%s", self.provider_name, status)
                    raise ProviderRequestError(
                        f"{self.provider_name} authentication failed (HTTP {status}).",
                        status_code=status,
                        retryable=False,
                    )

                if status == 404:
                    self._record_success()
                    logger.info("ti_provider_not_found provider=%s status=404", self.provider_name)
                    return status, {}

                if status == 429:
                    retry_after_raw = resp.headers.get("Retry-After") if hasattr(resp, "headers") else None
                    try:
                        retry_after = min(float(retry_after_raw), 60.0) if retry_after_raw else 30.0
                    except (TypeError, ValueError):
                        retry_after = 30.0
                    if retry_after <= 2.0 and attempt < self.max_retries:
                        logger.warning("ti_provider_rate_limit_retry provider=%s retry_after=%s", self.provider_name, retry_after)
                        time.sleep(max(0.1, retry_after))
                        continue
                    self._record_failure(cooldown_seconds=retry_after)
                    logger.warning("ti_provider_rate_limit provider=%s retry_after=%s", self.provider_name, retry_after)
                    raise ProviderRequestError(
                        f"{self.provider_name} rate limit reached (HTTP 429).",
                        status_code=429,
                        retryable=False,
                    )

                if status >= 500:
                    last_exc = ProviderRequestError(
                        f"{self.provider_name} server error (HTTP {status}).",
                        status_code=status,
                        retryable=True,
                    )
                else:
                    raise ProviderRequestError(
                        f"{self.provider_name} returned HTTP {status}.",
                        status_code=status,
                        retryable=False,
                    )
            except httpx.TimeoutException:
                logger.warning("ti_provider_timeout provider=%s attempt=%s", self.provider_name, attempt + 1)
                last_exc = ProviderRequestError(
                    f"{self.provider_name} request timed out.",
                    status_code=None,
                    retryable=True,
                )
            except ProviderRequestError as exc:
                if not exc.retryable:
                    raise
                last_exc = exc
            except Exception:
                last_exc = ProviderRequestError(
                    f"{self.provider_name} request failed due to a network or transport error.",
                    status_code=None,
                    retryable=True,
                )

            if attempt < self.max_retries:
                time.sleep(self.backoff_base * (2 ** attempt))

        self._record_failure()
        assert last_exc is not None
        raise last_exc
