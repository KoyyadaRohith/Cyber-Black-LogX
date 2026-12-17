"""VirusTotal API v3 IP reputation service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from config import BaseConfig
from services.threat_intelligence.base_provider import (
    BaseThreatIntelProvider,
    ProviderRequestError,
)


def _format_vt_timestamp(raw_ts: Any) -> str | None:
    if raw_ts is None:
        return None
    if isinstance(raw_ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(raw_ts), tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    return str(raw_ts)


class VirusTotalService(BaseThreatIntelProvider):
    """Queries https://www.virustotal.com/api/v3/ip_addresses/{ip} safely."""

    provider_name = "virustotal"
    BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses"

    def __init__(
        self,
        api_key: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int = 2,
        backoff_base: float = 0.6,
        http_client: Any = None,
    ) -> None:
        super().__init__(
            api_key=api_key if api_key is not None else BaseConfig.VIRUSTOTAL_API_KEY,
            timeout_seconds=timeout_seconds if timeout_seconds is not None else BaseConfig.THREAT_INTEL_REQUEST_TIMEOUT,
            max_retries=max_retries,
            backoff_base=backoff_base,
            http_client=http_client,
        )

    def lookup_ip(self, ip_address: str) -> dict[str, Any]:
        base_result: dict[str, Any] = {
            "status": "UNAVAILABLE",
            "malicious": None,
            "suspicious": None,
            "harmless": None,
            "undetected": None,
            "reputation": None,
            "country": None,
            "asn": None,
            "as_owner": None,
            "network": None,
            "last_analysis_date": None,
            "error": None,
        }

        if not self.is_configured:
            base_result["status"] = "NOT_CONFIGURED"
            base_result["error"] = "VirusTotal API key is not configured."
            return base_result

        try:
            status_code, payload = self._get_json(
                f"{self.BASE_URL}/{ip_address}",
                headers={"x-apikey": self.api_key, "Accept": "application/json"},
            )
            if status_code == 404:
                base_result["status"] = "NOT_FOUND"
                return base_result

            attrs = ((payload.get("data") or {}).get("attributes") or {}) if isinstance(payload, dict) else {}
            stats = attrs.get("last_analysis_stats") or {}

            base_result.update(
                {
                    "status": "COMPLETED",
                    "malicious": stats.get("malicious"),
                    "suspicious": stats.get("suspicious"),
                    "harmless": stats.get("harmless"),
                    "undetected": stats.get("undetected"),
                    "reputation": attrs.get("reputation"),
                    "country": attrs.get("country"),
                    "asn": attrs.get("asn"),
                    "as_owner": attrs.get("as_owner"),
                    "network": attrs.get("network"),
                    "last_analysis_date": _format_vt_timestamp(attrs.get("last_analysis_date")),
                    "error": None,
                }
            )
            return base_result
        except ProviderRequestError as exc:
            base_result["status"] = "RATE_LIMITED" if exc.status_code == 429 else "FAILED"
            base_result["error"] = str(exc)
            return base_result
