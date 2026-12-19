"""Unified Threat Intelligence service (manual + automatic VirusTotal & AbuseIPDB enrichment)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from config import BaseConfig
from database.repositories.supabase_repository import SupabaseRepository
from services.threat_intelligence.abuseipdb_service import AbuseIPDBService
from services.threat_intelligence.intelligence_cache_service import IntelligenceCacheService
from services.threat_intelligence.intelligence_normalizer import build_combined_assessment
from services.threat_intelligence.ip_validation_service import (
    extract_unique_ips_from_text,
    validate_public_ip,
)
from services.threat_intelligence.virustotal_service import VirusTotalService

logger = logging.getLogger("cyber_black_logx.threat_intel")

VALID_INVESTIGATION_TYPES = ("manual", "automatic", "bulk")
MAX_BULK_IPS = 10


class ThreatIntelligenceService:
    """Orchestrates IP validation, caching, VirusTotal + AbuseIPDB queries, and alert linking."""

    TABLE = "threat_intelligence_lookups"

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        virustotal: VirusTotalService | None = None,
        abuseipdb: AbuseIPDBService | None = None,
        cache: IntelligenceCacheService | None = None,
        cache_ttl_hours: int | None = None,
        auto_enrich_limit: int | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.virustotal = virustotal or VirusTotalService()
        self.abuseipdb = abuseipdb or AbuseIPDBService()
        self.cache = cache or IntelligenceCacheService(repo=self.repo)
        self.cache_ttl_hours = (
            int(cache_ttl_hours)
            if cache_ttl_hours is not None
            else max(1, int(BaseConfig.THREAT_INTEL_CACHE_TTL_HOURS))
        )
        self.auto_enrich_limit = (
            int(auto_enrich_limit)
            if auto_enrich_limit is not None
            else max(1, int(BaseConfig.THREAT_INTEL_AUTO_ENRICH_LIMIT))
        )

    def _serialize_lookup(self, row: dict[str, Any], cached: bool = False) -> dict[str, Any]:
        combined = row.get("combined_assessment") or {}
        if not isinstance(combined, dict):
            combined = {}
        verdict = row.get("verdict") or combined.get("verdict") or "INSUFFICIENT DATA"
        return {
            "id": row.get("id"),
            "ip_address": row.get("ip_address", ""),
            "lookup_status": row.get("lookup_status", "FAILED"),
            "investigation_type": row.get("investigation_type") or row.get("lookup_type") or "manual",
            "cached": cached,
            "providers": {
                "virustotal": row.get("virustotal_result") or {},
                "abuseipdb": row.get("abuseipdb_result") or {},
            },
            "combined_assessment": {
                "verdict": verdict,
                "evidence": combined.get("evidence") or [],
                "limitations": combined.get("limitations") or [],
            },
            "related_alert_ids": row.get("related_alert_ids") or [],
            "related_incident_ids": row.get("related_incident_ids") or [],
            "analysis_job_id": row.get("analysis_job_id"),
            "queried_at": row.get("queried_at"),
            "expires_at": row.get("expires_at"),
        }

    def _find_related_records(self, user_id: str, ip_address: str) -> tuple[list[str], list[str]]:
        """Find user-owned detection alerts and incidents referencing this IP."""
        try:
            alerts = self.repo.list_for_user("detection_alerts", user_id, limit=500, offset=0)
        except Exception:
            alerts = []
        try:
            parsed = self.repo.list_for_user("parsed_log_records", user_id, limit=1000, offset=0)
        except Exception:
            parsed = []
        job_record_match: set[tuple[str, str]] = set()
        for rec in parsed:
            if ip_address in (
                str(rec.get("source_ip") or ""),
                str(rec.get("destination_ip") or ""),
                str(rec.get("source_computer") or ""),
                str(rec.get("destination_computer") or ""),
            ):
                job_record_match.add((str(rec.get("analysis_job_id") or ""), str(rec.get("record_id") or "")))

        matched_alert_ids: list[str] = []
        for alert in alerts:
            key = (str(alert.get("analysis_job_id") or ""), str(alert.get("record_id") or ""))
            if (
                ip_address in (str(alert.get("source_computer") or ""), str(alert.get("destination_computer") or ""))
                or key in job_record_match
            ):
                if alert.get("id"):
                    matched_alert_ids.append(alert["id"])

        matched_incident_ids: list[str] = []
        if matched_alert_ids:
            alert_set = set(matched_alert_ids)
            try:
                incidents = self.repo.list_for_user("incidents", user_id, limit=500, offset=0)
            except Exception:
                incidents = []
            for inc in incidents:
                if inc.get("alert_id") in alert_set and inc.get("id"):
                    matched_incident_ids.append(inc["id"])

        return matched_alert_ids, matched_incident_ids

    def _persist_lookup(
        self,
        *,
        user_id: str,
        ip_address: str,
        investigation_type: str,
        lookup_status: str,
        vt_result: dict[str, Any],
        ab_result: dict[str, Any],
        combined: dict[str, Any],
        queried_at: str,
        expires_at: str | None,
        analysis_job_id: str | None = None,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        alert_ids, incident_ids = self._find_related_records(user_id, ip_address)
        payload = {
            "user_id": user_id,
            "ip_address": ip_address,
            "lookup_type": investigation_type,
            "lookup_status": lookup_status,
            "verdict": combined.get("verdict") or "INSUFFICIENT DATA",
            "virustotal_result": vt_result,
            "abuseipdb_result": ab_result,
            "combined_assessment": combined,
            "related_alert_ids": alert_ids,
            "related_incident_ids": incident_ids,
            "analysis_job_id": analysis_job_id,
            **({"log_set_id": log_set_id} if log_set_id else {}),
            "queried_at": queried_at,
            "expires_at": expires_at,
        }
        return self.repo.insert_one(self.TABLE, payload)

    def lookup_ip(
        self,
        user_id: str,
        raw_ip: str,
        investigation_type: str = "manual",
        force_refresh: bool = False,
        analysis_job_id: str | None = None,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate, check cache, query VirusTotal + AbuseIPDB, normalize, and persist."""
        if investigation_type not in VALID_INVESTIGATION_TYPES:
            raise ValueError(f"investigation_type must be one of {VALID_INVESTIGATION_TYPES}.")

        validation = validate_public_ip(raw_ip)
        now_dt = datetime.now(timezone.utc)
        queried_at = now_dt.isoformat()

        if not validation.is_eligible:
            if validation.status == "INVALID_IP":
                logger.info("ti_invalid_ip")
                raise ValueError(validation.reason)

            logger.info("ti_enrichment_skipped status=%s ip=%s", validation.status, validation.normalized_ip)
            skipped_combined = {
                "verdict": "INSUFFICIENT DATA",
                "evidence": [validation.reason],
                "limitations": [
                    "Private, loopback, link-local, and reserved IP addresses are never sent to external Threat Intelligence APIs."
                ],
            }
            saved = self._persist_lookup(
                user_id=user_id,
                ip_address=validation.normalized_ip or str(raw_ip).strip(),
                investigation_type=investigation_type,
                lookup_status=validation.status,
                vt_result={"status": validation.status, "error": validation.reason},
                ab_result={"status": validation.status, "error": validation.reason},
                combined=skipped_combined,
                queried_at=queried_at,
                expires_at=None,
                analysis_job_id=analysis_job_id,
                log_set_id=log_set_id,
            )
            return self._serialize_lookup(saved, cached=False)

        ip = validation.normalized_ip or str(raw_ip).strip()
        logger.info("ti_lookup_initiated ip=%s type=%s", ip, investigation_type)

        if not force_refresh:
            cached = self.cache.get_valid_cached(user_id, ip)
            if cached is not None:
                return self._serialize_lookup(cached, cached=True)

        is_owner, evt = self.cache.acquire_inflight_slot(user_id, ip)
        if not is_owner:
            evt.wait(timeout=15.0)
            cached = self.cache.get_valid_cached(user_id, ip)
            if cached is not None:
                return self._serialize_lookup(cached, cached=True)

        try:
            vt_result = self.virustotal.lookup_ip(ip)
            ab_result = self.abuseipdb.lookup_ip(ip)
            lookup_status, combined = build_combined_assessment(vt_result, ab_result)
            logger.info("ti_combined_assessment_generated ip=%s verdict=%s status=%s", ip, combined["verdict"], lookup_status)

            expires_at = (
                (now_dt + timedelta(hours=self.cache_ttl_hours)).isoformat()
                if lookup_status in ("COMPLETED", "PARTIAL")
                else None
            )
            saved = self._persist_lookup(
                user_id=user_id,
                ip_address=ip,
                investigation_type=investigation_type,
                lookup_status=lookup_status,
                vt_result=vt_result,
                ab_result=ab_result,
                combined=combined,
                queried_at=queried_at,
                expires_at=expires_at,
                analysis_job_id=analysis_job_id,
                log_set_id=log_set_id,
            )
            return self._serialize_lookup(saved, cached=False)
        finally:
            if is_owner:
                self.cache.release_inflight_slot(user_id, ip, evt)

    def bulk_lookup(self, user_id: str, ip_list: list[str]) -> dict[str, Any]:
        """Deduplicate and enrich a bounded batch of IP addresses."""
        if not isinstance(ip_list, list) or not ip_list:
            raise ValueError("ip_addresses must be a non-empty list.")
        unique_ips: list[str] = []
        seen: set[str] = set()
        for item in ip_list:
            s = str(item or "").strip()
            if s and s not in seen:
                seen.add(s)
                unique_ips.append(s)
        if not unique_ips:
            raise ValueError("No valid IP strings provided.")
        if len(unique_ips) > MAX_BULK_IPS:
            raise ValueError(f"Bulk lookup supports at most {MAX_BULK_IPS} unique IP addresses per request.")

        results: list[dict[str, Any]] = []
        uncached_queries = 0
        for raw_ip in unique_ips:
            # Check cache first so cached IPs do not consume external enrichment quota.
            try:
                val = validate_public_ip(raw_ip)
                if val.is_eligible and val.normalized_ip:
                    cached = self.cache.get_valid_cached(user_id, val.normalized_ip)
                    if cached is not None:
                        results.append(self._serialize_lookup(cached, cached=True))
                        continue
            except Exception:
                pass

            if uncached_queries >= self.auto_enrich_limit:
                results.append(
                    {
                        "ip_address": raw_ip,
                        "lookup_status": "SKIPPED_QUOTA",
                        "investigation_type": "bulk",
                        "combined_assessment": {
                            "verdict": "INSUFFICIENT DATA",
                            "evidence": ["Skipped due to configured per-batch enrichment limit."],
                            "limitations": ["Remaining indicators can be investigated manually."],
                        },
                    }
                )
                continue
            try:
                item = self.lookup_ip(user_id, raw_ip, investigation_type="bulk")
                if not item.get("cached") and item.get("lookup_status") in ("COMPLETED", "PARTIAL", "FAILED", "UNAVAILABLE", "TIMEOUT"):
                    uncached_queries += 1
                results.append(item)
            except ValueError as exc:
                results.append(
                    {
                        "ip_address": raw_ip,
                        "lookup_status": "INVALID_IP",
                        "investigation_type": "bulk",
                        "combined_assessment": {
                            "verdict": "INSUFFICIENT DATA",
                            "evidence": [str(exc)],
                            "limitations": [],
                        },
                    }
                )
        return {"count": len(results), "results": results}

    def refresh_lookup(self, lookup_id: str, user_id: str) -> dict[str, Any] | None:
        """Re-query providers for an existing lookup if its cache has expired."""
        existing = self.repo.get_by_id_for_user(self.TABLE, lookup_id, user_id)
        if existing is None:
            return None

        expires_raw = existing.get("expires_at")
        if expires_raw and existing.get("lookup_status") in ("COMPLETED", "PARTIAL"):
            try:
                expires_dt = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
                if expires_dt.tzinfo is None:
                    expires_dt = expires_dt.replace(tzinfo=timezone.utc)
                if expires_dt > datetime.now(timezone.utc):
                    raise ValueError(
                        "Cached intelligence is still fresh. Refresh is allowed after cache expiration to protect API quotas."
                    )
            except ValueError as exc:
                if "Cached intelligence" in str(exc):
                    raise

        return self.lookup_ip(
            user_id,
            existing["ip_address"],
            investigation_type=existing.get("lookup_type") or "manual",
            force_refresh=True,
            analysis_job_id=existing.get("analysis_job_id"),
            log_set_id=existing.get("log_set_id"),
        )

    def enrich_suspicious_ips_for_job(
        self,
        user_id: str,
        analysis_job_id: str,
        suspicious_rows: list[dict[str, Any]],
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        """Automatically enrich unique suspicious public IPs after log processing."""
        unique_candidates: list[str] = []
        seen: set[str] = set()
        for row in suspicious_rows:
            for field in ("source_ip", "destination_ip", "source_computer", "destination_computer"):
                val = row.get(field)
                if val and str(val).strip() not in seen:
                    v_res = validate_public_ip(str(val).strip())
                    if v_res.status != "INVALID_IP":
                        key = v_res.normalized_ip or str(val).strip()
                        if key not in seen:
                            seen.add(key)
                            unique_candidates.append(key)
            for extracted in extract_unique_ips_from_text(row.get("message") or row.get("raw_content")):
                if extracted not in seen:
                    seen.add(extracted)
                    unique_candidates.append(extracted)

        enriched: list[dict[str, Any]] = []
        public_queries_used = 0
        for ip in unique_candidates:
            v_res = validate_public_ip(ip)
            if not v_res.is_eligible:
                # Record skipped private/reserved indicator cleanly without calling external APIs
                try:
                    enriched.append(
                        self.lookup_ip(
                            user_id,
                            ip,
                            investigation_type="automatic",
                            analysis_job_id=analysis_job_id,
                            log_set_id=log_set_id,
                        )
                    )
                except Exception:
                    continue
                continue

            if public_queries_used >= self.auto_enrich_limit:
                logger.info("ti_enrichment_skipped status=SKIPPED_QUOTA ip=%s", ip)
                saved = self._persist_lookup(
                    user_id=user_id,
                    ip_address=ip,
                    investigation_type="automatic",
                    lookup_status="SKIPPED_QUOTA",
                    vt_result={"status": "SKIPPED_QUOTA", "error": "Automatic enrichment limit reached for this upload."},
                    ab_result={"status": "SKIPPED_QUOTA", "error": "Automatic enrichment limit reached for this upload."},
                    combined={
                        "verdict": "INSUFFICIENT DATA",
                        "evidence": ["Automatic enrichment limit reached for this upload."],
                        "limitations": ["Use Manual Investigation to query this IP on demand."],
                    },
                    queried_at=datetime.now(timezone.utc).isoformat(),
                    expires_at=None,
                    analysis_job_id=analysis_job_id,
                    log_set_id=log_set_id,
                )
                enriched.append(self._serialize_lookup(saved, cached=False))
                continue

            try:
                res = self.lookup_ip(
                    user_id,
                    ip,
                    investigation_type="automatic",
                    analysis_job_id=analysis_job_id,
                    log_set_id=log_set_id,
                )
                enriched.append(res)
                if not res.get("cached"):
                    public_queries_used += 1
            except Exception:
                continue

        return {
            "total_unique_ips": len(unique_candidates),
            "enriched_count": len(enriched),
            "results": enriched,
        }

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        rows = self.repo.list_for_user(self.TABLE, user_id, filters=flt, limit=1000, offset=0)
        highly_suspicious = sum(1 for r in rows if r.get("verdict") == "HIGHLY SUSPICIOUS")
        suspicious = sum(1 for r in rows if r.get("verdict") == "SUSPICIOUS")
        partial = sum(1 for r in rows if r.get("lookup_status") == "PARTIAL")
        return {
            "total_lookups": len(rows),
            "highly_suspicious_count": highly_suspicious,
            "suspicious_count": suspicious,
            "partial_count": partial,
            "providers": {
                "virustotal_configured": self.virustotal.is_configured,
                "abuseipdb_configured": self.abuseipdb.is_configured,
            },
        }

    def list_history(
        self,
        user_id: str,
        search: str = "",
        verdict: str = "ALL",
        status: str = "ALL",
        limit: int = 20,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        rows = self.repo.list_for_user(
            self.TABLE,
            user_id,
            filters=flt,
            limit=1000,
            offset=0,
            order_by="queried_at",
            desc=True,
        )
        q = (search or "").strip().lower()
        filtered = []
        for r in rows:
            if verdict and verdict != "ALL" and r.get("verdict") != verdict:
                continue
            if status and status != "ALL" and r.get("lookup_status") != status:
                continue
            if q and q not in str(r.get("ip_address") or "").lower() and q not in str(r.get("verdict") or "").lower():
                continue
            filtered.append(r)

        total = len(filtered)
        page = filtered[offset : offset + limit]
        return {
            "count": total,
            "lookups": [self._serialize_lookup(r) for r in page],
        }

    def get_lookup_details(self, lookup_id: str, user_id: str) -> dict[str, Any] | None:
        row = self.repo.get_by_id_for_user(self.TABLE, lookup_id, user_id)
        if row is None:
            return None
        return self._serialize_lookup(row)

    def get_latest_for_ips(self, user_id: str, ips: list[str]) -> dict[str, dict[str, Any]]:
        """Return latest intelligence lookup summary keyed by IP for alert/incident enrichment."""
        clean = {str(ip).strip() for ip in ips if ip}
        if not clean:
            return {}
        try:
            rows = self.repo.list_for_user(
                self.TABLE,
                user_id,
                limit=500,
                offset=0,
                order_by="queried_at",
                desc=True,
            )
        except Exception:
            return {}
        by_ip: dict[str, dict[str, Any]] = {}
        for row in rows:
            ip = str(row.get("ip_address") or "")
            if ip in clean and ip not in by_ip:
                by_ip[ip] = self._serialize_lookup(row)
        return by_ip
