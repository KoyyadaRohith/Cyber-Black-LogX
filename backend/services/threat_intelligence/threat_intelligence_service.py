"""Unified Threat Intelligence service (manual + automatic VirusTotal & AbuseIPDB enrichment)."""

from __future__ import annotations

import io
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config import BaseConfig
from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
from services.threat_intelligence.abuseipdb_service import AbuseIPDBService
from services.threat_intelligence.intelligence_cache_service import IntelligenceCacheService
from services.threat_intelligence.intelligence_normalizer import build_combined_assessment
from services.threat_intelligence.ip_validation_service import (
    extract_unique_ips_from_text,
    validate_indicator,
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
        lookup_status = str(row.get("lookup_status") or "FAILED")
        verdict = row.get("verdict") or combined.get("verdict") or "INSUFFICIENT DATA"
        if lookup_status == "SKIPPED_PRIVATE_IP":
            indicator_scope = "INTERNAL"
            classification = "INTERNAL_NETWORK_INDICATOR"
            display_verdict = "Internal Network"
            display_status = "Internal Network"
        elif lookup_status == "SKIPPED_RESERVED_IP":
            indicator_scope = "RESERVED"
            classification = "RESERVED_TEST_IP"
            display_verdict = "Reserved/Test IP"
            display_status = "Reserved/Test IP"
        elif lookup_status == "SKIPPED_QUOTA":
            indicator_scope = "PUBLIC"
            classification = "UNKNOWN"
            display_verdict = "Unknown"
            display_status = "Deferred (Quota)"
        elif lookup_status in ("FAILED", "UNAVAILABLE"):
            indicator_scope = "PUBLIC"
            classification = "UNKNOWN"
            display_verdict = "Unknown"
            display_status = "Unavailable"
        elif lookup_status == "PARTIAL":
            indicator_scope = "PUBLIC"
            classification = verdict
            display_verdict = verdict
            display_status = "Partial"
        elif lookup_status == "COMPLETED":
            indicator_scope = "PUBLIC"
            classification = verdict
            display_verdict = verdict
            display_status = "Completed"
        else:
            indicator_scope = "PUBLIC"
            classification = verdict
            display_verdict = verdict
            display_status = lookup_status.replace("_", " ").title()
        indicator_type = str(combined.get("indicator_type") or "ip").lower()
        vt_res = row.get("virustotal_result") or {}
        ab_res = row.get("abuseipdb_result") or {}

        vt_total_engines = None
        vt_detection_pct = None
        vt_detection_ratio = None
        if isinstance(vt_res, dict) and str(vt_res.get("status") or "").upper() == "COMPLETED":
            mal_n = vt_res.get("malicious")
            susp_n = vt_res.get("suspicious")
            harm_n = vt_res.get("harmless")
            undet_n = vt_res.get("undetected")
            if all(isinstance(x, (int, float)) for x in (mal_n, harm_n, undet_n)):
                total_eng = int(mal_n) + int(susp_n or 0) + int(harm_n) + int(undet_n)
                if total_eng > 0:
                    vt_total_engines = total_eng
                    vt_detection_pct = round((int(mal_n) / total_eng) * 100.0, 1)
                    vt_detection_ratio = f"{int(mal_n)}/{total_eng}"

        ab_confidence_score = None
        if isinstance(ab_res, dict) and str(ab_res.get("status") or "").upper() == "COMPLETED":
            raw_score = ab_res.get("abuse_confidence_score")
            if isinstance(raw_score, (int, float)):
                ab_confidence_score = int(raw_score)

        raw_verdict_upper = str(verdict or "").upper()
        if lookup_status in ("SKIPPED_PRIVATE_IP", "SKIPPED_RESERVED_IP", "SKIPPED_QUOTA", "FAILED", "UNAVAILABLE"):
            overall_verdict = "Unknown"
            overall_risk_level = "Unknown"
        elif raw_verdict_upper == "HIGHLY SUSPICIOUS":
            overall_verdict = "Malicious"
            overall_risk_level = "High"
        elif raw_verdict_upper == "SUSPICIOUS":
            overall_verdict = "Suspicious"
            overall_risk_level = "Medium"
        elif raw_verdict_upper in ("LOW RISK INDICATORS", "NO KNOWN MALICIOUS INDICATORS"):
            overall_verdict = "Low Risk"
            overall_risk_level = "Low"
        else:
            overall_verdict = "Unknown"
            overall_risk_level = "Unknown"

        return {
            "id": row.get("id"),
            "ip_address": row.get("ip_address", ""),
            "indicator": row.get("ip_address", ""),
            "indicator_type": indicator_type,
            "lookup_status": lookup_status,
            "display_status": display_status,
            "investigation_type": row.get("investigation_type") or row.get("lookup_type") or "manual",
            "indicator_scope": indicator_scope,
            "classification": classification,
            "display_verdict": display_verdict,
            "overall_verdict": overall_verdict,
            "overall_risk_level": overall_risk_level,
            "vt_detection_pct": vt_detection_pct,
            "vt_detection_ratio": vt_detection_ratio,
            "vt_total_engines": vt_total_engines,
            "ab_confidence_score": ab_confidence_score,
            "cached": cached,
            "providers": {
                "virustotal": row.get("virustotal_result") or {},
                "abuseipdb": row.get("abuseipdb_result") or {},
            },
            "combined_assessment": {
                "verdict": verdict,
                "display_verdict": display_verdict,
                "display_status": display_status,
                "classification": classification,
                "indicator_scope": indicator_scope,
                "indicator_type": indicator_type,
                "ip_category": combined.get("ip_category"),
                "category_label": combined.get("category_label"),
                "external_reputation": combined.get("external_reputation"),
                "confidence": combined.get("confidence"),
                "evidence": combined.get("evidence") or [],
                "limitations": combined.get("limitations") or [],
            },
            "related_alert_ids": row.get("related_alert_ids") or [],
            "related_incident_ids": row.get("related_incident_ids") or [],
            "analysis_job_id": row.get("analysis_job_id"),
            "log_set_id": row.get("log_set_id"),
            "queried_at": row.get("queried_at"),
            "expires_at": row.get("expires_at"),
        }

    def _find_related_records(self, user_id: str, ip_address: str) -> tuple[list[str], list[str]]:
        """Find user-owned detection alerts and incidents referencing this IP."""
        try:
            alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id)
        except Exception:
            alerts = []
        try:
            parsed = fetch_all_user_rows(self.repo, "parsed_log_records", user_id)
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
        existing_lookup_id: str | None = None,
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
        if existing_lookup_id:
            updated = self.repo.update_for_user(self.TABLE, existing_lookup_id, user_id, payload)
            if updated is not None:
                return updated
        return self.repo.insert_one(self.TABLE, payload)

    def lookup_ip(
        self,
        user_id: str,
        raw_ip: str,
        investigation_type: str = "manual",
        force_refresh: bool = False,
        analysis_job_id: str | None = None,
        log_set_id: str | None = None,
        existing_lookup_id: str | None = None,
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

            norm_ip = validation.normalized_ip or str(raw_ip).strip()
            if log_set_id and not existing_lookup_id:
                existing_rows = self.repo.list_for_user(
                    self.TABLE,
                    user_id,
                    filters={"ip_address": norm_ip, "log_set_id": log_set_id},
                    limit=1,
                    offset=0,
                )
                if existing_rows:
                    return self._serialize_lookup(existing_rows[0], cached=True)

            logger.info("ti_enrichment_skipped status=%s category=%s ip=%s", validation.status, validation.ip_category, norm_ip)
            is_private_cat = validation.ip_category == "PRIVATE_INTERNAL"
            if is_private_cat:
                disp_verdict = "INTERNAL NETWORK"
                disp_status = "Internal Network"
                classification = "INTERNAL_NETWORK_INDICATOR"
                scope = "INTERNAL"
            elif validation.ip_category in ("LOOPBACK", "LINK_LOCAL"):
                disp_verdict = validation.category_label
                disp_status = validation.category_label.title()
                classification = validation.ip_category
                scope = "INTERNAL"
            else:
                disp_verdict = validation.category_label
                disp_status = validation.category_label.title()
                classification = validation.ip_category
                scope = "RESERVED"

            skipped_combined = {
                "verdict": "INSUFFICIENT DATA",
                "display_verdict": disp_verdict,
                "display_status": disp_status,
                "classification": classification,
                "indicator_scope": scope,
                "ip_category": validation.ip_category,
                "category_label": validation.category_label,
                "external_reputation": "NOT ASSESSED",
                "confidence": "NOT ASSESSED",
                "evidence": [
                    validation.reason,
                    (
                        "Classified as an internal/private network indicator for SOC investigation; not counted as clean or malicious."
                        if scope == "INTERNAL"
                        else f"Classified as {validation.category_label}; excluded from external Threat Intelligence queries."
                    ),
                ],
                "limitations": [
                    "Private, loopback, link-local, documentation, multicast, unspecified, and reserved IP addresses are never sent to external Threat Intelligence APIs.",
                    "N/A does not indicate zero risk. Evaluate internal activity evidence separately.",
                ],
            }
            saved = self._persist_lookup(
                user_id=user_id,
                ip_address=norm_ip,
                investigation_type=investigation_type,
                lookup_status=validation.status,
                vt_result={"status": validation.status, "error": validation.reason},
                ab_result={"status": validation.status, "error": validation.reason},
                combined=skipped_combined,
                queried_at=queried_at,
                expires_at=None,
                analysis_job_id=analysis_job_id,
                log_set_id=log_set_id,
                existing_lookup_id=existing_lookup_id,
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
            with ThreadPoolExecutor(max_workers=2) as pool:
                vt_future = pool.submit(self.virustotal.lookup_ip, ip)
                ab_future = pool.submit(self.abuseipdb.lookup_ip, ip)
                vt_result = vt_future.result()
                ab_result = ab_future.result()
            lookup_status, combined = build_combined_assessment(vt_result, ab_result)
            if lookup_status in ("FAILED", "UNAVAILABLE"):
                combined["classification"] = "UNKNOWN"
                combined["display_verdict"] = "Unknown"
                combined["indicator_scope"] = "PUBLIC"
            else:
                combined["classification"] = combined.get("verdict")
                combined["display_verdict"] = combined.get("verdict")
                combined["indicator_scope"] = "PUBLIC"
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
                existing_lookup_id=existing_lookup_id,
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

        return self.lookup_indicator(
            user_id,
            existing["ip_address"],
            indicator_type=(existing.get("combined_assessment") or {}).get("indicator_type"),
            investigation_type=existing.get("lookup_type") or "manual",
            force_refresh=True,
            analysis_job_id=existing.get("analysis_job_id"),
            log_set_id=existing.get("log_set_id"),
            existing_lookup_id=existing.get("id"),
        )

    def lookup_indicator(
        self,
        user_id: str,
        raw_indicator: str,
        indicator_type: str | None = None,
        investigation_type: str = "manual",
        force_refresh: bool = False,
        analysis_job_id: str | None = None,
        log_set_id: str | None = None,
        existing_lookup_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate and investigate an IP, domain, URL, or file hash."""
        if investigation_type not in VALID_INVESTIGATION_TYPES:
            raise ValueError(f"investigation_type must be one of {VALID_INVESTIGATION_TYPES}.")

        validation = validate_indicator(raw_indicator, preferred_type=indicator_type)
        if validation.status == "INVALID_INDICATOR":
            raise ValueError(validation.reason)

        if validation.indicator_type == "ip":
            return self.lookup_ip(
                user_id,
                validation.normalized_value or raw_indicator,
                investigation_type=investigation_type,
                force_refresh=force_refresh,
                analysis_job_id=analysis_job_id,
                log_set_id=log_set_id,
                existing_lookup_id=existing_lookup_id,
            )

        norm_val = validation.normalized_value or str(raw_indicator).strip()
        ind_type = validation.indicator_type
        now_dt = datetime.now(timezone.utc)
        queried_at = now_dt.isoformat()

        if not force_refresh:
            cached = self.cache.get_valid_cached(user_id, norm_val)
            if cached is not None:
                return self._serialize_lookup(cached, cached=True)

        is_owner, evt = self.cache.acquire_inflight_slot(user_id, norm_val)
        if not is_owner:
            evt.wait(timeout=15.0)
            cached = self.cache.get_valid_cached(user_id, norm_val)
            if cached is not None:
                return self._serialize_lookup(cached, cached=True)

        try:
            vt_result = self.virustotal.lookup_indicator(norm_val, indicator_type=ind_type)
            ab_result = {
                "status": "NOT_APPLICABLE",
                "error": f"AbuseIPDB only supports IPv4/IPv6 addresses (indicator type: {ind_type}).",
            }
            lookup_status, combined = build_combined_assessment(vt_result, ab_result)
            combined["indicator_type"] = ind_type
            combined["indicator_scope"] = "PUBLIC"
            if lookup_status in ("FAILED", "UNAVAILABLE"):
                combined["classification"] = "UNKNOWN"
                combined["display_verdict"] = "Unknown"
            else:
                combined["classification"] = combined.get("verdict")
                combined["display_verdict"] = combined.get("verdict")

            expires_at = (
                (now_dt + timedelta(hours=self.cache_ttl_hours)).isoformat()
                if lookup_status in ("COMPLETED", "PARTIAL")
                else None
            )
            saved = self._persist_lookup(
                user_id=user_id,
                ip_address=norm_val,
                investigation_type=investigation_type,
                lookup_status=lookup_status,
                vt_result=vt_result,
                ab_result=ab_result,
                combined=combined,
                queried_at=queried_at,
                expires_at=expires_at,
                analysis_job_id=analysis_job_id,
                log_set_id=log_set_id,
                existing_lookup_id=existing_lookup_id,
            )
            return self._serialize_lookup(saved, cached=False)
        finally:
            if is_owner:
                self.cache.release_inflight_slot(user_id, norm_val, evt)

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

            cached = self.cache.get_valid_cached(user_id, ip)
            if cached is not None:
                enriched.append(self._serialize_lookup(cached, cached=True))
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
        rows = fetch_all_user_rows(self.repo, self.TABLE, user_id, filters=flt, order_by="queried_at")
        highly_suspicious = sum(1 for r in rows if r.get("verdict") == "HIGHLY SUSPICIOUS")
        suspicious = sum(1 for r in rows if r.get("verdict") == "SUSPICIOUS")
        partial = sum(1 for r in rows if r.get("lookup_status") == "PARTIAL")
        internal_count = sum(1 for r in rows if r.get("lookup_status") == "SKIPPED_PRIVATE_IP")
        reserved_count = sum(1 for r in rows if r.get("lookup_status") == "SKIPPED_RESERVED_IP")
        quota_skipped_count = sum(1 for r in rows if r.get("lookup_status") == "SKIPPED_QUOTA")
        unknown_count = sum(1 for r in rows if r.get("lookup_status") in ("FAILED", "UNAVAILABLE"))
        return {
            "total_lookups": len(rows),
            "highly_suspicious_count": highly_suspicious,
            "suspicious_count": suspicious,
            "partial_count": partial,
            "internal_count": internal_count,
            "reserved_count": reserved_count,
            "quota_skipped_count": quota_skipped_count,
            "unknown_count": unknown_count,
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
        rows = fetch_all_user_rows(
            self.repo,
            self.TABLE,
            user_id,
            filters=flt,
            order_by="queried_at",
            desc=True,
        )
        q = (search or "").strip().lower()
        filtered = []
        for r in rows:
            serialized = self._serialize_lookup(r)
            if verdict and verdict != "ALL":
                if verdict not in (r.get("verdict"), serialized.get("display_verdict")):
                    continue
            if status and status != "ALL" and r.get("lookup_status") != status:
                continue
            if q and not any(
                q in str(val or "").lower()
                for val in (
                    r.get("ip_address"),
                    r.get("verdict"),
                    serialized.get("display_verdict"),
                    serialized.get("display_status"),
                )
            ):
                continue
            filtered.append(serialized)

        total = len(filtered)
        page = filtered[offset : offset + limit]
        return {
            "count": total,
            "lookups": page,
        }

    def get_lookup_details(self, lookup_id: str, user_id: str) -> dict[str, Any] | None:
        row = self.repo.get_by_id_for_user(self.TABLE, lookup_id, user_id)
        if row is None:
            return None
        return self._serialize_lookup(row)

    def export_lookup_pdf(self, lookup_id: str, user_id: str) -> tuple[bytes, str] | None:
        """Render a single Threat Intelligence indicator lookup into a SOC PDF report."""
        item = self.get_lookup_details(lookup_id, user_id)
        if item is None:
            return None

        indicator = str(item.get("indicator") or item.get("ip_address") or "indicator")
        ind_type = str(item.get("indicator_type") or "ip").upper()
        vt = (item.get("providers") or {}).get("virustotal") or {}
        ab = (item.get("providers") or {}).get("abuseipdb") or {}
        combined = item.get("combined_assessment") or {}

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=letter,
            rightMargin=0.6 * inch,
            leftMargin=0.6 * inch,
            topMargin=0.6 * inch,
            bottomMargin=0.6 * inch,
            title=f"Threat Intelligence - {indicator}",
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "TITitle",
            parent=styles["Heading1"],
            fontSize=16,
            textColor=colors.HexColor("#11152E"),
            spaceAfter=6,
        )
        h2_style = ParagraphStyle(
            "TIH2",
            parent=styles["Heading2"],
            fontSize=12,
            textColor=colors.HexColor("#1E293B"),
            spaceBefore=10,
            spaceAfter=4,
        )
        body_style = ParagraphStyle(
            "TIBody",
            parent=styles["Normal"],
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#334155"),
        )

        story: list[Any] = [
            Paragraph("Cyber Black LogX — Threat Intelligence Indicator Report", title_style),
            Paragraph(
                f"Indicator: <b>{xml_escape(indicator)}</b> ({xml_escape(ind_type)})",
                body_style,
            ),
            Paragraph(
                f"Verdict: <b>{xml_escape(str(item.get('display_verdict') or 'Unknown'))}</b> | "
                f"Status: {xml_escape(str(item.get('display_status') or item.get('lookup_status') or ''))} | "
                f"Queried: {xml_escape(str(item.get('queried_at') or ''))}",
                body_style,
            ),
            Spacer(1, 10),
        ]

        summary_rows = [
            ["Field", "Value"],
            ["Indicator", indicator],
            ["Indicator Type", ind_type],
            ["Overall Verdict", str(item.get("display_verdict") or "Unknown")],
            ["Lookup Status", str(item.get("display_status") or item.get("lookup_status") or "")],
            ["Scope", str(item.get("indicator_scope") or "PUBLIC")],
            ["Related Alerts", str(len(item.get("related_alert_ids") or []))],
            ["Related Incidents", str(len(item.get("related_incident_ids") or []))],
        ]
        t_summary = Table(summary_rows, colWidths=[2.1 * inch, 5.1 * inch], repeatRows=1)
        t_summary.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#11152E")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ]
            )
        )
        story.extend([Paragraph("1. Overall Lookup Summary", h2_style), t_summary])

        vt_rows = [
            ["VirusTotal Field", "Value"],
            ["Status", str(vt.get("status") or "—")],
            ["Malicious Detections", str(vt.get("malicious") if vt.get("malicious") is not None else "—")],
            ["Suspicious Detections", str(vt.get("suspicious") if vt.get("suspicious") is not None else "—")],
            ["Harmless Detections", str(vt.get("harmless") if vt.get("harmless") is not None else "—")],
            ["Reputation", str(vt.get("reputation") if vt.get("reputation") is not None else "—")],
            ["AS Owner / Context", str(vt.get("as_owner") or vt.get("error") or "—")],
        ]
        t_vt = Table(vt_rows, colWidths=[2.1 * inch, 5.1 * inch], repeatRows=1)
        t_vt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ]
            )
        )
        story.extend([Paragraph("2. VirusTotal Intelligence", h2_style), t_vt])

        ab_rows = [
            ["AbuseIPDB Field", "Value"],
            ["Status", str(ab.get("status") or "—")],
            ["Abuse Confidence Score", f"{ab.get('abuse_confidence_score')}%" if ab.get("abuse_confidence_score") is not None else "—"],
            ["Total Reports", str(ab.get("total_reports") if ab.get("total_reports") is not None else "—")],
            ["ISP / Context", str(ab.get("isp") or ab.get("error") or "—")],
            ["Country", str(ab.get("country_code") or "—")],
        ]
        t_ab = Table(ab_rows, colWidths=[2.1 * inch, 5.1 * inch], repeatRows=1)
        t_ab.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ]
            )
        )
        story.extend([Paragraph("3. AbuseIPDB Intelligence", h2_style), t_ab])

        evidence = combined.get("evidence") or []
        if evidence:
            story.append(Paragraph("4. Supporting Evidence", h2_style))
            for ev in evidence:
                story.append(Paragraph(f"• {xml_escape(str(ev))}", body_style))

        limitations = combined.get("limitations") or []
        if limitations:
            story.append(Paragraph("5. Limitations & Notes", h2_style))
            for lim in limitations:
                story.append(Paragraph(f"• {xml_escape(str(lim))}", body_style))

        doc.build(story)
        safe_ind = re.sub(r"[^A-Za-z0-9._-]", "_", indicator).strip("._") or "indicator"
        return buf.getvalue(), f"threat_intelligence_{safe_ind}.pdf"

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

    def extract_log_set_indicators(
        self,
        user_id: str,
        log_set_id: str | None = None,
        suspicious_rows: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Extract and deduplicate unique indicators locally without calling external providers."""
        candidates: dict[str, dict[str, Any]] = {}

        def _register_ip(
            raw_val: str,
            event_ref: str | None = None,
            event_timestamp: str | None = None,
            event_type: str | None = None,
        ) -> None:
            v_res = validate_public_ip(raw_val)
            if v_res.status == "INVALID_IP":
                return
            ip = v_res.normalized_ip or str(raw_val).strip()
            entry = candidates.get(ip)
            if entry is None:
                if v_res.status == "SKIPPED_PRIVATE_IP":
                    scope = "INTERNAL"
                    label = "INTERNAL NETWORK" if v_res.ip_category == "PRIVATE_INTERNAL" else v_res.category_label
                elif v_res.status == "SKIPPED_RESERVED_IP":
                    scope = "RESERVED"
                    label = v_res.category_label
                else:
                    scope = "PUBLIC"
                    label = "Pending Investigation"
                entry = {
                    "ip_address": ip,
                    "validation_status": v_res.status,
                    "ip_category": v_res.ip_category,
                    "category_label": v_res.category_label,
                    "indicator_scope": scope,
                    "classification_label": label,
                    "overall_classification": label if not v_res.is_eligible else None,
                    "external_reputation": "NOT ASSESSED" if not v_res.is_eligible else None,
                    "confidence": "NOT ASSESSED" if not v_res.is_eligible else None,
                    "country": None,
                    "is_public": v_res.is_eligible,
                    "occurrence_count": 0,
                    "event_refs": [],
                    "latest_timestamp": None,
                    "event_type": None,
                    "internal_activity": None,
                }
                candidates[ip] = entry
            entry["occurrence_count"] += 1
            if event_ref and event_ref not in entry["event_refs"] and len(entry["event_refs"]) < 5:
                entry["event_refs"].append(event_ref)
            if event_timestamp:
                ts_str = str(event_timestamp).strip()
                if ts_str and (not entry["latest_timestamp"] or ts_str > entry["latest_timestamp"]):
                    entry["latest_timestamp"] = ts_str
            if event_type and not entry["event_type"]:
                et_str = str(event_type).strip()
                if et_str:
                    entry["event_type"] = et_str

        alerts: list[dict[str, Any]] = []
        parsed: list[dict[str, Any]] = []
        incidents: list[dict[str, Any]] = []
        parsed_by_key: dict[tuple[str, str], dict[str, Any]] = {}

        if suspicious_rows is not None:
            for row in suspicious_rows:
                ref = str(row.get("record_id") or "")
                ts_val = row.get("event_timestamp")
                et_val = row.get("event_type") or row.get("action")
                for field in ("source_ip", "destination_ip", "source_computer", "destination_computer"):
                    val = row.get(field)
                    if val:
                        _register_ip(str(val).strip(), ref, ts_val, et_val)
                for ext_ip in extract_unique_ips_from_text(row.get("message") or row.get("raw_content")):
                    _register_ip(ext_ip, ref, ts_val, et_val)
        elif log_set_id:
            alerts = fetch_all_user_rows(
                self.repo,
                "detection_alerts",
                user_id,
                filters={"log_set_id": log_set_id},
            )
            parsed = fetch_all_user_rows(
                self.repo,
                "parsed_log_records",
                user_id,
                filters={"log_set_id": log_set_id},
            )
            try:
                incidents = fetch_all_user_rows(
                    self.repo,
                    "incidents",
                    user_id,
                    filters={"log_set_id": log_set_id},
                )
            except Exception:
                incidents = []
            parsed_by_key = {
                (str(r.get("analysis_job_id") or ""), str(r.get("record_id") or "")): r
                for r in parsed
                if r.get("analysis_job_id") and r.get("record_id")
            }
            for rec in parsed:
                rid = str(rec.get("record_id") or "")
                ref = rid or str(rec.get("id") or "")
                ts_val = rec.get("event_timestamp")
                et_val = rec.get("event_type") or rec.get("action")
                for val in (
                    rec.get("source_ip"),
                    rec.get("destination_ip"),
                    rec.get("source_computer"),
                    rec.get("destination_computer"),
                ):
                    if val:
                        _register_ip(str(val).strip(), ref, ts_val, et_val)
                for ext_ip in extract_unique_ips_from_text(rec.get("message") or rec.get("raw_content")):
                    _register_ip(ext_ip, ref, ts_val, et_val)
            for alert in alerts:
                jid = str(alert.get("analysis_job_id") or "")
                rid = str(alert.get("record_id") or "")
                rec = parsed_by_key.get((jid, rid)) or {}
                ref = str(alert.get("external_alert_id") or rid or alert.get("id") or "")
                ts_val = rec.get("event_timestamp") or alert.get("event_timestamp")
                et_val = rec.get("event_type") or rec.get("action")
                for val in (
                    rec.get("source_ip"),
                    rec.get("destination_ip"),
                    rec.get("source_computer") or alert.get("source_computer"),
                    rec.get("destination_computer") or alert.get("destination_computer"),
                ):
                    if val:
                        _register_ip(str(val).strip(), ref, ts_val, et_val)
                for ext_ip in extract_unique_ips_from_text(rec.get("message") or rec.get("raw_content")):
                    _register_ip(ext_ip, ref, ts_val, et_val)

        # Build factual internal activity evidence strictly from actual persisted records (O(P + A))
        if log_set_id and (parsed or alerts):
            sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
            parsed_by_ip: dict[str, list[dict[str, Any]]] = {}
            for rec in parsed:
                src = str(rec.get("source_ip") or rec.get("source_computer") or "").strip()
                dst = str(rec.get("destination_ip") or rec.get("destination_computer") or "").strip()
                if src in candidates:
                    parsed_by_ip.setdefault(src, []).append(rec)
                if dst and dst != src and dst in candidates:
                    parsed_by_ip.setdefault(dst, []).append(rec)

            alerts_by_ip: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
            for alert in alerts:
                jid = str(alert.get("analysis_job_id") or "")
                rid = str(alert.get("record_id") or "")
                rec = parsed_by_key.get((jid, rid)) or {}
                src = str(rec.get("source_ip") or rec.get("source_computer") or alert.get("source_computer") or "").strip()
                dst = str(rec.get("destination_ip") or rec.get("destination_computer") or alert.get("destination_computer") or "").strip()
                if src in candidates:
                    alerts_by_ip.setdefault(src, []).append((alert, rec))
                if dst and dst != src and dst in candidates:
                    alerts_by_ip.setdefault(dst, []).append((alert, rec))

            incident_count_by_alert: dict[str, int] = {}
            for inc in incidents:
                sa_id = str(inc.get("source_alert_id") or "")
                if sa_id:
                    incident_count_by_alert[sa_id] = incident_count_by_alert.get(sa_id, 0) + 1

            for ip_k, item in candidates.items():
                ip_events = parsed_by_ip.get(ip_k, [])
                peers: set[str] = set()
                users: set[str] = set()
                failed_count = 0
                susp_success_count = 0

                for rec in ip_events:
                    src = str(rec.get("source_ip") or rec.get("source_computer") or "").strip()
                    dst = str(rec.get("destination_ip") or rec.get("destination_computer") or "").strip()
                    other = dst if src == ip_k else src
                    if other and other != ip_k:
                        peers.add(other)
                    u = str(rec.get("username") or "").strip()
                    if u:
                        users.add(u)
                    st = str(rec.get("status") or "").strip().lower()
                    if st in ("fail", "failed", "blocked", "denied", "rejected"):
                        failed_count += 1
                    elif st in ("success", "succeeded", "allowed") and str(rec.get("detection_status") or "").upper() == "SUSPICIOUS":
                        susp_success_count += 1

                related_alerts: list[dict[str, Any]] = []
                related_incidents_count = 0
                crit_n = high_n = med_n = susp_n = 0
                max_sev = "NONE"
                for alert, rec in alerts_by_ip.get(ip_k, []):
                    aid = str(alert.get("id") or "")
                    rid = str(alert.get("record_id") or "")
                    if aid:
                        related_incidents_count += incident_count_by_alert.get(aid, 0)
                    rl = str(alert.get("risk_level") or "LOW").upper()
                    ds = str(alert.get("detection_status") or "BASELINE").upper()
                    if ds == "SUSPICIOUS":
                        susp_n += 1
                    if rl == "CRITICAL":
                        crit_n += 1
                    elif rl == "HIGH":
                        high_n += 1
                    elif rl == "MEDIUM":
                        med_n += 1
                    if sev_rank.get(rl, 0) > sev_rank.get(max_sev, 0):
                        max_sev = rl
                    if len(related_alerts) < 10:
                        related_alerts.append(
                            {
                                "id": aid,
                                "alert_id": alert.get("external_alert_id") or aid,
                                "record_id": rid,
                                "risk_level": rl,
                                "detection_status": ds,
                                "categories": alert.get("detection_categories") or [],
                                "event_timestamp": rec.get("event_timestamp") or alert.get("event_timestamp"),
                            }
                        )

                findings: list[str] = []
                if failed_count > 0:
                    findings.append(f"{failed_count} failed or blocked connection/authentication event(s) observed.")
                if susp_success_count > 0:
                    findings.append(f"{susp_success_count} suspicious successful authentication/connection event(s) observed.")
                if crit_n + high_n > 0:
                    findings.append(f"{crit_n + high_n} HIGH/CRITICAL detection alert(s) reference this IP.")
                elif med_n > 0:
                    findings.append(f"{med_n} MEDIUM detection alert(s) reference this IP.")
                if len(peers) >= 2:
                    findings.append(f"Communicated with {len(peers)} distinct peer IP/host(s) in this Log Set.")
                if not findings and ip_events:
                    findings.append(f"{len(ip_events)} log event(s) observed with no elevated internal alert severity.")

                if max_sev == "NONE":
                    internal_risk = "NO OBSERVED ACTIVITY"
                else:
                    internal_risk = max_sev

                item["internal_activity"] = {
                    "total_events": len(ip_events),
                    "failed_logins": failed_count,
                    "suspicious_successful_logins": susp_success_count,
                    "suspicious_alerts_count": susp_n,
                    "critical_alerts_count": crit_n,
                    "high_alerts_count": high_n,
                    "medium_alerts_count": med_n,
                    "unique_peers": sorted(peers)[:10],
                    "unique_users": sorted(users)[:10],
                    "related_alerts": related_alerts,
                    "related_incidents_count": related_incidents_count,
                    "internal_risk_level": internal_risk,
                    "findings": findings,
                }

        # Attach any existing persisted lookups for this user/Log Set without triggering external calls
        existing_by_ip: dict[str, dict[str, Any]] = {}
        if log_set_id:
            ls_lookups = fetch_all_user_rows(
                self.repo,
                self.TABLE,
                user_id,
                filters={"log_set_id": log_set_id},
                order_by="queried_at",
                desc=True,
            )
            for row in ls_lookups:
                ip_k = str(row.get("ip_address") or "")
                if ip_k and ip_k not in existing_by_ip:
                    existing_by_ip[ip_k] = self._serialize_lookup(row)

        if candidates:
            all_ips = list(candidates.keys())
            cached_map = self.get_latest_for_ips(user_id, all_ips)
            for ip_k, item in candidates.items():
                lookup = existing_by_ip.get(ip_k) or cached_map.get(ip_k)
                item["lookup"] = lookup
                if item["is_public"] and lookup:
                    vt_p = (lookup.get("providers") or {}).get("virustotal") or {}
                    ab_p = (lookup.get("providers") or {}).get("abuseipdb") or {}
                    country_val = ab_p.get("country_code") or vt_p.get("country") or None
                    item["country"] = str(country_val).strip() if country_val else None
                    item["external_reputation"] = lookup.get("overall_verdict") or "Unknown"
                    ab_score = lookup.get("ab_confidence_score")
                    item["confidence"] = f"{ab_score}%" if isinstance(ab_score, (int, float)) else "NOT ASSESSED"
                    item["overall_classification"] = lookup.get("overall_verdict") or "Unknown"

        indicators = list(candidates.values())
        return {
            "log_set_id": log_set_id,
            "total_unique_ips": len(indicators),
            "enriched_count": sum(1 for i in indicators if i.get("lookup") is not None),
            "public_count": sum(1 for i in indicators if i["is_public"]),
            "internal_count": sum(1 for i in indicators if i["indicator_scope"] == "INTERNAL"),
            "reserved_count": sum(1 for i in indicators if i["indicator_scope"] == "RESERVED"),
            "auto_enrichment": "on_demand",
            "indicators": indicators,
            "results": [i["lookup"] for i in indicators if i.get("lookup")],
        }

    def get_log_set_logs(self, user_id: str, log_set_id: str) -> dict[str, Any]:
        """Return all individual parsed logs in a Log Set with their matched IP Threat Intelligence results."""
        parsed = fetch_all_user_rows(
            self.repo,
            "parsed_log_records",
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="row_number",
            desc=False,
        )
        ls_lookups = fetch_all_user_rows(
            self.repo,
            self.TABLE,
            user_id,
            filters={"log_set_id": log_set_id},
            order_by="queried_at",
            desc=True,
        )
        lookup_by_ip: dict[str, dict[str, Any]] = {}
        for row in ls_lookups:
            ip_k = str(row.get("ip_address") or "").strip()
            if ip_k and ip_k not in lookup_by_ip:
                lookup_by_ip[ip_k] = self._serialize_lookup(row)

        candidate_ips: list[str] = []
        for rec in parsed:
            for field in ("source_ip", "destination_ip", "source_computer", "destination_computer"):
                val = str(rec.get(field) or "").strip()
                if val and validate_public_ip(val).status != "INVALID_IP":
                    candidate_ips.append(val)
        cached_map = self.get_latest_for_ips(user_id, candidate_ips) if candidate_ips else {}

        logs_out: list[dict[str, Any]] = []
        for idx, rec in enumerate(parsed, start=1):
            related_ip = ""
            ip_scope = "UNKNOWN"
            for field in ("source_ip", "destination_ip", "source_computer", "destination_computer"):
                val = str(rec.get(field) or "").strip()
                if not val:
                    continue
                vres = validate_public_ip(val)
                if vres.status != "INVALID_IP":
                    related_ip = vres.normalized_ip or val
                    if vres.status == "SKIPPED_PRIVATE_IP":
                        ip_scope = "INTERNAL"
                    elif vres.status == "SKIPPED_RESERVED_IP":
                        ip_scope = "RESERVED"
                    else:
                        ip_scope = "PUBLIC"
                    break
            if not related_ip:
                extracted = extract_unique_ips_from_text(rec.get("message") or rec.get("raw_content"))
                if extracted:
                    related_ip = extracted[0]
                    vres = validate_public_ip(related_ip)
                    ip_scope = (
                        "INTERNAL"
                        if vres.status == "SKIPPED_PRIVATE_IP"
                        else "RESERVED"
                        if vres.status == "SKIPPED_RESERVED_IP"
                        else "PUBLIC"
                    )

            lookup = (lookup_by_ip.get(related_ip) or cached_map.get(related_ip)) if related_ip else None
            logs_out.append(
                {
                    "id": rec.get("id") or f"row-{idx}",
                    "row_number": rec.get("row_number") or idx,
                    "record_id": rec.get("record_id") or "",
                    "event_timestamp": rec.get("event_timestamp"),
                    "source_ip": rec.get("source_ip") or "",
                    "destination_ip": rec.get("destination_ip") or "",
                    "source_computer": rec.get("source_computer") or "",
                    "destination_computer": rec.get("destination_computer") or "",
                    "username": rec.get("username") or "",
                    "event_type": rec.get("event_type") or "",
                    "protocol": rec.get("protocol") or "",
                    "source_port": rec.get("source_port"),
                    "destination_port": rec.get("destination_port"),
                    "action": rec.get("action") or "",
                    "status": rec.get("status") or rec.get("action") or rec.get("parse_status") or "",
                    "detection_status": rec.get("detection_status") or "",
                    "risk_level": rec.get("risk_level") or "",
                    "message": rec.get("message") or "",
                    "raw_content": rec.get("raw_content") or "",
                    "related_ip": related_ip,
                    "ip_scope": ip_scope,
                    "lookup": lookup,
                }
            )

        return {
            "log_set_id": log_set_id,
            "total_logs": len(logs_out),
            "logs": logs_out,
        }

    def list_log_sets_summary(
        self,
        user_id: str,
        search: str = "",
        status: str = "ALL",
        sort: str = "newest",
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Return analysed Log Sets with exact total logs, suspicious logs, and unique IP count."""
        log_sets = fetch_all_user_rows(
            self.repo,
            "log_sets",
            user_id,
            order_by="created_at",
            desc=(sort != "oldest"),
        )
        parsed = fetch_all_user_rows(self.repo, "parsed_log_records", user_id)
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id)

        ips_by_set: dict[str, set[str]] = {}
        logs_by_set: dict[str, int] = {}
        for rec in parsed:
            sid = str(rec.get("log_set_id") or "")
            if not sid:
                continue
            logs_by_set[sid] = logs_by_set.get(sid, 0) + 1
            ip_set = ips_by_set.setdefault(sid, set())
            for field in ("source_ip", "destination_ip", "source_computer", "destination_computer"):
                val = str(rec.get(field) or "").strip()
                if val and validate_public_ip(val).status != "INVALID_IP":
                    ip_set.add(validate_public_ip(val).normalized_ip or val)
            for ext_ip in extract_unique_ips_from_text(rec.get("message") or rec.get("raw_content")):
                ip_set.add(ext_ip)

        suspicious_by_set: dict[str, int] = {}
        for alert in alerts:
            sid = str(alert.get("log_set_id") or "")
            if not sid:
                continue
            if str(alert.get("detection_status") or "").upper() == "SUSPICIOUS":
                suspicious_by_set[sid] = suspicious_by_set.get(sid, 0) + 1

        lookups = fetch_all_user_rows(
            self.repo,
            self.TABLE,
            user_id,
            order_by="queried_at",
            desc=True,
        )
        latest_verdict_by_ip: dict[str, str] = {}
        latest_verdict_by_set_ip: dict[tuple[str, str], str] = {}
        for row in lookups:
            ip_k = str(row.get("ip_address") or "").strip()
            if not ip_k:
                continue
            serialized = self._serialize_lookup(row)
            verdict_label = str(serialized.get("overall_verdict") or "Unknown")
            sid_k = str(row.get("log_set_id") or "")
            if sid_k and (sid_k, ip_k) not in latest_verdict_by_set_ip:
                latest_verdict_by_set_ip[(sid_k, ip_k)] = verdict_label
            if ip_k not in latest_verdict_by_ip:
                latest_verdict_by_ip[ip_k] = verdict_label

        q = (search or "").strip().lower()
        st_norm = (status or "ALL").strip().upper()
        filtered: list[dict[str, Any]] = []
        for ls in log_sets:
            sid = str(ls.get("id") or "")
            if not sid:
                continue
            ls_status = str(ls.get("status") or "COMPLETED").upper()
            # Display Log Sets that have completed log analysis (unless explicitly filtered)
            if st_norm == "ALL":
                if ls_status not in ("COMPLETED", "COMPLETED_WITH_WARNINGS"):
                    continue
            elif ls_status != st_norm:
                continue

            name = str(ls.get("name") or "Log Set")
            if q and q not in name.lower():
                continue

            total_logs = int(ls.get("total_records") or logs_by_set.get(sid, 0))
            suspicious_logs = suspicious_by_set.get(sid, 0)
            ip_set = ips_by_set.get(sid, set())
            unique_ip_count = len(ip_set)
            malicious_ip_count = 0
            suspicious_ip_count = 0
            for ip_k in ip_set:
                v = latest_verdict_by_set_ip.get((sid, ip_k)) or latest_verdict_by_ip.get(ip_k)
                if v == "Malicious":
                    malicious_ip_count += 1
                elif v == "Suspicious":
                    suspicious_ip_count += 1
            filtered.append(
                {
                    "id": sid,
                    "name": name,
                    "status": ls_status,
                    "total_logs": total_logs,
                    "suspicious_logs": suspicious_logs,
                    "unique_ip_count": unique_ip_count,
                    "malicious_ip_count": malicious_ip_count,
                    "suspicious_ip_count": suspicious_ip_count,
                    "analysis_date": ls.get("updated_at") or ls.get("created_at"),
                }
            )

        total = len(filtered)
        return {
            "log_sets": filtered[offset : offset + limit],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
