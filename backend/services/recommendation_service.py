"""Phase 09.5 Recommendations service reusing SecurityRecommendationEngine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
from services.alert_service import AlertService
from services.threat_detection_service import _derive_activity, _format_event_time

VALID_WORKFLOW_STATUSES = ("PENDING", "IN_PROGRESS", "COMPLETED", "DISMISSED")
STATUS_INPUT_MAP = {
    "PENDING": "PENDING",
    "IN_PROGRESS": "IN_PROGRESS",
    "IN PROGRESS": "IN_PROGRESS",
    "COMPLETED": "COMPLETED",
    "DISMISSED": "DISMISSED",
}
STATUS_LABEL_MAP = {
    "PENDING": "Pending",
    "IN_PROGRESS": "In Progress",
    "COMPLETED": "Completed",
    "DISMISSED": "Dismissed",
}
PRIORITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _derive_category(rec: dict[str, Any], alert: dict[str, Any] | None) -> str:
    rules = [str(r).upper() for r in (rec.get("matched_rule_ids") or [])]
    if any("NTLM" in r or "AUTH" in r for r in rules):
        return "Authentication"
    if any("DEST" in r or "LATERAL" in r for r in rules):
        return "Network Diversity"
    if any("FREQ" in r or "BRUTE" in r for r in rules):
        return "Frequency Anomaly"
    if any("DISAGREE" in r for r in rules):
        return "Model Disagreement"
    if alert and alert.get("detection_categories"):
        return str(alert["detection_categories"][0])
    return "Baseline Telemetry"


class RecommendationService:
    """Provides recommendation summary, distribution, listing, details, generation, and status updates."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        alert_service: AlertService | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.alert_service = alert_service or AlertService(repo=self.repo)

    def _load_context(
        self, user_id: str, log_set_id: str | None = None
    ) -> tuple[
        list[dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[tuple[str, str], dict[str, Any]],
    ]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        recs = fetch_all_user_rows(self.repo, "security_recommendations", user_id, filters=flt)
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        jobs = fetch_all_user_rows(self.repo, "log_analysis_jobs", user_id, filters=flt)
        parsed_rows = fetch_all_user_rows(self.repo, "parsed_log_records", user_id, filters=flt)

        alerts_by_id = {str(a["id"]): a for a in alerts if a.get("id")}
        jobs_by_id = {str(j["id"]): j for j in jobs if j.get("id")}
        parsed_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for row in parsed_rows:
            jid = str(row.get("analysis_job_id") or "")
            rid = str(row.get("record_id") or "")
            if jid and rid:
                parsed_by_key[(jid, rid)] = row
        return recs, alerts_by_id, jobs_by_id, parsed_by_key

    def _serialize_recommendation(
        self,
        rec: dict[str, Any],
        alerts_by_id: dict[str, dict[str, Any]],
        jobs_by_id: dict[str, dict[str, Any]],
        parsed_by_key: dict[tuple[str, str], dict[str, Any]],
    ) -> dict[str, Any]:
        alert = alerts_by_id.get(str(rec.get("alert_id") or ""))
        jid = str((alert or {}).get("analysis_job_id") or "")
        rid = str((alert or {}).get("record_id") or "")
        job = jobs_by_id.get(jid)
        parsed_rec = parsed_by_key.get((jid, rid))

        priority = str(rec.get("risk_level") or "LOW").upper()
        workflow_status = str(rec.get("workflow_status") or "PENDING").upper()
        if workflow_status not in VALID_WORKFLOW_STATUSES:
            workflow_status = "PENDING"

        source_ip = (parsed_rec or {}).get("source_ip") or (alert or {}).get("source_computer") or None
        related_event = _derive_activity(alert, parsed_rec) if alert else "Security Alert"

        return {
            "id": rec.get("id"),
            "recommendation_id": rec.get("external_recommendation_id") or rec.get("id"),
            "alert_id": rec.get("alert_id"),
            "analysis_job_id": rec.get("analysis_job_id") or (alert or {}).get("analysis_job_id"),
            "log_set_id": rec.get("log_set_id") or (alert or {}).get("log_set_id") or (job or {}).get("log_set_id"),
            "external_alert_id": (alert or {}).get("external_alert_id"),
            "title": rec.get("recommendation_title") or "Security Recommendation",
            "description": rec.get("reason") or "",
            "priority": priority,
            "priority_label": priority.title(),
            "recommendation_priority": rec.get("recommendation_priority") or priority,
            "category": _derive_category(rec, alert),
            "related_event": related_event,
            "source_ip": source_ip,
            "source_log_file": (job or {}).get("dataset_name"),
            "status": workflow_status,
            "status_label": STATUS_LABEL_MAP.get(workflow_status, "Pending"),
            "analyst_notes": rec.get("analyst_notes") or "",
            "matched_rule_ids": rec.get("matched_rule_ids") or [],
            "supporting_evidence": rec.get("supporting_evidence") or [],
            "investigation_steps": rec.get("investigation_steps") or [],
            "recommended_actions": rec.get("recommended_actions") or [],
            "prevention_guidance": rec.get("prevention_guidance") or [],
            "limitations": rec.get("limitations") or [],
            "model_findings": (
                {
                    "model_name": alert.get("model_name"),
                    "model_version": alert.get("model_version"),
                    "suspicion_score": alert.get("random_forest_suspicion_score"),
                    "anomaly_score": alert.get("isolation_forest_anomaly_score"),
                    "evidence_strength": alert.get("evidence_strength"),
                    "model_disagreement": alert.get("model_disagreement"),
                    "event_timestamp": _format_event_time(alert, parsed_rec),
                }
                if alert
                else None
            ),
            "created_at": rec.get("created_at"),
            "updated_at": rec.get("updated_at") or rec.get("created_at"),
        }

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        recs = fetch_all_user_rows(self.repo, "security_recommendations", user_id, filters=flt)
        critical = sum(1 for r in recs if str(r.get("risk_level", "")).upper() == "CRITICAL")
        high = sum(1 for r in recs if str(r.get("risk_level", "")).upper() == "HIGH")

        def _is_pending(r: dict[str, Any]) -> bool:
            st = str(r.get("workflow_status") or r.get("analyst_status") or "PENDING").upper()
            return st in ("PENDING", "PENDING_REVIEW", "IN_PROGRESS")

        pending_rows = sum(1 for r in recs if _is_pending(r))

        by_log_set: dict[str, list[dict[str, Any]]] = {}
        for r in recs:
            key = str(r.get("log_set_id") or r.get("id") or "")
            by_log_set.setdefault(key, []).append(r)

        pending_sets = sum(
            1 for grp in by_log_set.values() if any(_is_pending(r) for r in grp)
        )

        parsed_rows = fetch_all_user_rows(self.repo, "parsed_log_records", user_id, filters=flt)
        unique_ips: set[str] = set()
        for row in parsed_rows:
            for field in ("source_ip", "destination_ip"):
                val = str(row.get(field) or "").strip()
                if val and val not in ("-", "—", "null", "None"):
                    unique_ips.add(val)

        return {
            "total_recommendations": len(recs),
            "total_log_sets": len(by_log_set),
            "total_logs": len(parsed_rows) if parsed_rows else len(recs),
            "total_ips": len(unique_ips),
            "critical_count": critical,
            "high_count": high,
            "pending_actions": pending_rows,
            "pending_log_sets": pending_sets,
        }

    def get_priority_distribution(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        recs = fetch_all_user_rows(self.repo, "security_recommendations", user_id, filters=flt)
        total = len(recs)

        def count_for(level: str) -> int:
            return sum(1 for r in recs if str(r.get("risk_level", "")).upper() == level)

        def pct(c: int) -> float:
            return round((c / total) * 100, 1) if total > 0 else 0.0

        dist = []
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            c = count_for(level)
            dist.append(
                {
                    "priority": level.title(),
                    "key": level,
                    "count": c,
                    "percentage": pct(c),
                }
            )
        return {"total": total, "distribution": dist}

    def list_recommendations(
        self,
        user_id: str,
        search: str = "",
        priority: str = "ALL",
        status: str = "ALL",
        category: str = "ALL",
        sort_by: str = "priority",
        sort_dir: str = "desc",
        limit: int = 20,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        recs, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id, log_set_id=log_set_id)
        items = [
            self._serialize_recommendation(r, alerts_by_id, jobs_by_id, parsed_by_key)
            for r in recs
        ]

        q = (search or "").strip().lower()
        p_norm = (priority or "ALL").strip().upper()
        s_norm = (status or "ALL").strip().upper()
        s_norm = STATUS_INPUT_MAP.get(s_norm, s_norm)
        c_norm = (category or "ALL").strip().lower()

        filtered = []
        for item in items:
            if p_norm != "ALL" and item["priority"] != p_norm:
                continue
            if s_norm != "ALL" and item["status"] != s_norm:
                continue
            if c_norm != "all" and item["category"].lower() != c_norm:
                continue
            if q:
                haystack = " ".join(
                    str(item.get(k) or "")
                    for k in (
                        "recommendation_id",
                        "title",
                        "description",
                        "related_event",
                        "source_ip",
                        "category",
                    )
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(item)

        reverse = (sort_dir or "desc").lower() != "asc"
        if sort_by == "created_at":
            filtered.sort(key=lambda x: str(x.get("created_at") or ""), reverse=reverse)
        else:
            filtered.sort(
                key=lambda x: (
                    PRIORITY_ORDER.get(x["priority"], 0),
                    str(x.get("created_at") or ""),
                ),
                reverse=reverse,
            )

        return {
            "recommendations": filtered[offset : offset + limit],
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def get_recommendation_details(self, recommendation_id: str, user_id: str) -> dict[str, Any] | None:
        rec = self.repo.get_by_id_for_user("security_recommendations", recommendation_id, user_id)
        if rec is None:
            candidates = self.repo.list_for_user(
                "security_recommendations",
                user_id,
                filters={"external_recommendation_id": recommendation_id},
                limit=1,
            )
            rec = candidates[0] if candidates else None
        if rec is None:
            return None

        _, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id)
        return {
            "recommendation": self._serialize_recommendation(
                rec, alerts_by_id, jobs_by_id, parsed_by_key
            )
        }

    def update_recommendation_status(
        self,
        recommendation_id: str,
        user_id: str,
        status: str,
        analyst_notes: str | None = None,
    ) -> dict[str, Any] | None:
        norm = STATUS_INPUT_MAP.get(str(status or "").strip().upper())
        if norm not in VALID_WORKFLOW_STATUSES:
            raise ValueError(
                f"Invalid status '{status}'. Must be one of {VALID_WORKFLOW_STATUSES}."
            )

        existing = self.repo.get_by_id_for_user("security_recommendations", recommendation_id, user_id)
        if existing is None:
            existing = self.repo.get_by_id_for_user(
                "security_recommendations",
                recommendation_id,
                user_id,
                id_col="external_recommendation_id",
            )
        if existing is None:
            return None

        updates: dict[str, Any] = {
            "workflow_status": norm,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        if analyst_notes is not None:
            updates["analyst_notes"] = str(analyst_notes)[:2000]

        updated = self.repo.update_for_user(
            "security_recommendations",
            existing["id"],
            user_id,
            updates,
        )
        if updated is None:
            return None

        _, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id)
        return {
            "recommendation": self._serialize_recommendation(
                updated, alerts_by_id, jobs_by_id, parsed_by_key
            )
        }

    def bulk_update_status(
        self,
        user_id: str,
        recommendation_ids: list[str],
        status: str,
        analyst_notes: str | None = None,
    ) -> dict[str, Any]:
        """Bulk-update workflow_status for multiple user-owned recommendations."""
        if not isinstance(recommendation_ids, list) or not recommendation_ids:
            raise ValueError("recommendation_ids must be a non-empty list.")
        if len(recommendation_ids) > 500:
            raise ValueError("Bulk action supports at most 500 recommendations per request.")

        norm = STATUS_INPUT_MAP.get(str(status or "").strip().upper())
        if norm not in VALID_WORKFLOW_STATUSES:
            raise ValueError(
                f"Invalid status '{status}'. Must be one of {VALID_WORKFLOW_STATUSES}."
            )

        clean_ids: list[str] = []
        seen: set[str] = set()
        for raw in recommendation_ids:
            s = str(raw or "").strip()
            if s and s not in seen:
                seen.add(s)
                clean_ids.append(s)
        if not clean_ids:
            raise ValueError("No valid recommendation_ids provided.")

        now_iso = datetime.now(timezone.utc).isoformat()
        updates: dict[str, Any] = {"workflow_status": norm, "updated_at": now_iso}
        if analyst_notes is not None:
            updates["analyst_notes"] = str(analyst_notes)[:2000]

        succeeded_ids: list[str] = []
        failed: list[dict[str, str]] = []

        for rid in clean_ids:
            existing = self.repo.get_by_id_for_user("security_recommendations", rid, user_id)
            if existing is None:
                existing = self.repo.get_by_id_for_user(
                    "security_recommendations",
                    rid,
                    user_id,
                    id_col="external_recommendation_id",
                )
            if existing is None:
                failed.append({"id": rid, "reason": "Recommendation not found or access denied."})
                continue

            updated = self.repo.update_for_user(
                "security_recommendations",
                existing["id"],
                user_id,
                updates,
            )
            if updated is None:
                failed.append({"id": rid, "reason": "Unable to update recommendation."})
            else:
                succeeded_ids.append(str(existing["id"]))

        return {
            "status": norm,
            "requested_count": len(clean_ids),
            "succeeded_count": len(succeeded_ids),
            "failed_count": len(failed),
            "succeeded_ids": succeeded_ids,
            "failed": failed,
        }

    def generate_recommendations(
        self,
        user_id: str,
        alert_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate recommendations via SecurityRecommendationEngine without duplicating."""
        existing_recs = self.repo.list_for_user(
            "security_recommendations", user_id, limit=2000, offset=0
        )
        covered_alert_ids = {str(r.get("alert_id") or "") for r in existing_recs}

        if alert_id:
            alert = self.repo.get_by_id_for_user("detection_alerts", alert_id, user_id)
            if alert is None:
                raise LookupError(f"Alert '{alert_id}' not found")
            if str(alert["id"]) in covered_alert_ids:
                return {
                    "status": "SKIPPED_DUPLICATE",
                    "generated_count": 0,
                    "skipped_duplicates": 1,
                    "message": "Recommendation already exists for this alert.",
                }
            target_alerts = [alert]
            skipped = 0
        else:
            all_alerts = self.repo.list_for_user(
                "detection_alerts", user_id, limit=1000, offset=0
            )
            if not all_alerts:
                return {
                    "status": "NO_ALERTS",
                    "generated_count": 0,
                    "skipped_duplicates": 0,
                    "message": "No detection alerts available. Run Threat Detection first.",
                }
            target_alerts = [a for a in all_alerts if str(a["id"]) not in covered_alert_ids]
            skipped = len(all_alerts) - len(target_alerts)

        if not target_alerts:
            return {
                "status": "UP_TO_DATE",
                "generated_count": 0,
                "skipped_duplicates": skipped,
                "message": "All detection alerts already have recommendations.",
            }

        _, _, recommender = self.alert_service._engines()
        rec_payloads = []
        for alert_row in target_alerts:
            rec_input = {
                "alert_id": alert_row.get("external_alert_id") or alert_row["id"],
                "event_timestamp": alert_row["event_timestamp"],
                "risk_level": alert_row["risk_level"],
                "all_detected_patterns": alert_row.get("detection_categories", []),
                "supporting_evidence": alert_row.get("evidence", []),
                "model_disagreement": alert_row.get("model_disagreement", False),
                "analyst_status": alert_row.get("analyst_status", "PENDING_REVIEW"),
            }
            rec = recommender.recommend(rec_input)
            rec_payloads.append(
                {
                    "external_recommendation_id": rec["recommendation_id"],
                    "alert_id": alert_row["id"],
                    "user_id": user_id,
                    **({"log_set_id": alert_row["log_set_id"]} if alert_row.get("log_set_id") else {}),
                    "risk_level": rec["risk_level"],
                    "recommendation_priority": rec["recommendation_priority"],
                    "recommendation_title": rec["recommendation_title"],
                    "reason": rec["reason"],
                    "matched_rule_ids": rec["matched_rule_ids"],
                    "supporting_evidence": rec["supporting_evidence"],
                    "investigation_steps": rec["investigation_steps"],
                    "recommended_actions": rec["recommended_actions"],
                    "prevention_guidance": rec["prevention_guidance"],
                    "limitations": rec["limitations"],
                    "analyst_status": rec["analyst_status"],
                    "workflow_status": "PENDING",
                }
            )
        inserted_recs = self.repo.insert_many("security_recommendations", rec_payloads)
        generated = len(inserted_recs)

        return {
            "status": "COMPLETED",
            "generated_count": generated,
            "skipped_duplicates": skipped,
            "message": f"Generated {generated} recommendation(s) from eligible alerts.",
        }

    def list_grouped_for_log_set(
        self,
        user_id: str,
        log_set_id: str,
        search: str = "",
        priority: str = "ALL",
        status: str = "ALL",
    ) -> dict[str, Any]:
        """Return recommendations grouped under the parent Log Set with event evidence references."""
        recs, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id, log_set_id=log_set_id)
        serialized = [self._serialize_recommendation(r, alerts_by_id, jobs_by_id, parsed_by_key) for r in recs]

        groups: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
        for item in serialized:
            rule_sig = tuple(sorted(str(r) for r in (item.get("matched_rule_ids") or [])))
            key = (
                str(item.get("title") or "Security Recommendation"),
                str(item.get("category") or "General"),
                rule_sig,
            )
            grp = groups.get(key)
            if grp is None:
                rule_suffix = f"::{','.join(rule_sig)}" if rule_sig else ""
                grp = {
                    "id": item["id"],
                    "group_key": f"{key[0]}::{key[1]}{rule_suffix}",
                    "log_set_id": log_set_id,
                    "title": item["title"],
                    "category": item["category"],
                    "matched_rule_ids": list(rule_sig),
                    "description": item["description"],
                    "priority": item["priority"],
                    "priority_label": item["priority_label"],
                    "status": item["status"],
                    "status_label": item["status_label"],
                    "affected_events_count": 0,
                    "affected_ips": [],
                    "recommendation_ids": [],
                    "event_references": [],
                    "supporting_evidence": [],
                    "investigation_steps": item.get("investigation_steps") or [],
                    "recommended_actions": item.get("recommended_actions") or [],
                    "prevention_guidance": item.get("prevention_guidance") or [],
                    "limitations": item.get("limitations") or [],
                    "analysis_job_id": item.get("analysis_job_id"),
                    "created_at": item.get("created_at"),
                    "updated_at": item.get("updated_at"),
                    "_statuses": set(),
                }
                groups[key] = grp

            grp["affected_events_count"] += 1
            if item.get("id"):
                grp["recommendation_ids"].append(item["id"])
            if PRIORITY_ORDER.get(item["priority"], 0) > PRIORITY_ORDER.get(grp["priority"], 0):
                grp["priority"] = item["priority"]
                grp["priority_label"] = item["priority_label"]
            grp["_statuses"].add(item["status"])

            ip_val = item.get("source_ip")
            if ip_val and ip_val not in grp["affected_ips"]:
                grp["affected_ips"].append(ip_val)

            for ev in item.get("supporting_evidence") or []:
                if ev not in grp["supporting_evidence"] and len(grp["supporting_evidence"]) < 8:
                    grp["supporting_evidence"].append(ev)

            if len(grp["event_references"]) < 10:
                grp["event_references"].append(
                    {
                        "alert_id": item.get("alert_id"),
                        "external_alert_id": item.get("external_alert_id"),
                        "related_event": item.get("related_event"),
                        "source_ip": ip_val,
                        "source_log_file": item.get("source_log_file"),
                    }
                )

            if str(item.get("created_at") or "") > str(grp.get("created_at") or ""):
                grp["created_at"] = item.get("created_at")
            if str(item.get("updated_at") or "") > str(grp.get("updated_at") or ""):
                grp["updated_at"] = item.get("updated_at")

        result_groups: list[dict[str, Any]] = []
        q = (search or "").strip().lower()
        prio_norm = (priority or "ALL").strip().upper()
        status_norm = (status or "ALL").strip().upper()

        for grp in groups.values():
            st_set = grp.pop("_statuses")
            if "IN_PROGRESS" in st_set:
                g_status = "IN_PROGRESS"
            elif "PENDING" in st_set:
                g_status = "PENDING"
            elif "COMPLETED" in st_set:
                g_status = "COMPLETED"
            else:
                g_status = "DISMISSED"
            grp["status"] = g_status
            grp["status_label"] = STATUS_LABEL_MAP.get(g_status, "Pending")

            if prio_norm != "ALL" and grp["priority"] != prio_norm:
                continue
            if status_norm != "ALL" and grp["status"] != status_norm:
                continue
            if q:
                haystack = " ".join(
                    [
                        str(grp.get("title") or ""),
                        str(grp.get("category") or ""),
                        str(grp.get("description") or ""),
                        " ".join(grp.get("affected_ips") or []),
                    ]
                ).lower()
                if q not in haystack:
                    continue
            result_groups.append(grp)

        result_groups.sort(
            key=lambda x: (PRIORITY_ORDER.get(x["priority"], 0), x["affected_events_count"]),
            reverse=True,
        )

        # Build state-derived ordered investigation steps for the Log Set
        total_jobs = len(jobs_by_id)
        total_alerts = len(alerts_by_id)
        suspicious_alerts = sum(
            1 for a in alerts_by_id.values() if str(a.get("detection_status") or "").upper() == "SUSPICIOUS"
        )
        high_crit_alerts = sum(
            1 for a in alerts_by_id.values() if str(a.get("risk_level") or "").upper() in ("HIGH", "CRITICAL")
        )
        try:
            ti_rows = self.repo.list_for_user(
                "threat_intelligence_lookups",
                user_id,
                filters={"log_set_id": log_set_id},
                limit=500,
                offset=0,
            )
        except Exception:
            ti_rows = []
        try:
            inc_rows = self.repo.list_for_user(
                "incidents",
                user_id,
                filters={"log_set_id": log_set_id},
                limit=500,
                offset=0,
            )
        except Exception:
            inc_rows = []

        pending_groups = sum(1 for g in result_groups if g.get("status") in ("PENDING", "IN_PROGRESS"))
        completed_groups = sum(1 for g in result_groups if g.get("status") == "COMPLETED")
        open_incs = sum(
            1 for i in inc_rows if str(i.get("status") or "").upper() in ("OPEN", "INVESTIGATING", "CONTAINED")
        )

        investigation_workflow_steps = [
            {
                "step": 1,
                "title": "Verify Log Analysis Ingestion",
                "status": "COMPLETED" if total_jobs > 0 else "PENDING",
                "detail": f"{total_jobs} log file(s) ingested and parsed in this Log Set.",
            },
            {
                "step": 2,
                "title": "Review Threat Detection Findings",
                "status": "COMPLETED" if total_alerts > 0 else "PENDING",
                "detail": f"{total_alerts} detection event(s) evaluated ({suspicious_alerts} suspicious).",
            },
            {
                "step": 3,
                "title": "Prioritize High & Critical Risk Events",
                "status": "COMPLETED" if total_alerts > 0 else "PENDING",
                "detail": f"{high_crit_alerts} High/Critical risk event(s) identified by Risk Engine v2.0.0.",
            },
            {
                "step": 4,
                "title": "Optional External Threat Intelligence Verification",
                "status": "COMPLETED" if ti_rows else "OPTIONAL",
                "detail": (
                    f"{len(ti_rows)} indicator lookup(s) recorded for this Log Set."
                    if ti_rows
                    else "No manual external Threat Intelligence lookups executed yet."
                ),
            },
            {
                "step": 5,
                "title": "Execute Grouped SOC Recommendations",
                "status": (
                    "COMPLETED"
                    if result_groups and pending_groups == 0
                    else "IN_PROGRESS"
                    if completed_groups > 0
                    else "PENDING"
                ),
                "detail": f"{completed_groups} completed, {pending_groups} pending/in-progress recommendation group(s).",
            },
            {
                "step": 6,
                "title": "Escalate or Close Linked Incidents",
                "status": (
                    "COMPLETED"
                    if inc_rows and open_incs == 0
                    else "IN_PROGRESS"
                    if open_incs > 0
                    else "OPTIONAL"
                ),
                "detail": (
                    f"{len(inc_rows)} incident(s) linked ({open_incs} open/active)."
                    if inc_rows
                    else "No incidents escalated for this Log Set yet."
                ),
            },
        ]

        return {
            "log_set_id": log_set_id,
            "groups": result_groups,
            "total": len(result_groups),
            "total_underlying_events": len(serialized),
            "investigation_workflow_steps": investigation_workflow_steps,
        }

    def update_grouped_status(
        self,
        user_id: str,
        log_set_id: str,
        recommendation_ids: list[str],
        status: str,
        analyst_notes: str | None = None,
    ) -> dict[str, Any]:
        """Update workflow status for all recommendations in a Log Set group."""
        if not isinstance(recommendation_ids, list) or not recommendation_ids:
            raise ValueError("recommendation_ids must be a non-empty list.")
        return self.bulk_update_status(
            user_id=user_id,
            recommendation_ids=recommendation_ids,
            status=status,
            analyst_notes=analyst_notes,
        )
