"""Phase 09.7 Reports service: generation, preview, PDF (ReportLab), CSV (formula-safe), and history."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import re
from typing import Any
import uuid
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database.repositories.supabase_repository import SupabaseRepository
from services.dashboard_service import DashboardService
from services.incident_management_service import IncidentManagementService
from services.log_analysis_service import LogAnalysisService
from services.recommendation_service import RecommendationService
from services.risk_assessment_service import RiskAssessmentService
from services.threat_detection_service import ThreatDetectionService

VALID_REPORT_TYPES = {
    "SECURITY_OVERVIEW": "Security Overview Report",
    "LOG_ANALYSIS": "Log Analysis Report",
    "THREAT_DETECTION": "Threat Detection Report",
    "RISK_ASSESSMENT": "Risk Assessment Report",
    "RECOMMENDATIONS": "Recommendations Report",
    "INCIDENT_MANAGEMENT": "Incident Summary Report",
}
REPORT_TYPE_ALIASES = {
    "INCIDENT_SUMMARY": "INCIDENT_MANAGEMENT",
}
VALID_EXPORT_FORMATS = ("PDF", "CSV")
VALID_DATE_PRESETS = ("24h", "7d", "30d", "custom")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value: Any) -> str:
    """Prevent CSV formula injection by prefixing dangerous leading characters."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip()
    if stripped and stripped[0] in FORMULA_PREFIXES:
        return f"'{text}"
    if text and text[0] in FORMULA_PREFIXES:
        return f"'{text}"
    return text


def _safe_filename(name: str, ext: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(name or "report")).strip("._")
    return f"{cleaned or 'security_report'}.{ext.lower()}"


def _parse_iso_datetime(raw: str, end_of_day: bool = False) -> datetime:
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Date value cannot be empty.")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        suffix = "T23:59:59+00:00" if end_of_day else "T00:00:00+00:00"
        text = f"{text}{suffix}"
    else:
        text = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid date format '{raw}'. Use YYYY-MM-DD or ISO-8601.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resolve_date_range(filters: dict[str, Any]) -> tuple[datetime, datetime, str]:
    preset = str(filters.get("date_range") or "7d").strip().lower()
    if preset not in VALID_DATE_PRESETS:
        raise ValueError(f"date_range must be one of {VALID_DATE_PRESETS}.")

    now = datetime.now(timezone.utc)
    if preset == "24h":
        return now - timedelta(hours=24), now, "24h"
    if preset == "7d":
        return now - timedelta(days=7), now, "7d"
    if preset == "30d":
        return now - timedelta(days=30), now, "30d"

    start_raw = filters.get("start_date")
    end_raw = filters.get("end_date")
    if not start_raw or not end_raw:
        raise ValueError("start_date and end_date are required for custom date range.")
    start_dt = _parse_iso_datetime(str(start_raw), end_of_day=False)
    end_dt = _parse_iso_datetime(str(end_raw), end_of_day=True)
    if start_dt > end_dt:
        raise ValueError("start_date cannot be later than end_date.")
    return start_dt, end_dt, "custom"


def _in_range(ts_value: Any, start_dt: datetime, end_dt: datetime) -> bool:
    if not ts_value:
        return True
    try:
        dt = _parse_iso_datetime(str(ts_value))
        return start_dt <= dt <= end_dt
    except ValueError:
        return True


class ReportService:
    """Generates, previews, exports (PDF/CSV), and manages user-scoped SOC security reports."""

    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        dashboard_service: DashboardService | None = None,
        log_service: LogAnalysisService | None = None,
        threat_service: ThreatDetectionService | None = None,
        risk_service: RiskAssessmentService | None = None,
        rec_service: RecommendationService | None = None,
        incident_service: IncidentManagementService | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self.dashboard = dashboard_service or DashboardService(repo=self.repo)
        self.logs = log_service or LogAnalysisService(repo=self.repo)
        self.threats = threat_service or ThreatDetectionService(repo=self.repo)
        self.risks = risk_service or RiskAssessmentService(repo=self.repo)
        self.recs = rec_service or RecommendationService(repo=self.repo)
        self.incidents = incident_service or IncidentManagementService(repo=self.repo)

    def _actor_name(self, user_id: str) -> str:
        prof = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        if prof:
            return str(prof.get("full_name") or prof.get("email") or "SOC Analyst")
        return "SOC Analyst"

    def get_report_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        reports = self.repo.list_for_user("security_reports", user_id, filters=flt, limit=500, offset=0)
        threat_sum = self.threats.get_summary(user_id, log_set_id=log_set_id)
        inc_sum = self.incidents.get_summary(user_id, log_set_id=log_set_id)
        rec_sum = self.recs.get_summary(user_id, log_set_id=log_set_id)

        active_incidents = int(inc_sum.get("open_incidents", 0)) + int(
            inc_sum.get("in_progress_incidents", 0)
        )
        return {
            "reports_generated": len(reports),
            "events_analyzed": int(threat_sum.get("total_events", 0)),
            "active_incidents": active_incidents,
            "pending_recommendations": int(
                rec_sum.get("pending_log_sets")
                if rec_sum.get("pending_log_sets") is not None
                else rec_sum.get("pending_actions", 0)
            ),
        }

    def _build_report_content(
        self,
        user_id: str,
        report_type: str,
        start_dt: datetime,
        end_dt: datetime,
        log_set_id: str | None = None,
        filters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Assemble real report metrics, charts, tabular findings, and limitations."""
        filters = filters or {}
        cls_filter = str(filters.get("classification") or "ALL").strip().upper()
        sev_filter = str(filters.get("severity") or "ALL").strip().upper()
        det_status_filter = str(filters.get("detection_status") or "ALL").strip().upper()
        if det_status_filter == "PENDING":
            det_status_filter = "PENDING_REVIEW"
        inc_status_filter = str(filters.get("incident_status") or "ALL").strip().upper()

        def _match_threat(t: dict[str, Any]) -> bool:
            if cls_filter == "SUSPICIOUS" and str(t.get("detection_status") or "").upper() != "SUSPICIOUS":
                return False
            if cls_filter in ("NORMAL", "BASELINE") and str(t.get("detection_status") or "").upper() == "SUSPICIOUS":
                return False
            if sev_filter != "ALL" and str(t.get("severity") or "").upper() != sev_filter:
                return False
            if det_status_filter != "ALL" and str(t.get("analyst_status") or "").upper() != det_status_filter:
                return False
            return True

        def _match_incident(i: dict[str, Any]) -> bool:
            if sev_filter != "ALL" and str(i.get("severity") or "").upper() != sev_filter:
                return False
            if inc_status_filter != "ALL" and str(i.get("status") or "").upper() != inc_status_filter:
                return False
            return True

        if report_type == "SECURITY_OVERVIEW":
            # Fetch each table once instead of invoking 4 module list_* methods (13 queries -> 5).
            flt = {"log_set_id": log_set_id} if log_set_id else None
            all_jobs = self.repo.list_for_user("log_analysis_jobs", user_id, filters=flt, limit=500, offset=0)
            all_alerts = self.repo.list_for_user("detection_alerts", user_id, filters=flt, limit=1000, offset=0)
            all_recs = self.repo.list_for_user("security_recommendations", user_id, filters=flt, limit=1000, offset=0)
            all_incs = self.repo.list_for_user("incidents", user_id, filters=flt, limit=1000, offset=0)
            all_parsed = self.repo.list_for_user("parsed_log_records", user_id, filters=flt, limit=1000, offset=0)

            jobs_by_id = {str(j["id"]): j for j in all_jobs if j.get("id")}
            alerts_by_id = {str(a["id"]): a for a in all_alerts if a.get("id")}
            parsed_by_key = {
                (str(r.get("analysis_job_id") or ""), str(r.get("record_id") or "")): r
                for r in all_parsed
                if r.get("analysis_job_id") and r.get("record_id")
            }

            jobs = [
                self.logs._serialize_job(j)
                for j in all_jobs
                if _in_range(j.get("created_at"), start_dt, end_dt)
            ]
            threats = [
                t
                for t in (
                    self.threats._serialize_detection(a, jobs_by_id, parsed_by_key)
                    for a in all_alerts
                    if _in_range(a.get("created_at") or a.get("event_timestamp"), start_dt, end_dt)
                )
                if _match_threat(t)
            ]
            recs = [
                r
                for r in (
                    self.recs._serialize_recommendation(r, alerts_by_id, jobs_by_id, parsed_by_key)
                    for r in all_recs
                    if _in_range(r.get("created_at"), start_dt, end_dt)
                )
                if (sev_filter == "ALL" or str(r.get("priority") or "").upper() == sev_filter)
            ]
            profile_names: dict[str, str | None] = {}
            incs = [
                i
                for i in (
                    self.incidents._serialize_incident(
                        i, alerts_by_id, jobs_by_id, parsed_by_key, profile_names=profile_names
                    )
                    for i in all_incs
                    if _in_range(i.get("created_at"), start_dt, end_dt)
                )
                if _match_incident(i)
            ]

            logs_processed = sum(int(j.get("records_processed") or 0) for j in jobs)
            suspicious = sum(1 for t in threats if t.get("detection_status") == "SUSPICIOUS")
            normal = sum(1 for t in threats if t.get("detection_status") == "BASELINE")
            open_inc = sum(1 for i in incs if i.get("status") in ("OPEN", "INVESTIGATING", "CONTAINED"))
            res_inc = sum(1 for i in incs if i.get("status") in ("RESOLVED", "CLOSED"))
            pending_rec = sum(1 for r in recs if r.get("status") in ("PENDING", "IN_PROGRESS"))

            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for t in threats:
                sev = str(t.get("severity") or "LOW").upper()
                sev_counts[sev] = sev_counts.get(sev, 0) + 1

            return {
                "executive_summary": (
                    f"During the selected reporting period, {logs_processed:,} log record(s) were processed across "
                    f"{len(jobs)} analysis job(s), yielding {len(threats)} evaluated event(s) "
                    f"({suspicious} suspicious, {normal} baseline/normal), {open_inc} active incident(s), "
                    f"and {pending_rec} pending recommendation(s)."
                ),
                "key_metrics": [
                    {"label": "Logs Processed", "value": logs_processed},
                    {"label": "Detected Events", "value": len(threats)},
                    {"label": "Suspicious Events", "value": suspicious},
                    {"label": "Baseline / Normal", "value": normal},
                    {"label": "Open / Active Incidents", "value": open_inc},
                    {"label": "Resolved / Closed Incidents", "value": res_inc},
                    {"label": "Pending Recommendations", "value": pending_rec},
                ],
                "charts": [
                    {
                        "title": "Severity Distribution",
                        "data": [{"name": k.title(), "count": v} for k, v in sev_counts.items()],
                    }
                ],
                "findings_columns": ["Timestamp", "Source IP", "Activity", "Severity", "Status", "Score"],
                "findings_rows": [
                    [
                        t.get("timestamp") or "",
                        t.get("source_ip") or "",
                        t.get("activity") or "",
                        t.get("severity") or "",
                        t.get("status_label") or "",
                        f"{t.get('confidence_pct', 0)}%",
                    ]
                    for t in threats[:200]
                ],
                "detected_threats_summary": [
                    {
                        "detection_id": t.get("detection_id") or "",
                        "timestamp": t.get("timestamp") or "",
                        "source_ip": t.get("source_ip") or "",
                        "activity": t.get("activity") or "",
                        "severity": t.get("severity") or "LOW",
                        "status_label": t.get("status_label") or "",
                        "confidence_pct": t.get("confidence_pct", 0),
                    }
                    for t in threats[:10]
                ],
                "incidents_summary": [
                    {
                        "incident_code": i.get("incident_code") or "",
                        "title": i.get("incident_title") or "",
                        "severity": i.get("severity") or "MEDIUM",
                        "status_label": i.get("status_label") or i.get("status") or "",
                        "assigned_analyst": i.get("assigned_analyst") or "Unassigned",
                        "created_at": i.get("created_at") or "",
                    }
                    for i in incs[:10]
                ],
                "recommendations_summary": [
                    {
                        "recommendation_id": r.get("recommendation_id") or "",
                        "title": r.get("title") or "",
                        "priority": r.get("priority") or "LOW",
                        "category": r.get("category") or "",
                        "status_label": r.get("status_label") or r.get("status") or "",
                    }
                    for r in recs[:10]
                ],
                "limitations": [
                    "Model suspicion scores reflect PU-Bagging ranking confidence, not calibrated attack probabilities.",
                    "Baseline/normal events represent unlabeled telemetry without confirmed benign ground truth.",
                ],
            }

        if report_type == "LOG_ANALYSIS":
            jobs = [
                j
                for j in self.logs.list_jobs(user_id, limit=500, offset=0, log_set_id=log_set_id).get("jobs", [])
                if _in_range(j.get("created_at"), start_dt, end_dt)
            ]
            total_parsed = sum(int(j.get("records_processed") or 0) for j in jobs)
            total_failed = sum(int(j.get("failed_records") or 0) for j in jobs)
            total_flagged = sum(int(j.get("records_flagged") or 0) for j in jobs)
            return {
                "executive_summary": (
                    f"Analyzed {len(jobs)} uploaded log file(s) containing {total_parsed + total_failed:,} record(s): "
                    f"{total_parsed:,} parsed successfully, {total_failed:,} malformed/rejected, and {total_flagged:,} flagged."
                ),
                "key_metrics": [
                    {"label": "Analysis Jobs", "value": len(jobs)},
                    {"label": "Parsed Records", "value": total_parsed},
                    {"label": "Malformed Records", "value": total_failed},
                    {"label": "Flagged Records", "value": total_flagged},
                ],
                "charts": [],
                "findings_columns": ["File Name", "Source", "Status", "Parsed", "Failed", "Flagged", "Processed At"],
                "findings_rows": [
                    [
                        j.get("dataset_name") or "",
                        j.get("source_label") or "",
                        j.get("status_label") or "",
                        int(j.get("records_processed") or 0),
                        int(j.get("failed_records") or 0),
                        int(j.get("records_flagged") or 0),
                        j.get("completed_at") or j.get("created_at") or "",
                    ]
                    for j in jobs
                ],
                "limitations": [
                    "Malformed records are preserved with parse errors without interrupting valid rows."
                ],
            }

        if report_type == "THREAT_DETECTION":
            threats = [
                t
                for t in self.threats.list_results(user_id, limit=1000, offset=0, log_set_id=log_set_id).get("results", [])
                if _in_range(t.get("created_at") or t.get("detected_at") or t.get("timestamp"), start_dt, end_dt)
                and _match_threat(t)
            ]
            suspicious = sum(1 for t in threats if t.get("detection_status") == "SUSPICIOUS")
            normal = sum(1 for t in threats if t.get("detection_status") == "BASELINE")
            sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for t in threats:
                sev = str(t.get("severity") or "LOW").upper()
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
            return {
                "executive_summary": (
                    f"Threat detection evaluated {len(threats)} event(s) using the PU-Bagging Random Forest, "
                    f"Isolation Forest, and Frequency Baseline pipeline, identifying {suspicious} suspicious event(s) "
                    f"and {normal} baseline observation(s)."
                ),
                "key_metrics": [
                    {"label": "Total Analyzed Events", "value": len(threats)},
                    {"label": "Suspicious Events", "value": suspicious},
                    {"label": "Baseline / Normal", "value": normal},
                    {"label": "High & Critical", "value": sev_counts["HIGH"] + sev_counts["CRITICAL"]},
                ],
                "charts": [
                    {
                        "title": "Detection Severity",
                        "data": [{"name": k.title(), "count": v} for k, v in sev_counts.items()],
                    }
                ],
                "findings_columns": ["Detection ID", "Timestamp", "Source IP", "Activity", "Method", "RF Score", "Severity", "Status"],
                "findings_rows": [
                    [
                        t.get("detection_id") or "",
                        t.get("timestamp") or "",
                        t.get("source_ip") or "",
                        t.get("activity") or "",
                        t.get("detection_method") or "",
                        t.get("suspicion_score") or 0.0,
                        t.get("severity") or "",
                        t.get("status_label") or "",
                    ]
                    for t in threats
                ],
                "limitations": [
                    "PU-Bagging Random Forest scores represent relative suspicion rankings, not calibrated attack probabilities.",
                    "Unlabeled/baseline events are not confirmed benign without analyst verification.",
                ],
            }

        if report_type == "RISK_ASSESSMENT":
            risks = [
                r
                for r in self.risks.list_results(user_id, limit=1000, offset=0, log_set_id=log_set_id).get("results", [])
                if _in_range(r.get("assessed_at"), start_dt, end_dt)
                and (sev_filter == "ALL" or str(r.get("risk_level") or "").upper() == sev_filter)
            ]
            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for r in risks:
                lvl = str(r.get("risk_level") or "LOW").upper()
                counts[lvl] = counts.get(lvl, 0) + 1
            return {
                "executive_summary": (
                    f"Risk assessment evaluated {len(risks)} event(s): {counts['CRITICAL']} Critical, "
                    f"{counts['HIGH']} High, {counts['MEDIUM']} Medium, and {counts['LOW']} Low operational priority."
                ),
                "key_metrics": [
                    {"label": "Total Assessed", "value": len(risks)},
                    {"label": "Critical Risk", "value": counts["CRITICAL"]},
                    {"label": "High Risk", "value": counts["HIGH"]},
                    {"label": "Medium Risk", "value": counts["MEDIUM"]},
                    {"label": "Low Risk", "value": counts["LOW"]},
                ],
                "charts": [
                    {
                        "title": "Risk Distribution",
                        "data": [{"name": k.title(), "count": v} for k, v in counts.items()],
                    }
                ],
                "findings_columns": ["Detection ID", "Event", "Source IP", "Risk Score", "Risk Level", "Method", "Assessed At"],
                "findings_rows": [
                    [
                        r.get("detection_id") or "",
                        r.get("event") or "",
                        r.get("source_ip") or "",
                        r.get("risk_score") or 0.0,
                        r.get("risk_level") or "",
                        r.get("detection_method") or "",
                        r.get("assessed_at") or "",
                    ]
                    for r in risks
                ],
                "limitations": [
                    "Operational risk levels combine multi-model tiers and observed behavioral evidence via RiskAssessmentEngine."
                ],
            }

        if report_type == "RECOMMENDATIONS":
            recs = [
                r
                for r in self.recs.list_recommendations(user_id, limit=1000, offset=0, log_set_id=log_set_id).get("recommendations", [])
                if _in_range(r.get("created_at"), start_dt, end_dt)
            ]
            prio_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            pending = 0
            completed = 0
            for r in recs:
                p = str(r.get("priority") or "LOW").upper()
                prio_counts[p] = prio_counts.get(p, 0) + 1
                if r.get("status") in ("PENDING", "IN_PROGRESS"):
                    pending += 1
                elif r.get("status") == "COMPLETED":
                    completed += 1
            return {
                "executive_summary": (
                    f"Generated {len(recs)} security recommendation(s) via SecurityRecommendationEngine: "
                    f"{pending} pending/in-progress and {completed} completed."
                ),
                "key_metrics": [
                    {"label": "Total Recommendations", "value": len(recs)},
                    {"label": "Pending / In Progress", "value": pending},
                    {"label": "Completed", "value": completed},
                    {"label": "Critical & High", "value": prio_counts["CRITICAL"] + prio_counts["HIGH"]},
                ],
                "charts": [
                    {
                        "title": "Priority Distribution",
                        "data": [{"name": k.title(), "count": v} for k, v in prio_counts.items()],
                    }
                ],
                "findings_columns": ["ID", "Title", "Priority", "Category", "Related Event", "Status", "Created At"],
                "findings_rows": [
                    [
                        r.get("recommendation_id") or "",
                        r.get("title") or "",
                        r.get("priority") or "",
                        r.get("category") or "",
                        r.get("related_event") or "",
                        r.get("status_label") or "",
                        r.get("created_at") or "",
                    ]
                    for r in recs
                ],
                "limitations": [
                    "Recommendations are derived strictly from observed detection evidence and SecurityRecommendationEngine rules."
                ],
            }

        # INCIDENT_MANAGEMENT
        incs = [
            i
            for i in self.incidents.list_incidents(user_id, limit=1000, offset=0, log_set_id=log_set_id).get("incidents", [])
            if _in_range(i.get("created_at"), start_dt, end_dt) and _match_incident(i)
        ]
        st_counts = {"OPEN": 0, "INVESTIGATING": 0, "RESOLVED": 0, "CLOSED": 0}
        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for i in incs:
            st = str(i.get("status") or "OPEN").upper()
            st_counts[st] = st_counts.get(st, 0) + 1
            sv = str(i.get("severity") or "MEDIUM").upper()
            sev_counts[sv] = sev_counts.get(sv, 0) + 1
        return {
            "executive_summary": (
                f"Tracked {len(incs)} security incident(s): {st_counts['OPEN']} Open, "
                f"{st_counts['INVESTIGATING']} In Progress, {st_counts['RESOLVED']} Resolved, and {st_counts['CLOSED']} Closed."
            ),
            "key_metrics": [
                {"label": "Total Incidents", "value": len(incs)},
                {"label": "Open", "value": st_counts["OPEN"]},
                {"label": "In Progress", "value": st_counts["INVESTIGATING"]},
                {"label": "Resolved", "value": st_counts["RESOLVED"]},
                {"label": "Closed", "value": st_counts["CLOSED"]},
            ],
            "charts": [
                {
                    "title": "Incident Status Distribution",
                    "data": [
                        {"name": "Open", "count": st_counts["OPEN"]},
                        {"name": "In Progress", "count": st_counts["INVESTIGATING"]},
                        {"name": "Resolved", "count": st_counts["RESOLVED"]},
                        {"name": "Closed", "count": st_counts["CLOSED"]},
                    ],
                }
            ],
            "findings_columns": ["Incident ID", "Title", "Severity", "Category", "Status", "Assigned", "Created At", "Updated At"],
            "findings_rows": [
                [
                    i.get("incident_code") or "",
                    i.get("incident_title") or "",
                    i.get("severity") or "",
                    i.get("category") or "",
                    i.get("status_label") or "",
                    i.get("assigned_analyst") or "",
                    i.get("created_at") or "",
                    i.get("updated_at") or "",
                ]
                for i in incs
            ],
            "limitations": [
                "Incident activity reflects analyst-recorded triage, notes, and backend-validated lifecycle transitions."
            ],
        }

    def generate_report(self, user_id: str, report_type: str, filters: dict[str, Any] | None = None) -> dict[str, Any]:
        raw_rt = str(report_type or "").strip().upper()
        rt_norm = REPORT_TYPE_ALIASES.get(raw_rt, raw_rt)
        if rt_norm not in VALID_REPORT_TYPES:
            raise ValueError(f"Unsupported report_type '{report_type}'. Must be one of {tuple(VALID_REPORT_TYPES)}.")

        filters = filters or {}
        export_fmt = str(filters.get("export_format") or "PDF").strip().upper()
        if export_fmt not in VALID_EXPORT_FORMATS:
            raise ValueError(f"export_format must be one of {VALID_EXPORT_FORMATS}.")

        start_dt, end_dt, preset = _resolve_date_range(filters)
        log_set_id = filters.get("log_set_id") or None
        content = self._build_report_content(
            user_id,
            rt_norm,
            start_dt,
            end_dt,
            log_set_id=log_set_id,
            filters=filters,
        )
        applied_filters = {
            "log_set_id": str(log_set_id) if log_set_id else "ALL",
            "classification": str(filters.get("classification") or "ALL").strip().upper(),
            "severity": str(filters.get("severity") or "ALL").strip().upper(),
            "detection_status": str(filters.get("detection_status") or "ALL").strip().upper(),
            "incident_status": str(filters.get("incident_status") or "ALL").strip().upper(),
        }
        content["applied_filters"] = applied_filters

        ext_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
        custom_name = (filters.get("report_name") or "").strip()
        report_name = custom_name or f"{VALID_REPORT_TYPES[rt_norm]} ({start_dt.strftime('%Y-%m-%d')} to {end_dt.strftime('%Y-%m-%d')})"
        actor = self._actor_name(user_id)

        report_payload: dict[str, Any] = {
            "user_id": user_id,
            "external_report_id": ext_id,
            "report_name": report_name,
            "report_type": rt_norm,
            "reporting_period_start": start_dt.isoformat(),
            "reporting_period_end": end_dt.isoformat(),
            "date_range_preset": preset,
            "export_format": export_fmt,
            "report_status": "GENERATED",
            "generated_by": actor,
            "report_metadata": {
                "type_label": VALID_REPORT_TYPES[rt_norm],
                "record_count": len(content.get("findings_rows", [])),
                "filters": applied_filters,
                **({"log_set_id": str(log_set_id)} if log_set_id else {}),
            },
            "report_content": content,
        }
        if log_set_id:
            report_payload["log_set_id"] = str(log_set_id)
        inserted = self.repo.insert_one("security_reports", report_payload)
        return {"report": self._serialize_report(inserted)}

    def _serialize_report(self, row: dict[str, Any]) -> dict[str, Any]:
        rt = str(row.get("report_type") or "SECURITY_OVERVIEW")
        return {
            "id": row.get("id"),
            "external_report_id": row.get("external_report_id") or row.get("id"),
            "report_name": row.get("report_name"),
            "report_type": rt,
            "report_type_label": VALID_REPORT_TYPES.get(rt, rt),
            "reporting_period_start": row.get("reporting_period_start"),
            "reporting_period_end": row.get("reporting_period_end"),
            "date_range_preset": row.get("date_range_preset") or "7d",
            "export_format": row.get("export_format") or "PDF",
            "report_status": row.get("report_status") or "GENERATED",
            "generated_by": row.get("generated_by") or "SOC Analyst",
            "report_metadata": row.get("report_metadata") or {},
            "report_content": row.get("report_content") or {},
            "created_at": row.get("created_at"),
        }

    def list_reports(
        self,
        user_id: str,
        report_type: str = "ALL",
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        rows = self.repo.list_for_user("security_reports", user_id, limit=500, offset=0)
        raw_rt = (report_type or "ALL").strip().upper()
        rt_norm = REPORT_TYPE_ALIASES.get(raw_rt, raw_rt)
        filtered = [
            self._serialize_report(r)
            for r in rows
            if rt_norm == "ALL" or str(r.get("report_type") or "").upper() == rt_norm
        ]
        return {
            "reports": filtered[offset : offset + limit],
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def get_report_details(self, report_id: str, user_id: str) -> dict[str, Any] | None:
        row = self.repo.get_by_id_for_user("security_reports", report_id, user_id)
        if row is None:
            return None
        return {"report": self._serialize_report(row)}

    def get_report_preview(self, report_id: str, user_id: str) -> dict[str, Any] | None:
        return self.get_report_details(report_id, user_id)

    def delete_report(self, report_id: str, user_id: str) -> bool:
        return self.repo.delete_for_user("security_reports", report_id, user_id)

    def export_report_csv(self, report_id: str, user_id: str) -> tuple[bytes, str] | None:
        details = self.get_report_details(report_id, user_id)
        if details is None:
            return None
        rpt = details["report"]
        content = rpt["report_content"]

        buf = io.StringIO()
        writer = csv.writer(buf)

        def write_row(cells: list[Any]) -> None:
            writer.writerow([_sanitize_csv_cell(c) for c in cells])

        # Section 1: Report Metadata & Executive Summary
        write_row(["Report ID", rpt.get("external_report_id") or ""])
        write_row(["Report Name", rpt.get("report_name") or ""])
        write_row(["Report Type", rpt.get("report_type_label") or ""])
        write_row([
            "Reporting Period",
            f"{str(rpt.get('reporting_period_start') or '')[:10]} to {str(rpt.get('reporting_period_end') or '')[:10]}",
        ])
        write_row(["Generated By", rpt.get("generated_by") or ""])
        write_row(["Executive Summary", content.get("executive_summary") or ""])
        writer.writerow([])

        # Section 2: Key Security Statistics
        metrics = content.get("key_metrics") or []
        if metrics:
            write_row(["Metric", "Value"])
            for m in metrics:
                write_row([m.get("label") or "", m.get("value")])
            writer.writerow([])

        # Section 3: Distribution Charts
        for chart in content.get("charts") or []:
            write_row([chart.get("title") or "Distribution", "Count"])
            for item in chart.get("data") or []:
                write_row([item.get("name") or "", item.get("count", 0)])
            writer.writerow([])

        # Section 4: Incident Information & Recommendations (when present)
        incidents_summary = content.get("incidents_summary") or []
        if incidents_summary:
            write_row(["Incident ID", "Title", "Severity", "Status", "Assigned Analyst"])
            for inc in incidents_summary:
                write_row([
                    inc.get("incident_code") or "",
                    inc.get("title") or "",
                    inc.get("severity") or "",
                    inc.get("status_label") or "",
                    inc.get("assigned_analyst") or "",
                ])
            writer.writerow([])

        recs_summary = content.get("recommendations_summary") or []
        if recs_summary:
            write_row(["Recommendation ID", "Title", "Priority", "Category", "Status"])
            for rec in recs_summary:
                write_row([
                    rec.get("recommendation_id") or "",
                    rec.get("title") or "",
                    rec.get("priority") or "",
                    rec.get("category") or "",
                    rec.get("status_label") or "",
                ])
            writer.writerow([])

        # Section 5: Detailed Findings
        cols = content.get("findings_columns") or []
        rows = content.get("findings_rows") or []
        if cols:
            write_row(cols)
        if rows:
            for row in rows:
                write_row(row)
        else:
            write_row(["No detailed records found in the selected reporting period."])

        filename = _safe_filename(rpt["external_report_id"], "csv")
        return buf.getvalue().encode("utf-8-sig"), filename

    def export_report_pdf(self, report_id: str, user_id: str) -> tuple[bytes, str] | None:
        details = self.get_report_details(report_id, user_id)
        if details is None:
            return None
        rpt = details["report"]
        content = rpt["report_content"]

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=letter,
            leftMargin=0.65 * inch,
            rightMargin=0.65 * inch,
            topMargin=0.75 * inch,
            bottomMargin=0.7 * inch,
            title=rpt["report_name"],
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CBLTitle",
            parent=styles["Heading1"],
            fontSize=18,
            textColor=colors.HexColor("#11152E"),
            spaceAfter=6,
        )
        heading_style = ParagraphStyle(
            "CBLHeading",
            parent=styles["Heading2"],
            fontSize=12,
            textColor=colors.HexColor("#4B2ED5"),
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "CBLBody",
            parent=styles["Normal"],
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#262947"),
        )
        cell_style = ParagraphStyle(
            "CBLCell",
            parent=styles["Normal"],
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#1F223D"),
        )

        story = [
            Paragraph("Cyber Black LogX — Security Operations Report", heading_style),
            Paragraph(xml_escape(str(rpt["report_name"] or "")), title_style),
            Paragraph(
                f"<b>Report ID:</b> {xml_escape(str(rpt['external_report_id']))} &nbsp;|&nbsp; "
                f"<b>Type:</b> {xml_escape(str(rpt['report_type_label']))} &nbsp;|&nbsp; "
                f"<b>Generated By:</b> {xml_escape(str(rpt['generated_by']))}",
                body_style,
            ),
            Paragraph(
                f"<b>Reporting Period:</b> {xml_escape(str(rpt['reporting_period_start'])[:10])} to "
                f"{xml_escape(str(rpt['reporting_period_end'])[:10])} &nbsp;|&nbsp; "
                f"<b>Generated At:</b> {xml_escape(str(rpt['created_at'] or '')[:19])} UTC",
                body_style,
            ),
            Spacer(1, 10),
            Paragraph("Executive Summary", heading_style),
            Paragraph(xml_escape(str(content.get("executive_summary") or "No summary available.")), body_style),
            Spacer(1, 8),
            Paragraph("Security Statistics", heading_style),
        ]

        metrics = content.get("key_metrics") or []
        if metrics:
            m_data = [["Metric", "Value"]] + [[str(m["label"]), str(m["value"])] for m in metrics]
            m_table = Table(m_data, colWidths=[3.8 * inch, 2.8 * inch])
            m_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#623BFF")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DCD9F5")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F7F6FF")]),
                        ("PADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            story.append(m_table)

        for chart in content.get("charts") or []:
            chart_rows = chart.get("data") or []
            if chart_rows:
                story.append(Spacer(1, 10))
                story.append(Paragraph(xml_escape(str(chart.get("title") or "Distribution")), heading_style))
                c_data = [["Category", "Count"]] + [
                    [str(item.get("name") or ""), str(item.get("count", 0))] for item in chart_rows
                ]
                c_table = Table(c_data, colWidths=[3.8 * inch, 2.8 * inch])
                c_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EAE7FF")),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, -1), 9),
                            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DCD9F5")),
                            ("PADDING", (0, 0), (-1, -1), 5),
                        ]
                    )
                )
                story.append(c_table)

        incidents_summary = content.get("incidents_summary") or []
        if incidents_summary:
            story.append(Spacer(1, 10))
            story.append(Paragraph("Incident Information", heading_style))
            inc_data = [[Paragraph(f"<b>{h}</b>", cell_style) for h in ("Incident ID", "Title", "Severity", "Status", "Assigned")]]
            for inc in incidents_summary:
                inc_data.append([
                    Paragraph(xml_escape(str(inc.get("incident_code") or "—")), cell_style),
                    Paragraph(xml_escape(str(inc.get("title") or "—")), cell_style),
                    Paragraph(xml_escape(str(inc.get("severity") or "—")), cell_style),
                    Paragraph(xml_escape(str(inc.get("status_label") or "—")), cell_style),
                    Paragraph(xml_escape(str(inc.get("assigned_analyst") or "Unassigned")), cell_style),
                ])
            inc_table = Table(inc_data, colWidths=[1.2 * inch, 2.5 * inch, 1.0 * inch, 1.1 * inch, 1.4 * inch], repeatRows=1)
            inc_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EAE7FF")), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DCD9F5")), ("PADDING", (0, 0), (-1, -1), 4)]))
            story.append(inc_table)

        recs_summary = content.get("recommendations_summary") or []
        if recs_summary:
            story.append(Spacer(1, 10))
            story.append(Paragraph("Recommendations", heading_style))
            rec_data = [[Paragraph(f"<b>{h}</b>", cell_style) for h in ("ID", "Title", "Priority", "Category", "Status")]]
            for rec in recs_summary:
                rec_data.append([
                    Paragraph(xml_escape(str(rec.get("recommendation_id") or "—")), cell_style),
                    Paragraph(xml_escape(str(rec.get("title") or "—")), cell_style),
                    Paragraph(xml_escape(str(rec.get("priority") or "—")), cell_style),
                    Paragraph(xml_escape(str(rec.get("category") or "—")), cell_style),
                    Paragraph(xml_escape(str(rec.get("status_label") or "—")), cell_style),
                ])
            rec_table = Table(rec_data, colWidths=[1.1 * inch, 2.5 * inch, 0.9 * inch, 1.6 * inch, 1.1 * inch], repeatRows=1)
            rec_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EAE7FF")), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DCD9F5")), ("PADDING", (0, 0), (-1, -1), 4)]))
            story.append(rec_table)

        cols = content.get("findings_columns") or []
        rows = content.get("findings_rows") or []
        story.append(Spacer(1, 10))
        story.append(Paragraph("Detailed Findings", heading_style))
        if cols and rows:
            col_count = len(cols)
            usable_width = 7.2 * inch
            col_w = usable_width / max(1, col_count)
            table_data = [[Paragraph(f"<b>{xml_escape(str(c))}</b>", cell_style) for c in cols]]
            for r in rows[:100]:
                table_data.append([Paragraph(xml_escape(str(val if val is not None else "—")), cell_style) for val in r])
            f_table = Table(table_data, colWidths=[col_w] * col_count, repeatRows=1)
            f_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EAE7FF")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#DCD9F5")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(f_table)
        else:
            story.append(Paragraph("No detailed records found in the selected reporting period.", body_style))

        limitations = content.get("limitations") or []
        if limitations:
            story.append(Spacer(1, 10))
            story.append(Paragraph("Data & Model Limitations", heading_style))
            for lim in limitations:
                story.append(Paragraph(f"• {lim}", body_style))

        def _draw_footer(canvas, doc_obj):
            canvas.saveState()
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#6B6E8A"))
            canvas.drawString(0.65 * inch, 0.42 * inch, "Cyber Black LogX — Confidential SOC Report")
            canvas.drawRightString(7.85 * inch, 0.42 * inch, f"Page {doc_obj.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
        filename = _safe_filename(rpt["external_report_id"], "pdf")
        return buf.getvalue(), filename
