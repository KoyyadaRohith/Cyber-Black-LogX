"""Phase 09.7 Reports service: generation, preview, PDF (ReportLab), CSV (formula-safe), and history."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import re
from typing import Any
import uuid
from xml.sax.saxutils import escape as xml_escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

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
            try:
                all_ti = self.repo.list_for_user("threat_intelligence_lookups", user_id, filters=flt, limit=500, offset=0)
            except Exception:
                all_ti = []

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

            # Deduplicate Threat Intelligence lookups by IP (latest record wins)
            ti_by_ip: dict[str, dict[str, Any]] = {}
            for row in all_ti:
                ip_k = str(row.get("ip_address") or "").strip()
                if not ip_k or ip_k in ti_by_ip:
                    continue
                vt_r = row.get("virustotal_result") or {}
                ab_r = row.get("abuseipdb_result") or {}
                comb = row.get("combined_assessment") or {}
                status_u = str(row.get("lookup_status") or "").upper()
                is_priv = status_u in ("SKIPPED_PRIVATE_IP", "SKIPPED_RESERVED_IP")
                vt_text = (
                    f"{vt_r.get('malicious', 0)} mal / {vt_r.get('suspicious', 0)} susp"
                    if isinstance(vt_r, dict) and str(vt_r.get("status") or "").upper() == "COMPLETED"
                    else "N/A"
                )
                ab_text = (
                    f"{ab_r.get('abuse_confidence_score')}%"
                    if isinstance(ab_r, dict)
                    and str(ab_r.get("status") or "").upper() == "COMPLETED"
                    and isinstance(ab_r.get("abuse_confidence_score"), (int, float))
                    else "N/A"
                )
                raw_v = str(row.get("verdict") or "").upper()
                if is_priv:
                    verdict_label = str(comb.get("display_verdict") or "INTERNAL NETWORK")
                elif raw_v == "HIGHLY SUSPICIOUS":
                    verdict_label = "Malicious"
                elif raw_v == "SUSPICIOUS":
                    verdict_label = "Suspicious"
                elif raw_v in ("LOW RISK INDICATORS", "NO KNOWN MALICIOUS INDICATORS"):
                    verdict_label = "Low Risk"
                else:
                    verdict_label = "Unknown"
                ti_by_ip[ip_k] = {
                    "ip_address": ip_k,
                    "ip_category": str(comb.get("category_label") or ("PRIVATE / INTERNAL" if is_priv else "PUBLIC")),
                    "verdict": verdict_label,
                    "virustotal": vt_text,
                    "abuseipdb": ab_text,
                    "lookup_status": status_u or "PENDING",
                }
            ti_summary = list(ti_by_ip.values())[:50]
            malicious_ips = sum(1 for item in ti_summary if item["verdict"] == "Malicious")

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

            highest_risk = (
                "CRITICAL" if sev_counts["CRITICAL"] > 0
                else "HIGH" if sev_counts["HIGH"] > 0
                else "MEDIUM" if sev_counts["MEDIUM"] > 0
                else "LOW"
            )
            risk_rate_pct = round((suspicious / len(threats)) * 100.0, 1) if threats else 0.0

            conclusion_text = (
                f"Based on the analysed telemetry, the overall highest observed risk level is {highest_risk}, "
                f"with {suspicious} suspicious event(s) ({risk_rate_pct}% of {len(threats)} evaluated event(s)), "
                f"{malicious_ips} malicious public IP indicator(s) identified via Threat Intelligence, "
                f"{open_inc} active incident(s), and {pending_rec} pending recommendation(s). "
                + (
                    "Immediate SOC analyst triage is recommended for Critical/High findings and malicious external indicators."
                    if (sev_counts["CRITICAL"] > 0 or sev_counts["HIGH"] > 0 or malicious_ips > 0)
                    else "Continue routine security monitoring and retain baseline telemetry for ongoing auditing."
                )
            )

            return {
                "executive_summary": (
                    f"During the selected reporting period, {logs_processed:,} log record(s) were processed across "
                    f"{len(jobs)} analysis job(s), yielding {len(threats)} evaluated event(s) "
                    f"({suspicious} suspicious, {normal} baseline/normal), {len(ti_summary)} unique IP indicator(s) "
                    f"({malicious_ips} malicious), {open_inc} active incident(s), and {pending_rec} pending recommendation(s)."
                ),
                "conclusion": conclusion_text,
                "key_metrics": [
                    {"label": "Logs Processed", "value": logs_processed},
                    {"label": "Detected Events", "value": len(threats)},
                    {"label": "Suspicious Events", "value": suspicious},
                    {"label": "Baseline / Normal", "value": normal},
                    {"label": "Malicious IPs", "value": malicious_ips},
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
                "risk_assessment_summary": {
                    "highest_risk_level": highest_risk,
                    "risk_rate_pct": risk_rate_pct,
                    "critical_count": sev_counts["CRITICAL"],
                    "high_count": sev_counts["HIGH"],
                    "medium_count": sev_counts["MEDIUM"],
                    "low_count": sev_counts["LOW"],
                },
                "threat_intelligence_summary": ti_summary,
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
                    for t in threats[:50]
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
                    for i in incs[:50]
                ],
                "recommendations_summary": [
                    {
                        "recommendation_id": r.get("recommendation_id") or "",
                        "title": r.get("title") or "",
                        "priority": r.get("priority") or "LOW",
                        "category": r.get("category") or "",
                        "status_label": r.get("status_label") or r.get("status") or "",
                    }
                    for r in recs[:50]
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

        # Strict monochrome palette
        c_black = colors.HexColor("#111111")
        c_dark = colors.HexColor("#222222")
        c_body = colors.HexColor("#444444")
        c_muted = colors.HexColor("#777777")
        c_border = colors.HexColor("#D9D9D9")
        c_light = colors.HexColor("#E5E5E5")
        c_subtle = colors.HexColor("#F5F5F5")
        c_white = colors.HexColor("#FFFFFF")

        page_w, page_h = A4
        margin_x = 15 * mm
        margin_top = 19 * mm
        margin_bottom = 17 * mm
        usable_w = page_w - 2 * margin_x  # 180 mm

        report_id_str = str(rpt.get("external_report_id") or report_id)
        report_type_label = str(rpt.get("report_type_label") or "Security Overview Report")
        period_str = (
            f"{str(rpt.get('reporting_period_start') or '')[:10]} to "
            f"{str(rpt.get('reporting_period_end') or '')[:10]}"
        )
        gen_ts = f"{str(rpt.get('created_at') or '')[:19].replace('T', ' ')} UTC"
        generated_by = str(rpt.get("generated_by") or "SOC Analyst")

        class _NumberedCanvas(pdf_canvas.Canvas):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._saved_page_states: list[dict[str, Any]] = []

            def showPage(self):
                self._saved_page_states.append(dict(self.__dict__))
                self._startPage()

            def save(self):
                total_pages = len(self._saved_page_states)
                for state in self._saved_page_states:
                    self.__dict__.update(state)
                    self._draw_chrome(total_pages)
                    super().showPage()
                super().save()

            def _draw_chrome(self, total_pages: int) -> None:
                self.saveState()
                # Header
                self.setFont("Helvetica", 7.5)
                self.setFillColor(c_muted)
                self.drawString(margin_x, page_h - 11.5 * mm, "Cyber Black LogX  |  Security Assessment Report")
                self.drawRightString(page_w - margin_x, page_h - 11.5 * mm, report_type_label)
                self.setStrokeColor(c_border)
                self.setLineWidth(0.5)
                self.line(margin_x, page_h - 13.5 * mm, page_w - margin_x, page_h - 13.5 * mm)

                # Footer
                self.line(margin_x, 12.5 * mm, page_w - margin_x, 12.5 * mm)
                self.setFont("Helvetica", 7.5)
                self.setFillColor(c_muted)
                self.drawString(margin_x, 8.5 * mm, "CONFIDENTIAL — Cyber Black LogX")
                self.drawCentredString(page_w / 2.0, 8.5 * mm, f"Report ID: {report_id_str}")
                self.drawRightString(page_w - margin_x, 8.5 * mm, f"Page {self._pageNumber} of {total_pages}")
                self.restoreState()

        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=A4,
            leftMargin=margin_x,
            rightMargin=margin_x,
            topMargin=margin_top,
            bottomMargin=margin_bottom,
            title=str(rpt.get("report_name") or "Security Assessment Report"),
            author="Cyber Black LogX",
        )

        styles = getSampleStyleSheet()
        kicker_style = ParagraphStyle(
            "CBLKicker",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11,
            textColor=c_muted,
            spaceAfter=3,
        )
        title_style = ParagraphStyle(
            "CBLTitle",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            textColor=c_black,
            spaceAfter=4,
        )
        section_style = ParagraphStyle(
            "CBLSection",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=c_black,
            spaceBefore=12,
            spaceAfter=4,
            keepWithNext=True,
        )
        sub_style = ParagraphStyle(
            "CBLSub",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9.5,
            leading=12,
            textColor=c_dark,
            spaceBefore=6,
            spaceAfter=3,
            keepWithNext=True,
        )
        body_style = ParagraphStyle(
            "CBLBody",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=c_body,
        )
        small_muted_style = ParagraphStyle(
            "CBLSmallMuted",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=10.5,
            textColor=c_muted,
        )
        th_style = ParagraphStyle(
            "CBLTH",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10,
            textColor=c_black,
        )
        cell_style = ParagraphStyle(
            "CBLCell",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=7.8,
            leading=10,
            textColor=c_dark,
        )
        cell_right_style = ParagraphStyle(
            "CBLCellRight",
            parent=cell_style,
            alignment=2,
        )
        kpi_label_style = ParagraphStyle(
            "CBLKPILabel",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=7.2,
            leading=9.5,
            textColor=c_muted,
        )
        kpi_val_style = ParagraphStyle(
            "CBLKPIVal",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=17,
            leading=20,
            textColor=c_black,
        )
        sev_badge_dark = ParagraphStyle(
            "CBLSevDark",
            parent=cell_style,
            fontName="Helvetica-Bold",
            fontSize=7.2,
            textColor=c_white,
            alignment=1,
        )
        sev_badge_light = ParagraphStyle(
            "CBLSevLight",
            parent=cell_style,
            fontName="Helvetica-Bold",
            fontSize=7.2,
            textColor=c_black,
            alignment=1,
        )

        def _base_table_style() -> list[tuple]:
            return [
                ("BACKGROUND", (0, 0), (-1, 0), c_light),
                ("TEXTCOLOR", (0, 0), (-1, 0), c_black),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [c_white, c_subtle]),
                ("LINEABOVE", (0, 0), (-1, 0), 0.9, c_black),
                ("LINEBELOW", (0, 0), (-1, 0), 0.7, c_dark),
                ("LINEBELOW", (0, -1), (-1, -1), 0.7, c_black),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, c_border),
                ("BOX", (0, 0), (-1, -1), 0.45, c_border),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
            ]

        def _section_header(num: str, title: str) -> list[Any]:
            return [
                Paragraph(f"{num}  {xml_escape(title.upper())}", section_style),
                HRFlowable(width="100%", thickness=0.9, color=c_black, spaceAfter=6),
            ]

        def _sev_cell(sev_val: Any) -> tuple[Paragraph, colors.Color | None]:
            s = str(sev_val or "LOW").strip().upper()
            if s in ("CRITICAL", "HIGH"):
                return Paragraph(xml_escape(s), sev_badge_dark), c_black if s == "CRITICAL" else colors.HexColor("#333333")
            return Paragraph(xml_escape(s), sev_badge_light), c_light if s == "MEDIUM" else c_subtle

        story: list[Any] = []

        # ── Cover / Title Block ───────────────────────────────────────────────
        story.append(Paragraph("CYBER BLACK LOGX  •  SECURITY OPERATIONS REPORT", kicker_style))
        story.append(Paragraph("Security Assessment Report", title_style))
        story.append(
            Paragraph(
                xml_escape(str(rpt.get("report_name") or report_type_label)),
                ParagraphStyle("CBLSubtitle", parent=body_style, fontSize=11, textColor=c_body, spaceAfter=8),
            )
        )
        story.append(HRFlowable(width="100%", thickness=1.5, color=c_black, spaceAfter=8))

        meta_rows = [
            [
                Paragraph("<b>Report ID</b>", th_style),
                Paragraph(xml_escape(report_id_str), cell_style),
                Paragraph("<b>Report Type</b>", th_style),
                Paragraph(xml_escape(report_type_label), cell_style),
            ],
            [
                Paragraph("<b>Reporting Period</b>", th_style),
                Paragraph(xml_escape(period_str), cell_style),
                Paragraph("<b>Generated Timestamp</b>", th_style),
                Paragraph(xml_escape(gen_ts), cell_style),
            ],
            [
                Paragraph("<b>Generated By</b>", th_style),
                Paragraph(xml_escape(generated_by), cell_style),
                Paragraph("<b>Classification</b>", th_style),
                Paragraph("CONFIDENTIAL — Internal SOC Use", cell_style),
            ],
        ]
        meta_table = Table(
            meta_rows,
            colWidths=[34 * mm, 56 * mm, 36 * mm, 54 * mm],
        )
        meta_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), c_subtle),
                    ("BACKGROUND", (2, 0), (2, -1), c_subtle),
                    ("BOX", (0, 0), (-1, -1), 0.6, c_dark),
                    ("INNERGRID", (0, 0), (-1, -1), 0.35, c_border),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
                ]
            )
        )
        story.append(meta_table)
        story.append(Spacer(1, 10))

        # ── 1. Executive Summary & KPI Cards ──────────────────────────────────
        story.extend(_section_header("01", "Executive Summary"))
        metrics = content.get("key_metrics") or []
        if metrics:
            kpi_cells: list[list[Any]] = []
            row_buf: list[Any] = []
            for m in metrics:
                val_str = f"{m['value']:,}" if isinstance(m.get("value"), (int, float)) else str(m.get("value") if m.get("value") is not None else "—")
                cell_tbl = Table(
                    [
                        [Paragraph(xml_escape(str(m.get("label") or "").upper()), kpi_label_style)],
                        [Paragraph(xml_escape(val_str), kpi_val_style)],
                    ],
                    colWidths=[42 * mm],
                    rowHeights=[22, 25],
                )
                cell_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), c_subtle),
                            ("LINEABOVE", (0, 0), (-1, 0), 2.0, c_black),
                            ("BOX", (0, 0), (-1, -1), 0.45, c_border),
                            ("LEFTPADDING", (0, 0), (-1, -1), 7),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                            ("TOPPADDING", (0, 0), (-1, 0), 5),
                            ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                            ("TOPPADDING", (0, 1), (-1, 1), 1),
                            ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
                        ]
                    )
                )
                row_buf.append(cell_tbl)
                if len(row_buf) == 4:
                    kpi_cells.append(row_buf)
                    row_buf = []
            if row_buf:
                while len(row_buf) < 4:
                    row_buf.append("")
                kpi_cells.append(row_buf)

            kpi_grid = Table(kpi_cells, colWidths=[45 * mm] * 4)
            kpi_grid.setStyle(
                TableStyle(
                    [
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 0),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(kpi_grid)
            story.append(Spacer(1, 6))

        exec_text = str(content.get("executive_summary") or "No executive summary available.")
        story.append(Paragraph(xml_escape(exec_text), body_style))

        # ── 2. Security Overview & Monochrome Chart ───────────────────────────
        charts = content.get("charts") or []
        if charts:
            story.extend(_section_header("02", "Security Overview"))
            for chart in charts:
                chart_rows = chart.get("data") or []
                if not chart_rows:
                    continue
                cats = [str(item.get("name") or "") for item in chart_rows]
                vals = [int(item.get("count") or 0) for item in chart_rows]
                max_val = max(vals) if vals and max(vals) > 0 else 4

                drawing = Drawing(usable_w, 132)
                drawing.add(
                    String(
                        0,
                        118,
                        str(chart.get("title") or "Severity Distribution"),
                        fontName="Helvetica-Bold",
                        fontSize=9.5,
                        fillColor=c_black,
                    )
                )
                bc = VerticalBarChart()
                bc.x = 28
                bc.y = 20
                bc.height = 88
                bc.width = usable_w - 40
                bc.data = [vals]
                bc.categoryAxis.categoryNames = cats
                bc.categoryAxis.labels.fontName = "Helvetica"
                bc.categoryAxis.labels.fontSize = 8
                bc.categoryAxis.labels.fillColor = c_dark
                bc.categoryAxis.strokeColor = c_dark
                bc.valueAxis.valueMin = 0
                bc.valueAxis.valueMax = max_val + max(1, int(round(max_val * 0.25)))
                bc.valueAxis.labels.fontName = "Helvetica"
                bc.valueAxis.labels.fontSize = 7.5
                bc.valueAxis.labels.fillColor = c_muted
                bc.valueAxis.strokeColor = c_border
                bc.valueAxis.gridStrokeColor = c_light
                bc.valueAxis.visibleGrid = True
                bc.valueAxis.forceZero = True
                bc.barWidth = 22
                bc.barLabelFormat = "%d"
                bc.barLabels.nudge = 5
                bc.barLabels.fontName = "Helvetica-Bold"
                bc.barLabels.fontSize = 7.5
                bc.barLabels.fillColor = c_black
                bar_shades = [
                    colors.HexColor("#111111"),
                    colors.HexColor("#444444"),
                    colors.HexColor("#777777"),
                    colors.HexColor("#B5B5B5"),
                ]
                for idx in range(len(vals)):
                    bc.bars[(0, idx)].fillColor = bar_shades[idx % len(bar_shades)]
                    bc.bars[(0, idx)].strokeColor = c_black
                    bc.bars[(0, idx)].strokeWidth = 0.4
                drawing.add(bc)
                story.append(KeepTogether([drawing]))
                story.append(Spacer(1, 4))

        # ── 3. Threat Detection Findings ──────────────────────────────────────
        detected_threats = content.get("detected_threats_summary") or []
        story.extend(_section_header("03", "Threat Detection Findings"))
        if detected_threats:
            td_headers = ["Detection ID", "Source IP", "Activity", "Severity", "Status", "Score"]
            td_data: list[list[Any]] = [[Paragraph(h, th_style) for h in td_headers]]
            td_style_cmds = _base_table_style()
            for r_idx, t in enumerate(detected_threats, start=1):
                sev_para, sev_bg = _sev_cell(t.get("severity"))
                td_data.append(
                    [
                        Paragraph(xml_escape(str(t.get("detection_id") or "—")), cell_style),
                        Paragraph(xml_escape(str(t.get("source_ip") or "—")), cell_style),
                        Paragraph(xml_escape(str(t.get("activity") or "—")), cell_style),
                        sev_para,
                        Paragraph(xml_escape(str(t.get("status_label") or "—")), cell_style),
                        Paragraph(xml_escape(f"{t.get('confidence_pct', 0)}%"), cell_right_style),
                    ]
                )
                if sev_bg is not None:
                    td_style_cmds.append(("BACKGROUND", (3, r_idx), (3, r_idx), sev_bg))
                td_style_cmds.append(("VALIGN", (3, r_idx), (3, r_idx), "MIDDLE"))
            td_table = Table(
                td_data,
                colWidths=[31 * mm, 27 * mm, 66 * mm, 20 * mm, 20 * mm, 16 * mm],
                repeatRows=1,
            )
            td_table.setStyle(TableStyle(td_style_cmds))
            story.append(td_table)
        else:
            story.append(Paragraph("No threat detection findings were recorded during the selected reporting period.", body_style))

        # ── 4. Threat Intelligence ────────────────────────────────────────────
        ti_summary = content.get("threat_intelligence_summary") or []
        story.extend(_section_header("04", "Threat Intelligence"))
        if ti_summary:
            ti_headers = ["IP Address", "IP Category", "VirusTotal", "AbuseIPDB", "Verdict", "Lookup Status"]
            ti_data: list[list[Any]] = [[Paragraph(h, th_style) for h in ti_headers]]
            for ti in ti_summary:
                ti_data.append(
                    [
                        Paragraph(xml_escape(str(ti.get("ip_address") or "—")), cell_style),
                        Paragraph(xml_escape(str(ti.get("ip_category") or "PUBLIC")), cell_style),
                        Paragraph(xml_escape(str(ti.get("virustotal") or "N/A")), cell_style),
                        Paragraph(xml_escape(str(ti.get("abuseipdb") or "N/A")), cell_style),
                        Paragraph(xml_escape(str(ti.get("verdict") or "NOT ASSESSED")), cell_style),
                        Paragraph(xml_escape(str(ti.get("lookup_status") or "PENDING")), cell_style),
                    ]
                )
            ti_table = Table(
                ti_data,
                colWidths=[31 * mm, 33 * mm, 28 * mm, 22 * mm, 32 * mm, 34 * mm],
                repeatRows=1,
            )
            ti_table.setStyle(TableStyle(_base_table_style()))
            story.append(ti_table)
            story.append(Spacer(1, 3))
            story.append(
                Paragraph(
                    "Note: Private, loopback, link-local, documentation, multicast, unspecified, and reserved IP addresses "
                    "are never sent to external providers (VirusTotal / AbuseIPDB show N/A; external reputation is NOT ASSESSED). "
                    "Missing or skipped provider data does not indicate zero risk.",
                    small_muted_style,
                )
            )
        else:
            story.append(Paragraph("No Threat Intelligence lookups were recorded during the selected reporting period.", body_style))

        # ── 5. Risk Assessment ────────────────────────────────────────────────
        risk_summary = content.get("risk_assessment_summary") or {}
        story.extend(_section_header("05", "Risk Assessment"))
        if risk_summary:
            ra_data = [
                [Paragraph(h, th_style) for h in ("Highest Risk Level", "Suspicious Rate", "Critical", "High", "Medium", "Low")],
                [
                    Paragraph(f"<b>{xml_escape(str(risk_summary.get('highest_risk_level') or 'LOW'))}</b>", cell_style),
                    Paragraph(xml_escape(f"{risk_summary.get('risk_rate_pct', 0)}%"), cell_right_style),
                    Paragraph(xml_escape(str(risk_summary.get("critical_count", 0))), cell_right_style),
                    Paragraph(xml_escape(str(risk_summary.get("high_count", 0))), cell_right_style),
                    Paragraph(xml_escape(str(risk_summary.get("medium_count", 0))), cell_right_style),
                    Paragraph(xml_escape(str(risk_summary.get("low_count", 0))), cell_right_style),
                ],
            ]
            ra_table = Table(ra_data, colWidths=[40 * mm, 32 * mm, 27 * mm, 27 * mm, 27 * mm, 27 * mm])
            ra_table.setStyle(TableStyle(_base_table_style()))
            story.append(ra_table)
            story.append(Spacer(1, 3))
            story.append(
                Paragraph(
                    "Risk tiers are derived using the existing Cyber Black LogX RiskAssessmentEngine composite methodology. "
                    "PU-Bagging suspicion scores are ranking confidence signals, not calibrated attack probabilities.",
                    small_muted_style,
                )
            )
        else:
            story.append(Paragraph("No composite risk assessment summary is available for this report type.", body_style))

        # ── 6. Incident Management ────────────────────────────────────────────
        incidents_summary = content.get("incidents_summary") or []
        story.extend(_section_header("06", "Incident Management"))
        if incidents_summary:
            inc_headers = ["Incident ID", "Title", "Severity", "Status", "Assigned", "Created"]
            inc_data: list[list[Any]] = [[Paragraph(h, th_style) for h in inc_headers]]
            inc_cmds = _base_table_style()
            for r_idx, inc in enumerate(incidents_summary, start=1):
                sev_para, sev_bg = _sev_cell(inc.get("severity"))
                inc_data.append(
                    [
                        Paragraph(xml_escape(str(inc.get("incident_code") or "—")), cell_style),
                        Paragraph(xml_escape(str(inc.get("title") or "—")), cell_style),
                        sev_para,
                        Paragraph(xml_escape(str(inc.get("status_label") or "—")), cell_style),
                        Paragraph(xml_escape(str(inc.get("assigned_analyst") or "Unassigned")), cell_style),
                        Paragraph(xml_escape(str(inc.get("created_at") or "")[:10] or "—"), cell_style),
                    ]
                )
                if sev_bg is not None:
                    inc_cmds.append(("BACKGROUND", (2, r_idx), (2, r_idx), sev_bg))
                inc_cmds.append(("VALIGN", (2, r_idx), (2, r_idx), "MIDDLE"))
            inc_table = Table(
                inc_data,
                colWidths=[24 * mm, 58 * mm, 20 * mm, 24 * mm, 32 * mm, 22 * mm],
                repeatRows=1,
            )
            inc_table.setStyle(TableStyle(inc_cmds))
            story.append(inc_table)
        else:
            story.append(Paragraph("No incidents were recorded during the selected reporting period.", body_style))

        # ── 7. Recommendations (Ordered by Priority) ──────────────────────────
        recs_summary = content.get("recommendations_summary") or []
        prio_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_recs = sorted(
            recs_summary,
            key=lambda x: prio_order.get(str(x.get("priority") or "LOW").upper(), 4),
        )
        story.extend(_section_header("07", "Recommendations"))
        if sorted_recs:
            rec_headers = ["Rec ID", "Recommendation Title", "Priority", "Category", "Status"]
            rec_data: list[list[Any]] = [[Paragraph(h, th_style) for h in rec_headers]]
            rec_cmds = _base_table_style()
            for r_idx, rec in enumerate(sorted_recs, start=1):
                p_para, p_bg = _sev_cell(rec.get("priority"))
                rec_data.append(
                    [
                        Paragraph(xml_escape(str(rec.get("recommendation_id") or "—")), cell_style),
                        Paragraph(xml_escape(str(rec.get("title") or "—")), cell_style),
                        p_para,
                        Paragraph(xml_escape(str(rec.get("category") or "—")), cell_style),
                        Paragraph(xml_escape(str(rec.get("status_label") or "—")), cell_style),
                    ]
                )
                if p_bg is not None:
                    rec_cmds.append(("BACKGROUND", (2, r_idx), (2, r_idx), p_bg))
                rec_cmds.append(("VALIGN", (2, r_idx), (2, r_idx), "MIDDLE"))
            rec_table = Table(
                rec_data,
                colWidths=[30 * mm, 64 * mm, 20 * mm, 42 * mm, 24 * mm],
                repeatRows=1,
            )
            rec_table.setStyle(TableStyle(rec_cmds))
            story.append(rec_table)
        else:
            story.append(Paragraph("No security recommendations were generated during the selected reporting period.", body_style))

        # ── 8. Detailed Technical Evidence ────────────────────────────────────
        cols = content.get("findings_columns") or []
        rows = content.get("findings_rows") or []
        story.extend(_section_header("08", "Detailed Technical Evidence"))
        if cols and rows:
            col_count = len(cols)
            if col_count == 6:
                col_widths = [30 * mm, 25 * mm, 68 * mm, 19 * mm, 22 * mm, 16 * mm]
            else:
                col_widths = [usable_w / max(1, col_count)] * col_count
            ev_data: list[list[Any]] = [[Paragraph(xml_escape(str(c)), th_style) for c in cols]]
            for r in rows[:200]:
                ev_data.append(
                    [
                        Paragraph(
                            xml_escape(str(val if val not in (None, "") else "—")),
                            cell_right_style if (idx == col_count - 1 and str(val).endswith("%")) else cell_style,
                        )
                        for idx, val in enumerate(r)
                    ]
                )
            ev_table = Table(ev_data, colWidths=col_widths, repeatRows=1)
            ev_table.setStyle(TableStyle(_base_table_style()))
            story.append(ev_table)
        else:
            story.append(Paragraph("No detailed technical records found in the selected reporting period.", body_style))

        # ── 9. Conclusion & Model Limitations ─────────────────────────────────
        story.extend(_section_header("09", "Conclusion and Model Limitations"))
        conclusion_text = str(content.get("conclusion") or content.get("executive_summary") or "")
        if conclusion_text:
            story.append(Paragraph("Final Assessment", sub_style))
            story.append(Paragraph(xml_escape(conclusion_text), body_style))

        limitations = content.get("limitations") or []
        if limitations:
            story.append(Paragraph("Data & Model Limitations", sub_style))
            for lim in limitations:
                story.append(Paragraph(f"•  {xml_escape(str(lim))}", body_style))

        doc.build(story, canvasmaker=_NumberedCanvas)
        filename = _safe_filename(rpt["external_report_id"], "pdf")
        return buf.getvalue(), filename
