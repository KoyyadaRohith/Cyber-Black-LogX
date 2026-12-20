"""Phase 09.4 Risk Assessment service reusing Phase 05 RiskAssessmentEngine and detection_alerts."""

from __future__ import annotations

from typing import Any

from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
from services.threat_detection.risk_assessor import RiskAssessmentEngine
from services.threat_detection_service import (
    _derive_activity,
    _derive_detection_method,
    _format_event_time,
)


def _format_risk_label(risk_level: str | None) -> str:
    norm = str(risk_level or "LOW").upper()
    if norm == "CRITICAL":
        return "Critical"
    if norm == "HIGH":
        return "High"
    if norm == "MEDIUM":
        return "Medium"
    return "Low"


def _build_risk_factors(alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Derive risk factors strictly from actual stored evidence and model findings."""
    factors: list[dict[str, Any]] = []
    evidence = alert.get("evidence") or []
    for ev in evidence:
        if isinstance(ev, dict):
            factors.append(
                {
                    "factor": ev.get("feature") or "Observed indicator",
                    "value": ev.get("observed_value"),
                    "reason": ev.get("description") or "Supporting behavioral evidence observed.",
                }
            )

    rf_score = float(alert.get("random_forest_suspicion_score") or 0.0)
    if rf_score >= 0.9:
        factors.append(
            {
                "factor": "PU-Bagging RF Suspicion Score",
                "value": f"{round(rf_score * 100, 1)} / 100",
                "reason": "High model suspicion score (>= 0.90 threshold).",
            }
        )
    elif rf_score >= 0.5:
        factors.append(
            {
                "factor": "PU-Bagging RF Suspicion Score",
                "value": f"{round(rf_score * 100, 1)} / 100",
                "reason": "Moderate model suspicion score (>= 0.50 threshold).",
            }
        )

    iso_score = float(alert.get("isolation_forest_anomaly_score") or 0.0)
    if iso_score >= 0.5:
        factors.append(
            {
                "factor": "Isolation Forest Anomaly Score",
                "value": round(iso_score, 4),
                "reason": "Elevated unsupervised anomaly score relative to baseline telemetry.",
            }
        )

    if alert.get("model_disagreement"):
        factors.append(
            {
                "factor": "Model Disagreement",
                "value": "True",
                "reason": "Supervised PU-Bagging and unsupervised Isolation Forest models diverged; review supporting features.",
            }
        )

    return factors


def _build_risk_explanation(alert: dict[str, Any], risk_level: str) -> str:
    strength = str(alert.get("evidence_strength") or "BASELINE").replace("_", " ").lower()
    rf_pct = round(float(alert.get("random_forest_suspicion_score") or 0.0) * 100, 1)
    if risk_level in ("CRITICAL", "HIGH"):
        return (
            f"Assigned {risk_level} operational risk based on {strength} evidence "
            f"and a PU-Bagging Random Forest suspicion score of {rf_pct}/100."
        )
    if risk_level == "MEDIUM":
        return (
            f"Assigned MEDIUM operational risk due to {strength} findings "
            f"with a suspicion score of {rf_pct}/100."
        )
    return (
        f"Assigned LOW operational risk ({strength}); suspicion score {rf_pct}/100 "
        "remains within baseline telemetry thresholds."
    )


class RiskAssessmentService:
    """Provides Risk Assessment summary, distribution, results, and factor details."""

    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def _load_user_context(
        self,
        user_id: str,
        log_set_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[tuple[str, str], dict[str, Any]]]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        jobs = fetch_all_user_rows(self.repo, "log_analysis_jobs", user_id, filters=flt)
        parsed_rows = fetch_all_user_rows(self.repo, "parsed_log_records", user_id, filters=flt)

        jobs_by_id = {str(j["id"]): j for j in jobs if j.get("id")}
        parsed_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        for row in parsed_rows:
            jid = str(row.get("analysis_job_id") or "")
            rid = str(row.get("record_id") or "")
            if jid and rid:
                parsed_by_key[(jid, rid)] = row
        return alerts, jobs_by_id, parsed_by_key

    def _serialize_assessment(
        self,
        alert: dict[str, Any],
        jobs_by_id: dict[str, dict[str, Any]],
        parsed_by_key: dict[tuple[str, str], dict[str, Any]],
    ) -> dict[str, Any]:
        jid = str(alert.get("analysis_job_id") or "")
        rid = str(alert.get("record_id") or "")
        job = jobs_by_id.get(jid)
        parsed_rec = parsed_by_key.get((jid, rid))

        rf_score = float(alert.get("random_forest_suspicion_score") or 0.0)
        rf_pct = round(rf_score * 100, 1)
        domain_app = str(alert.get("domain_applicability") or "APPLICABLE")
        if alert.get("composite_risk_score") is not None:
            risk_score = round(float(alert["composite_risk_score"]), 1)
            risk_level = RiskAssessmentEngine.map_score_to_level(risk_score)
            methodology_ver = str(alert.get("risk_methodology_version") or RiskAssessmentEngine.METHODOLOGY_VERSION)
        else:
            # Preserve legacy v1 records untouched until approved backfill is applied
            risk_score = rf_pct
            risk_level = str(alert.get("risk_level") or "LOW").upper()
            methodology_ver = str(alert.get("risk_methodology_version") or "v1.0.0-legacy")

        return {
            "id": alert.get("id"),
            "detection_id": alert.get("external_alert_id") or alert.get("id"),
            "event": _derive_activity(alert, parsed_rec),
            "source_ip": (parsed_rec or {}).get("source_ip") or alert.get("source_computer") or "—",
            "destination_ip": (parsed_rec or {}).get("destination_ip") or alert.get("destination_computer") or None,
            "source_log_file": (job or {}).get("dataset_name") or None,
            "risk_score": risk_score,
            "rf_suspicion_score_pct": rf_pct,
            "suspicion_score": round(rf_score, 4),
            "anomaly_score": round(float(alert.get("isolation_forest_anomaly_score") or 0.0), 4),
            "frequency_baseline_score": alert.get("frequency_baseline_score"),
            "risk_methodology_version": methodology_ver,
            "domain_applicability": domain_app,
            "risk_level": risk_level,
            "risk_label": _format_risk_label(risk_level),
            "evidence_strength": alert.get("evidence_strength") or "BASELINE",
            "detection_method": _derive_detection_method(alert),
            "assessed_at": alert.get("created_at") or _format_event_time(alert, parsed_rec),
            "event_timestamp": _format_event_time(alert, parsed_rec),
            "supporting_evidence": alert.get("evidence") or [],
            "risk_factors": _build_risk_factors(alert),
            "risk_explanation": _build_risk_explanation(alert, risk_level),
            "recommended_priority": RiskAssessmentEngine.RECOMMENDED_ACTIONS.get(
                risk_level,
                RiskAssessmentEngine.RECOMMENDED_ACTIONS["LOW"],
            ),
            "analyst_status": alert.get("analyst_status") or "PENDING_REVIEW",
        }

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        critical = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "CRITICAL")
        high = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "HIGH")
        medium = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "MEDIUM")
        low = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "LOW")

        return {
            "total_assessed": len(alerts),
            "high_risk_count": high + critical,
            "critical_count": critical,
            "high_only_count": high,
            "medium_risk_count": medium,
            "low_risk_count": low,
        }

    def get_distribution(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        alerts = fetch_all_user_rows(self.repo, "detection_alerts", user_id, filters=flt)
        total = len(alerts)
        critical = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "CRITICAL")
        high = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "HIGH")
        medium = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "MEDIUM")
        low = sum(1 for a in alerts if str(a.get("risk_level", "")).upper() == "LOW")

        high_total = high + critical

        def pct(val: int) -> float:
            return round((val / total) * 100, 1) if total > 0 else 0.0

        # Score bands matching PU-Bagging RF suspicion_thresholds (0.5 and 0.9)
        low_band = 0
        med_band = 0
        high_band = 0
        for a in alerts:
            score_pct = float(a.get("random_forest_suspicion_score") or 0.0) * 100.0
            if score_pct >= 90.0:
                high_band += 1
            elif score_pct >= 50.0:
                med_band += 1
            else:
                low_band += 1

        return {
            "total": total,
            "critical_count": critical,
            "high_only_count": high,
            "severity_distribution": [
                {"name": "High Risk", "key": "HIGH", "count": high_total, "percentage": pct(high_total)},
                {"name": "Medium Risk", "key": "MEDIUM", "count": medium, "percentage": pct(medium)},
                {"name": "Low Risk", "key": "LOW", "count": low, "percentage": pct(low)},
            ],
            "score_bands": [
                {"range": "0 - 49 (Low Tier)", "severity": "Low", "count": low_band},
                {"range": "50 - 89 (Medium Tier)", "severity": "Medium", "count": med_band},
                {"range": "90 - 100 (High Tier)", "severity": "High", "count": high_band},
            ],
        }

    def list_results(
        self,
        user_id: str,
        search: str = "",
        risk_level: str = "ALL",
        method: str = "ALL",
        sort_by: str = "risk_score",
        sort_dir: str = "desc",
        limit: int = 20,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        alerts, jobs_by_id, parsed_by_key = self._load_user_context(user_id, log_set_id=log_set_id)
        items = [self._serialize_assessment(a, jobs_by_id, parsed_by_key) for a in alerts]

        q = (search or "").strip().lower()
        rl_norm = (risk_level or "ALL").strip().upper()
        method_norm = (method or "ALL").strip().upper()

        filtered = []
        for item in items:
            if rl_norm != "ALL":
                if rl_norm == "HIGH_CRITICAL":
                    if item["risk_level"] not in ("HIGH", "CRITICAL"):
                        continue
                elif item["risk_level"] != rl_norm:
                    continue
            if method_norm != "ALL":
                if method_norm == "ML_RULES" and not item["detection_method"].startswith("ML + Rules"):
                    continue
                if method_norm == "ML_ONLY" and not item["detection_method"].startswith("ML ("):
                    continue
            if q:
                haystack = " ".join(
                    str(item.get(k) or "")
                    for k in (
                        "detection_id",
                        "event",
                        "source_ip",
                        "destination_ip",
                        "source_log_file",
                        "detection_method",
                    )
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(item)

        reverse = (sort_dir or "desc").lower() != "asc"
        if sort_by == "assessed_at":
            filtered.sort(key=lambda x: str(x.get("assessed_at") or ""), reverse=reverse)
        else:
            filtered.sort(key=lambda x: float(x.get("risk_score") or 0.0), reverse=reverse)

        return {
            "results": filtered[offset : offset + limit],
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def get_result_details(self, assessment_id: str, user_id: str) -> dict[str, Any] | None:
        alert = self.repo.get_by_id_for_user("detection_alerts", assessment_id, user_id)
        if alert is None:
            candidates = self.repo.list_for_user(
                "detection_alerts",
                user_id,
                filters={"external_alert_id": assessment_id},
                limit=1,
            )
            alert = candidates[0] if candidates else None
        if alert is None:
            return None

        _, jobs_by_id, parsed_by_key = self._load_user_context(user_id)
        return {"assessment": self._serialize_assessment(alert, jobs_by_id, parsed_by_key)}
