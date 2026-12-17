"""Alert, Log Analysis, Threat Detection, and Recommendation persistence service.

Integrates Phase 04.6 inference, Phase 05 ThreatDetectionEngine + RiskAssessmentEngine,
and Phase 06 SecurityRecommendationEngine with Supabase PostgreSQL.
"""

from datetime import datetime, timezone
from pathlib import Path
import sys
import threading
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from database.repositories.supabase_repository import SupabaseRepository
from services.profile_service import ProfileService
from services.security_recommendations import SecurityRecommendationEngine
from services.threat_detection import RiskAssessmentEngine, ThreatDetectionEngine, build_alert_records

VALID_ANALYST_STATUSES = ("PENDING_REVIEW", "CONFIRMED_MALICIOUS", "CONFIRMED_BENIGN", "INCONCLUSIVE")
VALID_BULK_ACTIONS = ("MARK_OK", "TAKE_ACTION", "ASSIGN", "DISMISS")
VALID_DATASET_SOURCES = ("LANL", "SOCBED", "CUSTOM_AUTH")

_detector: ThreatDetectionEngine | None = None
_assessor: RiskAssessmentEngine | None = None
_recommender: SecurityRecommendationEngine | None = None
_engines_lock = threading.Lock()


def _get_ml_engines():
    global _detector, _assessor, _recommender
    if _detector is None:
        with _engines_lock:
            if _detector is None:
                prod_dir = Path(__file__).resolve().parents[2] / "ml" / "saved_models" / "production"
                _detector = ThreatDetectionEngine(production_dir=prod_dir)
                _assessor = RiskAssessmentEngine()
                _recommender = SecurityRecommendationEngine()
    return _detector, _assessor, _recommender


class AlertService:
    def __init__(
        self,
        repo: SupabaseRepository | None = None,
        detector: ThreatDetectionEngine | None = None,
        assessor: RiskAssessmentEngine | None = None,
        recommender: SecurityRecommendationEngine | None = None,
        profile_service: ProfileService | None = None,
    ) -> None:
        self.repo = repo or SupabaseRepository()
        self._detector = detector
        self._assessor = assessor
        self._recommender = recommender
        self.profile_service = profile_service or ProfileService(repo=self.repo)

    def _engines(self):
        if self._detector and self._assessor and self._recommender:
            return self._detector, self._assessor, self._recommender
        return _get_ml_engines()

    def run_analysis_and_persist(
        self,
        user_id: str,
        records: list[dict[str, Any]],
        dataset_source: str = "CUSTOM_AUTH",
        dataset_name: str = "api_batch",
        include_low_alerts: bool = True,
        email: str | None = None,
    ) -> dict[str, Any]:
        """Validate logs, run Phase 04-06 pipelines, and persist job, alerts, and recommendations."""
        if dataset_source not in VALID_DATASET_SOURCES:
            raise ValueError(f"dataset_source must be one of {VALID_DATASET_SOURCES}.")

        self.profile_service.get_or_create_profile(user_id=user_id, email=email)

        detector, assessor, recommender = self._engines()
        started_at = datetime.now(timezone.utc).isoformat()

        # Run validation + ML inference + detection BEFORE creating completed job
        detections = detector.detect(records)
        assessments = assessor.assess_batch(detections)
        alerts = build_alert_records(detections, assessments, include_low=include_low_alerts)
        recs = recommender.recommend_batch(alerts) if alerts else []

        flagged_count = sum(1 for a in alerts if a["risk_level"] != "LOW")
        completed_at = datetime.now(timezone.utc).isoformat()

        job = self.repo.insert_one(
            "log_analysis_jobs",
            {
                "user_id": user_id,
                "dataset_source": dataset_source,
                "dataset_name": dataset_name,
                "analysis_status": "COMPLETED",
                "records_processed": len(detections),
                "records_flagged": flagged_count,
                "started_at": started_at,
                "completed_at": completed_at,
            },
        )

        det_by_record = {d["record_id"]: d for d in detections}
        risk_by_record = {r["record_id"]: r for r in assessments}
        alert_payloads = []
        for alert in alerts:
            det = det_by_record[alert["record_id"]]
            risk = risk_by_record[alert["record_id"]]
            alert_payloads.append(
                {
                    "external_alert_id": alert["alert_id"],
                    "user_id": user_id,
                    "analysis_job_id": job["id"],
                    "record_id": alert["record_id"],
                    "event_timestamp": alert["event_timestamp"],
                    "source_computer": alert.get("source_computer"),
                    "destination_computer": alert.get("dest_computer"),
                    "source_user_domain": alert.get("source_user_domain"),
                    "detection_status": det["detection_status"],
                    "detection_categories": alert["all_detected_patterns"],
                    "risk_level": alert["risk_level"],
                    "evidence_strength": alert["evidence_strength"],
                    "random_forest_suspicion_score": alert["suspicion_score"],
                    "isolation_forest_anomaly_score": alert["anomaly_score"],
                    "frequency_baseline_score": risk["model_results"]["frequency_baseline_score"],
                    "model_disagreement": risk["model_results"]["model_disagreement"],
                    "evidence": alert["supporting_evidence"],
                    "model_name": alert["model_name"],
                    "model_version": alert["model_version"],
                    "analyst_status": "PENDING_REVIEW",
                }
            )

        persisted_alerts = self.repo.insert_many("detection_alerts", alert_payloads)
        alert_id_by_external = {
            row["external_alert_id"]: row["id"]
            for row in persisted_alerts
            if row.get("external_alert_id") and row.get("id")
        }

        rec_payloads = [
            {
                "external_recommendation_id": rec["recommendation_id"],
                "alert_id": alert_id_by_external.get(alert["alert_id"])
                or persisted_alerts[idx]["id"],
                "user_id": user_id,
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
            }
            for idx, (alert, rec) in enumerate(zip(alerts, recs))
        ]
        persisted_recs = self.repo.insert_many("security_recommendations", rec_payloads)

        return {
            "analysis_job": job,
            "alerts": persisted_alerts,
            "recommendations": persisted_recs,
        }

    def list_jobs(self, user_id: str, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        return self.repo.list_for_user("log_analysis_jobs", user_id, limit=limit, offset=offset)

    def get_job(self, job_id: str, user_id: str) -> dict[str, Any] | None:
        return self.repo.get_by_id_for_user("log_analysis_jobs", job_id, user_id)

    def list_alerts(
        self,
        user_id: str,
        risk_level: str | None = None,
        analyst_status: str | None = None,
        analysis_job_id: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        filters = {
            "risk_level": risk_level,
            "analyst_status": analyst_status,
            "analysis_job_id": analysis_job_id,
        }
        return self.repo.list_for_user("detection_alerts", user_id, filters=filters, limit=limit, offset=offset)

    def get_alert(self, alert_id: str, user_id: str) -> dict[str, Any] | None:
        return self.repo.get_by_id_for_user("detection_alerts", alert_id, user_id)

    def update_alert_status(self, alert_id: str, user_id: str, analyst_status: str) -> dict[str, Any] | None:
        if analyst_status not in VALID_ANALYST_STATUSES:
            raise ValueError(f"analyst_status must be one of {VALID_ANALYST_STATUSES}.")
        return self.repo.update_for_user("detection_alerts", alert_id, user_id, {"analyst_status": analyst_status})

    def bulk_action(
        self,
        user_id: str,
        action: str,
        alert_ids: list[str] | None = None,
        record_ids: list[str] | None = None,
        analysis_job_id: str | None = None,
        target_status: str | None = None,
        assigned_to: str | None = None,
        reason: str | None = None,
        incident_service: Any | None = None,
    ) -> dict[str, Any]:
        """Execute a validated bulk action across user-owned alerts with per-record error reporting."""
        action_norm = str(action or "").strip().upper()
        if action_norm not in VALID_BULK_ACTIONS:
            raise ValueError(f"Unsupported bulk action '{action}'. Must be one of {VALID_BULK_ACTIONS}.")

        clean_reason = str(reason or "").strip()
        if action_norm == "DISMISS" and not clean_reason:
            raise ValueError("A dismissal reason is required.")

        status_norm = str(target_status or "").strip().upper() if target_status else ""
        if action_norm == "TAKE_ACTION":
            if status_norm != "CREATE_INCIDENT" and status_norm not in VALID_ANALYST_STATUSES:
                raise ValueError(
                    f"target_status must be 'CREATE_INCIDENT' or one of {VALID_ANALYST_STATUSES}."
                )

        if action_norm in ("ASSIGN",) or (action_norm == "TAKE_ACTION" and status_norm == "CREATE_INCIDENT"):
            if incident_service is None:
                raise ValueError("Incident management service is required for this bulk action.")

        resolved_alert_ids: list[str] = []
        seen: set[str] = set()
        for raw_id in alert_ids or []:
            aid = str(raw_id or "").strip()
            if aid and aid not in seen:
                seen.add(aid)
                resolved_alert_ids.append(aid)

        failed: list[dict[str, str]] = []
        if record_ids:
            if not analysis_job_id:
                raise ValueError("analysis_job_id is required when targeting parsed record_ids.")
            job_alerts = self.repo.list_for_user(
                "detection_alerts",
                user_id,
                filters={"analysis_job_id": analysis_job_id},
                limit=1000,
            )
            by_record = {str(a.get("record_id") or ""): str(a["id"]) for a in job_alerts if a.get("id")}
            for raw_rid in record_ids:
                rid = str(raw_rid or "").strip()
                if not rid:
                    continue
                matched_aid = by_record.get(rid)
                if not matched_aid:
                    failed.append({"id": rid, "reason": "No detection alert associated with this log record."})
                elif matched_aid not in seen:
                    seen.add(matched_aid)
                    resolved_alert_ids.append(matched_aid)

        if not resolved_alert_ids and not failed:
            raise ValueError("At least one record or alert ID must be selected.")

        assignee_id = str(assigned_to or user_id).strip()
        existing_incidents_by_alert: dict[str, dict[str, Any]] = {}
        if action_norm == "ASSIGN":
            all_inc = self.repo.list_for_user("incidents", user_id, limit=1000)
            for inc in all_inc:
                aid = str(inc.get("alert_id") or "")
                if aid and aid not in existing_incidents_by_alert:
                    existing_incidents_by_alert[aid] = inc

        succeeded_ids: list[str] = []
        for aid in resolved_alert_ids:
            try:
                alert_row = self.get_alert(aid, user_id)
                if alert_row is None:
                    failed.append({"id": aid, "reason": "Alert not found or access denied."})
                    continue

                if action_norm == "MARK_OK":
                    # Preserve ML detection_status/scores/evidence; mark analyst review as acknowledged.
                    if alert_row.get("analyst_status") == "INCONCLUSIVE":
                        failed.append({"id": aid, "reason": "Alert is already marked as OK / reviewed."})
                        continue
                    self.repo.update_for_user(
                        "detection_alerts", aid, user_id, {"analyst_status": "INCONCLUSIVE"}
                    )
                elif action_norm == "DISMISS":
                    self.repo.update_for_user(
                        "detection_alerts", aid, user_id, {"analyst_status": "INCONCLUSIVE"}
                    )
                elif action_norm == "TAKE_ACTION":
                    if status_norm == "CREATE_INCIDENT":
                        incident_service.create_incident(user_id, {"source_alert_id": aid})
                    else:
                        self.repo.update_for_user(
                            "detection_alerts", aid, user_id, {"analyst_status": status_norm}
                        )
                elif action_norm == "ASSIGN":
                    existing_inc = existing_incidents_by_alert.get(aid)
                    if existing_inc:
                        incident_service.assign_incident(str(existing_inc["id"]), user_id, assignee_id)
                    else:
                        incident_service.create_incident(
                            user_id,
                            {"source_alert_id": aid, "assigned_to": assignee_id},
                        )

                succeeded_ids.append(aid)
            except Exception as exc:
                failed.append({"id": aid, "reason": str(exc) or "Bulk action failed for record."})

        return {
            "action": action_norm,
            "total_requested": len(resolved_alert_ids) + len(failed) - sum(1 for f in failed if f["id"] in resolved_alert_ids),
            "succeeded_count": len(succeeded_ids),
            "failed_count": len(failed),
            "succeeded_ids": succeeded_ids,
            "failed": failed,
        }

    def get_recommendations_for_alert(self, alert_id: str, user_id: str) -> list[dict[str, Any]]:
        return self.repo.list_for_user("security_recommendations", user_id, filters={"alert_id": alert_id}, limit=50)

    def get_recommendation(self, rec_id: str, user_id: str) -> dict[str, Any] | None:
        return self.repo.get_by_id_for_user("security_recommendations", rec_id, user_id)

    def generate_recommendation_for_alert(self, alert_id: str, user_id: str) -> dict[str, Any] | None:
        alert_row = self.get_alert(alert_id, user_id)
        if alert_row is None:
            return None
        _, _, recommender = self._engines()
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
        return self.repo.insert_one(
            "security_recommendations",
            {
                "external_recommendation_id": rec["recommendation_id"],
                "alert_id": alert_row["id"],
                "user_id": user_id,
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
            },
        )
