"""Analyst feedback service (stores dispositions for future evaluation only)."""

from datetime import datetime, timezone
from typing import Any
from database.repositories.supabase_repository import SupabaseRepository

VALID_FEEDBACK_STATUSES = ("CONFIRMED_MALICIOUS", "CONFIRMED_BENIGN", "INCONCLUSIVE")


class FeedbackService:
    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def submit_feedback(self, alert_id: str, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        status = payload.get("feedback_status")
        if status not in VALID_FEEDBACK_STATUSES:
            raise ValueError(f"feedback_status must be one of {VALID_FEEDBACK_STATUSES}.")

        alert = self.repo.get_by_id_for_user("detection_alerts", alert_id, user_id)
        if alert is None:
            raise LookupError("Alert not found for current user.")

        fb = self.repo.insert_one(
            "analyst_feedback",
            {
                "user_id": user_id,
                "alert_id": alert_id,
                "feedback_status": status,
                "feedback_notes": (payload.get("feedback_notes") or "").strip(),
                "reviewed_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        # Update alert analyst_status to reflect disposition without retraining models
        self.repo.update_for_user("detection_alerts", alert_id, user_id, {"analyst_status": status})
        return fb

    def list_feedback(self, alert_id: str, user_id: str) -> list[dict[str, Any]]:
        alert = self.repo.get_by_id_for_user("detection_alerts", alert_id, user_id)
        if alert is None:
            raise LookupError("Alert not found for current user.")
        return self.repo.list_for_user("analyst_feedback", user_id, filters={"alert_id": alert_id}, limit=50)
