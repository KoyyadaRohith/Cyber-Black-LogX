"""SOC Incident Management service."""

from datetime import datetime, timezone
from typing import Any
from database.repositories.supabase_repository import SupabaseRepository

VALID_INCIDENT_STATUSES = ("OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED")
VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class IncidentService:
    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def create_incident(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        title = (payload.get("incident_title") or "").strip()
        if not title:
            raise ValueError("incident_title is required.")
        severity = payload.get("severity", "MEDIUM")
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {VALID_SEVERITIES}.")

        alert_id = payload.get("alert_id")
        if alert_id is not None:
            alert = self.repo.get_by_id_for_user("detection_alerts", alert_id, user_id)
            if alert is None:
                raise LookupError("Referenced alert_id not found for current user.")

        return self.repo.insert_one(
            "incidents",
            {
                "user_id": user_id,
                "alert_id": alert_id,
                "incident_title": title,
                "description": (payload.get("description") or "").strip(),
                "severity": severity,
                "status": "OPEN",
                "assigned_to": payload.get("assigned_to"),
                "investigation_notes": (payload.get("investigation_notes") or "").strip(),
                "resolution_summary": "",
            },
        )

    def list_incidents(
        self,
        user_id: str,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        return self.repo.list_for_user(
            "incidents",
            user_id,
            filters={"status": status, "severity": severity},
            limit=limit,
            offset=offset,
        )

    def get_incident(self, incident_id: str, user_id: str) -> dict[str, Any] | None:
        return self.repo.get_by_id_for_user("incidents", incident_id, user_id)

    def update_incident(self, incident_id: str, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        allowed = {"incident_title", "description", "severity", "assigned_to", "investigation_notes", "resolution_summary"}
        updates = {k: v for k, v in payload.items() if k in allowed and v is not None}
        if "severity" in updates and updates["severity"] not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {VALID_SEVERITIES}.")
        if not updates:
            raise ValueError("No valid updatable incident fields provided.")
        return self.repo.update_for_user("incidents", incident_id, user_id, updates)

    def update_status(self, incident_id: str, user_id: str, status: str, resolution_summary: str | None = None) -> dict[str, Any] | None:
        if status not in VALID_INCIDENT_STATUSES:
            raise ValueError(f"status must be one of {VALID_INCIDENT_STATUSES}.")
        updates: dict[str, Any] = {"status": status}
        if resolution_summary is not None:
            updates["resolution_summary"] = resolution_summary.strip()
        if status in ("RESOLVED", "CLOSED"):
            updates["resolved_at"] = datetime.now(timezone.utc).isoformat()
        return self.repo.update_for_user("incidents", incident_id, user_id, updates)
