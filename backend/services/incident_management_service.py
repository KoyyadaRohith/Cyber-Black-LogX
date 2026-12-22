"""Phase 09.6 Incident Management service with lifecycle validation, notes, and activity history."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from database.repositories.supabase_repository import SupabaseRepository, fetch_all_user_rows
from services.auth_service import ConflictError
from services.risk_assessment_service import _build_risk_factors, _build_risk_explanation
from services.threat_detection.risk_assessor import RiskAssessmentEngine
from services.threat_detection_service import (
    _derive_activity,
    _derive_detection_method,
    _format_event_time,
)

VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Canonical DB status values allowed by 001_initial_schema.sql
STATUS_INPUT_MAP = {
    "OPEN": "OPEN",
    "IN_PROGRESS": "INVESTIGATING",
    "IN PROGRESS": "INVESTIGATING",
    "INVESTIGATING": "INVESTIGATING",
    "CONTAINED": "CONTAINED",
    "RESOLVED": "RESOLVED",
    "CLOSED": "CLOSED",
}
STATUS_LABEL_MAP = {
    "OPEN": "Open",
    "INVESTIGATING": "In Progress",
    "CONTAINED": "Contained",
    "RESOLVED": "Resolved",
    "CLOSED": "Closed",
}
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"INVESTIGATING", "RESOLVED"},
    "INVESTIGATING": {"CONTAINED", "RESOLVED"},
    "CONTAINED": {"RESOLVED"},
    "RESOLVED": {"OPEN", "CLOSED"},
    "CLOSED": set(),  # Terminal state
}


def _short_incident_code(incident: dict[str, Any]) -> str:
    if incident.get("external_incident_id"):
        return str(incident["external_incident_id"])
    raw_id = str(incident.get("id") or "")
    return f"INC-{raw_id[:6].upper()}" if raw_id else "INC-NEW"


class IncidentManagementService:
    """Coordinates SOC incidents, lifecycle transitions, notes, assignment, and history."""

    def __init__(self, repo: SupabaseRepository | None = None) -> None:
        self.repo = repo or SupabaseRepository()

    def _actor_label(self, user_id: str) -> str:
        prof = self.repo.get_by_id_for_user("profiles", user_id, user_id, id_col="id", user_col="id")
        if prof:
            return str(prof.get("full_name") or prof.get("email") or "SOC Analyst")
        return "SOC Analyst"

    def _profile_name(self, profile_id: str | None) -> str | None:
        if not profile_id:
            return None
        rows = self.repo.list_for_user("profiles", str(profile_id), limit=1, user_col="id")
        if rows:
            return str(rows[0].get("full_name") or rows[0].get("email") or profile_id)
        return str(profile_id)

    def _load_context(
        self, user_id: str, log_set_id: str | None = None
    ) -> tuple[
        list[dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[tuple[str, str], dict[str, Any]],
    ]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        incidents = fetch_all_user_rows(self.repo, "incidents", user_id, filters=flt)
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
        return incidents, alerts_by_id, jobs_by_id, parsed_by_key

    def _serialize_incident(
        self,
        inc: dict[str, Any],
        alerts_by_id: dict[str, dict[str, Any]],
        jobs_by_id: dict[str, dict[str, Any]],
        parsed_by_key: dict[tuple[str, str], dict[str, Any]],
        profile_names: dict[str, str | None] | None = None,
    ) -> dict[str, Any]:
        alert = alerts_by_id.get(str(inc.get("alert_id") or ""))
        jid = str((alert or {}).get("analysis_job_id") or "")
        rid = str((alert or {}).get("record_id") or "")
        job = jobs_by_id.get(jid)
        parsed_rec = parsed_by_key.get((jid, rid))

        status = str(inc.get("status") or "OPEN").upper()
        severity = str(inc.get("severity") or "MEDIUM").upper()
        source_ip = (parsed_rec or {}).get("source_ip") or (alert or {}).get("source_computer")
        related_event = _derive_activity(alert, parsed_rec) if alert else (inc.get("category") or "Security Incident")

        assigned_id = inc.get("assigned_to")
        if profile_names is not None and assigned_id:
            if str(assigned_id) not in profile_names:
                profile_names[str(assigned_id)] = self._profile_name(assigned_id)
            assigned_name = profile_names[str(assigned_id)]
        else:
            assigned_name = self._profile_name(assigned_id)

        return {
            "id": inc.get("id"),
            "incident_code": _short_incident_code(inc),
            "alert_id": inc.get("alert_id"),
            "incident_title": inc.get("incident_title") or "Untitled Incident",
            "description": inc.get("description") or "",
            "severity": severity,
            "severity_label": severity.title(),
            "category": inc.get("category") or (related_event if alert else "Security Alert"),
            "status": status,
            "status_label": STATUS_LABEL_MAP.get(status, status.title()),
            "assigned_to": assigned_id,
            "assigned_analyst": assigned_name or "Unassigned",
            "related_event": related_event,
            "source_ip": source_ip,
            "source_log_file": (job or {}).get("dataset_name"),
            "resolution_summary": inc.get("resolution_summary") or "",
            "created_at": inc.get("created_at"),
            "updated_at": inc.get("updated_at") or inc.get("created_at"),
            "resolved_at": inc.get("resolved_at"),
            "closed_at": inc.get("closed_at"),
        }

    def get_summary(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        incidents = self.repo.list_for_user("incidents", user_id, filters=flt, limit=1000, offset=0)
        open_count = sum(1 for i in incidents if str(i.get("status", "")).upper() == "OPEN")
        in_prog_count = sum(
            1 for i in incidents if str(i.get("status", "")).upper() in ("INVESTIGATING", "CONTAINED")
        )
        crit_high = sum(
            1 for i in incidents if str(i.get("severity", "")).upper() in ("CRITICAL", "HIGH")
        )
        resolved = sum(
            1 for i in incidents if str(i.get("status", "")).upper() in ("RESOLVED", "CLOSED")
        )
        return {
            "total_incidents": len(incidents),
            "open_incidents": open_count,
            "in_progress_incidents": in_prog_count,
            "critical_high_incidents": crit_high,
            "resolved_incidents": resolved,
        }

    def get_severity_distribution(self, user_id: str, log_set_id: str | None = None) -> dict[str, Any]:
        flt = {"log_set_id": log_set_id} if log_set_id else None
        incidents = self.repo.list_for_user("incidents", user_id, filters=flt, limit=1000, offset=0)
        total = len(incidents)

        def pct(c: int) -> float:
            return round((c / total) * 100, 1) if total > 0 else 0.0

        dist = []
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            c = sum(1 for i in incidents if str(i.get("severity", "")).upper() == sev)
            dist.append({"severity": sev.title(), "key": sev, "count": c, "percentage": pct(c)})

        status_dist = []
        for st in ("OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"):
            c = sum(1 for i in incidents if str(i.get("status", "")).upper() == st)
            status_dist.append(
                {
                    "status": STATUS_LABEL_MAP[st],
                    "key": st,
                    "count": c,
                }
            )
        return {"total": total, "distribution": dist, "status_distribution": status_dist}

    def list_incidents(
        self,
        user_id: str,
        search: str = "",
        severity: str = "ALL",
        status: str = "ALL",
        category: str = "ALL",
        assigned_to: str = "ALL",
        sort_by: str = "created_at",
        sort_dir: str = "desc",
        limit: int = 20,
        offset: int = 0,
        log_set_id: str | None = None,
    ) -> dict[str, Any]:
        incidents, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id, log_set_id=log_set_id)
        profile_names: dict[str, str | None] = {}
        items = [
            self._serialize_incident(
                i,
                alerts_by_id,
                jobs_by_id,
                parsed_by_key,
                profile_names=profile_names,
            )
            for i in incidents
        ]

        q = (search or "").strip().lower()
        sev_norm = (severity or "ALL").strip().upper()
        st_raw = (status or "ALL").strip().upper()
        st_norm = STATUS_INPUT_MAP.get(st_raw, st_raw)
        cat_norm = (category or "ALL").strip().lower()
        assign_norm = (assigned_to or "ALL").strip()

        filtered = []
        for item in items:
            if sev_norm != "ALL" and item["severity"] != sev_norm:
                continue
            if st_norm != "ALL" and item["status"] != st_norm:
                continue
            if cat_norm != "all" and item["category"].lower() != cat_norm:
                continue
            if assign_norm != "ALL" and str(item.get("assigned_to") or "") != assign_norm:
                continue
            if q:
                haystack = " ".join(
                    str(item.get(k) or "")
                    for k in (
                        "incident_code",
                        "incident_title",
                        "description",
                        "related_event",
                        "source_ip",
                        "category",
                        "assigned_analyst",
                    )
                ).lower()
                if q not in haystack:
                    continue
            filtered.append(item)

        reverse = (sort_dir or "desc").lower() != "asc"
        if sort_by == "severity":
            filtered.sort(
                key=lambda x: (SEVERITY_ORDER.get(x["severity"], 0), str(x.get("created_at") or "")),
                reverse=reverse,
            )
        else:
            filtered.sort(key=lambda x: str(x.get("created_at") or ""), reverse=reverse)

        return {
            "incidents": filtered[offset : offset + limit],
            "total": len(filtered),
            "limit": limit,
            "offset": offset,
        }

    def _record_activity(
        self,
        incident_id: str,
        user_id: str,
        activity_type: str,
        description: str,
        previous_value: str | None = None,
        new_value: str | None = None,
    ) -> dict[str, Any]:
        return self.repo.insert_one(
            "incident_activity_history",
            {
                "incident_id": incident_id,
                "user_id": user_id,
                "actor_name": self._actor_label(user_id),
                "activity_type": activity_type,
                "previous_value": previous_value,
                "new_value": new_value,
                "description": description,
            },
        )

    def create_incident(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        alert_id = payload.get("source_alert_id") or payload.get("alert_id")
        log_set_id = payload.get("log_set_id")
        if not alert_id and not log_set_id:
            raise ValueError("log_set_id or source_alert_id is required to create an incident.")

        alert = None
        log_set = None
        if log_set_id and not alert_id:
            log_set = self.repo.get_by_id_for_user("log_sets", str(log_set_id), user_id)
            if log_set is None:
                raise LookupError("Referenced Log Set not found for current user.")
            existing_set_inc = self.repo.list_for_user(
                "incidents",
                user_id,
                filters={"log_set_id": str(log_set_id)},
                limit=1,
            )
            if existing_set_inc:
                raise ConflictError("An incident already exists for this Log Set.")
            set_alerts = self.repo.list_for_user(
                "detection_alerts",
                user_id,
                filters={"log_set_id": str(log_set_id)},
                limit=100,
            )
            rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
            if set_alerts:
                set_alerts.sort(
                    key=lambda a: rank.get(str(a.get("risk_level") or "LOW").upper(), 0),
                    reverse=True,
                )
                alert = set_alerts[0]
                alert_id = alert.get("id")
        else:
            alert = self.repo.get_by_id_for_user("detection_alerts", str(alert_id), user_id)
            if alert is None:
                raise LookupError("Referenced alert not found for current user.")

            # Prevent duplicate incident creation for the same source alert
            existing = self.repo.list_for_user(
                "incidents",
                user_id,
                filters={"alert_id": str(alert_id)},
                limit=1,
            )
            if existing:
                raise ConflictError("An incident already exists for this source alert.")

        title = (payload.get("incident_title") or "").strip()
        if not title:
            if log_set is not None:
                title = f"{log_set.get('name') or 'Log Set'} Investigation"
            else:
                cats = (alert or {}).get("detection_categories") or []
                title = str(cats[0]) if cats else f"Investigation for {(alert or {}).get('external_alert_id') or alert_id}"

        raw_sev = payload.get("severity") or (log_set or {}).get("risk_level") or (alert or {}).get("risk_level") or "MEDIUM"
        severity = str(raw_sev).upper()
        if severity not in VALID_SEVERITIES:
            if payload.get("severity"):
                raise ValueError(f"severity must be one of {VALID_SEVERITIES}.")
            severity = "MEDIUM"

        category = (payload.get("category") or "").strip()
        if not category:
            if log_set is not None:
                category = str(log_set.get("source_summary") or "Log Set Investigation")
            else:
                cats = (alert or {}).get("detection_categories") or []
                category = str(cats[0]) if cats else "Security Alert"

        assigned_to = payload.get("assigned_to") or None
        if assigned_to is not None:
            prof = self.repo.get_by_id_for_user("profiles", str(assigned_to), str(assigned_to), id_col="id", user_col="id")
            if prof is None:
                raise LookupError("Assigned analyst profile not found.")

        initial_note = (payload.get("investigation_notes") or "").strip()
        description = (payload.get("description") or "").strip()
        if not description:
            if log_set is not None:
                description = f"Created for Log Set {log_set.get('name') or log_set_id}."
            else:
                description = f"Created from alert {(alert or {}).get('external_alert_id') or alert_id}."

        effective_log_set_id = log_set_id or (alert or {}).get("log_set_id")
        inc_payload: dict[str, Any] = {
            "user_id": user_id,
            "incident_title": title,
            "description": description,
            "severity": severity,
            "category": category,
            "status": "OPEN",
            "assigned_to": assigned_to,
            "investigation_notes": initial_note,
            "resolution_summary": "",
        }
        if alert_id:
            inc_payload["alert_id"] = str(alert_id)
        if effective_log_set_id:
            inc_payload["log_set_id"] = str(effective_log_set_id)
        inc = self.repo.insert_one("incidents", inc_payload)

        activity_desc = (
            f"Incident created for Log Set {log_set.get('name') or log_set_id}."
            if log_set is not None
            else f"Incident created from alert {(alert or {}).get('external_alert_id') or alert_id}."
        )
        self._record_activity(
            incident_id=inc["id"],
            user_id=user_id,
            activity_type="INCIDENT_CREATED",
            new_value="OPEN",
            description=activity_desc,
        )
        if initial_note:
            self.repo.insert_one(
                "incident_investigation_notes",
                {
                    "incident_id": inc["id"],
                    "user_id": user_id,
                    "author_name": self._actor_label(user_id),
                    "note_content": initial_note,
                },
            )

        _, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id)
        return self._serialize_incident(inc, alerts_by_id, jobs_by_id, parsed_by_key)

    def get_incident_details(self, incident_id: str, user_id: str) -> dict[str, Any] | None:
        inc = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if inc is None:
            return None

        _, alerts_by_id, jobs_by_id, parsed_by_key = self._load_context(user_id)
        serialized = self._serialize_incident(inc, alerts_by_id, jobs_by_id, parsed_by_key)
        alert = alerts_by_id.get(str(inc.get("alert_id") or ""))

        jid = str((alert or {}).get("analysis_job_id") or "")
        rid = str((alert or {}).get("record_id") or "")
        job = jobs_by_id.get(jid)
        parsed_rec = parsed_by_key.get((jid, rid))

        recs = (
            self.repo.list_for_user(
                "security_recommendations",
                user_id,
                filters={"alert_id": alert["id"]},
                limit=20,
            )
            if alert
            else []
        )

        notes = self.repo.list_for_user(
            "incident_investigation_notes",
            user_id,
            filters={"incident_id": inc["id"]},
            order_by="created_at",
            desc=False,
            limit=200,
        )
        # Include legacy inline note if no structured note rows exist yet
        if not notes and inc.get("investigation_notes"):
            notes = [
                {
                    "id": "legacy-note",
                    "incident_id": inc["id"],
                    "author_name": self._actor_label(user_id),
                    "note_content": inc["investigation_notes"],
                    "created_at": inc.get("created_at"),
                }
            ]

        activity = self.repo.list_for_user(
            "incident_activity_history",
            user_id,
            filters={"incident_id": inc["id"]},
            order_by="created_at",
            desc=True,
            limit=200,
        )

        risk_level = str((alert or {}).get("risk_level") or serialized["severity"]).upper()
        return {
            "incident": serialized,
            "allowed_next_statuses": sorted(ALLOWED_TRANSITIONS.get(serialized["status"], set())),
            "related_alert": (
                {
                    "id": alert["id"],
                    "external_alert_id": alert.get("external_alert_id"),
                    "detection_status": alert.get("detection_status"),
                    "detection_method": _derive_detection_method(alert),
                    "suspicion_score": alert.get("random_forest_suspicion_score"),
                    "anomaly_score": alert.get("isolation_forest_anomaly_score"),
                    "evidence_strength": alert.get("evidence_strength"),
                    "event_timestamp": _format_event_time(alert, parsed_rec),
                    "analyst_status": alert.get("analyst_status"),
                }
                if alert
                else None
            ),
            "risk_assessment": (
                {
                    "risk_level": risk_level,
                    "risk_score": round(float(alert.get("random_forest_suspicion_score") or 0.0) * 100, 1),
                    "risk_factors": _build_risk_factors(alert),
                    "risk_explanation": _build_risk_explanation(alert, risk_level),
                    "recommended_priority": RiskAssessmentEngine.RECOMMENDED_ACTIONS.get(risk_level),
                }
                if alert
                else None
            ),
            "recommendations": recs,
            "source_log_job": job,
            "parsed_log_record": parsed_rec,
            "evidence": (alert or {}).get("evidence") or [],
            "notes": notes,
            "activity_history": activity,
        }

    def update_incident_status(
        self,
        incident_id: str,
        user_id: str,
        new_status: str,
        resolution_summary: str | None = None,
    ) -> dict[str, Any] | None:
        canonical = STATUS_INPUT_MAP.get(str(new_status or "").strip().upper())
        if canonical not in STATUS_LABEL_MAP:
            raise ValueError(f"Invalid status '{new_status}'.")

        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None

        current = str(existing.get("status") or "OPEN").upper()
        if canonical == current:
            raise ValueError(f"Incident is already in '{STATUS_LABEL_MAP[current]}' status.")

        allowed = ALLOWED_TRANSITIONS.get(current, set())
        if canonical not in allowed:
            raise ValueError(
                f"Invalid status transition from '{STATUS_LABEL_MAP.get(current, current)}' to '{STATUS_LABEL_MAP[canonical]}'."
            )

        now_iso = datetime.now(timezone.utc).isoformat()
        updates: dict[str, Any] = {"status": canonical, "updated_at": now_iso}
        if resolution_summary is not None:
            updates["resolution_summary"] = str(resolution_summary).strip()
        if canonical == "RESOLVED":
            updates["resolved_at"] = now_iso
        if canonical == "CLOSED":
            updates["closed_at"] = now_iso

        updated = self.repo.update_for_user("incidents", incident_id, user_id, updates)
        if updated is None:
            return None

        self._record_activity(
            incident_id=incident_id,
            user_id=user_id,
            activity_type="STATUS_CHANGE",
            previous_value=current,
            new_value=canonical,
            description=f"Status changed from {STATUS_LABEL_MAP.get(current, current)} to {STATUS_LABEL_MAP[canonical]}.",
        )
        return self.get_incident_details(incident_id, user_id)

    def update_incident(
        self,
        incident_id: str,
        user_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Update incident fields and/or status through IncidentManagementService rules."""
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")

        if set(payload.keys()).issubset({"status", "resolution_summary"}) and "status" in payload:
            return self.update_incident_status(
                incident_id=incident_id,
                user_id=user_id,
                new_status=str(payload["status"]),
                resolution_summary=payload.get("resolution_summary"),
            )

        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None

        allowed = {"incident_title", "description", "severity", "assigned_to", "investigation_notes", "resolution_summary"}
        updates = {k: v for k, v in payload.items() if k in allowed and v is not None}
        if "severity" in updates:
            sev = str(updates["severity"]).strip().upper()
            if sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                raise ValueError("severity must be one of ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL').")
            updates["severity"] = sev

        if "status" in payload and payload["status"] is not None:
            self.update_incident_status(
                incident_id=incident_id,
                user_id=user_id,
                new_status=str(payload["status"]),
                resolution_summary=updates.pop("resolution_summary", None),
            )

        if updates:
            updates["updated_at"] = datetime.now(timezone.utc).isoformat()
            self.repo.update_for_user("incidents", incident_id, user_id, updates)
            self._record_activity(
                incident_id=incident_id,
                user_id=user_id,
                activity_type="INCIDENT_UPDATED",
                previous_value=None,
                new_value=", ".join(sorted(k for k in updates if k != "updated_at")),
                description=f"Updated incident fields: {', '.join(sorted(k for k in updates if k != 'updated_at'))}.",
            )
        elif "status" not in payload:
            raise ValueError("No valid updatable incident fields provided.")

        return self.get_incident_details(incident_id, user_id)

    def add_investigation_note(
        self,
        incident_id: str,
        user_id: str,
        note_content: str,
    ) -> dict[str, Any] | None:
        clean_note = (note_content or "").strip()
        if not clean_note:
            raise ValueError("note_content is required.")

        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None

        note = self.repo.insert_one(
            "incident_investigation_notes",
            {
                "incident_id": incident_id,
                "user_id": user_id,
                "author_name": self._actor_label(user_id),
                "note_content": clean_note[:4000],
            },
        )
        self.repo.update_for_user(
            "incidents",
            incident_id,
            user_id,
            {"updated_at": datetime.now(timezone.utc).isoformat()},
        )
        self._record_activity(
            incident_id=incident_id,
            user_id=user_id,
            activity_type="NOTE_ADDED",
            description="Added investigation note.",
        )
        return note

    def list_notes(self, incident_id: str, user_id: str) -> list[dict[str, Any]] | None:
        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None
        return self.repo.list_for_user(
            "incident_investigation_notes",
            user_id,
            filters={"incident_id": incident_id},
            order_by="created_at",
            desc=False,
            limit=200,
        )

    def list_activity(self, incident_id: str, user_id: str) -> list[dict[str, Any]] | None:
        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None
        return self.repo.list_for_user(
            "incident_activity_history",
            user_id,
            filters={"incident_id": incident_id},
            order_by="created_at",
            desc=True,
            limit=200,
        )

    def assign_incident(
        self,
        incident_id: str,
        user_id: str,
        analyst_id: str | None,
    ) -> dict[str, Any] | None:
        existing = self.repo.get_by_id_for_user("incidents", incident_id, user_id)
        if existing is None:
            return None

        target_id = str(analyst_id).strip() if analyst_id else None
        if target_id:
            prof = self.repo.get_by_id_for_user("profiles", target_id, target_id, id_col="id", user_col="id")
            if prof is None:
                raise LookupError("Target analyst profile not found.")

        prev_id = existing.get("assigned_to")
        updated = self.repo.update_for_user(
            "incidents",
            incident_id,
            user_id,
            {
                "assigned_to": target_id,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        if updated is None:
            return None

        self._record_activity(
            incident_id=incident_id,
            user_id=user_id,
            activity_type="ASSIGNMENT_CHANGED",
            previous_value=str(prev_id) if prev_id else "Unassigned",
            new_value=target_id or "Unassigned",
            description=f"Incident assigned to {self._profile_name(target_id) or 'Unassigned'}.",
        )
        return self.get_incident_details(incident_id, user_id)
