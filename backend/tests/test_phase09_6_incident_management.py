"""Phase 09.6 automated tests for Incident Management lifecycle, notes, activity, assignment, and isolation."""

from __future__ import annotations

from pathlib import Path
import sys
import uuid

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.auth_service import AuthService
from services.dashboard_service import DashboardService
from services.feedback_service import FeedbackService
from services.incident_management_service import IncidentManagementService
from services.incident_service import IncidentService
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from services.recommendation_service import RecommendationService
from services.risk_assessment_service import RiskAssessmentService
from services.threat_detection_service import ThreatDetectionService
from tests.test_phase07_backend import InMemoryRepository


def _build_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    return repo, {
        "auth": AuthService(repo=repo),
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo),
        "alert": alert_svc,
        "incident": IncidentService(repo=repo),
        "incident_management": IncidentManagementService(repo=repo),
        "feedback": FeedbackService(repo=repo),
        "dashboard": DashboardService(repo=repo),
        "log_analysis": LogAnalysisService(
            repo=repo,
            alert_service=alert_svc,
            upload_root=tmp_path / "uploads",
        ),
        "threat_detection": ThreatDetectionService(repo=repo, alert_service=alert_svc),
        "risk_assessment": RiskAssessmentService(repo=repo),
        "recommendation": RecommendationService(repo=repo, alert_service=alert_svc),
    }


def _auth_as(monkeypatch, services, user_id: str, email: str):
    import middleware.auth_middleware as auth_mw
    import routes.v1 as v1_routes

    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    monkeypatch.setattr(
        auth_mw,
        "verify_supabase_token",
        lambda _token: {"user_id": user_id, "email": email, "role": "authenticated", "claims": {}},
    )


def test_incident_management_lifecycle_notes_assignment_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated requests return 401
    assert client.get("/api/v1/incidents/summary").status_code == 401
    assert client.get("/api/v1/incidents/distribution").status_code == 401
    assert client.get("/api/v1/incidents").status_code == 401
    assert client.post("/api/v1/incidents", json={}).status_code == 401
    assert client.patch("/api/v1/incidents/inc-1/status", json={"status": "RESOLVED"}).status_code == 401
    assert client.post("/api/v1/incidents/inc-1/notes", json={"note_content": "hi"}).status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}
    repo.insert_one("profiles", {"id": "user-a", "email": "a@soc.local", "full_name": "Analyst A", "role": "analyst"})
    repo.insert_one("profiles", {"id": "user-b", "email": "b@soc.local", "full_name": "Analyst B", "role": "analyst"})

    # 4. Empty incident list & summary
    assert client.get("/api/v1/incidents/summary", headers=headers_a).get_json()["total_incidents"] == 0
    assert client.get("/api/v1/incidents", headers=headers_a).get_json()["total"] == 0

    # Seed alert & recommendation for user-a, plus alert for user-b
    job_id = str(uuid.uuid4())
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": job_id,
            "user_id": "user-a",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "corp.csv",
            "analysis_status": "COMPLETED",
        },
    )
    a1 = repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_1",
            "event_timestamp": 1764496800,
            "source_computer": "103.21.56.78",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["NTLM-related suspicious authentication"],
            "risk_level": "HIGH",
            "evidence_strength": "STRONG_MULTI_MODEL",
            "random_forest_suspicion_score": 0.93,
            "isolation_forest_anomaly_score": 0.81,
            "evidence": [{"feature": "auth_type", "observed_value": "NTLM", "description": "NTLM flagged"}],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
        },
    )
    a_other = repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-b",
            "user_id": "user-b",
            "record_id": "rec_b",
            "event_timestamp": 1764496800,
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["NTLM"],
            "risk_level": "MEDIUM",
            "evidence_strength": "MODERATE_SINGLE_MODEL",
            "random_forest_suspicion_score": 0.7,
            "isolation_forest_anomaly_score": 0.4,
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
        },
    )

    # 12 & 13. Invalid source alert & cross-user alert rejected
    assert client.post("/api/v1/incidents", headers=headers_a, json={"source_alert_id": "missing"}).status_code == 404
    assert client.post("/api/v1/incidents", headers=headers_a, json={"source_alert_id": a_other["id"]}).status_code == 404

    # 11. Create incident from alert
    create_resp = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={
            "source_alert_id": a1["id"],
            "incident_title": "Suspicious NTLM Login Investigation",
            "description": "Investigating repeated NTLM failures from 103.21.56.78.",
            "severity": "HIGH",
            "category": "Authentication",
            "assigned_to": "user-a",
            "investigation_notes": "Initial triage started.",
        },
    )
    assert create_resp.status_code == 201
    inc = create_resp.get_json()["incident"]
    inc_id = inc["id"]
    assert inc["status"] == "OPEN"
    assert inc["assigned_analyst"] == "Analyst A"

    # 14. Duplicate incident creation prevented (409)
    dup_resp = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={"source_alert_id": a1["id"], "incident_title": "Dup"},
    )
    assert dup_resp.status_code == 409

    # 2, 3, 5, 6, 7, 8, 9, 10. Summary, distribution, list, search, filter, sort, pagination
    sum_data = client.get("/api/v1/incidents/summary", headers=headers_a).get_json()
    assert sum_data["total_incidents"] == 1
    assert sum_data["open_incidents"] == 1
    assert sum_data["critical_high_incidents"] == 1

    dist_data = client.get("/api/v1/incidents/distribution", headers=headers_a).get_json()
    assert dist_data["total"] == 1
    assert len(dist_data["distribution"]) == 4

    list_resp = client.get(
        "/api/v1/incidents?search=103.21.56.78&severity=HIGH&status=OPEN&sort_by=severity&limit=10&offset=0",
        headers=headers_a,
    )
    assert list_resp.status_code == 200
    assert list_resp.get_json()["total"] == 1

    # 15 & 16. Incident details & 404 on invalid ID
    det_resp = client.get(f"/api/v1/incidents/{inc_id}", headers=headers_a)
    assert det_resp.status_code == 200
    det = det_resp.get_json()
    assert det["related_alert"]["id"] == a1["id"]
    assert det["risk_assessment"]["risk_level"] == "HIGH"
    assert det["source_log_job"]["dataset_name"] == "corp.csv"
    assert len(det["notes"]) == 1
    assert len(det["activity_history"]) == 1
    assert client.get("/api/v1/incidents/does-not-exist", headers=headers_a).status_code == 404

    # 19 & 20. Add investigation note without overwriting prior notes
    note_resp = client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        headers=headers_a,
        json={"note_content": "Confirmed source IP is external."},
    )
    assert note_resp.status_code == 201
    notes_list = client.get(f"/api/v1/incidents/{inc_id}/notes", headers=headers_a).get_json()["notes"]
    assert len(notes_list) == 2

    # 17, 18, 22. Valid & invalid status transitions + activity history
    assert (
        client.patch(
            f"/api/v1/incidents/{inc_id}/status",
            headers=headers_a,
            json={"status": "CLOSED"},
        ).status_code
        == 400
    )  # OPEN -> CLOSED not allowed directly

    r1 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=headers_a,
        json={"status": "IN_PROGRESS"},
    )
    assert r1.status_code == 200
    assert r1.get_json()["incident"]["status"] == "INVESTIGATING"

    r2 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=headers_a,
        json={"status": "RESOLVED", "resolution_summary": "Blocked source IP at perimeter."},
    )
    assert r2.status_code == 200
    assert r2.get_json()["incident"]["status"] == "RESOLVED"

    r3 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=headers_a,
        json={"status": "CLOSED"},
    )
    assert r3.status_code == 200
    assert r3.get_json()["incident"]["status"] == "CLOSED"

    # CLOSED is terminal
    assert (
        client.patch(
            f"/api/v1/incidents/{inc_id}/status",
            headers=headers_a,
            json={"status": "OPEN"},
        ).status_code
        == 400
    )

    activity = client.get(f"/api/v1/incidents/{inc_id}/activity", headers=headers_a).get_json()["activity_history"]
    assert len(activity) >= 4

    # 24. Assignment validation
    assert (
        client.patch(
            f"/api/v1/incidents/{inc_id}/assignment",
            headers=headers_a,
            json={"assigned_to": "nonexistent-analyst"},
        ).status_code
        == 404
    )
    assign_ok = client.patch(
        f"/api/v1/incidents/{inc_id}/assignment",
        headers=headers_a,
        json={"assigned_to": None},
    )
    assert assign_ok.status_code == 200
    assert assign_ok.get_json()["incident"]["assigned_analyst"] == "Unassigned"

    # 21 & 23. Cross-user access blocked
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/incidents/summary", headers=headers_b).get_json()["total_incidents"] == 0
    assert client.get(f"/api/v1/incidents/{inc_id}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/incidents/{inc_id}/notes", headers=headers_b).status_code == 404
    assert client.post(f"/api/v1/incidents/{inc_id}/notes", headers=headers_b, json={"note_content": "hack"}).status_code == 404
    assert client.patch(f"/api/v1/incidents/{inc_id}/status", headers=headers_b, json={"status": "OPEN"}).status_code == 404

    # 25. Safe DB error handling
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")

    class BoomIM:
        def get_summary(self, _uid):
            raise RuntimeError("Secret DB trace")

    services["incident_management"] = BoomIM()
    err_resp = client.get("/api/v1/incidents/summary", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Secret DB trace" not in str(err_resp.get_json())
