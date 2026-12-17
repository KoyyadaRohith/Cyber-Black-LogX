"""Phase 09.1 Dashboard API tests: summary metrics, timeline, severity, auth, and isolation."""

from __future__ import annotations

from pathlib import Path
import sys
import uuid

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from middleware import auth_middleware
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.dashboard_service import DashboardService
from services.feedback_service import FeedbackService
from services.incident_service import IncidentService
from services.profile_service import ProfileService
from tests.test_phase07_backend import InMemoryRepository


def test_dashboard_endpoints_empty_populated_and_isolated(monkeypatch):
    import routes.v1 as v1_routes

    repo = InMemoryRepository()
    services = {
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo),
        "alert": AlertService(repo=repo),
        "incident": IncidentService(repo=repo),
        "feedback": FeedbackService(repo=repo),
        "dashboard": DashboardService(repo=repo),
    }
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())

    def fake_verify(token: str):
        if token == "tok-a":
            return {"user_id": user_a, "email": "a@soc.local", "role": "authenticated", "claims": {}}
        if token == "tok-b":
            return {"user_id": user_b, "email": "b@soc.local", "role": "authenticated", "claims": {}}
        return None

    monkeypatch.setattr(auth_middleware, "verify_supabase_token", fake_verify)

    app = create_app()
    client = app.test_client()

    # Unauthenticated access blocked
    assert client.get("/api/v1/dashboard/summary").status_code == 401
    assert client.get("/api/v1/dashboard/activity-timeline").status_code == 401

    hdr_a = {"Authorization": "Bearer tok-a"}
    hdr_b = {"Authorization": "Bearer tok-b"}

    # Empty state for User A
    empty_sum = client.get("/api/v1/dashboard/summary", headers=hdr_a).get_json()
    assert empty_sum["logs_processed"] == 0
    assert empty_sum["threats_detected"] == 0
    assert empty_sum["high_or_critical_alerts"] == 0
    assert empty_sum["open_incidents"] == 0

    empty_tl = client.get("/api/v1/dashboard/activity-timeline?range=24h", headers=hdr_a).get_json()
    assert empty_tl["has_activity"] is False
    assert len(empty_tl["timeline"]) == 8

    # Invalid timeline range returns 400
    assert client.get("/api/v1/dashboard/activity-timeline?range=invalid", headers=hdr_a).status_code == 400

    # Populate real Phase 04-06 analysis + incident for User A
    sample_records = [
        {
            "record_id": "d1",
            "event_time": 150000,
            "source_user_domain": "C10$@DOM1",
            "source_computer": "C10",
            "dest_computer": "C10",
            "auth_type": "Kerberos",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Success",
        },
        {
            "record_id": "d2",
            "event_time": 150005,
            "source_user_domain": "U999@DOM1",
            "source_computer": "C100",
            "dest_computer": "C9999",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        },
    ]
    an = client.post(
        "/api/v1/detection/analyze",
        json={"dataset_source": "LANL", "dataset_name": "dash_test", "records": sample_records},
        headers=hdr_a,
    )
    assert an.status_code == 201
    alert_id = an.get_json()["alerts"][0]["id"]

    inc = client.post(
        "/api/v1/incidents",
        json={"alert_id": alert_id, "incident_title": "Dash Incident", "severity": "HIGH"},
        headers=hdr_a,
    )
    assert inc.status_code == 201

    pop_sum = client.get("/api/v1/dashboard/summary", headers=hdr_a).get_json()
    assert pop_sum["logs_processed"] == 2
    assert pop_sum["open_incidents"] == 1
    assert pop_sum["total_alerts"] >= 1

    tl_24 = client.get("/api/v1/dashboard/activity-timeline?range=24h", headers=hdr_a).get_json()
    assert tl_24["has_activity"] is True
    assert sum(b["events"] for b in tl_24["timeline"]) >= 2

    tl_7d = client.get("/api/v1/dashboard/activity-timeline?range=7d", headers=hdr_a).get_json()
    assert len(tl_7d["timeline"]) == 7

    # User B remains completely isolated
    b_sum = client.get("/api/v1/dashboard/summary", headers=hdr_b).get_json()
    assert b_sum["logs_processed"] == 0
    assert b_sum["total_alerts"] == 0
    assert b_sum["open_incidents"] == 0
