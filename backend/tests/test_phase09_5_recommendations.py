"""Phase 09.5 automated tests for Recommendations summary, distribution, generation, status, and isolation."""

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


def test_recommendations_endpoints_generation_status_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated access returns 401
    assert client.get("/api/v1/recommendations/summary").status_code == 401
    assert client.get("/api/v1/recommendations/distribution").status_code == 401
    assert client.get("/api/v1/recommendations").status_code == 401
    assert client.post("/api/v1/recommendations/generate").status_code == 401
    assert client.patch("/api/v1/recommendations/rec-1/status", json={"status": "COMPLETED"}).status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # 4 & 18. Empty state & missing source alerts handled safely
    assert client.get("/api/v1/recommendations/summary", headers=headers_a).get_json()["total_recommendations"] == 0
    assert client.get("/api/v1/recommendations", headers=headers_a).get_json()["total"] == 0
    no_alerts_gen = client.post("/api/v1/recommendations/generate", headers=headers_a)
    assert no_alerts_gen.status_code == 200
    assert no_alerts_gen.get_json()["status"] == "NO_ALERTS"

    # Seed detection alerts (without recommendations yet)
    job_id = str(uuid.uuid4())
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": job_id,
            "user_id": "user-a",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "edge_auth.csv",
            "analysis_status": "COMPLETED",
        },
    )
    a1 = repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-crit-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_1",
            "event_timestamp": 1764496800,
            "source_computer": "103.21.56.78",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["NTLM-related suspicious authentication"],
            "risk_level": "CRITICAL",
            "evidence_strength": "STRONG_MULTI_MODEL",
            "random_forest_suspicion_score": 0.96,
            "isolation_forest_anomaly_score": 0.88,
            "model_disagreement": False,
            "evidence": [
                {
                    "feature": "auth_type",
                    "observed_value": "NTLM",
                    "description": "NTLM authentication flagged with elevated PU suspicion score",
                }
            ],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-high-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_2",
            "event_timestamp": 1764496900,
            "source_computer": "185.220.101.12",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["Unusual authentication frequency"],
            "risk_level": "HIGH",
            "evidence_strength": "MODERATE_SINGLE_MODEL",
            "random_forest_suspicion_score": 0.91,
            "isolation_forest_anomaly_score": 0.45,
            "model_disagreement": True,
            "evidence": [],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
        },
    )

    # 16 & 17. Generate recommendations via existing SecurityRecommendationEngine without duplicates
    gen_resp = client.post("/api/v1/recommendations/generate", headers=headers_a)
    assert gen_resp.status_code == 200
    assert gen_resp.get_json()["generated_count"] == 2

    dup_resp = client.post("/api/v1/recommendations/generate", headers=headers_a)
    assert dup_resp.status_code == 200
    assert dup_resp.get_json()["generated_count"] == 0
    assert dup_resp.get_json()["skipped_duplicates"] == 2

    # 2 & 3. Summary & Priority Distribution
    sum_data = client.get("/api/v1/recommendations/summary", headers=headers_a).get_json()
    assert sum_data["total_recommendations"] == 2
    assert sum_data["critical_count"] == 1
    assert sum_data["high_count"] == 1
    assert sum_data["pending_actions"] == 2

    dist_data = client.get("/api/v1/recommendations/distribution", headers=headers_a).get_json()
    assert dist_data["total"] == 2
    assert len(dist_data["distribution"]) == 4

    # 5, 6, 7, 8, 9, 10. Listing, search, priority/status filters, sorting, pagination
    list_resp = client.get(
        "/api/v1/recommendations?sort_by=priority&sort_dir=desc&limit=1&offset=0",
        headers=headers_a,
    )
    assert list_resp.status_code == 200
    list_body = list_resp.get_json()
    assert list_body["total"] == 2
    assert len(list_body["recommendations"]) == 1
    crit_rec = list_body["recommendations"][0]
    assert crit_rec["priority"] == "CRITICAL"

    search_resp = client.get(
        "/api/v1/recommendations?search=103.21.56.78&priority=CRITICAL&status=PENDING",
        headers=headers_a,
    )
    assert search_resp.status_code == 200
    assert search_resp.get_json()["total"] == 1

    # 11 & 12. Details & 404
    det_resp = client.get(f"/api/v1/recommendations/{crit_rec['id']}", headers=headers_a)
    assert det_resp.status_code == 200
    det = det_resp.get_json()["recommendation"]
    assert det["alert_id"] == a1["id"]
    assert len(det["recommended_actions"]) > 0
    assert client.get("/api/v1/recommendations/does-not-exist", headers=headers_a).status_code == 404

    # 14 & 15. Status validation & valid status update + analyst notes
    bad_status = client.patch(
        f"/api/v1/recommendations/{crit_rec['id']}/status",
        headers=headers_a,
        json={"status": "BOGUS"},
    )
    assert bad_status.status_code == 400

    ok_status = client.patch(
        f"/api/v1/recommendations/{crit_rec['id']}/status",
        headers=headers_a,
        json={"status": "IN_PROGRESS", "analyst_notes": "Investigating NTLM source host"},
    )
    assert ok_status.status_code == 200
    assert ok_status.get_json()["recommendation"]["status"] == "IN_PROGRESS"
    assert ok_status.get_json()["recommendation"]["analyst_notes"] == "Investigating NTLM source host"

    done_status = client.patch(
        f"/api/v1/recommendations/{crit_rec['id']}/status",
        headers=headers_a,
        json={"status": "COMPLETED"},
    )
    assert done_status.status_code == 200
    assert client.get("/api/v1/recommendations/summary", headers=headers_a).get_json()["pending_actions"] == 1

    # 13. Cross-user isolation
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/recommendations/summary", headers=headers_b).get_json()["total_recommendations"] == 0
    assert client.get(f"/api/v1/recommendations/{crit_rec['id']}", headers=headers_b).status_code == 404
    assert (
        client.patch(
            f"/api/v1/recommendations/{crit_rec['id']}/status",
            headers=headers_b,
            json={"status": "DISMISSED"},
        ).status_code
        == 404
    )

    # 19. Safe error handling
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")

    class BoomRec:
        def get_summary(self, _uid):
            raise RuntimeError("Sensitive DB error trace")

    services["recommendation"] = BoomRec()
    err_resp = client.get("/api/v1/recommendations/summary", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Sensitive DB error trace" not in str(err_resp.get_json())
