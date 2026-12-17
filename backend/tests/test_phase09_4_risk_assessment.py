"""Phase 09.4 automated tests for Risk Assessment summary, distribution, filters, and isolation."""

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


def test_risk_assessment_endpoints_filters_isolation_and_errors(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated requests return 401
    assert client.get("/api/v1/risk-assessment/summary").status_code == 401
    assert client.get("/api/v1/risk-assessment/distribution").status_code == 401
    assert client.get("/api/v1/risk-assessment/results").status_code == 401
    assert client.get("/api/v1/risk-assessment/results/abc").status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # 2. Empty assessment state
    empty_sum = client.get("/api/v1/risk-assessment/summary", headers=headers_a)
    assert empty_sum.status_code == 200
    assert empty_sum.get_json()["total_assessed"] == 0

    empty_dist = client.get("/api/v1/risk-assessment/distribution", headers=headers_a)
    assert empty_dist.status_code == 200
    assert empty_dist.get_json()["total"] == 0

    # Seed realistic assessed alerts via Phase 05/07 AlertService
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
            "external_alert_id": "cbl-alert-high-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_1",
            "event_timestamp": 1764496800,
            "source_computer": "103.21.56.78",
            "destination_computer": "10.0.0.10",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["NTLM-related suspicious authentication"],
            "risk_level": "HIGH",
            "evidence_strength": "STRONG_MULTI_MODEL",
            "random_forest_suspicion_score": 0.92,
            "isolation_forest_anomaly_score": 0.78,
            "frequency_baseline_score": 0.4,
            "model_disagreement": False,
            "evidence": [
                {
                    "feature": "src_failed_auth_count_300s",
                    "observed_value": 6,
                    "description": "Elevated failed authentication count in prior 300s window",
                }
            ],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
            "created_at": "2026-11-30T10:00:00+00:00",
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-med-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_2",
            "event_timestamp": 1764496900,
            "source_computer": "185.220.101.12",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["Unusual source-to-destination activity"],
            "risk_level": "MEDIUM",
            "evidence_strength": "MODERATE_SINGLE_MODEL",
            "random_forest_suspicion_score": 0.65,
            "isolation_forest_anomaly_score": 0.42,
            "model_disagreement": True,
            "evidence": [],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
            "created_at": "2026-11-30T10:05:00+00:00",
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-alert-low-1",
            "user_id": "user-a",
            "analysis_job_id": job_id,
            "record_id": "rec_3",
            "event_timestamp": 1764497000,
            "source_computer": "10.0.0.5",
            "detection_status": "BASELINE",
            "detection_categories": [],
            "risk_level": "LOW",
            "evidence_strength": "BASELINE",
            "random_forest_suspicion_score": 0.12,
            "isolation_forest_anomaly_score": 0.08,
            "model_disagreement": False,
            "evidence": [],
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "analyst_status": "PENDING_REVIEW",
            "created_at": "2026-11-30T10:10:00+00:00",
        },
    )

    # 3. Summary counts
    sum_resp = client.get("/api/v1/risk-assessment/summary", headers=headers_a)
    assert sum_resp.status_code == 200
    s = sum_resp.get_json()
    assert s["total_assessed"] == 3
    assert s["high_risk_count"] == 1
    assert s["medium_risk_count"] == 1
    assert s["low_risk_count"] == 1

    # 4. Distribution
    dist_resp = client.get("/api/v1/risk-assessment/distribution", headers=headers_a)
    assert dist_resp.status_code == 200
    d = dist_resp.get_json()
    assert d["total"] == 3
    assert len(d["severity_distribution"]) == 3
    assert d["score_bands"][2]["count"] == 1  # 90 - 100

    # 5, 6, 7, 8, 9. Listing, search, severity filter, sorting, pagination
    res_sorted = client.get(
        "/api/v1/risk-assessment/results?sort_by=risk_score&sort_dir=desc&limit=2&offset=0",
        headers=headers_a,
    )
    assert res_sorted.status_code == 200
    res_json = res_sorted.get_json()
    assert res_json["total"] == 3
    assert len(res_json["results"]) == 2
    assert res_json["results"][0]["risk_score"] == 92.0

    search_resp = client.get(
        "/api/v1/risk-assessment/results?search=185.220.101.12&risk_level=MEDIUM",
        headers=headers_a,
    )
    assert search_resp.status_code == 200
    assert search_resp.get_json()["total"] == 1

    # 10 & 11. Assessment detail retrieval & risk factor evidence
    det_resp = client.get(f"/api/v1/risk-assessment/results/{a1['id']}", headers=headers_a)
    assert det_resp.status_code == 200
    det = det_resp.get_json()["assessment"]
    assert det["risk_level"] == "HIGH"
    assert det["risk_score"] == 92.0
    assert any(f["factor"] == "src_failed_auth_count_300s" for f in det["risk_factors"])
    assert "Review the authentication activity promptly" in det["recommended_priority"]

    # 12. Invalid assessment ID
    assert client.get("/api/v1/risk-assessment/results/nonexistent-id", headers=headers_a).status_code == 404

    # 13. Cross-user isolation
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/risk-assessment/summary", headers=headers_b).get_json()["total_assessed"] == 0
    assert client.get(f"/api/v1/risk-assessment/results/{a1['id']}", headers=headers_b).status_code == 404

    # 14. Safe error handling on invalid sort param and unexpected exception
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    assert client.get("/api/v1/risk-assessment/results?sort_by=invalid", headers=headers_a).status_code == 400

    class BoomRisk:
        def get_summary(self, _uid):
            raise RuntimeError("Internal DB secret trace")

    services["risk_assessment"] = BoomRisk()
    err_resp = client.get("/api/v1/risk-assessment/summary", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Internal DB secret trace" not in str(err_resp.get_json())
