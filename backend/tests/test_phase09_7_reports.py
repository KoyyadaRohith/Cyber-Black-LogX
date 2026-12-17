"""Phase 09.7 automated tests for Reports generation, preview, PDF/CSV export, formula safety, and isolation."""

from __future__ import annotations

from datetime import datetime, timezone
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
from services.report_service import ReportService
from services.risk_assessment_service import RiskAssessmentService
from services.threat_detection_service import ThreatDetectionService
from tests.test_phase07_backend import InMemoryRepository


def _build_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    dash = DashboardService(repo=repo)
    logs = LogAnalysisService(repo=repo, alert_service=alert_svc, upload_root=tmp_path / "uploads")
    threats = ThreatDetectionService(repo=repo, alert_service=alert_svc)
    risks = RiskAssessmentService(repo=repo)
    recs = RecommendationService(repo=repo, alert_service=alert_svc)
    incs = IncidentManagementService(repo=repo)
    return repo, {
        "auth": AuthService(repo=repo),
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo),
        "alert": alert_svc,
        "incident": IncidentService(repo=repo),
        "incident_management": incs,
        "feedback": FeedbackService(repo=repo),
        "dashboard": dash,
        "log_analysis": logs,
        "threat_detection": threats,
        "risk_assessment": risks,
        "recommendation": recs,
        "report": ReportService(
            repo=repo,
            dashboard_service=dash,
            log_service=logs,
            threat_service=threats,
            risk_service=risks,
            rec_service=recs,
            incident_service=incs,
        ),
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


def test_reports_generation_exports_filters_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated requests return 401
    assert client.get("/api/v1/reports/summary").status_code == 401
    assert client.get("/api/v1/reports").status_code == 401
    assert client.post("/api/v1/reports/generate", json={"report_type": "SECURITY_OVERVIEW"}).status_code == 401
    assert client.get("/api/v1/reports/r1/export/pdf").status_code == 401
    assert client.get("/api/v1/reports/r1/export/csv").status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}
    repo.insert_one("profiles", {"id": "user-a", "email": "a@soc.local", "full_name": "Analyst A", "role": "analyst"})

    # 2, 3, 22. Empty state & summary
    empty_sum = client.get("/api/v1/reports/summary", headers=headers_a).get_json()
    assert empty_sum["reports_generated"] == 0
    assert client.get("/api/v1/reports", headers=headers_a).get_json()["total"] == 0

    # 5, 6, 7. Validation errors
    assert client.post("/api/v1/reports/generate", headers=headers_a, json={"report_type": "BOGUS"}).status_code == 400
    assert (
        client.post(
            "/api/v1/reports/generate",
            headers=headers_a,
            json={"report_type": "SECURITY_OVERVIEW", "date_range": "custom", "start_date": "not-a-date", "end_date": "2026-12-01"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/reports/generate",
            headers=headers_a,
            json={"report_type": "SECURITY_OVERVIEW", "date_range": "custom", "start_date": "2026-12-05", "end_date": "2026-12-01"},
        ).status_code
        == 400
    )

    # Seed real data across all 6 modules (including a CSV formula injection attempt in dataset_name)
    now_iso = datetime.now(timezone.utc).isoformat()
    job_id = str(uuid.uuid4())
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": job_id,
            "user_id": "user-a",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "=CMD|'/C calc'!A0",
            "analysis_status": "COMPLETED",
            "records_processed": 5,
            "failed_records": 1,
            "records_flagged": 2,
            "created_at": now_iso,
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
            "random_forest_suspicion_score": 0.94,
            "isolation_forest_anomaly_score": 0.81,
            "model_name": "PU-Bagging Random Forest",
            "model_version": "1.0.0",
            "created_at": now_iso,
        },
    )
    repo.insert_one(
        "security_recommendations",
        {
            "external_recommendation_id": "REC-1",
            "alert_id": a1["id"],
            "user_id": "user-a",
            "risk_level": "HIGH",
            "recommendation_priority": "HIGH",
            "recommendation_title": "Investigate NTLM Logon",
            "reason": "Elevated suspicion score.",
            "workflow_status": "PENDING",
            "created_at": now_iso,
        },
    )
    repo.insert_one(
        "incidents",
        {
            "user_id": "user-a",
            "alert_id": a1["id"],
            "incident_title": "NTLM Brute Force",
            "severity": "HIGH",
            "category": "Authentication",
            "status": "OPEN",
            "created_at": now_iso,
        },
    )

    # 4, 8, 9, 10, 11, 12, 13, 14. Generate all 6 report types
    generated_ids = {}
    for rt in (
        "SECURITY_OVERVIEW",
        "LOG_ANALYSIS",
        "THREAT_DETECTION",
        "RISK_ASSESSMENT",
        "RECOMMENDATIONS",
        "INCIDENT_MANAGEMENT",
    ):
        resp = client.post(
            "/api/v1/reports/generate",
            headers=headers_a,
            json={"report_type": rt, "date_range": "7d", "export_format": "PDF"},
        )
        assert resp.status_code == 201
        rpt = resp.get_json()["report"]
        generated_ids[rt] = rpt["id"]
        assert rpt["report_content"]["executive_summary"]

    # 15. Preview & summary counts
    ov_id = generated_ids["SECURITY_OVERVIEW"]
    prev_resp = client.get(f"/api/v1/reports/{ov_id}/preview", headers=headers_a)
    assert prev_resp.status_code == 200
    assert prev_resp.get_json()["report"]["generated_by"] == "Analyst A"

    sum_after = client.get("/api/v1/reports/summary", headers=headers_a).get_json()
    assert sum_after["reports_generated"] == 6
    assert sum_after["events_analyzed"] == 1
    assert sum_after["active_incidents"] == 1
    assert sum_after["pending_recommendations"] == 1

    # 16 & 25. PDF export returns valid PDF bytes and content-type
    pdf_resp = client.get(f"/api/v1/reports/{ov_id}/export/pdf", headers=headers_a)
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF")

    # 17, 18, 25. CSV export returns valid CSV and neutralizes formula injection
    log_rpt_id = generated_ids["LOG_ANALYSIS"]
    csv_resp = client.get(f"/api/v1/reports/{log_rpt_id}/export/csv", headers=headers_a)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.mimetype
    csv_text = csv_resp.data.decode("utf-8-sig")
    assert "'=CMD" in csv_text

    # 21. Invalid report ID -> 404
    assert client.get("/api/v1/reports/missing-id", headers=headers_a).status_code == 404
    assert client.get("/api/v1/reports/missing-id/export/pdf", headers=headers_a).status_code == 404

    # 19 & 20. Cross-user isolation
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/reports", headers=headers_b).get_json()["total"] == 0
    assert client.get(f"/api/v1/reports/{ov_id}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/reports/{ov_id}/export/pdf", headers=headers_b).status_code == 404
    assert client.delete(f"/api/v1/reports/{ov_id}", headers=headers_b).status_code == 404

    # Delete own report works
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    assert client.delete(f"/api/v1/reports/{ov_id}", headers=headers_a).status_code == 200

    # 24. Safe DB failure handling
    class BoomReport:
        def get_report_summary(self, _uid):
            raise RuntimeError("Secret report error")

    services["report"] = BoomReport()
    err_resp = client.get("/api/v1/reports/summary", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Secret report error" not in str(err_resp.get_json())


def test_reports_include_historical_and_lanl_epoch_events_by_detection_created_at(monkeypatch, tmp_path):
    from datetime import datetime, timezone

    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()
    _auth_as(monkeypatch, services, "user-hist", "hist@soc.local")
    headers = {"Authorization": "Bearer tok-hist"}

    now_iso = datetime.now(timezone.utc).isoformat()
    repo.insert_one("profiles", {"id": "user-hist", "email": "hist@soc.local", "full_name": "Hist Analyst", "role": "analyst"})
    job = repo.insert_one(
        "log_analysis_jobs",
        {
            "user_id": "user-hist",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "historical.csv",
            "analysis_status": "COMPLETED",
            "records_processed": 2,
            "records_flagged": 1,
            "total_records": 2,
            "failed_records": 0,
            "created_at": now_iso,
            "completed_at": now_iso,
        },
    )
    # Historical ISO event timestamp (2026-01-01T10:00:00Z -> 1767261600) outside 7d window
    repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-hist-1",
            "user_id": "user-hist",
            "analysis_job_id": job["id"],
            "record_id": "rec-1",
            "event_timestamp": 1767261600,
            "source_computer": "8.8.8.8",
            "destination_computer": "10.0.0.5",
            "detection_status": "SUSPICIOUS",
            "risk_level": "HIGH",
            "random_forest_suspicion_score": 0.91,
            "isolation_forest_anomaly_score": 0.15,
            "analyst_status": "PENDING_REVIEW",
            "created_at": now_iso,
        },
    )
    # LANL-style small integer epoch timestamp (150885)
    repo.insert_one(
        "parsed_log_records",
        {
            "user_id": "user-hist",
            "analysis_job_id": job["id"],
            "record_id": "rec-2",
            "event_timestamp": "150885",
            "source_ip": "C17693",
            "destination_ip": "C1003",
            "event_type": "NTLM",
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "cbl-lanl-2",
            "user_id": "user-hist",
            "analysis_job_id": job["id"],
            "record_id": "rec-2",
            "event_timestamp": 150885,
            "source_computer": "C17693",
            "destination_computer": "C1003",
            "detection_status": "BASELINE",
            "risk_level": "LOW",
            "random_forest_suspicion_score": 0.12,
            "isolation_forest_anomaly_score": -0.05,
            "analyst_status": "PENDING_REVIEW",
            "created_at": now_iso,
        },
    )

    ov_resp = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"report_type": "SECURITY_OVERVIEW", "date_range": "7d", "export_format": "CSV"},
    )
    assert ov_resp.status_code == 201
    ov_content = ov_resp.get_json()["report"]["report_content"]
    ov_metrics = {m["label"]: m["value"] for m in ov_content["key_metrics"]}
    assert ov_metrics["Logs Processed"] == 2
    assert ov_metrics["Detected Events"] == 2
    assert ov_metrics["Suspicious Events"] == 1
    assert ov_metrics["Baseline / Normal"] == 1
    # Forensic findings rows still preserve historical/epoch timestamps
    assert len(ov_content["findings_rows"]) == 2
    row_timestamps = {row[0] for row in ov_content["findings_rows"]}
    assert any("2026-01-01" in ts or "Epoch 1767261600" in ts for ts in row_timestamps)
    assert any("1970-01-02" in ts or "150885" in ts for ts in row_timestamps)

    td_resp = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"report_type": "THREAT_DETECTION", "date_range": "7d", "export_format": "PDF"},
    )
    assert td_resp.status_code == 201
    td_metrics = {m["label"]: m["value"] for m in td_resp.get_json()["report"]["report_content"]["key_metrics"]}
    assert td_metrics["Total Analyzed Events"] == 2
    assert td_metrics["Suspicious Events"] == 1
    assert td_metrics["Baseline / Normal"] == 1


def test_enhanced_soc_report_sections_alias_custom_range_and_empty_data(monkeypatch, tmp_path):
    from datetime import datetime, timedelta, timezone

    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()
    _auth_as(monkeypatch, services, "user-soc", "soc@local")
    headers = {"Authorization": "Bearer tok-soc"}

    # Empty-data custom date range generates valid preview, PDF, and CSV
    today = datetime.now(timezone.utc).date()
    start_d = (today - timedelta(days=3)).isoformat()
    end_d = today.isoformat()

    empty_resp = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={
            "report_type": "SECURITY_OVERVIEW",
            "date_range": "custom",
            "start_date": start_d,
            "end_date": end_d,
            "export_format": "CSV",
        },
    )
    assert empty_resp.status_code == 201
    empty_rpt = empty_resp.get_json()["report"]
    assert empty_rpt["report_content"]["detected_threats_summary"] == []
    assert empty_rpt["report_content"]["incidents_summary"] == []
    assert empty_rpt["report_content"]["recommendations_summary"] == []

    csv_empty = client.get(f"/api/v1/reports/{empty_rpt['id']}/export/csv", headers=headers)
    assert csv_empty.status_code == 200
    csv_text = csv_empty.data.decode("utf-8-sig")
    assert "Executive Summary" in csv_text
    assert "No detailed records found in the selected reporting period." in csv_text

    pdf_empty = client.get(f"/api/v1/reports/{empty_rpt['id']}/export/pdf", headers=headers)
    assert pdf_empty.status_code == 200
    assert pdf_empty.data.startswith(b"%PDF")

    # INCIDENT_SUMMARY alias works seamlessly
    inc_alias = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"report_type": "INCIDENT_SUMMARY", "date_range": "24h", "export_format": "PDF"},
    )
    assert inc_alias.status_code == 201
    assert inc_alias.get_json()["report"]["report_type"] == "INCIDENT_MANAGEMENT"
    assert inc_alias.get_json()["report"]["report_type_label"] == "Incident Summary Report"
