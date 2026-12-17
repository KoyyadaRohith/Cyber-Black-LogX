"""Phase 09.3 automated tests for Threat Detection APIs, Run Detection, ML Analysis, and isolation."""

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
        "threat_detection": ThreatDetectionService(
            repo=repo,
            alert_service=alert_svc,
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


def test_threat_detection_workflow_filters_isolation_and_dedup(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated access returns 401
    assert client.get("/api/v1/threat-detection/summary").status_code == 401
    assert client.get("/api/v1/threat-detection/results").status_code == 401
    assert client.get("/api/v1/threat-detection/results/nonexistent").status_code == 401
    assert client.post("/api/v1/threat-detection/run").status_code == 401
    assert client.get("/api/v1/threat-detection/analysis").status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # 2 & 3. Empty summary & empty results before any logs
    empty_sum = client.get("/api/v1/threat-detection/summary", headers=headers_a)
    assert empty_sum.status_code == 200
    assert empty_sum.get_json()["total_events"] == 0
    assert empty_sum.get_json()["has_processed_logs"] is False

    empty_res = client.get("/api/v1/threat-detection/results", headers=headers_a)
    assert empty_res.status_code == 200
    assert empty_res.get_json()["total"] == 0

    no_logs_run = client.post("/api/v1/threat-detection/run", headers=headers_a)
    assert no_logs_run.status_code == 200
    assert no_logs_run.get_json()["status"] == "NO_PROCESSED_LOGS"

    # Seed a COMPLETED log job with parsed_log_records that haven't had detection run yet
    job_id = str(uuid.uuid4())
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": job_id,
            "user_id": "user-a",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "corp_auth.csv",
            "analysis_status": "COMPLETED",
            "records_processed": 2,
            "records_flagged": 0,
        },
    )
    repo.insert_many(
        "parsed_log_records",
        [
            {
                "user_id": "user-a",
                "analysis_job_id": job_id,
                "row_number": 1,
                "record_id": "rec_norm",
                "event_timestamp": "2026-11-30T10:00:00+00:00",
                "event_time_epoch": 1764496800,
                "source_ip": "10.0.0.12",
                "destination_ip": "10.0.0.10",
                "source_computer": "C10",
                "destination_computer": "C10",
                "username": "C10$@DOM1",
                "event_type": "Kerberos",
                "protocol": "KERBEROS",
                "action": "Network",
                "status": "Success",
                "raw_content": "Kerberos logon success from 10.0.0.12",
                "parse_status": "PARSED",
            },
            {
                "user_id": "user-a",
                "analysis_job_id": job_id,
                "row_number": 2,
                "record_id": "rec_susp",
                "event_timestamp": "2026-11-30T10:01:00+00:00",
                "event_time_epoch": 1764496860,
                "source_ip": "103.21.56.78",
                "destination_ip": "10.0.0.50",
                "source_computer": "C20",
                "destination_computer": "C30",
                "username": "U99@DOM1",
                "event_type": "NTLM",
                "protocol": "NTLM",
                "action": "Network",
                "status": "Fail",
                "raw_content": "NTLM failed logon from 103.21.56.78",
                "parse_status": "PARSED",
            },
        ],
    )

    # 7. Run Detection invokes existing ML pipeline
    run_resp = client.post("/api/v1/threat-detection/run", headers=headers_a)
    assert run_resp.status_code == 200
    run_body = run_resp.get_json()
    assert run_body["status"] == "COMPLETED"
    assert run_body["new_detections"] == 2
    assert run_body["skipped_duplicates"] == 0

    # 11. Duplicate run does not create duplicate records
    rerun_resp = client.post("/api/v1/threat-detection/run", headers=headers_a)
    assert rerun_resp.status_code == 200
    assert rerun_resp.get_json()["new_detections"] == 0
    assert rerun_resp.get_json()["skipped_duplicates"] == 2

    # 2. Summary reflects real counts
    sum_resp = client.get("/api/v1/threat-detection/summary", headers=headers_a)
    assert sum_resp.status_code == 200
    sum_body = sum_resp.get_json()
    assert sum_body["total_events"] == 2
    assert sum_body["suspicious_count"] + sum_body["normal_count"] == 2

    # 4 & 5. Results & filters work
    all_res = client.get("/api/v1/threat-detection/results", headers=headers_a)
    assert all_res.status_code == 200
    assert all_res.get_json()["total"] == 2

    ip_res = client.get("/api/v1/threat-detection/results?search=103.21.56.78", headers=headers_a)
    assert ip_res.status_code == 200
    assert ip_res.get_json()["total"] == 1
    target_det = ip_res.get_json()["results"][0]
    assert target_det["source_ip"] == "103.21.56.78"
    assert target_det["source_log_file"] == "corp_auth.csv"

    # 6. Detection details return full record + original parsed log
    det_resp = client.get(f"/api/v1/threat-detection/results/{target_det['id']}", headers=headers_a)
    assert det_resp.status_code == 200
    det_data = det_resp.get_json()["detection"]
    assert det_data["id"] == target_det["id"]
    assert det_data["original_record"]["raw_content"] == "NTLM failed logon from 103.21.56.78"

    # 8. Invalid detection ID returns 404
    assert client.get("/api/v1/threat-detection/results/does-not-exist", headers=headers_a).status_code == 404

    # ML Analysis endpoint
    ml_resp = client.get("/api/v1/threat-detection/analysis", headers=headers_a)
    assert ml_resp.status_code == 200
    ml_body = ml_resp.get_json()
    assert ml_body["counts"]["total_analyzed"] == 2
    assert ml_body["evaluation_metrics"]["accuracy"] == "Not available"
    assert len(ml_body["score_distribution"]) == 5

    # 10. Cross-user isolation
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/threat-detection/summary", headers=headers_b).get_json()["total_events"] == 0
    assert client.get("/api/v1/threat-detection/results", headers=headers_b).get_json()["total"] == 0
    assert client.get(f"/api/v1/threat-detection/results/{target_det['id']}", headers=headers_b).status_code == 404

    # 9. Processing error handled safely
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    job_id_2 = str(uuid.uuid4())
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": job_id_2,
            "user_id": "user-a",
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "bad.csv",
            "analysis_status": "COMPLETED",
        },
    )
    repo.insert_one(
        "parsed_log_records",
        {
            "user_id": "user-a",
            "analysis_job_id": job_id_2,
            "row_number": 1,
            "record_id": "rec_err",
            "raw_content": "test",
            "parse_status": "PARSED",
        },
    )

    class BoomDetector:
        def detect(self, _recs):
            raise RuntimeError("Secret internal failure")

    monkeypatch.setattr(services["alert"], "_engines", lambda: (BoomDetector(), None, None))
    err_resp = client.post("/api/v1/threat-detection/run", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Secret internal failure" not in str(err_resp.get_json())
