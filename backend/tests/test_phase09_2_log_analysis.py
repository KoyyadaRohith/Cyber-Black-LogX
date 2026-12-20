"""Phase 09.2 automated tests for Log Analysis upload, parsing, ML integration, and isolation."""

from __future__ import annotations

import io
from pathlib import Path
import sys

import pytest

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
import services.log_analysis_service as log_mod
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from tests.test_phase07_backend import InMemoryRepository


def _build_test_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    services = {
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
    }
    return repo, services


def _auth_as(monkeypatch, services, user_id: str, email: str):
    import middleware.auth_middleware as auth_mw
    import routes.v1 as v1_routes

    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    monkeypatch.setattr(
        auth_mw,
        "verify_supabase_token",
        lambda _token: {"user_id": user_id, "email": email, "role": "authenticated", "claims": {}},
    )


def test_log_analysis_uploads_parsing_search_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_test_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated upload rejected
    unauth = client.post(
        "/api/v1/logs/upload",
        data={"file": (io.BytesIO(b"a,b\n1,2\n"), "test.csv")},
        content_type="multipart/form-data",
    )
    assert unauth.status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@example.com")
    headers_a = {"Authorization": "Bearer token-a"}

    # 2. Invalid file extension rejected
    bad_ext = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(b"hello"), "payload.exe")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    # 3. Empty file rejected
    empty_file = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(b""), "empty.csv")},
        content_type="multipart/form-data",
    )
    assert empty_file.status_code == 400

    # 4. Oversized file (> 100 MB) rejected
    monkeypatch.setattr(log_mod, "MAX_FILE_SIZE_BYTES", 32)
    oversized = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(b"x" * 64), "big.log")},
        content_type="multipart/form-data",
    )
    assert oversized.status_code == 400
    monkeypatch.setattr(log_mod, "MAX_FILE_SIZE_BYTES", 100 * 1024 * 1024)

    # 5. Valid CSV upload with mixed valid + malformed row
    csv_payload = (
        "timestamp,source_ip,username,event_type,status,message\n"
        "2026-11-30T10:00:00Z,103.21.56.78,U99@DOM1,NTLM,Fail,Brute force login attempt\n"
        "2026-11-30T10:01:00Z,10.0.0.5,C10$@DOM1,Kerberos,Success,Normal logon,EXTRA_COL\n"
        "2026-11-30T10:02:00Z,10.0.0.6,C11$@DOM1,Kerberos,Success,Normal logon\n"
    ).encode("utf-8")
    csv_resp = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(csv_payload), "../../auth_logs.csv")},
        content_type="multipart/form-data",
    )
    assert csv_resp.status_code == 201
    csv_body = csv_resp.get_json()
    job_csv = csv_body["job"]
    assert job_csv["dataset_name"] == "auth_logs.csv"
    assert job_csv["status_label"] == "Completed with Warnings"
    assert csv_body["summary"]["total_records"] == 3
    assert csv_body["summary"]["parsed_records"] == 2
    assert csv_body["summary"]["failed_records"] == 1

    # 6. Valid LOG upload
    log_payload = (
        "Nov 29 19:40:12 web-01 sshd[123]: Failed password for admin from 103.21.56.78 port 54211 ssh2\n"
        "Nov 29 19:41:00 web-01 sshd[124]: Accepted publickey for deploy from 10.0.0.25 port 44120 ssh2\n"
    ).encode("utf-8")
    log_resp = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(log_payload), "ssh_auth.log")},
        content_type="multipart/form-data",
    )
    assert log_resp.status_code == 201
    assert log_resp.get_json()["summary"]["parsed_records"] == 2

    # 7. Valid LOG upload (JSON-lines + malformed JSON line) and .txt rejection
    log_payload = (
        '{"timestamp":"2026-11-30T12:00:00Z","source_ip":"45.141.85.22","username":"ops","status":"Fail","message":"Unusual IP"}\n'
        '{not valid json}\n'
    ).encode("utf-8")
    log_resp = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(log_payload), "events.log")},
        content_type="multipart/form-data",
    )
    assert log_resp.status_code == 201
    assert log_resp.get_json()["summary"]["parsed_records"] == 1
    assert log_resp.get_json()["summary"]["failed_records"] == 1

    txt_reject = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(log_payload), "events.txt")},
        content_type="multipart/form-data",
    )
    assert txt_reject.status_code == 400

    # 8. List jobs with search & status filtering
    list_resp = client.get("/api/v1/logs/jobs?search=auth_logs&status=COMPLETED_WITH_WARNINGS", headers=headers_a)
    assert list_resp.status_code == 200
    assert list_resp.get_json()["total"] == 1
    assert list_resp.get_json()["jobs"][0]["id"] == job_csv["id"]

    # 9. Retrieve job details & search parsed records
    det_resp = client.get(f"/api/v1/logs/jobs/{job_csv['id']}?q=103.21.56.78", headers=headers_a)
    assert det_resp.status_code == 200
    assert det_resp.get_json()["total_matching"] == 1
    assert det_resp.get_json()["records"][0]["source_ip"] == "103.21.56.78"

    # 10. Download original file
    dl_resp = client.get(f"/api/v1/logs/jobs/{job_csv['id']}/download", headers=headers_a)
    assert dl_resp.status_code == 200
    assert b"103.21.56.78" in dl_resp.data

    # 11. Sample logs endpoint returns synthetic security sample CSV (50 rows)
    sample_resp = client.get("/api/v1/logs/sample", headers=headers_a)
    assert sample_resp.status_code == 200
    assert sample_resp.get_json()["record_count"] == 50
    assert "timestamp,event_id,incident_id,source_ip,destination_ip" in sample_resp.get_json()["csv_content"]
    assert "CBL-SAMPLE-001" in sample_resp.get_json()["csv_content"]
    assert "CBL-SAMPLE-050" in sample_resp.get_json()["csv_content"]

    # 12. Processing failure handling marks job FAILED cleanly
    class FailingDetector:
        def detect(self, _records):
            raise RuntimeError("Simulated ML engine failure")

    monkeypatch.setattr(services["alert"], "_engines", lambda: (FailingDetector(), None, None))
    fail_resp = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(b"timestamp,username,status\n2026-11-30T10:00:00Z,alice,Fail\n"), "fail.csv")},
        content_type="multipart/form-data",
    )
    assert fail_resp.status_code == 500
    failed_jobs = [j for j in repo.tables["log_analysis_jobs"] if j["dataset_name"] == "fail.csv"]
    assert failed_jobs and failed_jobs[0]["analysis_status"] == "FAILED"

    # 13. Cross-user access rejection
    _auth_as(monkeypatch, services, "user-b", "b@example.com")
    headers_b = {"Authorization": "Bearer token-b"}
    assert client.get(f"/api/v1/logs/jobs/{job_csv['id']}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/logs/jobs/{job_csv['id']}/download", headers=headers_b).status_code == 404
    assert client.delete(f"/api/v1/logs/jobs/{job_csv['id']}", headers=headers_b).status_code == 404
    assert client.get("/api/v1/logs/jobs", headers=headers_b).get_json()["total"] == 0

    # 14. Owner can delete a failed/unwanted log job
    _auth_as(monkeypatch, services, "user-a", "a@example.com")
    del_resp = client.delete(f"/api/v1/logs/jobs/{failed_jobs[0]['id']}", headers=headers_a)
    assert del_resp.status_code == 200
    assert del_resp.get_json()["deleted"] is True


def test_upload_initializes_missing_profile_idempotently(monkeypatch, tmp_path):
    repo, services = _build_test_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # Newly registered user without a pre-existing profiles row
    _auth_as(monkeypatch, services, "new-user-1", "newuser@example.com")
    headers = {"Authorization": "Bearer token-new-1"}
    assert [p for p in repo.tables.get("profiles", []) if p.get("id") == "new-user-1"] == []

    # First upload creates profile and succeeds
    resp1 = client.post(
        "/api/v1/logs/upload",
        headers=headers,
        data={"file": (io.BytesIO(b"timestamp,username,status\n2026-01-01T10:00:00Z,alice,Fail\n"), "first.csv")},
        content_type="multipart/form-data",
    )
    assert resp1.status_code == 201
    profiles_after_1 = [p for p in repo.tables.get("profiles", []) if p.get("id") == "new-user-1"]
    assert len(profiles_after_1) == 1
    assert profiles_after_1[0]["email"] == "newuser@example.com"

    # Second upload reuses existing profile without duplicate creation
    resp2 = client.post(
        "/api/v1/logs/upload",
        headers=headers,
        data={"file": (io.BytesIO(b"timestamp,username,status\n2026-01-01T10:05:00Z,bob,Success\n"), "second.csv")},
        content_type="multipart/form-data",
    )
    assert resp2.status_code == 201
    profiles_after_2 = [p for p in repo.tables.get("profiles", []) if p.get("id") == "new-user-1"]
    assert len(profiles_after_2) == 1

    # Direct /api/v1/analysis call without prior profile also initializes profile safely
    _auth_as(monkeypatch, services, "new-user-2", "newuser2@example.com")
    resp3 = client.post(
        "/api/v1/analysis",
        headers={"Authorization": "Bearer token-new-2"},
        json={
            "records": [
                {
                    "record_id": "r1",
                    "event_time": 150885,
                    "source_user_domain": "U1@DOM1",
                    "source_computer": "C1",
                    "dest_computer": "C2",
                    "auth_type": "NTLM",
                    "logon_type": "Network",
                    "auth_orientation": "LogOn",
                    "success_or_failure": "Fail",
                }
            ]
        },
    )
    assert resp3.status_code == 201
    assert len([p for p in repo.tables.get("profiles", []) if p.get("id") == "new-user-2"]) == 1


def test_syslog_kv_hybrid_parsing_and_cross_module_enrichment(monkeypatch, tmp_path):
    repo, services = _build_test_services(tmp_path)
    app = create_app()
    client = app.test_client()
    _auth_as(monkeypatch, services, "fw-user", "fw@example.com")
    headers = {"Authorization": "Bearer tok-fw"}

    fw_log = (
        b"Dec 05 08:10:28 firewall-01: DENY TCP src=192.168.1.77 dst=192.168.1.10 "
        b"sport=55002 dport=3389 reason=RDP_BLOCKED\n"
    )
    up = client.post(
        "/api/v1/logs/upload",
        headers=headers,
        data={"file": (io.BytesIO(fw_log), "firewall.log")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    job_id = up.get_json()["job"]["id"]

    job_det = client.get(f"/api/v1/logs/jobs/{job_id}", headers=headers)
    assert job_det.status_code == 200
    rec = job_det.get_json()["records"][0]
    assert rec["event_timestamp"] is not None
    assert rec["source_computer"] == "firewall-01"
    assert rec["protocol"] == "TCP"
    assert rec["action"] == "DENY"
    assert rec["status"] == "Fail"
    assert rec["source_ip"] == "192.168.1.77"
    assert rec["destination_ip"] == "192.168.1.10"
    assert rec["source_port"] == 55002
    assert rec["destination_port"] == 3389
    assert rec["event_type"] == "RDP_BLOCKED"
    assert "reason=RDP_BLOCKED" in rec["raw_content"]

    recent = services["dashboard"].get_recent_alerts("fw-user", limit=5)
    assert len(recent) == 1
    assert recent[0]["title"] != ""
    assert recent[0]["source_ip"] == "192.168.1.77"
