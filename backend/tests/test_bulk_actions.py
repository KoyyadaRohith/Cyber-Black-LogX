"""Tests for Bulk Log & Alert Actions (Mark as OK, Take Action, Assign, Dismiss)."""

from __future__ import annotations

import io
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.incident_management_service import IncidentManagementService
from services.log_analysis_service import LogAnalysisService
from tests.test_phase07_backend import InMemoryRepository


def _build_bulk_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    services = {
        "alert": alert_svc,
        "audit": AuditService(repo=repo),
        "incident_management": IncidentManagementService(repo=repo),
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


def test_bulk_mark_ok_take_action_assign_dismiss_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_bulk_services(tmp_path)
    app = create_app()
    client = app.test_client()

    repo.insert_one("profiles", {"id": "user-a", "email": "a@soc.local", "full_name": "Analyst A", "role": "analyst"})
    repo.insert_one("profiles", {"id": "user-b", "email": "b@soc.local", "full_name": "Analyst B", "role": "analyst"})
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # Upload 2 valid logs + 1 malformed line
    log_bytes = (
        b"Dec 05 08:10:28 firewall-01: DENY TCP src=192.168.1.77 dst=192.168.1.10 sport=55002 dport=3389 reason=RDP_BLOCKED\n"
        b"2026-01-01T10:00:00Z src_ip=8.8.8.8 dst_ip=10.0.0.5 user=admin event=login proto=TCP spt=54321 dpt=22 action=failed status=401\n"
        b"unrecognized_junk_line_without_signals\n"
    )
    up = client.post(
        "/api/v1/logs/upload",
        headers=headers_a,
        data={"file": (io.BytesIO(log_bytes), "bulk_test.log")},
        content_type="multipart/form-data",
    )
    assert up.status_code == 201
    job_id = up.get_json()["job"]["id"]
    alerts = repo.list_for_user("detection_alerts", "user-a", limit=10)
    assert len(alerts) == 2
    a1, a2 = alerts[0], alerts[1]
    orig_status_1 = a1["detection_status"]
    orig_score_1 = a1["random_forest_suspicion_score"]
    orig_ev_1 = list(a1["evidence"])

    # 1. Mark as OK preserves ML detection_status, scores, and evidence
    ok_resp = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={"action": "MARK_OK", "alert_ids": [a1["id"], a2["id"]]},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.get_json()["succeeded_count"] == 2
    assert ok_resp.get_json()["failed_count"] == 0

    refreshed_1 = repo.get_by_id_for_user("detection_alerts", a1["id"], "user-a")
    assert refreshed_1["analyst_status"] == "INCONCLUSIVE"
    assert refreshed_1["detection_status"] == orig_status_1
    assert refreshed_1["random_forest_suspicion_score"] == orig_score_1
    assert refreshed_1["evidence"] == orig_ev_1

    # Duplicate MARK_OK is prevented
    dup_ok = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={"action": "MARK_OK", "alert_ids": [a1["id"]]},
    )
    assert dup_ok.status_code == 200
    assert dup_ok.get_json()["succeeded_count"] == 0
    assert dup_ok.get_json()["failed_count"] == 1

    # 2. Bulk DISMISS requires a non-empty reason
    bad_dismiss = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={"action": "DISMISS", "alert_ids": [a1["id"]], "reason": "   "},
    )
    assert bad_dismiss.status_code == 400

    good_dismiss = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={"action": "DISMISS", "alert_ids": [a1["id"]], "reason": "Authorized scan"},
    )
    assert good_dismiss.status_code == 200
    assert good_dismiss.get_json()["succeeded_count"] == 1

    # 3. Bulk TAKE_ACTION (CREATE_INCIDENT) with partial failure (1 valid, 1 missing ID)
    inc_resp = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={
            "action": "TAKE_ACTION",
            "target_status": "CREATE_INCIDENT",
            "alert_ids": [a1["id"], "nonexistent-alert-id"],
        },
    )
    assert inc_resp.status_code == 200
    inc_data = inc_resp.get_json()
    assert inc_data["succeeded_count"] == 1
    assert inc_data["failed_count"] == 1
    assert inc_data["failed"][0]["id"] == "nonexistent-alert-id"

    # 4. Bulk ASSIGN updates existing incident or creates+assigns
    assign_resp = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={"action": "ASSIGN", "alert_ids": [a1["id"], a2["id"]], "assigned_to": "user-a"},
    )
    assert assign_resp.status_code == 200
    assert assign_resp.get_json()["succeeded_count"] == 2

    # 5. Log Analysis record_ids + analysis_job_id partial failure (valid + malformed row_3)
    rec_resp = client.post(
        "/api/v1/alerts/bulk-action",
        headers=headers_a,
        json={
            "action": "TAKE_ACTION",
            "target_status": "CONFIRMED_MALICIOUS",
            "analysis_job_id": job_id,
            "record_ids": ["row_1", "row_3"],
        },
    )
    assert rec_resp.status_code == 200
    assert rec_resp.get_json()["succeeded_count"] == 1
    assert rec_resp.get_json()["failed_count"] == 1

    # 6. Audit trail recorded bulk actions
    audits = repo.list_for_user("audit_logs", "user-a", limit=20)
    actions = {a["action"] for a in audits}
    assert "BULK_MARK_OK" in actions
    assert "BULK_DISMISS" in actions
    assert "BULK_TAKE_ACTION" in actions
    assert "BULK_ASSIGN" in actions

    # 7. Cross-user access restriction: user B cannot bulk-act on user A's alerts
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    cross_resp = client.post(
        "/api/v1/alerts/bulk-action",
        headers={"Authorization": "Bearer tok-b"},
        json={"action": "MARK_OK", "alert_ids": [a1["id"], a2["id"]]},
    )
    assert cross_resp.status_code == 200
    assert cross_resp.get_json()["succeeded_count"] == 0
    assert cross_resp.get_json()["failed_count"] == 2
