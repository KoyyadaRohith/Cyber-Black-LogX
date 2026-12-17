"""Phase 09.8 automated tests for Profile, Account info, Preferences, Avatar upload, and isolation."""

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

# Minimal valid 1x1 PNG bytes
VALID_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00"
    b"\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _build_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    return repo, {
        "auth": AuthService(repo=repo),
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo, avatar_root=tmp_path / "avatars"),
        "alert": alert_svc,
        "incident": IncidentService(repo=repo),
        "incident_management": IncidentManagementService(repo=repo),
        "feedback": FeedbackService(repo=repo),
        "dashboard": DashboardService(repo=repo),
        "log_analysis": LogAnalysisService(repo=repo, alert_service=alert_svc, upload_root=tmp_path / "uploads"),
        "threat_detection": ThreatDetectionService(repo=repo, alert_service=alert_svc),
        "risk_assessment": RiskAssessmentService(repo=repo),
        "recommendation": RecommendationService(repo=repo, alert_service=alert_svc),
        "report": ReportService(repo=repo),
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


def test_profile_crud_preferences_avatar_and_isolation(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated requests return 401
    assert client.get("/api/v1/profile").status_code == 401
    assert client.patch("/api/v1/profile", json={"full_name": "X"}).status_code == 401
    assert client.get("/api/v1/profile/account").status_code == 401
    assert client.get("/api/v1/profile/preferences").status_code == 401
    assert client.post("/api/v1/profile/avatar").status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # 2 & 7. Profile retrieval & completion
    get_resp = client.get("/api/v1/profile", headers=headers_a)
    assert get_resp.status_code == 200
    assert get_resp.get_json()["profile"]["email"] == "a@soc.local"

    # 3 & 4. Profile update & validation
    upd_resp = client.patch(
        "/api/v1/profile",
        headers=headers_a,
        json={
            "full_name": "K. Rohith",
            "display_name": "Rohith",
            "professional_title": "SOC Analyst",
            "location": "Hyderabad",
            "phone_number": "+91 9876543210",
            "bio": "Tier-1 SOC investigator.",
        },
    )
    assert upd_resp.status_code == 200
    assert upd_resp.get_json()["profile"]["full_name"] == "K. Rohith"
    assert upd_resp.get_json()["profile"]["location"] == "Hyderabad"

    bad_phone = client.patch(
        "/api/v1/profile",
        headers=headers_a,
        json={"phone_number": "abc<script>"},
    )
    assert bad_phone.status_code == 400

    # 5. System-controlled fields cannot be modified
    assert client.patch("/api/v1/profile", headers=headers_a, json={"role": "admin"}).status_code == 403
    assert client.patch("/api/v1/profile", headers=headers_a, json={"email": "hack@evil.com"}).status_code == 403

    # 11. Account info contains no secrets
    acc_resp = client.get("/api/v1/profile/account", headers=headers_a)
    assert acc_resp.status_code == 200
    acc_json = acc_resp.get_json()["account"]
    assert acc_json["user_id"] == "user-a"
    assert acc_json["email"] == "a@soc.local"
    assert "password" not in str(acc_json).lower()
    assert "token" not in str(acc_json).lower()

    # 8, 9, 10. Preferences retrieval, valid update, invalid rejection
    assert client.get("/api/v1/profile/preferences", headers=headers_a).status_code == 200
    pref_ok = client.patch(
        "/api/v1/profile/preferences",
        headers=headers_a,
        json={"dashboard_density": "compact", "email_alerts": False, "theme": "light"},
    )
    assert pref_ok.status_code == 200
    assert pref_ok.get_json()["preferences"]["dashboard_density"] == "compact"
    assert (
        client.patch(
            "/api/v1/profile/preferences",
            headers=headers_a,
            json={"dashboard_density": "invalid_density"},
        ).status_code
        == 400
    )

    # 12, 13, 14, 16. Avatar upload, invalid type, oversized, and removal
    bad_ext = client.post(
        "/api/v1/profile/avatar",
        headers=headers_a,
        data={"file": (io.BytesIO(b"notanimage"), "avatar.exe")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    oversized = client.post(
        "/api/v1/profile/avatar",
        headers=headers_a,
        data={"file": (io.BytesIO(VALID_PNG_BYTES + b"0" * (5 * 1024 * 1024 + 10)), "big.png")},
        content_type="multipart/form-data",
    )
    assert oversized.status_code == 400

    av_ok = client.post(
        "/api/v1/profile/avatar",
        headers=headers_a,
        data={"file": (io.BytesIO(VALID_PNG_BYTES), "avatar.png")},
        content_type="multipart/form-data",
    )
    assert av_ok.status_code == 200
    assert "/api/v1/profile/avatar/image" in av_ok.get_json()["avatar_url"]

    img_get = client.get("/api/v1/profile/avatar/image", headers=headers_a)
    assert img_get.status_code == 200
    assert img_get.data == VALID_PNG_BYTES

    # 15. Cross-user avatar & profile isolation
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/profile", headers=headers_b).get_json()["profile"]["email"] == "b@soc.local"
    assert client.get("/api/v1/profile/avatar/image", headers=headers_b).status_code == 404

    # 16. Remove avatar for user-a
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    rm_resp = client.delete("/api/v1/profile/avatar", headers=headers_a)
    assert rm_resp.status_code == 200
    assert client.get("/api/v1/profile/avatar/image", headers=headers_a).status_code == 404

    # Activity endpoint returns real audit logs
    act_resp = client.get("/api/v1/profile/activity", headers=headers_a)
    assert act_resp.status_code == 200
    assert act_resp.get_json()["count"] >= 1

    # 17. Safe error handling
    class BoomProfile:
        def get_profile_details(self, **_kw):
            raise RuntimeError("Sensitive internal trace")

    services["profile"] = BoomProfile()
    err_resp = client.get("/api/v1/profile", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Sensitive internal trace" not in str(err_resp.get_json())


def test_profile_organization_and_account_delete_validation(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    _auth_as(monkeypatch, services, "user-org", "org@soc.local")
    headers = {"Authorization": "Bearer tok-org"}

    client.get("/api/v1/profile", headers=headers)
    upd = client.patch(
        "/api/v1/profile",
        headers=headers,
        json={"organization": "Cyber Black Labs"},
    )
    assert upd.status_code == 200
    assert upd.get_json()["profile"]["organization"] == "Cyber Black Labs"

    fetched = client.get("/api/v1/profile", headers=headers)
    assert fetched.status_code == 200
    assert fetched.get_json()["profile"]["organization"] == "Cyber Black Labs"

    # Missing or invalid DELETE confirmation returns 400
    assert client.delete("/api/v1/profile/account", headers=headers, json={}).status_code == 400
    assert client.delete("/api/v1/profile/account", headers=headers, json={"confirmation": "NO"}).status_code == 400


def test_supabase_repository_translates_permission_and_schema_errors():
    import pytest
    from database.repositories.supabase_repository import DatabaseUnavailableError, SupabaseRepository

    class FakeQuery:
        def __init__(self, exc):
            self._exc = exc

        def execute(self):
            raise self._exc

    repo = SupabaseRepository(client=object())
    with pytest.raises(DatabaseUnavailableError, match="permission denied"):
        repo._execute(FakeQuery(RuntimeError("{'code': '42501', 'message': 'permission denied'}")), "security_reports")

    with pytest.raises(DatabaseUnavailableError, match="not initialized"):
        repo._execute(FakeQuery(RuntimeError("{'code': 'PGRST205', 'message': 'schema cache'}")), "threat_intelligence_lookups")
