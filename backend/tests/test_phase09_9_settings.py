"""Phase 09.9 automated tests for Settings retrieval, validation, partial updates, reset, and isolation."""

from __future__ import annotations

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
from services.settings_service import SettingsService
from services.threat_detection_service import ThreatDetectionService
from tests.test_phase07_backend import InMemoryRepository


def _build_services(tmp_path: Path):
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo)
    prof_svc = ProfileService(repo=repo, avatar_root=tmp_path / "avatars")
    return repo, {
        "auth": AuthService(repo=repo),
        "audit": AuditService(repo=repo),
        "profile": prof_svc,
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
        "settings": SettingsService(repo=repo, profile_service=prof_svc),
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


def test_settings_endpoints_validation_isolation_and_reset(monkeypatch, tmp_path):
    repo, services = _build_services(tmp_path)
    app = create_app()
    client = app.test_client()

    # 1. Unauthenticated requests return 401
    assert client.get("/api/v1/settings").status_code == 401
    assert client.patch("/api/v1/settings/general", json={"timezone": "UTC"}).status_code == 401
    assert client.patch("/api/v1/settings/appearance", json={"theme": "dark"}).status_code == 401
    assert client.patch("/api/v1/settings/notifications", json={"in_app_enabled": False}).status_code == 401
    assert client.patch("/api/v1/settings/application", json={"table_page_size": 20}).status_code == 401
    assert client.post("/api/v1/settings/reset", json={}).status_code == 401

    _auth_as(monkeypatch, services, "user-a", "a@soc.local")
    headers_a = {"Authorization": "Bearer tok-a"}

    # 2 & 3. Default settings returned when no saved preferences exist
    get_resp = client.get("/api/v1/settings", headers=headers_a)
    assert get_resp.status_code == 200
    defaults = get_resp.get_json()["settings"]
    assert defaults["general"]["language"] == "en"
    assert defaults["general"]["timezone"] == "UTC"
    assert defaults["appearance"]["theme"] == "light"
    assert defaults["application"]["table_page_size"] == 10

    # 4. General settings update & 8/10/11 invalid rejections
    gen_ok = client.patch(
        "/api/v1/settings/general",
        headers=headers_a,
        json={
            "timezone": "Asia/Kolkata",
            "date_format": "YYYY-MM-DD",
            "time_format": "12h",
            "default_landing_page": "/log-analysis",
        },
    )
    assert gen_ok.status_code == 200
    assert gen_ok.get_json()["settings"]["general"]["timezone"] == "Asia/Kolkata"

    assert client.patch("/api/v1/settings/general", headers=headers_a, json={"language": "fr"}).status_code == 400
    assert client.patch("/api/v1/settings/general", headers=headers_a, json={"timezone": "Mars/Phobos"}).status_code == 400
    assert client.patch("/api/v1/settings/general", headers=headers_a, json={"unknown_key": 1}).status_code == 400

    # 5 & 9. Appearance update & unsupported theme rejected
    app_ok = client.patch(
        "/api/v1/settings/appearance",
        headers=headers_a,
        json={"theme": "dark", "density": "compact", "reduced_motion": True, "sidebar_collapsed": True},
    )
    assert app_ok.status_code == 200
    assert app_ok.get_json()["settings"]["appearance"]["theme"] == "dark"
    assert client.patch("/api/v1/settings/appearance", headers=headers_a, json={"theme": "neon"}).status_code == 400

    # 6. Notification settings update
    notif_ok = client.patch(
        "/api/v1/settings/notifications",
        headers=headers_a,
        json={"in_app_enabled": False, "critical_severity": True},
    )
    assert notif_ok.status_code == 200
    assert notif_ok.get_json()["settings"]["notifications"]["in_app_enabled"] is False

    # 7 & 12. Application preferences update preserves unrelated settings
    app_pref_ok = client.patch(
        "/api/v1/settings/application",
        headers=headers_a,
        json={"table_page_size": 25, "default_report_format": "CSV"},
    )
    assert app_pref_ok.status_code == 200
    saved = app_pref_ok.get_json()["settings"]
    assert saved["application"]["table_page_size"] == 25
    assert saved["application"]["default_report_format"] == "CSV"
    assert saved["general"]["timezone"] == "Asia/Kolkata"
    assert saved["appearance"]["theme"] == "dark"

    # 16. Profile preferences remain compatible
    prof_prefs = client.get("/api/v1/profile/preferences", headers=headers_a)
    assert prof_prefs.status_code == 200
    assert prof_prefs.get_json()["preferences"]["dashboard_density"] == "compact"

    # 13. Reset settings (section & full)
    reset_sec = client.post("/api/v1/settings/reset", headers=headers_a, json={"section": "appearance"})
    assert reset_sec.status_code == 200
    assert reset_sec.get_json()["settings"]["appearance"]["theme"] == "light"
    assert reset_sec.get_json()["settings"]["general"]["timezone"] == "Asia/Kolkata"

    reset_all = client.post("/api/v1/settings/reset", headers=headers_a, json={})
    assert reset_all.status_code == 200
    assert reset_all.get_json()["settings"]["general"]["timezone"] == "UTC"

    # 14 & 15. Cross-user isolation
    client.patch("/api/v1/settings/appearance", headers=headers_a, json={"theme": "dark"})
    _auth_as(monkeypatch, services, "user-b", "b@soc.local")
    headers_b = {"Authorization": "Bearer tok-b"}
    assert client.get("/api/v1/settings", headers=headers_b).get_json()["settings"]["appearance"]["theme"] == "light"

    # 18. Safe error handling
    _auth_as(monkeypatch, services, "user-a", "a@soc.local")

    class BoomSettings:
        def get_settings(self, **_kw):
            raise RuntimeError("Sensitive settings error")

    services["settings"] = BoomSettings()
    err_resp = client.get("/api/v1/settings", headers=headers_a)
    assert err_resp.status_code == 500
    assert "Sensitive settings error" not in str(err_resp.get_json())
