"""Phase 07.5 unit tests: Supabase key compatibility, DB health check, ES256 JWT, and /api/v1/analysis aliases."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import uuid

from cryptography.hazmat.primitives.asymmetric import ec
import jwt
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from config import BaseConfig, validate_config
from database import supabase_client
from middleware import auth_middleware


def test_supabase_secret_key_and_service_role_backward_compatibility(monkeypatch):
    supabase_client.reset_supabase_client()

    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_SECRET_KEY", "sb_secret_test_key")
    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    assert supabase_client.is_supabase_configured() is True
    assert supabase_client._get_backend_supabase_key() == "sb_secret_test_key"

    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "legacy_service_role_key")
    assert supabase_client.is_supabase_configured() is True
    assert supabase_client._get_backend_supabase_key() == "legacy_service_role_key"

    monkeypatch.delenv("SUPABASE_SERVICE_ROLE_KEY", raising=False)
    assert supabase_client.is_supabase_configured() is False

    class DummyCfg:
        SUPABASE_URL = "https://example.supabase.co"
        SUPABASE_SECRET_KEY = "sb_secret_test_key"
        SUPABASE_SERVICE_ROLE_KEY = ""
        FRONTEND_URL = "http://localhost:5173"

    res = validate_config(DummyCfg)
    assert res["supabase_configured"] is True
    assert res["missing_supabase_vars"] == []


def test_database_health_endpoint_unconfigured_degraded_and_ok(monkeypatch):
    app = create_app()
    client = app.test_client()

    # Unconfigured -> 503
    monkeypatch.setattr("services.project_service.is_supabase_configured", lambda: False)
    resp = client.get("/api/health/db")
    assert resp.status_code == 503
    assert resp.get_json()["schema_ready"] is False

    # Schema missing (PGRST205) -> 503 degraded
    class MissingSchemaClient:
        def table(self, _name):
            raise RuntimeError("Could not find the table 'public.profiles' in the schema cache (PGRST205)")

    monkeypatch.setattr("services.project_service.is_supabase_configured", lambda: True)
    monkeypatch.setattr("services.project_service.get_supabase_client", lambda: MissingSchemaClient())
    resp2 = client.get("/api/health/db")
    assert resp2.status_code == 503
    assert resp2.get_json()["status"] == "degraded"
    assert resp2.get_json()["database_connected"] is True
    assert resp2.get_json()["schema_ready"] is False

    # Permission denied (42501) -> 503 degraded with safe diagnostic
    class PermissionDeniedClient:
        def table(self, _name):
            raise RuntimeError("{'message': 'permission denied for table profiles', 'code': '42501'}")

    monkeypatch.setattr("services.project_service.get_supabase_client", lambda: PermissionDeniedClient())
    resp_perm = client.get("/api/health/db")
    assert resp_perm.status_code == 503
    assert resp_perm.get_json()["status"] == "degraded"
    assert resp_perm.get_json()["database_connected"] is True
    assert resp_perm.get_json()["error_code"] == "42501"
    assert resp_perm.get_json()["schema_ready"] is False

    # Connected and schema ready -> 200 ok
    class HealthyQuery:
        def select(self, _cols):
            return self

        def limit(self, _n):
            return self

        def execute(self):
            return {"data": []}

    class HealthyClient:
        def table(self, _name):
            return HealthyQuery()

    monkeypatch.setattr("services.project_service.get_supabase_client", lambda: HealthyClient())
    resp3 = client.get("/api/health/db")
    assert resp3.status_code == 200
    assert resp3.get_json()["status"] == "ok"
    assert resp3.get_json()["schema_ready"] is True


def test_es256_jwt_verification_and_wrong_project_rejection(monkeypatch):
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    class FakeSigningKey:
        key = public_key

    class FakeJWKSClient:
        def get_signing_key_from_jwt(self, _token):
            return FakeSigningKey()

    expected_issuer = "https://irotpvadezpzydvjclqi.supabase.co/auth/v1"
    monkeypatch.setattr(auth_middleware, "_get_jwks_client", lambda: (FakeJWKSClient(), expected_issuer))
    monkeypatch.setattr(auth_middleware, "get_supabase_client", lambda: None)

    now = int(datetime.now(timezone.utc).timestamp())
    valid_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "email": "es256@cyberblack.local",
            "role": "authenticated",
            "aud": "authenticated",
            "iss": expected_issuer,
            "exp": now + 3600,
        },
        private_key,
        algorithm="ES256",
    )
    claims = auth_middleware.verify_supabase_token(valid_token)
    assert claims is not None
    assert claims["email"] == "es256@cyberblack.local"

    wrong_project_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "aud": "authenticated",
            "iss": "https://otherproject.supabase.co/auth/v1",
            "exp": now + 3600,
        },
        private_key,
        algorithm="ES256",
    )
    assert auth_middleware.verify_supabase_token(wrong_project_token) is None


def test_analysis_route_aliases_and_safe_500_error_handling(monkeypatch):
    from tests.test_phase07_backend import InMemoryRepository
    from services.alert_service import AlertService
    from services.audit_service import AuditService
    from services.dashboard_service import DashboardService
    from services.feedback_service import FeedbackService
    from services.incident_service import IncidentService
    from services.profile_service import ProfileService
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
    user_id = str(uuid.uuid4())
    monkeypatch.setattr(
        auth_middleware,
        "verify_supabase_token",
        lambda _tok: {"user_id": user_id, "email": "a@soc.local", "role": "authenticated", "claims": {}},
    )

    app = create_app()
    client = app.test_client()
    headers = {"Authorization": "Bearer ok"}

    # GET /api/v1/analysis alias
    list_resp = client.get("/api/v1/analysis", headers=headers)
    assert list_resp.status_code == 200
    assert list_resp.get_json()["jobs"] == []

    # Unexpected error returns 500 without leaking stack trace
    class ExplodingAlertService:
        def list_jobs(self, *_args, **_kwargs):
            raise RuntimeError("secret-db-password-leak-check")

    services["alert"] = ExplodingAlertService()
    err_resp = client.get("/api/v1/analysis", headers=headers)
    assert err_resp.status_code == 500
    body = err_resp.get_json()
    assert body["error"] == "Internal Server Error"
    assert "secret-db-password-leak-check" not in str(body)
