"""Tests for SEC-01 (CORS), SEC-02 (105 MB limit / 413), SEC-03 (require_role), and SEC-04 (storage roots)."""

from __future__ import annotations

import sys
from pathlib import Path

from flask import jsonify

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app  # noqa: E402
from middleware.auth_middleware import require_role  # noqa: E402
from services.log_analysis_service import LogAnalysisService  # noqa: E402
from services.profile_service import ProfileService  # noqa: E402


def test_sec01_cors_restricts_localhost_in_production(monkeypatch):
    monkeypatch.setattr("config.ProductionConfig.FRONTEND_URL", "https://soc.example.com")
    prod_app = create_app("production")
    assert prod_app.config["CORS_ALLOWED_ORIGINS"] == ["https://soc.example.com"]
    assert "http://localhost:5173" not in prod_app.config["CORS_ALLOWED_ORIGINS"]

    client = prod_app.test_client()
    ok_resp = client.get("/api/health", headers={"Origin": "https://soc.example.com"})
    assert ok_resp.headers.get("Access-Control-Allow-Origin") == "https://soc.example.com"

    blocked_resp = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert blocked_resp.headers.get("Access-Control-Allow-Origin") is None

    dev_app = create_app("testing")
    assert "http://localhost:5173" in dev_app.config["CORS_ALLOWED_ORIGINS"]


def test_sec02_max_content_length_and_413_json_response():
    app = create_app("testing")
    assert app.config["MAX_CONTENT_LENGTH"] == 105 * 1024 * 1024

    app.config["MAX_CONTENT_LENGTH"] = 64
    client = app.test_client()
    resp = client.post("/api/v1/auth/login", json={"blob": "x" * 256})
    assert resp.status_code == 413
    body = resp.get_json()
    assert body["error"] == "payload_too_large"
    assert body["status_code"] == 413


def test_sec03_require_role_resolves_profile_and_enforces_roles(monkeypatch):
    app = create_app("testing")

    @app.route("/api/test-admin-only")
    @require_role("admin")
    def admin_only():
        return jsonify({"ok": True}), 200

    monkeypatch.setattr(
        "middleware.auth_middleware.verify_supabase_token",
        lambda token: {
            "user_id": "u-admin" if token == "t-admin" else "u-analyst",
            "email": "u@example.com",
            "role": "authenticated",
            "claims": {},
        },
    )

    class FakeRepo:
        def get_by_id_for_user(self, table, record_id, user_id, id_col="id", user_col="user_id"):
            return {"id": user_id, "role": "admin" if user_id == "u-admin" else "analyst"}

    monkeypatch.setattr("database.repositories.supabase_repository.SupabaseRepository", lambda: FakeRepo())

    client = app.test_client()
    assert client.get("/api/test-admin-only", headers={"Authorization": "Bearer t-analyst"}).status_code == 403
    assert client.get("/api/test-admin-only", headers={"Authorization": "Bearer t-admin"}).status_code == 200


def test_sec04_upload_and_avatar_roots_honor_persistent_env_paths(monkeypatch, tmp_path):
    custom_uploads = tmp_path / "persistent_logs"
    custom_avatars = tmp_path / "persistent_avatars"
    monkeypatch.setenv("UPLOAD_ROOT", str(custom_uploads))
    monkeypatch.setenv("AVATAR_UPLOAD_ROOT", str(custom_avatars))

    log_svc = LogAnalysisService()
    profile_svc = ProfileService()
    assert log_svc.upload_root == custom_uploads
    assert profile_svc.avatar_root == custom_avatars
