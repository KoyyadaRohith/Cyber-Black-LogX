"""Tests for username/email login, registration, rate limiting, and profile username support."""

from __future__ import annotations

from pathlib import Path
import sys
import uuid

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.auth_service import AuthService, SlidingWindowRateLimiter
from services.dashboard_service import DashboardService
from services.feedback_service import FeedbackService
from services.incident_service import IncidentService
from services.profile_service import ProfileService, normalize_username
from tests.test_phase07_backend import InMemoryRepository


class FakeQuery:
    def __init__(self, rows: list[dict]) -> None:
        self._rows = rows
        self._filters: list[tuple[str, object]] = []
        self._limit = None

    def select(self, _cols: str):
        return self

    def eq(self, col: str, val: object):
        self._filters.append((col, val))
        return self

    def limit(self, n: int):
        self._limit = n
        return self

    def execute(self):
        matched = [
            r
            for r in self._rows
            if all(r.get(col) == val for col, val in self._filters)
        ]
        if self._limit is not None:
            matched = matched[: self._limit]

        class Resp:
            data = matched

        return Resp()


class FakeClient:
    def __init__(self, tables: dict[str, list[dict]]) -> None:
        self._tables = tables

    def table(self, name: str):
        return FakeQuery(self._tables.get(name, []))


class RepoWithClient(InMemoryRepository):
    @property
    def client(self):
        return FakeClient(self.tables)


class FakeSupabaseAuth:
    def __init__(self) -> None:
        self.users: dict[str, dict] = {}

    def sign_up(self, payload: dict):
        email = payload["email"].lower()
        if email in self.users:
            raise RuntimeError("User already registered")
        uid = str(uuid.uuid4())
        meta = (payload.get("options") or {}).get("data") or {}
        self.users[email] = {
            "id": uid,
            "email": email,
            "password": payload["password"],
            "user_metadata": meta,
        }

        class UserObj:
            id = uid
            user_metadata = meta

        UserObj.email = email

        class Resp:
            user = UserObj
            session = None

        return Resp()

    def sign_in_with_password(self, payload: dict):
        email = payload["email"].lower()
        rec = self.users.get(email)
        if not rec or rec["password"] != payload["password"]:
            raise RuntimeError("Invalid login credentials")

        class UserObj:
            id = rec["id"]
            user_metadata = rec["user_metadata"]

        UserObj.email = email

        class SessionObj:
            access_token = f"access-{rec['id']}"
            refresh_token = f"refresh-{rec['id']}"
            expires_in = 3600
            expires_at = 9999999999
            token_type = "bearer"

        class Resp:
            user = UserObj
            session = SessionObj

        return Resp()


class FakeAuthClient:
    def __init__(self, auth_api: FakeSupabaseAuth) -> None:
        self.auth = auth_api


def _make_services(max_attempts: int = 12):
    repo = RepoWithClient()
    fake_auth = FakeSupabaseAuth()
    limiter = SlidingWindowRateLimiter(max_attempts=max_attempts, window_seconds=60)
    auth_svc = AuthService(
        repo=repo,
        auth_client_factory=lambda: FakeAuthClient(fake_auth),
        rate_limiter=limiter,
    )
    return repo, {
        "auth": auth_svc,
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo),
        "alert": AlertService(repo=repo),
        "incident": IncidentService(repo=repo),
        "feedback": FeedbackService(repo=repo),
        "dashboard": DashboardService(repo=repo),
    }


def test_username_normalization_and_validation():
    assert normalize_username("Koyyada_Rohith") == "koyyada_rohith"
    with pytest.raises(ValueError):
        normalize_username("ab")
    with pytest.raises(ValueError):
        normalize_username("bad-user!")


def test_register_and_login_by_username_or_email(monkeypatch):
    import routes.v1 as v1_routes

    _repo, services = _make_services()
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)

    app = create_app()
    client = app.test_client()

    # Invalid username rejected
    bad_user = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Rohith",
            "username": "x!",
            "email": "koyyadarohith25@gmail.com",
            "password": "Password123",
        },
    )
    assert bad_user.status_code == 400

    # Weak password rejected
    weak_pw = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Rohith",
            "username": "Koyyada_Rohith",
            "email": "koyyadarohith25@gmail.com",
            "password": "onlyletters",
        },
    )
    assert weak_pw.status_code == 400

    # Valid registration
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Koyyada Rohith",
            "username": "Koyyada_Rohith",
            "email": "koyyadarohith25@gmail.com",
            "password": "Password123",
        },
    )
    assert reg.status_code == 201
    assert reg.get_json()["profile"]["username"] == "koyyada_rohith"
    assert reg.get_json()["profile"]["role"] == "analyst"

    # Duplicate username rejected with 409 (case-insensitive)
    dup_user = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Another",
            "username": "KOYYADA_ROHITH",
            "email": "other@example.com",
            "password": "Password123",
        },
    )
    assert dup_user.status_code == 409

    # Missing username rejected with 400
    missing_uname = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "No Username",
            "email": "nousername@example.com",
            "password": "Password123",
        },
    )
    assert missing_uname.status_code == 400

    # Login via email
    login_email = client.post(
        "/api/v1/auth/login",
        json={"identifier": "koyyadarohith25@gmail.com", "password": "Password123"},
    )
    assert login_email.status_code == 200
    assert login_email.get_json()["session"]["access_token"].startswith("access-")

    # Login via username (case-insensitive) authenticates the same user
    login_uname = client.post(
        "/api/v1/auth/login",
        json={"identifier": "Koyyada_Rohith", "password": "Password123"},
    )
    assert login_uname.status_code == 200
    assert login_uname.get_json()["user"]["id"] == login_email.get_json()["user"]["id"]
    assert login_uname.get_json()["profile"]["username"] == "koyyada_rohith"

    # Wrong password vs unknown username vs unknown email return identical generic 401 (no enumeration or email leak)
    bad_pw = client.post(
        "/api/v1/auth/login",
        json={"identifier": "koyyadarohith25@gmail.com", "password": "WrongPassword1"},
    )
    bad_pw_uname = client.post(
        "/api/v1/auth/login",
        json={"identifier": "koyyada_rohith", "password": "WrongPassword1"},
    )
    unknown_uname = client.post(
        "/api/v1/auth/login",
        json={"identifier": "nonexistent_handle", "password": "WrongPassword1"},
    )
    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"identifier": "nonexistent_user@example.com", "password": "WrongPassword1"},
    )
    assert bad_pw.status_code == 401
    assert bad_pw_uname.status_code == 401
    assert unknown_uname.status_code == 401
    assert unknown_user.status_code == 401
    assert bad_pw.get_json()["detail"] == bad_pw_uname.get_json()["detail"]
    assert bad_pw.get_json()["detail"] == unknown_uname.get_json()["detail"]
    assert bad_pw.get_json()["detail"] == unknown_user.get_json()["detail"]
    assert "koyyadarohith25@gmail.com" not in str(bad_pw_uname.get_json())


def test_existing_user_without_username_setup_and_conflict_update(monkeypatch):
    import middleware.auth_middleware as auth_mw
    import routes.v1 as v1_routes

    repo, services = _make_services()
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    app = create_app()
    client = app.test_client()

    # Register user A with username rohith25
    r1 = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Rohith",
            "username": "rohith25",
            "email": "rohith@example.com",
            "password": "Password123",
        },
    )
    assert r1.status_code == 201

    # Simulate legacy user B without username in profiles
    repo.insert_one(
        "profiles",
        {
            "id": "legacy-user-b",
            "email": "legacy@example.com",
            "full_name": "Legacy Analyst",
            "role": "analyst",
        },
    )
    services["auth"]._auth_client_factory().auth.users["legacy@example.com"] = {
        "id": "legacy-user-b",
        "password": "Password123",
        "user_metadata": {"full_name": "Legacy Analyst"},
    }

    # Legacy user can still log in via email
    legacy_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "legacy@example.com", "password": "Password123"},
    )
    assert legacy_login.status_code == 200

    # Legacy user cannot claim rohith25 (case-insensitive) via profile update -> 409
    monkeypatch.setattr(
        auth_mw,
        "verify_supabase_token",
        lambda _tok: {"user_id": "legacy-user-b", "email": "legacy@example.com", "role": "authenticated", "claims": {}},
    )
    conflict_upd = client.put(
        "/api/v1/profile",
        headers={"Authorization": "Bearer tok-legacy"},
        json={"username": "ROHITH25"},
    )
    assert conflict_upd.status_code == 409

    # Legacy user sets their own unique username and can then log in with it
    ok_upd = client.put(
        "/api/v1/profile",
        headers={"Authorization": "Bearer tok-legacy"},
        json={"username": "Legacy_User"},
    )
    assert ok_upd.status_code == 200
    assert ok_upd.get_json()["profile"]["username"] == "legacy_user"

    legacy_uname_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "legacy_user", "password": "Password123"},
    )
    assert legacy_uname_login.status_code == 200
    assert legacy_uname_login.get_json()["user"]["id"] == "legacy-user-b"


def test_concurrent_username_registration_race_returns_409(monkeypatch):
    import routes.v1 as v1_routes
    from services.profile_service import ProfileConflictError

    _repo, services = _make_services()
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    monkeypatch.setattr(
        services["auth"].profile_service,
        "get_or_create_profile",
        lambda **_kw: (_ for _ in ()).throw(ProfileConflictError("Username is already taken.")),
    )

    app = create_app()
    client = app.test_client()
    race_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Race User",
            "username": "race_user",
            "email": "race@example.com",
            "password": "Password123",
        },
    )
    assert race_resp.status_code == 409


def test_google_oauth_auth_me_idempotent_profile_init(monkeypatch):
    import middleware.auth_middleware as auth_mw
    import routes.v1 as v1_routes

    repo, services = _make_services()
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    monkeypatch.setattr(
        auth_mw,
        "verify_supabase_token",
        lambda _tok: {
            "user_id": "google-user-1",
            "email": "google.analyst@gmail.com",
            "role": "authenticated",
            "claims": {
                "user_metadata": {
                    "name": "Google Analyst",
                    "picture": "https://lh3.googleusercontent.com/a/example",
                }
            },
        },
    )

    app = create_app()
    client = app.test_client()
    headers = {"Authorization": "Bearer tok-google"}

    first = client.get("/api/v1/auth/me", headers=headers)
    assert first.status_code == 200
    prof1 = first.get_json()["profile"]
    assert prof1["id"] == "google-user-1"
    assert prof1["full_name"] == "Google Analyst"
    assert prof1["profile_image"] == "https://lh3.googleusercontent.com/a/example"
    assert prof1.get("username") is None

    # Repeated /auth/me call does not create duplicate profile
    second = client.get("/api/v1/auth/me", headers=headers)
    assert second.status_code == 200
    assert len([p for p in repo.tables["profiles"] if p["id"] == "google-user-1"]) == 1


def test_login_rate_limiting(monkeypatch):
    import routes.v1 as v1_routes

    _repo, services = _make_services(max_attempts=2)
    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)
    app = create_app()
    client = app.test_client()

    for _ in range(2):
        r = client.post(
            "/api/v1/auth/login",
            json={"identifier": "nobody@example.com", "password": "Password123"},
        )
        assert r.status_code == 401

    limited = client.post(
        "/api/v1/auth/login",
        json={"identifier": "nobody@example.com", "password": "Password123"},
    )
    assert limited.status_code == 429
