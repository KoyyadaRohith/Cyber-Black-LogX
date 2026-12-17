"""Regression tests for Stage B Batch 2 (Backend Stability, Retry & Security Hardening)."""

import concurrent.futures
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from app import create_app
from database.repositories.supabase_repository import (
    DatabaseUnavailableError,
    SupabaseRepository,
)
from middleware import auth_middleware
from routes import threat_intelligence_routes
from services.auth_service import (
    AuthService,
    SlidingWindowRateLimiter,
    TooManyRequestsError,
    validate_redirect_url,
)
from services.profile_service import ProfileService
from tests.test_phase07_backend import InMemoryRepository


def test_f_ret_02_supabase_retry_rebuilds_query_and_respects_idempotency(monkeypatch):
    """Transient read failure retries with a fresh client; non-idempotent insert does not retry on ReadTimeout."""
    clients_created = []

    class FakeQuery:
        def __init__(self, client_id, fail_exc=None, data=None):
            self.client_id = client_id
            self.fail_exc = fail_exc
            self.data = data or []

        def select(self, *_a):
            return self

        def eq(self, *_a):
            return self

        def limit(self, *_a):
            return self

        def insert(self, *_a):
            return self

        def execute(self):
            if self.fail_exc is not None:
                raise self.fail_exc
            return SimpleNamespace(data=self.data)

    class FakeClient:
        def __init__(self, cid, fail_exc=None, data=None):
            self.cid = cid
            self.fail_exc = fail_exc
            self.data = data

        def table(self, _name):
            return FakeQuery(self.cid, fail_exc=self.fail_exc, data=self.data)

    state = {"idx": 0}
    responses = [
        FakeClient(1, fail_exc=RuntimeError("connection reset by peer")),
        FakeClient(2, data=[{"id": "row-1", "user_id": "u-1"}]),
    ]

    def fake_get_client():
        c = responses[min(state["idx"], len(responses) - 1)]
        clients_created.append(c.cid)
        return c

    def fake_reset():
        state["idx"] += 1

    monkeypatch.setattr("database.repositories.supabase_repository.get_supabase_client", fake_get_client)
    monkeypatch.setattr("database.repositories.supabase_repository.reset_supabase_client", fake_reset)
    monkeypatch.setattr("database.repositories.supabase_repository.time.sleep", lambda _s: None)

    repo = SupabaseRepository()
    row = repo.get_by_id_for_user("profiles", "row-1", "u-1")
    assert row == {"id": "row-1", "user_id": "u-1"}
    assert clients_created == [1, 2]

    # Non-idempotent insert must NOT retry on ambiguous ReadTimeout
    insert_calls = {"count": 0}

    class TimeoutInsertClient:
        def table(self, _name):
            insert_calls["count"] += 1
            return FakeQuery(99, fail_exc=RuntimeError("ReadTimeout: timed out"))

    monkeypatch.setattr("database.repositories.supabase_repository.get_supabase_client", lambda: TimeoutInsertClient())
    with pytest.raises(DatabaseUnavailableError):
        repo.insert_one("detection_alerts", {"id": "a1"})
    assert insert_calls["count"] == 1

    # Non-retryable permission error raises immediately
    perm_calls = {"count": 0}

    class PermClient:
        def table(self, _name):
            perm_calls["count"] += 1
            return FakeQuery(100, fail_exc=RuntimeError("{'code': '42501', 'message': 'permission denied'}"))

    monkeypatch.setattr("database.repositories.supabase_repository.get_supabase_client", lambda: PermClient())
    with pytest.raises(DatabaseUnavailableError, match="permission denied"):
        repo.get_by_id_for_user("profiles", "row-1", "u-1")
    assert perm_calls["count"] == 1


def test_f_ret_03_shared_ti_service_singleton():
    """_get_ti_service returns a shared thread-safe singleton preserving state."""
    threat_intelligence_routes.reset_ti_service()
    svc1 = threat_intelligence_routes._get_ti_service()
    svc2 = threat_intelligence_routes._get_ti_service()
    assert svc1 is svc2


def test_f_ret_04_and_05_profile_username_check_and_safe_auth_errors():
    """_is_username_taken_by_other propagates DB errors; register_user masks raw upstream errors."""

    class FailingRepo:
        def _execute(self, _factory, _table, **_kw):
            raise DatabaseUnavailableError("Unable to reach Supabase database service. Please retry shortly.")

    prof_svc = ProfileService(repo=FailingRepo())
    with pytest.raises(DatabaseUnavailableError):
        prof_svc._is_username_taken_by_other("u-1", "alice")

    class FailingAuthClient:
        class auth:
            @staticmethod
            def sign_up(_payload):
                raise RuntimeError("Internal PostgreSQL detail: password_hash leak")

    auth_svc = AuthService(repo=InMemoryRepository(), auth_client_factory=lambda: FailingAuthClient())
    with pytest.raises(ValueError) as exc_info:
        auth_svc.register_user("Alice", "alice_1", "alice@example.com", "Secret123")
    assert "password_hash" not in str(exc_info.value)


def test_f_sec_01_02_03_04_datasets_redirects_headers_and_rate_limiter(monkeypatch):
    """Dataset auth/RBAC, OAuth redirect validation, security headers, consistent errors, and rate limiter."""
    app = create_app("testing")
    client = app.test_client()

    # F-SEC-01: Unauthenticated dataset routes rejected
    assert client.get("/api/datasets/status").status_code == 401
    assert client.get("/api/datasets/inventory").status_code == 401
    assert client.get("/api/datasets/reports").status_code == 401
    assert client.post("/api/datasets/inspect", json={}).status_code == 401

    # F-SEC-04: Security headers present on responses
    health_resp = client.get("/api/health")
    assert health_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert health_resp.headers.get("X-Frame-Options") == "DENY"
    assert health_resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in (health_resp.headers.get("Content-Security-Policy") or "")

    # F-SEC-01 + F-SEC-04: Authorized analyst can read status/inventory/reports; admin required for inspect
    monkeypatch.setattr(
        auth_middleware,
        "verify_supabase_token",
        lambda token: {
            "user_id": "u-admin" if token == "t-admin" else "u-analyst",
            "email": "u@example.com",
            "role": "authenticated",
            "claims": {},
        },
    )

    class FakeRoleRepo:
        def get_by_id_for_user(self, table, record_id, user_id, id_col="id", user_col="user_id"):
            return {"id": user_id, "role": "admin" if user_id == "u-admin" else "analyst"}

    monkeypatch.setattr("database.repositories.supabase_repository.SupabaseRepository", lambda: FakeRoleRepo())

    assert client.get("/api/datasets/status", headers={"Authorization": "Bearer t-analyst"}).status_code == 200
    assert client.post("/api/datasets/inspect", headers={"Authorization": "Bearer t-analyst"}, json={}).status_code == 403
    inspect_ok = client.post("/api/datasets/inspect", headers={"Authorization": "Bearer t-admin"}, json={})
    assert inspect_ok.status_code == 200

    # Consistent error format on bad dataset
    bad_ds = client.post("/api/datasets/inspect", headers={"Authorization": "Bearer t-admin"}, json={"dataset": "bad"})
    assert bad_ds.status_code == 400
    bad_body = bad_ds.get_json()
    assert bad_body["status_code"] == 400
    assert bad_body["message"] == bad_body["detail"]

    # F-SEC-03: Untrusted redirect_to rejected; trusted accepted
    with pytest.raises(ValueError, match="Untrusted"):
        validate_redirect_url("https://evil.example.com/phish", ["http://localhost:5173"])
    assert validate_redirect_url("http://localhost:5173/login", ["http://localhost:5173"]) == "http://localhost:5173/login"

    bad_reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Test User",
            "username": "testuser1",
            "email": "test@example.com",
            "password": "Password1",
            "redirect_to": "https://evil.example.com/steal",
        },
    )
    assert bad_reg.status_code == 400
    assert "Untrusted" in bad_reg.get_json()["message"]

    # F-SEC-02: Thread-safe rate limiter enforces 429
    limiter = SlidingWindowRateLimiter(max_attempts=5, window_seconds=60)

    def hit():
        limiter.check("k1")

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(hit) for _ in range(5)]
        for f in futs:
            f.result()

    with pytest.raises(TooManyRequestsError):
        limiter.check("k1")
