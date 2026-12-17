"""Phase 07 tests: JWT auth, repository isolation, services, and /api/v1/ endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import uuid

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from database.repositories.supabase_repository import (
    DatabaseUnavailableError,
    SupabaseRepository,
)
from middleware import auth_middleware
from services.alert_service import AlertService
from services.audit_service import AuditService
from services.dashboard_service import DashboardService
from services.feedback_service import FeedbackService
from services.incident_service import IncidentService
from services.profile_service import ProfileService


class InMemoryRepository:
    """In-memory stand-in for SupabaseRepository enforcing user_id scoping."""

    def __init__(self) -> None:
        self.tables: dict[str, list[dict]] = {
            "profiles": [],
            "log_analysis_jobs": [],
            "detection_alerts": [],
            "security_recommendations": [],
            "incidents": [],
            "analyst_feedback": [],
            "audit_logs": [],
        }

    def insert_one(self, table: str, payload: dict) -> dict:
        row = dict(payload)
        row.setdefault("id", str(uuid.uuid4()))
        now = datetime.now(timezone.utc).isoformat()
        row.setdefault("created_at", now)
        row.setdefault("updated_at", now)
        self.tables.setdefault(table, []).append(row)
        return dict(row)

    def insert_many(self, table: str, payloads: list[dict]) -> list[dict]:
        return [self.insert_one(table, item) for item in payloads]

    def get_by_id_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict | None:
        for row in self.tables.get(table, []):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                return dict(row)
        return None

    def delete_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> bool:
        rows = self.tables.get(table, [])
        for idx, row in enumerate(rows):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                rows.pop(idx)
                return True
        return False

    def list_for_user(
        self,
        table: str,
        user_id: str,
        filters: dict | None = None,
        order_by: str = "created_at",
        desc: bool = True,
        limit: int = 20,
        offset: int = 0,
        user_col: str = "user_id",
    ) -> list[dict]:
        rows = [dict(r) for r in self.tables.get(table, []) if r.get(user_col) == user_id]
        if filters:
            for col, val in filters.items():
                if val is not None:
                    rows = [r for r in rows if r.get(col) == val]
        rows.sort(key=lambda r: str(r.get(order_by, "")), reverse=desc)
        return rows[offset : offset + limit]

    def update_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        payload: dict,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict | None:
        for row in self.tables.get(table, []):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                row.update(payload)
                row["updated_at"] = datetime.now(timezone.utc).isoformat()
                return dict(row)
        return None

    def delete_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> bool:
        rows = self.tables.get(table, [])
        for idx, row in enumerate(rows):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                rows.pop(idx)
                return True
        return False


@pytest.fixture()
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def test_jwt_verification_valid_expired_wrong_issuer_and_missing(monkeypatch, rsa_keypair):
    private_key, public_key = rsa_keypair

    class FakeSigningKey:
        key = public_key

    class FakeJWKSClient:
        def get_signing_key_from_jwt(self, _token):
            return FakeSigningKey()

    expected_issuer = "https://example.supabase.co/auth/v1"
    monkeypatch.setattr(auth_middleware, "_get_jwks_client", lambda: (FakeJWKSClient(), expected_issuer))
    monkeypatch.setattr(auth_middleware, "get_supabase_client", lambda: None)

    now = int(datetime.now(timezone.utc).timestamp())
    valid_token = jwt.encode(
        {
            "sub": "11111111-1111-1111-1111-111111111111",
            "email": "analyst@cyberblack.local",
            "role": "authenticated",
            "aud": "authenticated",
            "iss": expected_issuer,
            "exp": now + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    verified = auth_middleware.verify_supabase_token(valid_token)
    assert verified is not None
    assert verified["user_id"] == "11111111-1111-1111-1111-111111111111"
    assert verified["email"] == "analyst@cyberblack.local"

    expired_token = jwt.encode(
        {
            "sub": "11111111-1111-1111-1111-111111111111",
            "aud": "authenticated",
            "iss": expected_issuer,
            "exp": now - 60,
        },
        private_key,
        algorithm="RS256",
    )
    assert auth_middleware.verify_supabase_token(expired_token) is None

    wrong_issuer_token = jwt.encode(
        {
            "sub": "11111111-1111-1111-1111-111111111111",
            "aud": "authenticated",
            "iss": "https://evil.example/auth/v1",
            "exp": now + 3600,
        },
        private_key,
        algorithm="RS256",
    )
    assert auth_middleware.verify_supabase_token(wrong_issuer_token) is None
    assert auth_middleware.verify_supabase_token("not-a-jwt") is None
    assert auth_middleware.verify_supabase_token("") is None


def test_supabase_repository_unavailable_raises_503(monkeypatch):
    monkeypatch.setattr("database.repositories.supabase_repository.get_supabase_client", lambda: None)
    repo = SupabaseRepository()
    with pytest.raises(DatabaseUnavailableError):
        _ = repo.client

    app = create_app()
    client = app.test_client()
    monkeypatch.setattr(
        auth_middleware,
        "verify_supabase_token",
        lambda _tok: {"user_id": "u-1", "email": "u1@test.local", "role": "authenticated", "claims": {}},
    )
    resp = client.get("/api/v1/alerts", headers={"Authorization": "Bearer valid"})
    assert resp.status_code == 503
    assert resp.get_json()["error"] == "Service Unavailable"


def test_role_self_escalation_blocked_and_user_isolation():
    repo = InMemoryRepository()
    profile_svc = ProfileService(repo=repo)
    u1 = str(uuid.uuid4())
    u2 = str(uuid.uuid4())

    p1 = profile_svc.get_or_create_profile(u1, "u1@test.local")
    assert p1["role"] == "analyst"

    with pytest.raises(PermissionError):
        profile_svc.update_profile(u1, {"role": "admin"})

    updated = profile_svc.update_profile(u1, {"full_name": "SOC Lead", "organization": "Cyber Black"})
    assert updated["full_name"] == "SOC Lead"
    assert updated["role"] == "analyst"

    # Cross-user isolation
    assert repo.get_by_id_for_user("profiles", u1, u2, id_col="id", user_col="id") is None


def test_v1_routes_require_auth_and_end_to_end_ml_workflow(monkeypatch):
    repo = InMemoryRepository()
    services = {
        "audit": AuditService(repo=repo),
        "profile": ProfileService(repo=repo),
        "alert": AlertService(repo=repo),
        "incident": IncidentService(repo=repo),
        "feedback": FeedbackService(repo=repo),
        "dashboard": DashboardService(repo=repo),
    }

    import routes.v1 as v1_routes

    monkeypatch.setattr(v1_routes, "_get_services", lambda: services)

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())

    def fake_verify(token: str):
        if token == "token-a":
            return {"user_id": user_a, "email": "a@soc.local", "role": "authenticated", "claims": {}}
        if token == "token-b":
            return {"user_id": user_b, "email": "b@soc.local", "role": "authenticated", "claims": {}}
        return None

    monkeypatch.setattr(auth_middleware, "verify_supabase_token", fake_verify)

    app = create_app()
    client = app.test_client()

    # Unauthenticated request rejected with 401
    assert client.get("/api/v1/dashboard/summary").status_code == 401

    headers_a = {"Authorization": "Bearer token-a"}
    headers_b = {"Authorization": "Bearer token-b"}

    # Auth / Me + Profile
    me_resp = client.get("/api/v1/auth/me", headers=headers_a)
    assert me_resp.status_code == 200
    assert me_resp.get_json()["user"]["role"] == "analyst"

    # Role escalation via PUT /api/v1/profile returns 403
    esc_resp = client.put("/api/v1/profile", json={"role": "admin"}, headers=headers_a)
    assert esc_resp.status_code == 403

    # Real Phase 04-06 detection -> risk -> recommendation -> persistence via POST /api/v1/detection/analyze
    sample_records = [
        {
            "record_id": "rec_1",
            "event_time": 150000,
            "source_user_domain": "C10$@DOM1",
            "source_computer": "C10",
            "dest_computer": "C10",
            "auth_type": "Kerberos",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Success",
        },
        {
            "record_id": "rec_2",
            "event_time": 150005,
            "source_user_domain": "U999@DOM1",
            "source_computer": "C100",
            "dest_computer": "C9999",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        },
    ]
    analyze_resp = client.post(
        "/api/v1/detection/analyze",
        json={"dataset_source": "LANL", "dataset_name": "pytest_batch", "records": sample_records},
        headers=headers_a,
    )
    assert analyze_resp.status_code == 201
    analyze_data = analyze_resp.get_json()
    assert analyze_data["analysis_job"]["records_processed"] == 2
    assert len(analyze_data["alerts"]) >= 1
    assert len(analyze_data["recommendations"]) >= 1

    alert_id = analyze_data["alerts"][0]["id"]
    job_id = analyze_data["analysis_job"]["id"]

    # User B cannot access User A's job or alert (404)
    assert client.get(f"/api/v1/analysis/jobs/{job_id}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=headers_b).status_code == 404

    # Alerts listing with pagination & filtering
    list_alerts_resp = client.get("/api/v1/alerts?limit=5&offset=0", headers=headers_a)
    assert list_alerts_resp.status_code == 200
    assert list_alerts_resp.get_json()["count"] >= 1

    # Update alert status
    status_resp = client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        json={"analyst_status": "CONFIRMED_BENIGN"},
        headers=headers_a,
    )
    assert status_resp.status_code == 200
    assert status_resp.get_json()["alert"]["analyst_status"] == "CONFIRMED_BENIGN"

    # Generate recommendation explicitly + fetch
    rec_resp = client.post(f"/api/v1/alerts/{alert_id}/recommendations", headers=headers_a)
    assert rec_resp.status_code == 201
    rec_id = rec_resp.get_json()["recommendation"]["id"]
    assert client.get(f"/api/v1/recommendations/{rec_id}", headers=headers_a).status_code == 200

    # Create and resolve Incident
    inc_resp = client.post(
        "/api/v1/incidents",
        json={
            "alert_id": alert_id,
            "incident_title": "Suspicious NTLM Logon Investigation",
            "severity": "HIGH",
            "description": "Investigating failed NTLM logon after Kerberos session.",
        },
        headers=headers_a,
    )
    assert inc_resp.status_code == 201
    inc_id = inc_resp.get_json()["incident"]["id"]

    inc_patch = client.patch(
        f"/api/v1/incidents/{inc_id}",
        json={"status": "RESOLVED", "resolution_summary": "Verified scheduled admin test."},
        headers=headers_a,
    )
    assert inc_patch.status_code == 200
    assert inc_patch.get_json()["incident"]["status"] == "RESOLVED"
    assert inc_patch.get_json()["incident"]["resolved_at"] is not None

    # Submit Analyst Feedback
    fb_resp = client.post(
        f"/api/v1/alerts/{alert_id}/feedback",
        json={"feedback_status": "CONFIRMED_BENIGN", "feedback_notes": "Authorized admin test."},
        headers=headers_a,
    )
    assert fb_resp.status_code == 201
    assert fb_resp.get_json()["feedback"]["feedback_status"] == "CONFIRMED_BENIGN"

    # Dashboard endpoints
    dash_summary = client.get("/api/v1/dashboard/summary", headers=headers_a)
    assert dash_summary.status_code == 200
    assert dash_summary.get_json()["total_analysis_jobs"] == 1
    assert dash_summary.get_json()["total_alerts"] >= 1

    assert client.get("/api/v1/dashboard/recent-alerts", headers=headers_a).status_code == 200
    assert client.get("/api/v1/dashboard/risk-distribution", headers=headers_a).status_code == 200
    assert client.get("/api/v1/dashboard/recent-incidents", headers=headers_a).status_code == 200

    # Audit logs recorded
    audit_resp = client.get("/api/v1/audit-logs", headers=headers_a)
    assert audit_resp.status_code == 200
    actions = {entry["action"] for entry in audit_resp.get_json()["audit_logs"]}
    assert "RUN_DETECTION_ANALYSIS" in actions
    assert "CREATE_INCIDENT" in actions
    assert "SUBMIT_FEEDBACK" in actions
