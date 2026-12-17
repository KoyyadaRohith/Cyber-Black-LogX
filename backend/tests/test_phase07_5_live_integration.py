"""Live Supabase integration tests (Auth, JWKS, Flask /api/v1/, and PostgREST RLS).

Separated from mocked unit tests. Requires RUN_LIVE_SUPABASE_TESTS=1 and live
Supabase credentials + migrated schema.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sys
import uuid

from cryptography.hazmat.primitives.asymmetric import ec
from dotenv import load_dotenv
import httpx
import jwt
import pytest
from supabase import create_client

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

load_dotenv(PROJECT_ROOT / ".env")

from app import create_app
from middleware.auth_middleware import verify_supabase_token

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_LIVE_SUPABASE_TESTS") != "1",
    reason="Live Supabase integration tests run only when RUN_LIVE_SUPABASE_TESTS=1.",
)

PUBLISHABLE_KEY = "sb_publishable_r8VIhDq-NZcFNV9a8BC7Lg_udO_QU6j"


def _rest_headers(user_jwt: str | None = None) -> dict[str, str]:
    headers = {
        "apikey": PUBLISHABLE_KEY,
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    if user_jwt:
        headers["Authorization"] = f"Bearer {user_jwt}"
    return headers


def test_live_supabase_auth_api_and_rls_isolation():
    supabase_url = os.environ["SUPABASE_URL"].rstrip("/")
    secret_key = os.getenv("SUPABASE_SECRET_KEY") or os.environ["SUPABASE_SERVICE_ROLE_KEY"]
    admin = create_client(supabase_url, secret_key)

    app = create_app()
    flask_client = app.test_client()

    # 1. Database & service health
    h1 = flask_client.get("/api/health")
    assert h1.status_code == 200
    assert h1.get_json()["supabase_configured"] is True

    h2 = flask_client.get("/api/health/db")
    assert h2.status_code == 200
    db_json = h2.get_json()
    assert db_json["database_connected"] is True
    assert db_json["schema_ready"] is True
    assert db_json["status"] == "ok"

    # 2. Create two temporary test users & sign in to obtain real ES256 JWTs
    suffix = uuid.uuid4().hex[:8]
    email_a = f"cblx_live_a_{suffix}@example.com"
    email_b = f"cblx_live_b_{suffix}@example.com"
    pw = f"LiveVerify!2026#{suffix}"

    created_ids: list[str] = []
    try:
        ua = admin.auth.admin.create_user({"email": email_a, "password": pw, "email_confirm": True})
        ub = admin.auth.admin.create_user({"email": email_b, "password": pw, "email_confirm": True})
        uid_a = ua.user.id
        uid_b = ub.user.id
        created_ids.extend([uid_a, uid_b])

        pub_a = create_client(supabase_url, PUBLISHABLE_KEY)
        pub_b = create_client(supabase_url, PUBLISHABLE_KEY)
        sess_a = pub_a.auth.sign_in_with_password({"email": email_a, "password": pw})
        sess_b = pub_b.auth.sign_in_with_password({"email": email_b, "password": pw})
        tok_a = sess_a.session.access_token
        tok_b = sess_b.session.access_token

        # Verify logout works cleanly on a separate client session
        pub_logout = create_client(supabase_url, PUBLISHABLE_KEY)
        pub_logout.auth.sign_in_with_password({"email": email_a, "password": pw})
        pub_logout.auth.sign_out()
        assert pub_logout.auth.get_session() is None

        # 3. Verify JWT signature & claims + invalid/expired token rejection
        claims_a = verify_supabase_token(tok_a)
        assert claims_a is not None
        assert claims_a["user_id"] == uid_a

        assert flask_client.get("/api/v1/auth/me").status_code == 401
        assert (
            flask_client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"}).status_code
            == 401
        )
        fake_key = ec.generate_private_key(ec.SECP256R1())
        expired_tok = jwt.encode(
            {
                "sub": uid_a,
                "aud": "authenticated",
                "iss": f"{supabase_url}/auth/v1",
                "exp": int(datetime.now(timezone.utc).timestamp()) - 120,
            },
            fake_key,
            algorithm="ES256",
        )
        assert flask_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401

        hdr_a = {"Authorization": f"Bearer {tok_a}"}
        hdr_b = {"Authorization": f"Bearer {tok_b}"}

        # 4. Profile creation, retrieval, update, and role escalation prevention (Flask + RLS)
        me_a = flask_client.get("/api/v1/auth/me", headers=hdr_a)
        me_b = flask_client.get("/api/v1/auth/me", headers=hdr_b)
        assert me_a.status_code == 200 and me_a.get_json()["profile"]["id"] == uid_a
        assert me_b.status_code == 200 and me_b.get_json()["profile"]["id"] == uid_b

        upd_a = flask_client.put("/api/v1/profile", json={"full_name": "Live Analyst A"}, headers=hdr_a)
        assert upd_a.status_code == 200
        assert upd_a.get_json()["profile"]["full_name"] == "Live Analyst A"

        assert flask_client.put("/api/v1/profile", json={"role": "admin"}, headers=hdr_a).status_code == 403

        # 5. End-to-end ML detection + alerts + recommendations + incidents + feedback for User A
        sample_records = [
            {
                "record_id": f"live_1_{suffix}",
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
                "record_id": f"live_2_{suffix}",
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
        an_resp = flask_client.post(
            "/api/v1/detection/analyze",
            json={"dataset_source": "LANL", "dataset_name": f"live_test_{suffix}", "records": sample_records},
            headers=hdr_a,
        )
        assert an_resp.status_code == 201
        an_data = an_resp.get_json()
        job_id = an_data["analysis_job"]["id"]
        alert_id = an_data["alerts"][0]["id"]
        rec_id = an_data["recommendations"][0]["id"]

        inc_resp = flask_client.post(
            "/api/v1/incidents",
            json={"alert_id": alert_id, "incident_title": f"Live Incident {suffix}", "severity": "HIGH"},
            headers=hdr_a,
        )
        assert inc_resp.status_code == 201
        inc_id = inc_resp.get_json()["incident"]["id"]

        fb_resp = flask_client.post(
            f"/api/v1/alerts/{alert_id}/feedback",
            json={"feedback_status": "INCONCLUSIVE", "feedback_notes": "Live verification record"},
            headers=hdr_a,
        )
        assert fb_resp.status_code == 201

        # 6. Flask API cross-user isolation (User B cannot access or mutate User A's records)
        assert flask_client.get(f"/api/v1/analysis/{job_id}", headers=hdr_b).status_code == 404
        assert flask_client.get(f"/api/v1/alerts/{alert_id}", headers=hdr_b).status_code == 404
        assert flask_client.get(f"/api/v1/recommendations/{rec_id}", headers=hdr_b).status_code == 404
        assert flask_client.get(f"/api/v1/incidents/{inc_id}", headers=hdr_b).status_code == 404
        assert (
            flask_client.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"analyst_status": "CONFIRMED_BENIGN"},
                headers=hdr_b,
            ).status_code
            == 404
        )
        assert flask_client.get("/api/v1/alerts", headers=hdr_b).get_json()["alerts"] == []

        # 7. Real PostgREST RLS verification using User A & User B JWTs directly (NOT service_role)
        with httpx.Client(timeout=15.0) as http:
            # User A reads own data across all 7 tables
            for tbl, col, val in [
                ("profiles", "id", uid_a),
                ("log_analysis_jobs", "id", job_id),
                ("detection_alerts", "id", alert_id),
                ("security_recommendations", "id", rec_id),
                ("incidents", "id", inc_id),
                ("analyst_feedback", "alert_id", alert_id),
                ("audit_logs", "user_id", uid_a),
            ]:
                r_own = http.get(f"{supabase_url}/rest/v1/{tbl}?{col}=eq.{val}", headers=_rest_headers(tok_a))
                assert r_own.status_code == 200
                assert len(r_own.json()) >= 1, f"User A could not read own {tbl}"

            # User B cannot read User A's rows on any of the 7 tables
            for tbl, col, val in [
                ("profiles", "id", uid_a),
                ("log_analysis_jobs", "id", job_id),
                ("detection_alerts", "id", alert_id),
                ("security_recommendations", "id", rec_id),
                ("incidents", "id", inc_id),
                ("analyst_feedback", "alert_id", alert_id),
                ("audit_logs", "user_id", uid_a),
            ]:
                r_cross = http.get(f"{supabase_url}/rest/v1/{tbl}?{col}=eq.{val}", headers=_rest_headers(tok_b))
                assert r_cross.status_code == 200
                assert r_cross.json() == [], f"RLS leak on {tbl} for User B"

            # User B cannot update or delete User A's incident or profile
            r_upd = http.patch(
                f"{supabase_url}/rest/v1/incidents?id=eq.{inc_id}",
                headers=_rest_headers(tok_b),
                json={"incident_title": "Hacked"},
            )
            assert r_upd.status_code in (200, 204) and (r_upd.json() == [] if r_upd.content else True)

            r_del = http.delete(
                f"{supabase_url}/rest/v1/incidents?id=eq.{inc_id}",
                headers=_rest_headers(tok_b),
            )
            assert r_del.status_code in (200, 204, 403)
            if r_del.status_code == 200 and r_del.content:
                assert r_del.json() == []

            # Verify User A's incident was untouched
            r_check = http.get(f"{supabase_url}/rest/v1/incidents?id=eq.{inc_id}", headers=_rest_headers(tok_a))
            assert r_check.status_code == 200 and len(r_check.json()) == 1

            # Unauthenticated PostgREST request sees 0 rows
            r_anon = http.get(f"{supabase_url}/rest/v1/detection_alerts?id=eq.{alert_id}", headers=_rest_headers(None))
            assert r_anon.status_code in (200, 401)
            if r_anon.status_code == 200:
                assert r_anon.json() == []

            # Direct PostgREST role escalation blocked by DB trigger prevent_role_self_escalation()
            r_esc = http.patch(
                f"{supabase_url}/rest/v1/profiles?id=eq.{uid_a}",
                headers=_rest_headers(tok_a),
                json={"role": "admin"},
            )
            assert r_esc.status_code >= 400

            # Audit logs immutability: User A cannot UPDATE or DELETE own audit logs
            r_aud_upd = http.patch(
                f"{supabase_url}/rest/v1/audit_logs?user_id=eq.{uid_a}",
                headers=_rest_headers(tok_a),
                json={"action": "TAMPERED"},
            )
            assert r_aud_upd.status_code in (200, 204, 403)
            if r_aud_upd.status_code == 200 and r_aud_upd.content:
                assert r_aud_upd.json() == []

            r_aud_del = http.delete(
                f"{supabase_url}/rest/v1/audit_logs?user_id=eq.{uid_a}",
                headers=_rest_headers(tok_a),
            )
            assert r_aud_del.status_code in (200, 204, 403)
            if r_aud_del.status_code == 200 and r_aud_del.content:
                assert r_aud_del.json() == []
    finally:
        for uid in created_ids:
            try:
                admin.table("audit_logs").delete().eq("user_id", uid).execute()
            except Exception:
                pass
            try:
                admin.auth.admin.delete_user(uid)
            except Exception:
                pass
