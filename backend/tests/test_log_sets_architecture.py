"""Tests for Log Set-Based SOC Architecture (migration 012, LogSetService, scoping, cleanup, routes)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import uuid
from unittest.mock import patch

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from routes import threat_intelligence_routes, v1 as v1_routes
from services.dashboard_service import DashboardService
from services.incident_management_service import IncidentManagementService
from services.log_analysis_service import LogAnalysisService
from services.log_set_service import LogSetService
from services.profile_service import ProfileService
from services.recommendation_service import RecommendationService
from services.report_service import ReportService
from services.risk_assessment_service import RiskAssessmentService
from services.threat_detection_service import ThreatDetectionService
from services.threat_intelligence.threat_intelligence_service import ThreatIntelligenceService


class InMemoryRepo:
    """Minimal in-memory repository matching SupabaseRepository's interface."""

    def __init__(self) -> None:
        self.tables: dict[str, list[dict]] = {
            "profiles": [],
            "log_sets": [],
            "log_analysis_jobs": [],
            "parsed_log_records": [],
            "detection_alerts": [],
            "security_recommendations": [],
            "incidents": [],
            "incident_activity_history": [],
            "threat_intelligence_lookups": [],
            "security_reports": [],
            "audit_logs": [],
        }

    def insert_one(self, table: str, payload: dict) -> dict:
        row = dict(payload)
        row.setdefault("id", str(uuid.uuid4()))
        now_iso = datetime.now(timezone.utc).isoformat()
        row.setdefault("created_at", now_iso)
        row.setdefault("updated_at", now_iso)
        self.tables.setdefault(table, []).append(row)
        return dict(row)

    def insert_many(self, table: str, payloads: list[dict], batch_size: int = 200) -> list[dict]:
        return [self.insert_one(table, p) for p in payloads]

    def get_by_id_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict | None:
        for row in self.tables.get(table, []):
            if str(row.get(id_col)) == str(record_id) and str(row.get(user_col)) == str(user_id):
                return dict(row)
        return None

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
        rows = [r for r in self.tables.get(table, []) if str(r.get(user_col)) == str(user_id)]
        if filters:
            for col, val in filters.items():
                if val is not None:
                    rows = [r for r in rows if str(r.get(col)) == str(val)]
        return [dict(r) for r in rows[offset : offset + limit]]

    def update_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        updates: dict,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict | None:
        for row in self.tables.get(table, []):
            if str(row.get(id_col)) == str(record_id) and str(row.get(user_col)) == str(user_id):
                row.update(updates)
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
        kept = []
        removed = []
        for row in rows:
            if str(row.get(id_col)) == str(record_id) and str(row.get(user_col)) == str(user_id):
                removed.append(dict(row))
            else:
                kept.append(row)
        self.tables[table] = kept
        if removed:
            if table == "log_sets":
                self.tables["log_analysis_jobs"] = [
                    j for j in self.tables["log_analysis_jobs"] if str(j.get("log_set_id")) != str(record_id)
                ]
                self.tables["parsed_log_records"] = [
                    p for p in self.tables["parsed_log_records"] if str(p.get("log_set_id")) != str(record_id)
                ]
            elif table == "log_analysis_jobs":
                self.tables["parsed_log_records"] = [
                    p for p in self.tables["parsed_log_records"] if str(p.get("analysis_job_id")) != str(record_id)
                ]
        return len(removed) > 0


def _sample_csv(ip: str, user_dom: str = "U1@DOM1") -> bytes:
    return (
        "event_time,source_user_domain,destination_user_domain,source_computer,destination_computer,auth_type,logon_type,auth_orientation,success_or_failure\n"
        f"100,{user_dom},{user_dom},{ip},10.0.0.5,NTLM,Network,LogOn,Fail\n"
    ).encode("utf-8")


def test_log_set_multi_file_isolation_reports_and_unscoped_compat(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    log_set_svc = LogSetService(repo=repo, profile_service=profile_svc, upload_root=tmp_path)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)

    user_a = str(uuid.uuid4())
    user_b = str(uuid.uuid4())

    set_a = log_set_svc.create_log_set(user_id=user_a, name="Set A", email="a@example.com")
    set_b = log_set_svc.create_log_set(user_id=user_a, name="Set B", email="a@example.com")

    # Cross-user access prevention
    assert log_set_svc.get_log_set(set_a["id"], user_b) is None
    assert log_set_svc.update_log_set(set_a["id"], user_b, {"name": "Hacked"}) is None
    assert log_set_svc.delete_log_set(set_a["id"], user_b) is False
    with pytest.raises(LookupError):
        log_svc.upload_and_process(user_b, "evil.csv", _sample_csv("1.2.3.4"), "text/csv", log_set_id=set_a["id"])

    # Upload 2 files into Set A and 1 file into Set B
    res_a1 = log_svc.upload_and_process(user_a, "set_a_1.csv", _sample_csv("10.0.0.10"), "text/csv", log_set_id=set_a["id"])
    res_a2 = log_svc.upload_and_process(user_a, "set_a_2.csv", _sample_csv("10.0.0.11"), "text/csv", log_set_id=set_a["id"])
    res_b1 = log_svc.upload_and_process(user_a, "set_b_1.csv", _sample_csv("10.0.0.99"), "text/csv", log_set_id=set_b["id"])

    assert res_a1["log_set_id"] == set_a["id"]
    assert res_a2["log_set_id"] == set_a["id"]
    assert res_b1["log_set_id"] == set_b["id"]

    # Create an incident on Set A's first alert
    inc_svc = IncidentManagementService(repo=repo)
    set_a_alerts = repo.list_for_user("detection_alerts", user_a, filters={"log_set_id": set_a["id"]})
    assert len(set_a_alerts) == 2
    inc = inc_svc.create_incident(user_a, {"alert_id": set_a_alerts[0]["id"], "incident_title": "Set A Incident"})
    assert inc["id"]

    # Unscoped (log_set_id=None) preserves user-wide behaviour (3 jobs, 3 alerts)
    dash_svc = DashboardService(repo=repo)
    assert dash_svc.get_summary(user_a)["total_analysis_jobs"] == 3
    assert dash_svc.get_summary(user_a, log_set_id=set_a["id"])["total_analysis_jobs"] == 2
    assert dash_svc.get_summary(user_a, log_set_id=set_b["id"])["total_analysis_jobs"] == 1

    # All 6 report types scoped to Set A exclude Set B
    report_svc = ReportService(repo=repo)
    for rt in (
        "SECURITY_OVERVIEW",
        "THREAT_DETECTION",
        "LOG_ANALYSIS",
        "INCIDENT_MANAGEMENT",
        "RISK_ASSESSMENT",
        "RECOMMENDATIONS",
    ):
        rpt = report_svc.generate_report(
            user_a,
            rt,
            filters={"date_range": "7d", "log_set_id": set_a["id"]},
        )["report"]
        assert rpt["report_metadata"]["log_set_id"] == set_a["id"]
        rows = rpt["report_content"]["findings_rows"]
        if rt == "LOG_ANALYSIS":
            assert len(rows) == 2
            assert all("set_b_1.csv" not in str(r) for r in rows)
        elif rt == "INCIDENT_MANAGEMENT":
            assert len(rows) == 1
        else:
            assert len(rows) == 2
            assert all("10.0.0.99" not in str(r) for r in rows)


def test_secondary_generation_and_ti_log_set_propagation():
    repo = InMemoryRepo()
    user_id = str(uuid.uuid4())
    log_set_svc = LogSetService(repo=repo, profile_service=ProfileService(repo=repo))
    set_x = log_set_svc.create_log_set(user_id=user_id, name="Secondary Gen Set")

    # 1. ThreatDetectionService.run_detection() propagates job.log_set_id
    job = repo.insert_one(
        "log_analysis_jobs",
        {
            "user_id": user_id,
            "log_set_id": set_x["id"],
            "dataset_source": "CUSTOM_AUTH",
            "dataset_name": "pending.csv",
            "analysis_status": "COMPLETED",
            "records_processed": 1,
            "records_flagged": 0,
        },
    )
    repo.insert_one(
        "parsed_log_records",
        {
            "user_id": user_id,
            "analysis_job_id": job["id"],
            "log_set_id": set_x["id"],
            "row_number": 1,
            "record_id": "rec_001",
            "event_time_epoch": 100,
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "source_computer": "C1",
            "destination_computer": "C2",
            "username": "U1@DOM1",
            "action": "Fail",
            "status": "Fail",
            "parse_status": "PARSED",
            "detection_status": "PENDING",
        },
    )

    td_svc = ThreatDetectionService(repo=repo)
    td_res = td_svc.run_detection(user_id)
    assert td_res["new_detections"] == 1
    alerts = repo.list_for_user("detection_alerts", user_id, filters={"log_set_id": set_x["id"]})
    assert len(alerts) == 1

    # 2. RecommendationService.generate_recommendations() propagates alert.log_set_id
    repo.tables["security_recommendations"].clear()
    rec_svc = RecommendationService(repo=repo)
    rec_res = rec_svc.generate_recommendations(user_id, alert_id=alerts[0]["id"])
    assert rec_res["generated_count"] == 1
    recs = repo.list_for_user("security_recommendations", user_id, filters={"log_set_id": set_x["id"]})
    assert len(recs) == 1

    # 3. ThreatIntelligenceService propagates and filters by log_set_id (private IP -> no external HTTP)
    ti_svc = ThreatIntelligenceService(repo=repo)
    ti_out = ti_svc.enrich_suspicious_ips_for_job(
        user_id=user_id,
        analysis_job_id=job["id"],
        suspicious_rows=[{"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"}],
        log_set_id=set_x["id"],
    )
    assert ti_out["enriched_count"] >= 1
    assert ti_svc.get_summary(user_id, log_set_id=set_x["id"])["total_lookups"] >= 1
    assert ti_svc.get_summary(user_id, log_set_id=str(uuid.uuid4()))["total_lookups"] == 0
    assert ti_svc.list_history(user_id, log_set_id=set_x["id"])["count"] >= 1


def test_storage_cleanup_failure_handling_and_job_delete_refresh(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    user_id = str(uuid.uuid4())
    log_set_svc = LogSetService(repo=repo, profile_service=profile_svc, upload_root=tmp_path)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)

    ls = log_set_svc.create_log_set(user_id=user_id, name="Cleanup Set")
    r1 = log_svc.upload_and_process(user_id, "f1.csv", _sample_csv("10.0.1.1"), "text/csv", log_set_id=ls["id"])
    r2 = log_svc.upload_and_process(user_id, "f2.csv", _sample_csv("10.0.1.2"), "text/csv", log_set_id=ls["id"])

    # Delete job 1 -> derived alerts/recs removed AND parent Log Set summary refreshes to total_files == 1
    assert log_svc.delete_job(r1["job"]["id"], user_id) is True
    assert len(repo.list_for_user("detection_alerts", user_id, filters={"log_set_id": ls["id"]})) == 1
    assert len(repo.list_for_user("security_recommendations", user_id, filters={"log_set_id": ls["id"]})) == 1
    refreshed = log_set_svc.get_log_set(ls["id"], user_id)
    assert refreshed["total_files"] == 1
    assert refreshed["total_records"] == 1

    # Simulate remote Supabase Storage failure on delete_log_set -> DB record preserved for retry
    class FailingStorageClient:
        class _Bucket:
            def remove(self, paths):
                raise RuntimeError("Storage unavailable")

        class _Storage:
            def from_(self, name):
                return FailingStorageClient._Bucket()

        storage = _Storage()

    class FailingStorageService:
        client = FailingStorageClient()

    failing_set_svc = LogSetService(
        repo=repo,
        profile_service=profile_svc,
        storage_service=FailingStorageService(),
        upload_root=tmp_path,
    )
    repo.update_for_user("log_analysis_jobs", r2["job"]["id"], user_id, {"stored_filename": f"{user_id}/f2.csv"})
    with pytest.raises(RuntimeError):
        failing_set_svc.delete_log_set(ls["id"], user_id)
    assert log_set_svc.get_log_set(ls["id"], user_id) is not None

    # Clean local delete removes stored file & Log Set
    user_dir = tmp_path / user_id
    user_dir.mkdir(parents=True, exist_ok=True)
    local_file = user_dir / "f2.csv"
    local_file.write_text("dummy", encoding="utf-8")
    repo.update_for_user("log_analysis_jobs", r2["job"]["id"], user_id, {"stored_filename": "f2.csv"})
    assert log_set_svc.delete_log_set(ls["id"], user_id) is True
    assert not local_file.exists()
    assert log_set_svc.get_log_set(ls["id"], user_id) is None


def test_migration_012_historical_backfill_idempotency_sql():
    sql_path = BACKEND_DIR / "database" / "migrations" / "012_log_sets_architecture.sql"
    sql = sql_path.read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS public.log_sets" in sql
    assert "ENABLE ROW LEVEL SECURITY" in sql
    assert "WHERE log_set_id IS NULL" in sql
    assert "AND p.log_set_id IS NULL" in sql
    assert "AND a.log_set_id IS NULL" in sql
    assert "AND r.log_set_id IS NULL" in sql
    assert "AND i.log_set_id IS NULL" in sql
    # Must NOT backfill security_reports based on guesswork
    assert "UPDATE public.security_reports" not in sql


def test_flask_log_set_routes_and_query_filtering(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    log_set_svc = LogSetService(repo=repo, profile_service=profile_svc, upload_root=tmp_path)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)
    ti_svc = ThreatIntelligenceService(repo=repo)

    user_id = str(uuid.uuid4())
    fake_services = {
        "auth": object(),
        "audit": None,
        "profile": profile_svc,
        "alert": log_svc.alert_service,
        "incident": None,
        "incident_management": IncidentManagementService(repo=repo),
        "feedback": None,
        "dashboard": DashboardService(repo=repo),
        "log_analysis": log_svc,
        "log_set": log_set_svc,
        "threat_detection": ThreatDetectionService(repo=repo),
        "risk_assessment": RiskAssessmentService(repo=repo),
        "recommendation": RecommendationService(repo=repo),
        "report": ReportService(repo=repo),
        "settings": None,
    }

    app = create_app("testing")
    client = app.test_client()
    fake_claims = {"user_id": user_id, "email": "route@example.com", "role": "analyst"}

    with (
        patch("middleware.auth_middleware.verify_supabase_token", return_value=fake_claims),
        patch.object(v1_routes, "_get_services", return_value=fake_services),
        patch.object(threat_intelligence_routes, "_get_ti_service", return_value=ti_svc),
    ):
        headers = {"Authorization": "Bearer test-token"}

        create_res = client.post("/api/v1/log-sets", json={"name": "HTTP Set"}, headers=headers)
        assert create_res.status_code == 201
        ls_id = create_res.get_json()["log_set"]["id"]

        # Simulate multi-file partial failure: file 1 succeeds, retry adds file 2 to same ls_id, then finalize
        log_svc.upload_and_process(user_id, "part1.csv", _sample_csv("10.1.1.1"), "text/csv", log_set_id=ls_id)
        log_svc.upload_and_process(user_id, "part2.csv", _sample_csv("10.1.1.2"), "text/csv", log_set_id=ls_id)

        fin_res = client.post(f"/api/v1/log-sets/{ls_id}/finalize", headers=headers)
        assert fin_res.status_code == 200
        assert fin_res.get_json()["log_set"]["total_files"] == 2

        list_res = client.get("/api/v1/log-sets", headers=headers)
        assert list_res.status_code == 200
        assert list_res.get_json()["count"] == 1

        detail_res = client.get(f"/api/v1/log-sets/{ls_id}", headers=headers)
        assert detail_res.status_code == 200
        assert detail_res.get_json()["counts"]["files"] == 2

        for path in (
            "/api/v1/log-sets/overview",
            f"/api/v1/dashboard/summary?log_set_id={ls_id}",
            f"/api/v1/threat-detection/results?log_set_id={ls_id}",
            f"/api/v1/risk-assessment/results?log_set_id={ls_id}",
            f"/api/v1/recommendations?log_set_id={ls_id}",
            f"/api/v1/incidents?log_set_id={ls_id}",
            f"/api/v1/reports/summary?log_set_id={ls_id}",
            f"/api/v1/threat-intelligence/summary?log_set_id={ls_id}",
            f"/api/v1/threat-intelligence/history?log_set_id={ls_id}",
        ):
            resp = client.get(path, headers=headers)
            assert resp.status_code == 200, f"{path} returned {resp.status_code}"

        ov = client.get("/api/v1/log-sets/overview", headers=headers).get_json()
        assert ov["total"] == 1
        row = ov["log_sets"][0]
        assert row["id"] == ls_id
        assert row["threat_detection"]["total_records"] == 2
        assert row["risk_assessment"]["total_records"] == 2
        assert row["recommendations"]["total_recommendations"] == 2
        assert row["threat_intelligence"]["total_indicators"] >= 0


def test_derive_activity_event_specific_descriptions():
    from backend.services.threat_detection_service import _derive_activity

    alert = {
        "detection_status": "SUSPICIOUS",
        "detection_categories": ["Unusual authentication frequency"],
        "evidence": ["Unusual authentication frequency"],
    }
    parsed = {
        "action": "failed_login",
        "status": "FAILED",
        "protocol": "SSH",
        "username": "root",
        "source_ip": "185.220.101.4",
        "destination_ip": "10.0.0.15",
        "destination_port": 22,
    }
    desc = _derive_activity(alert, parsed)
    assert "Unusual authentication frequency" not in desc
    assert "Failed Login" in desc
    assert "[SSH]" in desc
    assert "root" in desc
    assert "185.220.101.4" in desc
    assert "10.0.0.15:22" in desc

    # Fallback when parsed record is absent still avoids generic repetitive phrase
    fallback = _derive_activity(alert, None)
    assert fallback == "Suspicious Security Activity"


def test_complete_job_deletion_cascades_all_modules(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    log_set_svc = LogSetService(repo=repo, profile_service=profile_svc, upload_root=tmp_path)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)

    user_id = str(uuid.uuid4())
    ls_target = log_set_svc.create_log_set(user_id, "Target Set")
    ls_other = log_set_svc.create_log_set(user_id, "Other Set")

    res_target = log_svc.upload_and_process(user_id, "target.csv", _sample_csv("198.51.100.10"), "text/csv", log_set_id=ls_target["id"])
    res_other = log_svc.upload_and_process(user_id, "other.csv", _sample_csv("198.51.100.20"), "text/csv", log_set_id=ls_other["id"])

    target_job_id = res_target["job"]["id"]
    target_alerts = repo.list_for_user("detection_alerts", user_id, filters={"analysis_job_id": target_job_id})
    assert len(target_alerts) == 1
    target_alert_id = target_alerts[0]["id"]

    # Seed feedback, incident, investigation note, activity history, TI lookup, and report for target job/log_set
    repo.insert_one("analyst_feedback", {"user_id": user_id, "alert_id": target_alert_id, "decision": "CONFIRMED"})
    inc = repo.insert_one("incidents", {"user_id": user_id, "alert_id": target_alert_id, "log_set_id": ls_target["id"], "title": "Inc 1"})
    repo.insert_one("incident_investigation_notes", {"user_id": user_id, "incident_id": inc["id"], "note": "Investigating"})
    repo.insert_one("incident_activity_history", {"user_id": user_id, "incident_id": inc["id"], "action": "CREATED"})
    repo.insert_one("threat_intelligence_lookups", {"user_id": user_id, "analysis_job_id": target_job_id, "log_set_id": ls_target["id"], "indicator": "198.51.100.10"})
    repo.insert_one("security_reports", {"user_id": user_id, "log_set_id": ls_target["id"], "title": "Target Report"})
    repo.insert_one("security_reports", {"user_id": user_id, "log_set_id": ls_other["id"], "title": "Other Report"})

    assert log_svc.delete_job(target_job_id, user_id) is True

    # Target job and all exclusively associated module records are deleted
    assert repo.get_by_id_for_user("log_analysis_jobs", target_job_id, user_id) is None
    assert repo.get_by_id_for_user("log_sets", ls_target["id"], user_id) is None
    assert repo.list_for_user("analyst_feedback", user_id, filters={"alert_id": target_alert_id}) == []
    assert repo.list_for_user("incidents", user_id, filters={"alert_id": target_alert_id}) == []
    assert repo.list_for_user("incident_investigation_notes", user_id, filters={"incident_id": inc["id"]}) == []
    assert repo.list_for_user("incident_activity_history", user_id, filters={"incident_id": inc["id"]}) == []
    assert repo.list_for_user("threat_intelligence_lookups", user_id, filters={"log_set_id": ls_target["id"]}) == []
    assert repo.list_for_user("security_reports", user_id, filters={"log_set_id": ls_target["id"]}) == []

    # Other Log Set, job, and report remain intact
    assert repo.get_by_id_for_user("log_analysis_jobs", res_other["job"]["id"], user_id) is not None
    assert len(repo.list_for_user("security_reports", user_id, filters={"log_set_id": ls_other["id"]})) == 1
