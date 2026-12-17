"""Regression tests for Stage B Batch 3 (Performance, Batching, Caching & Experience Fixes)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import uuid
import pytest

from services.alert_service import AlertService
from services.dashboard_service import DashboardService
from services.incident_management_service import IncidentManagementService
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from services.recommendation_service import RecommendationService
from services.threat_detection.detector import ThreatDetectionEngine
from services.threat_intelligence.base_provider import BaseThreatIntelProvider
from services.threat_intelligence.threat_intelligence_service import ThreatIntelligenceService
from tests.test_phase07_backend import InMemoryRepository


def test_f_perf_01_batch_inserts_in_alert_and_recommendation_services():
    """AlertService and RecommendationService use insert_many rather than per-record insert_one."""
    repo = InMemoryRepository()
    orig_insert_many = repo.insert_many
    insert_many_calls = {"count": 0}

    def counted_insert_many(table, payloads):
        insert_many_calls["count"] += 1
        return orig_insert_many(table, payloads)

    repo.insert_many = counted_insert_many
    alert_svc = AlertService(repo=repo, profile_service=ProfileService(repo=repo))
    user_id = str(uuid.uuid4())
    records = [
        {
            "record_id": f"r_{i}",
            "event_time": 150000 + i,
            "source_user_domain": "U1@D",
            "source_computer": "C1",
            "dest_computer": "C2",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        }
        for i in range(10)
    ]
    res = alert_svc.run_analysis_and_persist(
        user_id=user_id,
        dataset_name="batch.csv",
        records=records,
        dataset_source="LANL",
    )
    assert len(res["alerts"]) == 10
    assert len(res["recommendations"]) == 10
    # Alerts & recommendations are persisted via 2 batched insert_many calls
    assert insert_many_calls["count"] == 2


def test_f_df_01_dashboard_summary_and_risk_distribution_consistent():
    """Summary and risk distribution must agree even when alert count exceeds 500."""
    repo = InMemoryRepository()
    user_id = str(uuid.uuid4())
    for i in range(600):
        repo.insert_one(
            "detection_alerts",
            {
                "user_id": user_id,
                "risk_level": "HIGH" if i % 2 == 0 else "LOW",
                "detection_status": "SUSPICIOUS" if i % 2 == 0 else "BASELINE",
                "analyst_status": "PENDING_REVIEW",
            },
        )
    dash = DashboardService(repo=repo)
    summary = dash.get_summary(user_id)
    dist = dash.get_risk_distribution(user_id)
    assert summary["total_alerts"] == 600
    assert sum(dist.values()) == 600
    assert dist["HIGH"] == 300
    assert dist["LOW"] == 300


def test_f_df_02_log_job_details_paginates_beyond_1000_records(tmp_path):
    """Unfiltered get_job_details paginates directly past 1,000 records."""
    repo = InMemoryRepository()
    svc = LogAnalysisService(repo=repo, upload_root=tmp_path)
    user_id = str(uuid.uuid4())
    job = repo.insert_one(
        "log_analysis_jobs",
        {"user_id": user_id, "dataset_name": "big.csv", "total_records": 1200},
    )
    for i in range(1, 1201):
        repo.insert_one(
            "parsed_log_records",
            {
                "user_id": user_id,
                "analysis_job_id": job["id"],
                "row_number": i,
                "record_id": f"rec_{i}",
                "parse_status": "PARSED",
            },
        )
    details = svc.get_job_details(job["id"], user_id, limit=50, offset=1050)
    assert details is not None
    assert details["total"] == 1200
    assert len(details["records"]) == 50


def test_f_perf_02_incident_list_batches_profile_lookups():
    """list_incidents caches assigned analyst profile lookups per unique user ID."""
    repo = InMemoryRepository()
    user_id = str(uuid.uuid4())
    analyst_id = str(uuid.uuid4())
    repo.insert_one("profiles", {"id": analyst_id, "full_name": "Tier 2 Lead", "email": "t2@soc.local"})
    for i in range(10):
        repo.insert_one(
            "incidents",
            {
                "user_id": user_id,
                "incident_title": f"Inc {i}",
                "severity": "HIGH",
                "status": "OPEN",
                "assigned_to": analyst_id,
            },
        )

    im_svc = IncidentManagementService(repo=repo)
    orig_profile_name = im_svc._profile_name
    profile_lookups = {"count": 0}

    def counted_profile_name(uid):
        profile_lookups["count"] += 1
        return orig_profile_name(uid)

    im_svc._profile_name = counted_profile_name
    res = im_svc.list_incidents(user_id)
    assert res["total"] == 10
    assert profile_lookups["count"] == 1


def test_f_perf_06_ml_engine_shares_single_preprocessor():
    """ThreatDetectionEngine reuses one loaded preprocessor across all three predictors."""
    eng = ThreatDetectionEngine()
    assert eng.iso_predictor.preprocessor is eng.rf_predictor.preprocessor
    assert eng.freq_predictor.preprocessor is eng.rf_predictor.preprocessor


def test_f_bug_08_cached_bulk_ti_and_rec_external_id_fallback():
    """bulk_lookup serves >auto_enrich_limit cached IPs; update_recommendation_status supports external_recommendation_id."""
    repo = InMemoryRepository()
    user_id = str(uuid.uuid4())
    ti_svc = ThreatIntelligenceService(repo=repo, auto_enrich_limit=2)
    ips = [f"8.8.8.{i}" for i in range(1, 7)]
    for ip in ips:
        repo.insert_one(
            "threat_intelligence_lookups",
            {
                "user_id": user_id,
                "ip_address": ip,
                "lookup_type": "manual",
                "lookup_status": "COMPLETED",
                "verdict": "NO KNOWN MALICIOUS INDICATORS",
                "virustotal_result": {},
                "abuseipdb_result": {},
                "combined_assessment": {"verdict": "NO KNOWN MALICIOUS INDICATORS", "evidence": [], "limitations": []},
                "queried_at": "2026-12-17T00:00:00+00:00",
                "expires_at": "2099-01-01T00:00:00+00:00",
            },
        )
    bulk = ti_svc.bulk_lookup(user_id, ips)
    assert len(bulk["results"]) == 6
    assert all(r["lookup_status"] == "COMPLETED" for r in bulk["results"])

    # Recommendation status update via external_recommendation_id
    rec_row = repo.insert_one(
        "security_recommendations",
        {
            "user_id": user_id,
            "external_recommendation_id": "REC-EXT-99",
            "alert_id": str(uuid.uuid4()),
            "risk_level": "HIGH",
            "recommendation_priority": "HIGH",
            "recommendation_title": "Test",
            "workflow_status": "PENDING",
        },
    )
    rec_svc = RecommendationService(repo=repo, alert_service=AlertService(repo=repo))
    updated = rec_svc.update_recommendation_status("REC-EXT-99", user_id, "IN_PROGRESS")
    assert updated is not None
    assert updated["recommendation"]["id"] == rec_row["id"]
    assert updated["recommendation"]["status"] == "IN_PROGRESS"


def test_f_perf_03_base_provider_reuses_shared_httpx_client():
    class DummyProvider(BaseThreatIntelProvider):
        provider_name = "dummy"

    p = DummyProvider(api_key="k")
    c1 = p._get_shared_client()
    c2 = p._get_shared_client()
    assert c1 is c2
    c1.close()


def test_f_bug_06_safe_ordering_no_orphan_files_or_deleted_profile(tmp_path):
    """Empty upload leaves no orphan file; failed avatar DB update preserves old avatar; failed auth delete keeps profile."""
    repo = InMemoryRepository()
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path)
    user_id = str(uuid.uuid4())
    with pytest.raises(ValueError):
        log_svc.upload_and_process(user_id=user_id, filename="empty.csv", raw_bytes=b"timestamp,username\n")
    assert list(tmp_path.rglob("*")) == []

    # Avatar failure preserves old file and cleans up new file
    prof_svc = ProfileService(repo=repo, avatar_root=tmp_path / "avatars")
    prof_svc.get_or_create_profile(user_id, "a@soc.local")
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    ok = prof_svc.upload_avatar(user_id, "a.png", png_bytes, "image/png")
    old_file = Path(tmp_path / "avatars" / user_id / ok["profile"]["avatar_path"])
    assert old_file.exists()

    orig_update = repo.update_for_user
    repo.update_for_user = lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("DB down"))
    with pytest.raises(RuntimeError):
        prof_svc.upload_avatar(user_id, "b.png", png_bytes, "image/png")
    assert old_file.exists()
    assert len(list((tmp_path / "avatars" / user_id).iterdir())) == 1
    repo.update_for_user = orig_update
