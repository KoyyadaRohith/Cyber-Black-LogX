"""Comprehensive tests for Phases 1-10 Master Backend Corrections & Real-Time Queue."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
import uuid
from unittest.mock import patch

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BACKEND_DIR.parent
for p in (str(ROOT_DIR), str(BACKEND_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app import create_app
from database.repositories.supabase_repository import fetch_all_user_rows
from routes import threat_intelligence_routes
from services.analysis_queue_service import AnalysisQueueService
from services.auth_service import ConflictError
from services.dashboard_service import DashboardService
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from services.risk_assessment_service import RiskAssessmentService
from services.threat_detection.risk_assessor import (
    RiskAssessmentEngine,
    infer_domain_applicability,
)
from services.threat_intelligence import ThreatIntelligenceService
from services.threat_intelligence.abuseipdb_service import AbuseIPDBService
from services.threat_intelligence.virustotal_service import VirusTotalService
from tests.test_log_sets_architecture import InMemoryRepo
from tests.test_threat_intelligence import MockResp, SequenceHTTPClient


def test_pagination_beyond_1000_rows_no_truncation():
    repo = InMemoryRepo()
    user_id = "u-big"
    for i in range(1250):
        repo.insert_one(
            "detection_alerts",
            {
                "user_id": user_id,
                "risk_level": "HIGH" if i % 2 == 0 else "LOW",
                "detection_status": "SUSPICIOUS" if i % 2 == 0 else "BASELINE",
                "random_forest_suspicion_score": 0.6,
            },
        )
    all_rows = fetch_all_user_rows(repo, "detection_alerts", user_id, batch_size=300)
    assert len(all_rows) == 1250
    assert len({r["id"] for r in all_rows}) == 1250

    dash = DashboardService(repo=repo).get_summary(user_id)
    assert dash["total_alerts"] == 1250
    assert dash["high_or_critical_alerts"] == 625

    risk_sum = RiskAssessmentService(repo=repo).get_summary(user_id)
    assert risk_sum["total_assessed"] == 1250
    assert risk_sum["high_risk_count"] == 625


def test_sha256_duplicate_upload_rejected_unless_allowed(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)
    user_id = str(uuid.uuid4())
    csv_bytes = (
        b"timestamp,source_ip,username,event_type,status,message\n"
        b"2026-12-20T08:00:00Z,8.8.8.8,alice,Kerberos,SUCCESS,Normal login\n"
    )
    first = log_svc.upload_and_process(user_id, "dup.csv", csv_bytes, "text/csv")
    assert first["job"]["analysis_status"] in ("COMPLETED", "COMPLETED_WITH_WARNINGS")

    with pytest.raises(ConflictError):
        log_svc.upload_and_process(user_id, "dup.csv", csv_bytes, "text/csv")

    second = log_svc.upload_and_process(user_id, "dup.csv", csv_bytes, "text/csv", allow_duplicate=True)
    assert second["job"]["id"] != first["job"]["id"]


def test_partial_parse_and_ti_error_produce_completed_with_warnings(tmp_path):
    class FailingTI:
        def enrich_suspicious_ips_for_job(self, **_kwargs):
            raise RuntimeError("TI outage")

    repo = InMemoryRepo()
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, threat_intel_service=FailingTI())
    user_id = str(uuid.uuid4())
    log_bytes = (
        b'{"timestamp":"2026-12-20T08:00:00Z","source_ip":"185.220.101.4","username":"root","status":"FAIL","message":"NTLM failure"}\n'
        b"{bad json line}\n"
    )
    res = log_svc.upload_and_process(user_id, "mixed.log", log_bytes, "text/plain")
    assert res["job"]["analysis_status"] == "COMPLETED_WITH_WARNINGS"
    assert res["job"]["status_label"] == "Completed with Warnings"
    assert res["summary"]["failed_records"] == 1
    assert len(res["summary"]["warnings"]) >= 1


def test_unified_composite_risk_engine_resolves_31_1_discrepancy_and_domain_awareness():
    assert infer_domain_applicability("Authentication") == "APPLICABLE"
    assert infer_domain_applicability("Firewall") == "OUT_OF_DOMAIN"
    assert infer_domain_applicability("Web") == "OUT_OF_DOMAIN"

    engine = RiskAssessmentEngine()
    base_det = {
        "record_id": "rec-1",
        "detection_status": "SUSPICIOUS",
        "model_results": {
            "random_forest_suspicion_score": 0.311,
            "random_forest_tier": "LOW",
            "isolation_forest_anomaly_score": 0.72,
            "isolation_forest_tier": "HIGH",
            "frequency_baseline_score": 0.1,
            "frequency_baseline_tier": "LOW",
            "model_disagreement": True,
        },
        "detected_patterns": ["Anomalous authentication behavior"],
        "evidence": [{"feature": "auth_type", "observed_value": "NTLM", "description": "NTLM"}],
        "limitations": [],
    }
    ev1 = engine.assess(base_det, domain_applicability="APPLICABLE")
    # 0.311*50 (15.55) + iso HIGH (25.0) + 1 evidence (5.0) = 45.55 -> 45.5 -> MEDIUM
    assert ev1["composite_risk_score"] == 45.5
    assert ev1["risk_level"] == "MEDIUM"

    det_more_ev = dict(base_det)
    det_more_ev["evidence"] = [
        {"feature": "auth_type", "observed_value": "NTLM", "description": "NTLM"},
        {"feature": "src_failed_auth_count_300s", "observed_value": 5, "description": "Failures"},
    ]
    ev2 = engine.assess(det_more_ev, domain_applicability="APPLICABLE")
    # 15.55 + 25.0 + 10.0 = 50.55 -> >= 50.0 -> HIGH (distinct score, consistent level!)
    assert ev2["composite_risk_score"] >= 50.0
    assert ev2["composite_risk_score"] > ev1["composite_risk_score"]
    assert ev2["risk_level"] == "HIGH"

    # Out-of-domain (Firewall/Web) excludes LANL Isolation Forest distortion
    ev_ood = engine.assess(base_det, domain_applicability="OUT_OF_DOMAIN")
    assert ev_ood["domain_applicability"] == "OUT_OF_DOMAIN"
    assert ev_ood["score_breakdown"]["iso_component"] == 0.0
    assert ev_ood["composite_risk_score"] < ev1["composite_risk_score"]


def test_ti_manual_lookup_and_retry_write_audit_logs(monkeypatch):
    repo = InMemoryRepo()
    vt = VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=SequenceHTTPClient([
        MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 50, "undetected": 0}}}}),
    ]))
    ab = AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=SequenceHTTPClient([
        MockResp(200, {"data": {"abuseConfidenceScore": 30, "totalReports": 2, "numDistinctUsers": 1}}),
    ]))
    ti_svc = ThreatIntelligenceService(repo=repo, virustotal=vt, abuseipdb=ab)
    audit_calls = []

    class FakeAudit:
        def log_action(self, **kwargs):
            audit_calls.append(kwargs)
            return {}

    monkeypatch.setattr(threat_intelligence_routes, "_get_ti_service", lambda: ti_svc)
    monkeypatch.setattr(threat_intelligence_routes, "AuditService", lambda: FakeAudit())
    monkeypatch.setattr("middleware.auth_middleware.verify_supabase_token", lambda _t: {"user_id": "u-audit", "email": "a@example.com", "role": "analyst"})

    app = create_app("testing")
    client = app.test_client()
    res = client.post(
        "/api/v1/threat-intelligence/lookup",
        json={"ip_address": "8.8.8.8"},
        headers={"Authorization": "Bearer tok"},
    )
    assert res.status_code == 200
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "TI_MANUAL_LOOKUP"
    assert "vt-k" not in str(audit_calls[0])


def test_durable_async_queue_enqueue_process_and_idempotency(tmp_path):
    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc)
    queue_svc = AnalysisQueueService(repo=repo, log_service=log_svc)
    user_id = str(uuid.uuid4())
    csv_bytes = (
        b"timestamp,source_ip,username,event_type,status,message\n"
        b"2026-12-20T09:00:00Z,10.0.0.5,alice,Kerberos,SUCCESS,Normal login\n"
    )

    enq = queue_svc.enqueue_upload(user_id=user_id, filename="async.csv", raw_bytes=csv_bytes, mime_type="text/csv")
    assert enq["job"]["analysis_status"] == "QUEUED"
    assert enq["task"]["status"] == "QUEUED"

    status_before = queue_svc.get_job_status(enq["job"]["id"], user_id)
    assert status_before["analysis_status"] == "QUEUED"

    processed = queue_svc.process_task(enq["task"]["id"], user_id, worker_id="test-worker")
    assert processed["job"]["analysis_status"] in ("COMPLETED", "COMPLETED_WITH_WARNINGS")

    # Idempotent second call does not reprocess
    again = queue_svc.process_task(enq["task"]["id"], user_id, worker_id="test-worker")
    assert again.get("already_completed") is True


def test_log_set_level_ti_on_demand_grouped_recommendations_and_investigation_actions(tmp_path):
    from services.log_set_service import LogSetService
    from services.recommendation_service import RecommendationService

    repo = InMemoryRepo()
    profile_svc = ProfileService(repo=repo)
    vt_client = SequenceHTTPClient([
        MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 0, "harmless": 40, "undetected": 0}}}}),
    ])
    ab_client = SequenceHTTPClient([
        MockResp(200, {"data": {"abuseConfidenceScore": 75, "totalReports": 8, "numDistinctUsers": 3}}),
    ])
    ti_svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=vt_client),
        abuseipdb=AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=ab_client),
    )
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, profile_service=profile_svc, threat_intel_service=ti_svc)
    ls_svc = LogSetService(repo=repo, profile_service=profile_svc, upload_root=tmp_path)
    rec_svc = RecommendationService(repo=repo)

    user_id = str(uuid.uuid4())
    csv_bytes = (
        b"timestamp,source_ip,destination_ip,username,event_type,protocol,status,message\n"
        b"2026-12-20T08:00:00Z,94.180.139.162,10.20.5.14,root,NTLM,SSH,FAIL,SSH failed\n"
        b"2026-12-20T08:01:00Z,94.180.139.162,10.20.5.14,admin,NTLM,SSH,FAIL,SSH failed\n"
        b"2026-12-20T08:02:00Z,198.51.100.77,10.20.5.14,guest,NTLM,SSH,FAIL,SSH failed\n"
    )
    upload_res = log_svc.upload_and_process(user_id, "set_ops.csv", csv_bytes, "text/csv")
    ls_id = upload_res["log_set_id"]
    assert ls_id is not None

    # 1. Upload did NOT automatically call external VT/AbuseIPDB providers
    assert len(vt_client.calls) == 0
    assert len(ab_client.calls) == 0

    # 2. Deduplicated Log Set indicators extracted locally
    ind_res = ti_svc.extract_log_set_indicators(user_id, log_set_id=ls_id)
    by_ip = {i["ip_address"]: i for i in ind_res["indicators"]}
    assert by_ip["94.180.139.162"]["is_public"] is True
    assert by_ip["10.20.5.14"]["indicator_scope"] == "INTERNAL"
    assert by_ip["198.51.100.77"]["indicator_scope"] == "RESERVED"

    # Analyst initiates optional manual lookup for selected public IP
    manual = ti_svc.lookup_ip(user_id, "94.180.139.162", investigation_type="manual", log_set_id=ls_id)
    assert manual["lookup_status"] == "COMPLETED"
    assert len(vt_client.calls) == 1
    assert len(ab_client.calls) == 1

    # 3. Recommendations grouped under parent Log Set and updatable as a group
    grouped = rec_svc.list_grouped_for_log_set(user_id, ls_id)
    assert grouped["total"] >= 1
    assert grouped["total_underlying_events"] == 3
    first_grp = grouped["groups"][0]
    upd_grp = rec_svc.update_grouped_status(user_id, ls_id, first_grp["recommendation_ids"], "IN_PROGRESS")
    assert upd_grp["succeeded_count"] == len(first_grp["recommendation_ids"])

    # 4. Log Set-level analyst investigation actions & activity
    updated_ls = ls_svc.update_investigation(
        ls_id,
        user_id,
        status="IN_PROGRESS",
        assigned_to="analyst@soc.local",
        note="Investigating SSH brute force in Log Set.",
    )
    assert updated_ls["status"] == "IN_PROGRESS"
    act = ls_svc.get_investigation_activity(ls_id, user_id)
    assert act["assigned_to"] == "analyst@soc.local"
    assert len(act["notes"]) == 1

