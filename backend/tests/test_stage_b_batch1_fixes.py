"""Regression tests for Stage B Batch 1 critical bug fixes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import uuid
from app import create_app
from middleware import auth_middleware
from ml.inference.auth_predictor import AuthSuspicionPredictor
from services.alert_service import AlertService
from services.incident_management_service import IncidentManagementService
from services.log_analysis_service import LogAnalysisService
from services.profile_service import ProfileService
from services.settings_service import SettingsService
from services.threat_detection.detector import ThreatDetectionEngine
from services.threat_detection.risk_assessor import RiskAssessmentEngine
from tests.test_phase07_backend import InMemoryRepository


def test_f_bug_01_alert_ml_score_alignment_when_low_excluded():
    """F-BUG-01 / F-ML-01: Excluding LOW alerts must align ML scores by record_id, not positional zip."""
    repo = InMemoryRepository()
    alert_svc = AlertService(repo=repo, profile_service=ProfileService(repo=repo))

    class FakeDetector:
        def detect(self, _records):
            return [
                {
                    "record_id": "rec-low",
                    "event_time": 100,
                    "source_computer": "C1",
                    "dest_computer": "C2",
                    "source_user_domain": "U1@D",
                    "detection_status": "BASELINE",
                    "model_results": {
                        "random_forest_suspicion_score": 0.05,
                        "random_forest_tier": "LOW",
                        "isolation_forest_anomaly_score": 0.01,
                        "isolation_forest_tier": "LOW",
                        "frequency_baseline_score": 0.111,
                        "frequency_baseline_tier": "LOW",
                        "model_disagreement": False,
                    },
                    "detected_patterns": [],
                    "evidence": [],
                    "model_metadata": {"primary_model": "pu_rf", "model_version": "1.0.0"},
                    "limitations": [],
                },
                {
                    "record_id": "rec-high",
                    "event_time": 200,
                    "source_computer": "C9",
                    "dest_computer": "C10",
                    "source_user_domain": "ADMIN@D",
                    "detection_status": "SUSPICIOUS",
                    "model_results": {
                        "random_forest_suspicion_score": 0.92,
                        "random_forest_tier": "HIGH",
                        "isolation_forest_anomaly_score": 0.88,
                        "isolation_forest_tier": "HIGH",
                        "frequency_baseline_score": 0.999,
                        "frequency_baseline_tier": "HIGH",
                        "model_disagreement": True,
                    },
                    "detected_patterns": ["NTLM-related suspicious authentication"],
                    "evidence": [{"feature": "auth_type", "observed_value": "NTLM", "description": "test"}],
                    "model_metadata": {"primary_model": "pu_rf", "model_version": "1.0.0"},
                    "limitations": [],
                },
            ]

    _, assessor, recommender = alert_svc._engines()
    alert_svc._engines = lambda: (FakeDetector(), assessor, recommender)

    res = alert_svc.run_analysis_and_persist(
        user_id=str(uuid.uuid4()),
        dataset_name="alignment_test.csv",
        records=[{"record_id": "rec-low"}, {"record_id": "rec-high"}],
        include_low_alerts=False,
    )

    assert len(res["alerts"]) == 1
    persisted = res["alerts"][0]
    assert persisted["record_id"] == "rec-high"
    assert persisted["detection_status"] == "SUSPICIOUS"
    assert persisted["random_forest_suspicion_score"] == 0.92
    assert persisted["frequency_baseline_score"] == 0.999
    assert persisted["model_disagreement"] is True


def test_f_bug_02_profile_preferences_preserve_settings_sections():
    """F-BUG-02: Updating profile preferences must preserve SettingsService sections in JSONB."""
    repo = InMemoryRepository()
    profile_svc = ProfileService(repo=repo)
    settings_svc = SettingsService(repo=repo, profile_service=profile_svc)
    user_id = str(uuid.uuid4())

    settings_svc.update_general_settings(user_id, {"timezone": "Asia/Kolkata", "date_format": "DD/MM/YYYY"})
    settings_svc.update_application_preferences(user_id, {"table_page_size": 50})

    profile_svc.update_preferences(
        user_id,
        {
            "preferred_display_name": "SOC Lead",
            "dashboard_density": "compact",
            "email_alerts": False,
            "theme": "light",
        },
    )

    settings_after = settings_svc.get_settings(user_id)["settings"]
    assert settings_after["general"]["timezone"] == "Asia/Kolkata"
    assert settings_after["general"]["date_format"] == "DD/MM/YYYY"
    assert settings_after["application"]["table_page_size"] == 50

    prof_prefs = profile_svc.get_preferences(user_id)["preferences"]
    assert prof_prefs["preferred_display_name"] == "SOC Lead"
    assert prof_prefs["dashboard_density"] == "compact"
    assert prof_prefs["email_alerts"] is False
    assert prof_prefs["theme"] == "light"


def test_f_bug_03_incident_put_patch_enforces_transitions_and_history(monkeypatch):
    """F-BUG-03: PUT/PATCH /api/v1/incidents/<id> must use IncidentManagementService rules."""
    repo = InMemoryRepository()
    im_svc = IncidentManagementService(repo=repo)
    user_id = str(uuid.uuid4())

    inc = repo.insert_one(
        "incidents",
        {
            "user_id": user_id,
            "incident_title": "Test Incident",
            "severity": "HIGH",
            "status": "OPEN",
        },
    )

    app = create_app("testing")
    client = app.test_client()
    monkeypatch.setattr(
        auth_middleware,
        "verify_supabase_token",
        lambda _tok: {"user_id": user_id, "email": "analyst@test.local", "role": "authenticated", "claims": {}},
    )
    monkeypatch.setattr(
        "routes.v1._get_services",
        lambda: {
            "incident_management": im_svc,
            "audit": type("A", (), {"log_action": lambda *a, **kw: None})(),
        },
    )

    headers = {"Authorization": "Bearer valid"}
    assert client.patch(f"/api/v1/incidents/{inc['id']}", headers=headers, json={"status": "INVESTIGATING"}).status_code == 200
    assert client.patch(f"/api/v1/incidents/{inc['id']}", headers=headers, json={"status": "RESOLVED"}).status_code == 200
    closed_resp = client.put(f"/api/v1/incidents/{inc['id']}", headers=headers, json={"status": "CLOSED"})
    assert closed_resp.status_code == 200
    assert closed_resp.get_json()["incident"]["closed_at"] is not None

    # Invalid transition CLOSED -> OPEN must be rejected with 400
    reopen_resp = client.patch(f"/api/v1/incidents/{inc['id']}", headers=headers, json={"status": "OPEN"})
    assert reopen_resp.status_code == 400

    history = im_svc.get_incident_details(inc["id"], user_id)["activity_history"]
    assert len(history) == 3


def test_f_bug_04_duplicate_record_ids_preserved_in_csv_and_jsonl(tmp_path):
    """F-BUG-04: Duplicate record_id values in CSV/JSONL must not overwrite rows or detections."""
    repo = InMemoryRepository()
    svc = LogAnalysisService(repo=repo, upload_root=tmp_path)
    user_id = str(uuid.uuid4())

    csv_bytes = (
        b"record_id,timestamp,username,source_ip,event_type,status\n"
        b"DUP-1,2026-01-01T10:00:00Z,alice,10.0.0.1,Kerberos,Success\n"
        b"DUP-1,2026-01-01T10:01:00Z,admin,10.0.0.2,NTLM,Fail\n"
    )
    res_csv = svc.upload_and_process(user_id=user_id, filename="dup.csv", raw_bytes=csv_bytes)
    assert res_csv["summary"]["total_records"] == 2
    assert res_csv["summary"]["parsed_records"] == 2
    csv_records = [r for r in repo.tables["parsed_log_records"] if r["analysis_job_id"] == res_csv["job"]["id"]]
    assert len(csv_records) == 2
    assert len({r["record_id"] for r in csv_records}) == 2

    jsonl_bytes = (
        b'{"record_id": "J-1", "timestamp": "2026-01-01T10:00:00Z", "username": "bob", "status": "Success"}\n'
        b'{"record_id": "J-1", "timestamp": "2026-01-01T10:02:00Z", "username": "root", "status": "Fail"}\n'
    )
    res_jsonl = svc.upload_and_process(user_id=user_id, filename="dup.log", raw_bytes=jsonl_bytes)
    assert res_jsonl["summary"]["total_records"] == 2
    jsonl_records = [r for r in repo.tables["parsed_log_records"] if r["analysis_job_id"] == res_jsonl["job"]["id"]]
    assert len(jsonl_records) == 2
    assert len({r["record_id"] for r in jsonl_records}) == 2


def test_f_ml_03_invalid_and_nan_scores_not_classified_as_low():
    """F-ML-03: NaN, inf, None, and non-numeric ML scores must not silently map to LOW."""
    thresholds = {"medium": 0.4, "high": 0.75}
    for bad in (float("nan"), float("inf"), float("-inf"), None, "bad"):
        assert ThreatDetectionEngine._tier(bad, thresholds) == "INVALID"

    predictor = AuthSuspicionPredictor.__new__(AuthSuspicionPredictor)
    predictor.thresholds = thresholds
    for bad in (float("nan"), float("inf"), None, "bad"):
        assert predictor._classify_suspicion(bad) == "INVALID"

    assessor = RiskAssessmentEngine()
    assessment = assessor.assess(
        {
            "record_id": "nan-1",
            "detection_status": "INDETERMINATE",
            "model_results": {
                "random_forest_suspicion_score": float("nan"),
                "random_forest_tier": "INVALID",
                "isolation_forest_anomaly_score": 0.1,
                "isolation_forest_tier": "LOW",
                "frequency_baseline_score": 0.1,
                "frequency_baseline_tier": "LOW",
                "model_disagreement": True,
            },
            "detected_patterns": [],
            "evidence": [],
            "limitations": [],
        }
    )
    assert assessment["evidence_strength"] == "INDETERMINATE"
    assert assessment["risk_level"] != "LOW"
