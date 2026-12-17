"""Automated unit and integration tests for Phase 06 Security Recommendation Engine."""

import copy
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (str(PROJECT_ROOT), str(BACKEND_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.security_recommendations import SecurityRecommendationEngine  # noqa: E402
from services.threat_detection import (  # noqa: E402
    RiskAssessmentEngine,
    ThreatDetectionEngine,
    build_alert_records,
)


@pytest.fixture(scope="module")
def rec_engine():
    return SecurityRecommendationEngine()


def test_end_to_end_phase05_alert_to_recommendation(rec_engine):
    prod_dir = PROJECT_ROOT / "ml" / "saved_models" / "production"
    det = ThreatDetectionEngine(production_dir=prod_dir)
    risk = RiskAssessmentEngine()

    records = [
        {
            "record_id": "e2e_ntlm_01",
            "event_time": 200,
            "source_user_domain": "U99@DOM1",
            "source_computer": "C20",
            "dest_computer": "C30",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        }
    ]
    d = det.detect(records)
    r = risk.assess_batch(d)
    alerts = build_alert_records(d, r)
    original_alert = copy.deepcopy(alerts[0])

    rec = rec_engine.recommend(alerts[0])
    # Original alert remains unchanged
    assert alerts[0] == original_alert
    assert rec["recommendation_id"].startswith("cbl-rec-")
    assert rec["alert_id"] == alerts[0]["alert_id"]
    assert "REC-001" in rec["matched_rule_ids"]
    assert rec["analyst_status"] == "PENDING_REVIEW"
    assert any("authorization" in act.lower() for act in rec["recommended_actions"])


@pytest.mark.parametrize(
    "risk_level,expected_prefix",
    [
        ("LOW", "LOW"),
        ("MEDIUM", "MEDIUM"),
        ("HIGH", "HIGH"),
        ("CRITICAL", "CRITICAL"),
    ],
)
def test_risk_levels_and_priorities(rec_engine, risk_level, expected_prefix):
    alert = {
        "alert_id": f"cbl-alert-{risk_level.lower()}",
        "event_timestamp": 500,
        "risk_level": risk_level,
        "all_detected_patterns": [],
        "supporting_evidence": [],
    }
    rec = rec_engine.recommend(alert)
    assert rec["risk_level"] == risk_level
    assert rec["recommendation_priority"].startswith(expected_prefix)
    assert rec["matched_rule_ids"] == ["REC-000"]


def test_individual_and_multiple_detection_categories(rec_engine):
    # NTLM + Destination diversity + Auth frequency + Model disagreement
    alert = {
        "alert_id": "cbl-alert-multi",
        "event_timestamp": 1200,
        "risk_level": "HIGH",
        "all_detected_patterns": [
            "NTLM-related suspicious authentication",
            "Unusual destination diversity",
            "Unusual authentication frequency",
        ],
        "model_disagreement": True,
        "supporting_evidence": [
            {"feature": "auth_type", "observed_value": "NTLM", "description": "NTLM"},
            {"feature": "src_unique_dest_300s", "observed_value": 5, "description": "5 dests"},
        ],
    }
    rec = rec_engine.recommend(alert)
    assert rec["matched_rule_ids"] == ["REC-001", "REC-002", "REC-003", "REC-007"]
    assert "Multi-Signal Investigation" in rec["recommendation_title"]
    assert len(rec["supporting_evidence"]) == 2
    # No fabricated evidence beyond what was provided
    assert rec["supporting_evidence"][0]["observed_value"] == "NTLM"


def test_unsupported_category_and_missing_optional_fields(rec_engine):
    alert = {
        "record_id": "rec_no_optional",
        "risk_level": "MEDIUM",
        "all_detected_patterns": ["Unsupported Future Category"],
    }
    rec = rec_engine.recommend(alert)
    assert rec["alert_id"] == "rec_no_optional"
    assert rec["timestamp"] is None
    assert rec["supporting_evidence"] == []
    # Unsupported category falls back to baseline rule rather than fabricating a rule
    assert rec["matched_rule_ids"] == ["REC-000"]


def test_stable_output_and_batch_processing(rec_engine):
    alerts = [
        {"alert_id": "a1", "event_timestamp": 10, "risk_level": "LOW", "all_detected_patterns": []},
        {"alert_id": "a2", "event_timestamp": 20, "risk_level": "CRITICAL", "all_detected_patterns": ["Anomalous authentication behavior"]},
    ]
    b1 = rec_engine.recommend_batch(alerts)
    b2 = rec_engine.recommend_batch(alerts)
    assert b1 == b2
    assert len(b1) == 2
    assert b1[1]["matched_rule_ids"] == ["REC-005"]


def test_validation_errors_on_missing_required_and_empty_input(rec_engine):
    with pytest.raises(ValueError, match="non-empty list"):
        rec_engine.recommend_batch([])

    with pytest.raises(ValueError, match="Invalid or missing 'risk_level'"):
        rec_engine.recommend({"alert_id": "a1"})

    with pytest.raises(ValueError, match="must contain 'alert_id' or 'record_id'"):
        rec_engine.recommend({"risk_level": "LOW"})
