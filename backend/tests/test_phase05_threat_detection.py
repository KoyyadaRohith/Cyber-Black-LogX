"""Automated tests for Phase 05 Threat Detection, Risk Assessment, and Alert Preparation."""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (str(PROJECT_ROOT), str(BACKEND_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.threat_detection import (  # noqa: E402
    RiskAssessmentEngine,
    ThreatDetectionEngine,
    build_alert_records,
)


@pytest.fixture(scope="module")
def engines():
    prod_dir = PROJECT_ROOT / "ml" / "saved_models" / "production"
    return ThreatDetectionEngine(production_dir=prod_dir), RiskAssessmentEngine()


def test_normal_and_suspicious_inputs_and_reproducibility(engines):
    detector, assessor = engines
    records = [
        {
            "record_id": "norm_1",
            "event_time": 100,
            "source_user_domain": "C10$@DOM1",
            "source_computer": "C10",
            "dest_computer": "C10",
            "auth_type": "Kerberos",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Success",
        },
        {
            "record_id": "susp_1",
            "event_time": 200,
            "source_user_domain": "U99@DOM1",
            "source_computer": "C20",
            "dest_computer": "C30",
            "auth_type": "NTLM",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        },
    ]

    d1 = detector.detect(records)
    d2 = detector.detect(records)
    assert d1 == d2
    assert len(d1) == 2

    r1 = assessor.assess_batch(d1)
    assert d1[0]["detection_status"] == "BASELINE"
    assert r1[0]["risk_level"] == "LOW"
    assert r1[0]["analyst_status"] == "PENDING_REVIEW"

    assert d1[1]["detection_status"] == "SUSPICIOUS"
    assert r1[1]["risk_level"] in ("MEDIUM", "HIGH", "CRITICAL")
    assert len(d1[1]["evidence"]) >= 1
    assert "NTLM-related suspicious authentication" in d1[1]["detected_patterns"]
    # Unsupported category must never appear
    assert "Unusual destination diversity" not in d1[1]["detected_patterns"]

    alerts = build_alert_records(d1, r1, include_low=False)
    assert len(alerts) == 1
    assert alerts[0]["alert_id"].startswith("cbl-alert-")
    assert alerts[0]["analyst_status"] == "PENDING_REVIEW"


def test_non_ntlm_behavioral_diversity_and_model_disagreement(engines):
    detector, assessor = engines
    # 4 prior Kerberos events from C50 to 4 different destinations -> triggers destination diversity
    # even though auth_type is Kerberos (non-NTLM)
    records = [
        {
            "record_id": f"k_{i}",
            "event_time": 1000 + i * 10,
            "source_user_domain": "U5@DOM1",
            "source_computer": "C50",
            "dest_computer": f"C6{i}",
            "auth_type": "Kerberos",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        }
        for i in range(4)
    ]
    detections = detector.detect(records)
    last_det = detections[-1]
    assert "Unusual destination diversity" in last_det["detected_patterns"]
    assert "NTLM-related suspicious authentication" not in last_det["detected_patterns"]
    assert last_det["detection_status"] == "SUSPICIOUS"

    # Verify explicit disagreement tracking works cleanly on synthetic assessment
    synth_det = {
        "record_id": "disagree_1",
        "detection_status": "SUSPICIOUS",
        "model_results": {
            "random_forest_suspicion_score": 0.12,
            "random_forest_tier": "LOW",
            "isolation_forest_anomaly_score": 0.15,
            "isolation_forest_tier": "HIGH",
            "frequency_baseline_score": 4.0,
            "frequency_baseline_tier": "LOW",
            "model_disagreement": True,
        },
        "detected_patterns": ["Anomalous authentication behavior"],
        "evidence": [{"feature": "isolation_forest_tier", "observed_value": "HIGH", "description": "Anomaly"}],
        "limitations": ["test"],
    }
    risk = assessor.assess(synth_det)
    assert risk["model_results"]["model_disagreement"] is True
    assert risk["evidence_strength"] == "MODERATE_SINGLE_MODEL"
    assert risk["risk_level"] == "MEDIUM"


def test_invalid_inputs_missing_fields_and_empty_batch(engines):
    detector, _ = engines
    with pytest.raises(ValueError, match="non-empty list"):
        detector.detect([])

    with pytest.raises(ValueError, match="missing required field"):
        detector.detect([{"event_time": 10, "auth_type": "NTLM"}])

    with pytest.raises(ValueError, match="invalid 'event_time'"):
        detector.detect([
            {
                "event_time": -5,
                "auth_type": "NTLM",
                "logon_type": "Network",
                "auth_orientation": "LogOn",
                "success_or_failure": "Success",
            }
        ])
