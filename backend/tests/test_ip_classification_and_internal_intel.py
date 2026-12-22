"""Regression tests for 10-category IP classification and internal network evidence."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.threat_intelligence.ip_validation_service import classify_ip
from services.threat_intelligence.threat_intelligence_service import ThreatIntelligenceService
from tests.test_phase07_backend import InMemoryRepository


@pytest.mark.parametrize(
    ("raw_ip", "expected_category", "expected_eligible"),
    [
        ("10.20.10.21", "PRIVATE_INTERNAL", False),
        ("172.16.10.5", "PRIVATE_INTERNAL", False),
        ("192.168.1.10", "PRIVATE_INTERNAL", False),
        ("8.8.8.8", "PUBLIC", True),
        ("127.0.0.1", "LOOPBACK", False),
        ("169.254.10.10", "LINK_LOCAL", False),
        ("192.0.2.10", "DOCUMENTATION", False),
        ("224.0.0.1", "MULTICAST", False),
        ("0.0.0.0", "UNSPECIFIED", False),
        ("999.10.10.1", "INVALID", False),
        ("::ffff:10.20.10.21", "PRIVATE_INTERNAL", False),
        ("::ffff:8.8.8.8", "PUBLIC", True),
    ],
)
def test_classify_ip_all_categories(raw_ip: str, expected_category: str, expected_eligible: bool):
    res = classify_ip(raw_ip)
    assert res.ip_category == expected_category
    assert res.is_eligible is expected_eligible


class _FailIfCalledProvider:
    def lookup_ip(self, _ip: str):
        raise AssertionError("External provider must never be called for non-public IPs.")


def test_private_ip_skips_external_providers_and_returns_not_assessed():
    repo = InMemoryRepository()
    svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=_FailIfCalledProvider(),
        abuseipdb=_FailIfCalledProvider(),
    )
    res = svc.lookup_ip("user-1", "10.20.10.21", log_set_id="ls-1")
    assert res["lookup_status"] == "SKIPPED_PRIVATE_IP"
    assert res["combined_assessment"]["ip_category"] == "PRIVATE_INTERNAL"
    assert res["combined_assessment"]["external_reputation"] == "NOT ASSESSED"
    assert res["combined_assessment"]["confidence"] == "NOT ASSESSED"
    assert res["combined_assessment"]["display_verdict"] == "Internal Network"
    assert res["providers"]["virustotal"]["status"] == "SKIPPED_PRIVATE_IP"
    assert res["providers"]["abuseipdb"]["status"] == "SKIPPED_PRIVATE_IP"


def test_extract_log_set_indicators_includes_internal_activity_evidence():
    repo = InMemoryRepository()
    repo.insert_one(
        "parsed_log_records",
        {
            "user_id": "user-1",
            "log_set_id": "ls-1",
            "analysis_job_id": "job-1",
            "record_id": "rec-1",
            "source_ip": "10.20.10.21",
            "destination_ip": "172.16.10.5",
            "username": "alice",
            "event_type": "Authentication",
            "status": "Failed",
            "detection_status": "SUSPICIOUS",
            "event_timestamp": "2026-12-20T10:00:00+00:00",
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "user_id": "user-1",
            "log_set_id": "ls-1",
            "analysis_job_id": "job-1",
            "record_id": "rec-1",
            "external_alert_id": "ALT-001",
            "source_computer": "10.20.10.21",
            "destination_computer": "172.16.10.5",
            "risk_level": "HIGH",
            "detection_status": "SUSPICIOUS",
            "detection_categories": ["NTLM-related suspicious authentication"],
        },
    )

    svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=_FailIfCalledProvider(),
        abuseipdb=_FailIfCalledProvider(),
    )
    data = svc.extract_log_set_indicators("user-1", log_set_id="ls-1")
    by_ip = {i["ip_address"]: i for i in data["indicators"]}

    priv = by_ip["10.20.10.21"]
    assert priv["ip_category"] == "PRIVATE_INTERNAL"
    assert priv["external_reputation"] == "NOT ASSESSED"
    assert priv["confidence"] == "NOT ASSESSED"
    assert priv["country"] is None
    assert priv["internal_activity"]["total_events"] == 1
    assert priv["internal_activity"]["failed_logins"] == 1
    assert priv["internal_activity"]["internal_risk_level"] == "HIGH"
    assert priv["internal_activity"]["related_alerts"][0]["alert_id"] == "ALT-001"
