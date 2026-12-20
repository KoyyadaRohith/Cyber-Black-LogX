"""Verification tests for the Final Master Application Update."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from services.recommendation_service import RecommendationService
from services.report_service import ReportService
from services.threat_detection_service import ThreatDetectionService
from services.threat_intelligence.ip_validation_service import validate_public_ip
from services.threat_intelligence.threat_intelligence_service import ThreatIntelligenceService


class _InMemoryRepo:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict]] = {
            "log_sets": [],
            "log_analysis_jobs": [],
            "parsed_log_records": [],
            "detection_alerts": [],
            "security_recommendations": [],
            "incidents": [],
            "threat_intelligence_lookups": [],
            "security_reports": [],
            "profiles": [{"id": "u1", "full_name": "Test Analyst", "email": "analyst@example.com"}],
        }
        self._seq = 0

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def list_for_user(self, table: str, user_id: str, filters=None, order_by=None, desc=True, limit=100, offset=0, columns="*"):
        rows = [r for r in self.tables.get(table, []) if r.get("user_id") == user_id or (table == "profiles" and r.get("id") == user_id)]
        if filters:
            for k, v in filters.items():
                rows = [r for r in rows if r.get(k) == v]
        return rows[offset : offset + limit]

    def list_all_for_user(self, table: str, user_id: str, filters=None, order_by=None, desc=True, columns="*", **_kwargs):
        return self.list_for_user(table, user_id, filters=filters, limit=10000, offset=0)

    def get_by_id_for_user(self, table: str, row_id: str, user_id: str, id_col="id", user_col="user_id"):
        for r in self.tables.get(table, []):
            if str(r.get(id_col)) == str(row_id) and str(r.get(user_col)) == str(user_id):
                return r
        return None

    def insert_one(self, table: str, payload: dict):
        row = dict(payload)
        row.setdefault("id", self._next_id(table[:4]))
        row.setdefault("created_at", "2026-12-20T10:00:00+00:00")
        self.tables.setdefault(table, []).append(row)
        return row

    def insert_many(self, table: str, payloads: list[dict]):
        return [self.insert_one(table, p) for p in payloads]

    def update_for_user(self, table: str, row_id: str, user_id: str, payload: dict, id_col="id", user_col="user_id"):
        row = self.get_by_id_for_user(table, row_id, user_id, id_col=id_col, user_col=user_col)
        if row is None:
            return None
        row.update(payload)
        return row


class _StubVT:
    is_configured = True

    def lookup_indicator(self, indicator: str, indicator_type: str = "ip"):
        return {
            "status": "COMPLETED",
            "indicator_type": indicator_type,
            "malicious": 3,
            "suspicious": 1,
            "harmless": 60,
            "undetected": 5,
            "reputation": -12,
            "as_owner": "StubASN",
            "last_analysis_date": "2026-12-20T09:00:00+00:00",
            "error": None,
        }

    def lookup_ip(self, ip_address: str):
        return self.lookup_indicator(ip_address, "ip")


class _StubAbuse:
    is_configured = True

    def lookup_ip(self, ip_address: str):
        return {"status": "COMPLETED", "abuse_confidence_score": 0, "total_reports": 0, "error": None}


def test_ti_ip_only_lookup_and_pdf_export():
    assert validate_public_ip("8.8.8.8").is_eligible is True
    assert validate_public_ip("example.com").status == "INVALID_IP"

    repo = _InMemoryRepo()
    svc = ThreatIntelligenceService(repo=repo, virustotal=_StubVT(), abuseipdb=_StubAbuse())
    with pytest.raises(ValueError):
        svc.lookup_ip("u1", "evil.example.org", log_set_id="ls-1")

    res = svc.lookup_ip("u1", "8.8.8.8", log_set_id="ls-1")
    assert res["ip_address"] == "8.8.8.8"
    assert res["providers"]["virustotal"]["status"] == "COMPLETED"
    assert res["providers"]["abuseipdb"]["status"] == "COMPLETED"

    pdf_out = svc.export_lookup_pdf(res["id"], "u1")
    assert pdf_out is not None
    pdf_bytes, filename = pdf_out
    assert pdf_bytes.startswith(b"%PDF")
    assert filename.endswith(".pdf")

    repo.insert_one(
        "parsed_log_records",
        {
            "id": "p1",
            "user_id": "u1",
            "log_set_id": "ls-1",
            "row_number": 1,
            "record_id": "r-1",
            "source_ip": "8.8.8.8",
            "event_type": "DNS_QUERY",
            "parse_status": "PARSED",
        },
    )
    logs_res = svc.get_log_set_logs("u1", "ls-1")
    assert logs_res["total_logs"] == 1
    assert logs_res["logs"][0]["related_ip"] == "8.8.8.8"
    assert logs_res["logs"][0]["lookup"]["id"] == res["id"]

    repo.insert_one(
        "log_sets",
        {
            "id": "ls-1",
            "user_id": "u1",
            "name": "Sample Set",
            "status": "COMPLETED",
            "total_records": 1,
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "id": "al-1",
            "user_id": "u1",
            "log_set_id": "ls-1",
            "detection_status": "SUSPICIOUS",
        },
    )
    ls_sum = svc.list_log_sets_summary("u1")
    assert ls_sum["total"] == 1
    assert ls_sum["log_sets"][0]["unique_ip_count"] == 1
    assert ls_sum["log_sets"][0]["suspicious_logs"] == 1
    assert res["vt_detection_ratio"] == "3/69"
    assert res["vt_detection_pct"] == 4.3
    assert res["ab_confidence_score"] == 0
    assert res["overall_verdict"] == "Malicious"


def test_run_detection_scoped_and_idempotent():
    repo = _InMemoryRepo()
    repo.insert_one(
        "log_analysis_jobs",
        {
            "id": "job-1",
            "user_id": "u1",
            "log_set_id": "ls-1",
            "dataset_name": "auth.log",
            "analysis_status": "COMPLETED_WITH_WARNINGS",
            "records_flagged": 0,
        },
    )
    repo.insert_one(
        "parsed_log_records",
        {
            "id": "rec-1",
            "user_id": "u1",
            "analysis_job_id": "job-1",
            "log_set_id": "ls-1",
            "record_id": "r-001",
            "row_number": 1,
            "parse_status": "PARSED",
            "source_computer": "198.51.100.10",
            "destination_computer": "SRV-01",
            "source_user_domain": "CORP\\admin",
            "logon_type": "Network",
            "authentication_package": "NTLM",
            "status": "Failure",
        },
    )
    td = ThreatDetectionService(repo=repo)
    first = td.run_detection("u1", log_set_id="ls-1", analysis_job_id="job-1")
    assert first["new_detections"] == 1
    second = td.run_detection("u1", log_set_id="ls-1", analysis_job_id="job-1")
    assert second["new_detections"] == 0
    assert second["skipped_duplicates"] == 1


def test_recommendations_grouping_preserves_distinct_rules_and_workflow_steps():
    repo = _InMemoryRepo()
    repo.insert_one("log_analysis_jobs", {"id": "j1", "user_id": "u1", "log_set_id": "ls-1", "dataset_name": "a.csv"})
    repo.insert_one(
        "detection_alerts",
        {
            "id": "a1",
            "user_id": "u1",
            "analysis_job_id": "j1",
            "log_set_id": "ls-1",
            "record_id": "r1",
            "detection_status": "SUSPICIOUS",
            "risk_level": "HIGH",
        },
    )
    repo.insert_one(
        "security_recommendations",
        {
            "id": "rec-1",
            "user_id": "u1",
            "alert_id": "a1",
            "log_set_id": "ls-1",
            "recommendation_title": "Investigate Authentication Anomaly",
            "recommendation_priority": "HIGH",
            "matched_rule_ids": ["RULE_BRUTE_FORCE"],
            "analyst_status": "PENDING",
        },
    )
    repo.insert_one(
        "security_recommendations",
        {
            "id": "rec-2",
            "user_id": "u1",
            "alert_id": "a1",
            "log_set_id": "ls-1",
            "recommendation_title": "Investigate Authentication Anomaly",
            "recommendation_priority": "HIGH",
            "matched_rule_ids": ["RULE_LATERAL_MOVEMENT"],
            "analyst_status": "PENDING",
        },
    )
    rec_svc = RecommendationService(repo=repo)
    grouped = rec_svc.list_grouped_for_log_set("u1", "ls-1")
    assert grouped["total"] == 2
    assert len(grouped["investigation_workflow_steps"]) == 6


def test_reports_combined_filters_and_pdf_export():
    repo = _InMemoryRepo()
    repo.insert_one("log_analysis_jobs", {"id": "j1", "user_id": "u1", "log_set_id": "ls-1", "dataset_name": "a.csv", "records_processed": 2})
    repo.insert_one(
        "detection_alerts",
        {
            "id": "a1",
            "user_id": "u1",
            "analysis_job_id": "j1",
            "log_set_id": "ls-1",
            "record_id": "r1",
            "detection_status": "SUSPICIOUS",
            "risk_level": "CRITICAL",
            "analyst_status": "PENDING_REVIEW",
            "random_forest_suspicion_score": 0.92,
            "isolation_forest_anomaly_score": 0.8,
            "frequency_baseline_score": 0.5,
        },
    )
    repo.insert_one(
        "detection_alerts",
        {
            "id": "a2",
            "user_id": "u1",
            "analysis_job_id": "j1",
            "log_set_id": "ls-1",
            "record_id": "r2",
            "detection_status": "BASELINE",
            "risk_level": "LOW",
            "analyst_status": "REVIEWED",
            "random_forest_suspicion_score": 0.1,
            "isolation_forest_anomaly_score": 0.1,
            "frequency_baseline_score": 0.1,
        },
    )
    rpt_svc = ReportService(repo=repo)
    res = rpt_svc.generate_report(
        "u1",
        "THREAT_DETECTION",
        filters={
            "date_range": "7d",
            "log_set_id": "ls-1",
            "classification": "SUSPICIOUS",
            "severity": "CRITICAL",
            "detection_status": "PENDING_REVIEW",
            "export_format": "PDF",
        },
    )
    rpt = res["report"]
    assert len(rpt["report_content"]["findings_rows"]) == 1
    assert rpt["report_content"]["applied_filters"]["severity"] == "CRITICAL"
    pdf_bytes, _ = rpt_svc.export_report_pdf(rpt["id"], "u1")
    assert pdf_bytes.startswith(b"%PDF")
