"""Comprehensive unit and API route tests for Threat Intelligence (VirusTotal + AbuseIPDB)."""

from __future__ import annotations

import copy
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app  # noqa: E402
from services.threat_intelligence import ThreatIntelligenceService  # noqa: E402
from services.threat_intelligence.abuseipdb_service import AbuseIPDBService  # noqa: E402
from services.threat_intelligence.intelligence_normalizer import build_combined_assessment  # noqa: E402
from services.threat_intelligence.ip_validation_service import validate_public_ip  # noqa: E402
from services.threat_intelligence.virustotal_service import VirusTotalService  # noqa: E402


class InMemoryRepo:
    def __init__(self) -> None:
        self.tables: dict[str, list[dict[str, Any]]] = {
            "profiles": [],
            "log_analysis_jobs": [],
            "parsed_log_records": [],
            "detection_alerts": [],
            "security_recommendations": [],
            "incidents": [],
            "threat_intelligence_lookups": [],
        }

    def insert_one(self, table: str, payload: dict[str, Any]) -> dict[str, Any]:
        row = copy.deepcopy(payload)
        row.setdefault("id", str(uuid.uuid4()))
        now = datetime.now(timezone.utc).isoformat()
        row.setdefault("created_at", now)
        row.setdefault("updated_at", now)
        self.tables.setdefault(table, []).append(row)
        return copy.deepcopy(row)

    def insert_many(self, table: str, payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.insert_one(table, p) for p in payloads]

    def list_for_user(
        self,
        table: str,
        user_id: str,
        filters: dict[str, Any] | None = None,
        limit: int = 100,
        offset: int = 0,
        order_by: str = "created_at",
        desc: bool = True,
    ) -> list[dict[str, Any]]:
        user_col = "id" if table == "profiles" else "user_id"
        rows = [copy.deepcopy(r) for r in self.tables.get(table, []) if r.get(user_col) == user_id]
        if filters:
            rows = [r for r in rows if all(r.get(k) == v for k, v in filters.items())]
        rows.sort(key=lambda r: str(r.get(order_by) or ""), reverse=desc)
        return rows[offset : offset + limit]

    def get_by_id_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict[str, Any] | None:
        for row in self.tables.get(table, []):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                return copy.deepcopy(row)
        return None

    def update_for_user(
        self,
        table: str,
        record_id: str,
        user_id: str,
        payload: dict[str, Any],
        id_col: str = "id",
        user_col: str = "user_id",
    ) -> dict[str, Any] | None:
        for row in self.tables.get(table, []):
            if row.get(id_col) == record_id and row.get(user_col) == user_id:
                row.update(copy.deepcopy(payload))
                return copy.deepcopy(row)
        return None


class MockResp:
    def __init__(self, status_code: int, payload: dict[str, Any] | None = None, headers: dict[str, str] | None = None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = headers or {}

    def json(self) -> dict[str, Any]:
        return self._payload


class SequenceHTTPClient:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def get(self, url: str, headers: dict[str, str] | None = None, params: dict[str, Any] | None = None, timeout: float = 10.0):
        self.calls.append({"url": url, "headers": headers, "params": params, "timeout": timeout})
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


def test_ip_validation_public_private_reserved_loopback_and_invalid():
    assert validate_public_ip("8.8.8.8").is_eligible is True
    assert validate_public_ip("2001:4860:4860::8888").is_eligible is True
    assert validate_public_ip("not-an-ip").status == "INVALID_IP"
    assert validate_public_ip("192.168.1.10").status == "SKIPPED_PRIVATE_IP"
    assert validate_public_ip("10.0.0.5").status == "SKIPPED_PRIVATE_IP"
    assert validate_public_ip("127.0.0.1").status == "SKIPPED_PRIVATE_IP"
    assert validate_public_ip("::1").status == "SKIPPED_PRIVATE_IP"
    assert validate_public_ip("192.0.2.10").status == "SKIPPED_RESERVED_IP"
    assert validate_public_ip("224.0.0.1").status == "SKIPPED_RESERVED_IP"


def test_providers_success_timeout_auth_error_and_rate_limit():
    vt_ok = SequenceHTTPClient([
        MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 60, "undetected": 5}, "reputation": -15, "country": "US", "asn": 15169, "last_analysis_date": 1700000000}}})
    ])
    vt_res = VirusTotalService(api_key="dummy-vt", backoff_base=0.01, http_client=vt_ok).lookup_ip("8.8.8.8")
    assert vt_res["status"] == "COMPLETED"
    assert vt_res["malicious"] == 4
    assert vt_res["asn"] == 15169

    ab_ok = SequenceHTTPClient([
        MockResp(200, {"data": {"abuseConfidenceScore": 85, "totalReports": 12, "numDistinctUsers": 6, "lastReportedAt": "2026-11-30T10:00:00Z", "countryCode": "US", "isp": "Example ISP", "usageType": "Data Center/Web Hosting/Transit", "domain": "example.net"}})
    ])
    ab_res = AbuseIPDBService(api_key="dummy-ab", backoff_base=0.01, http_client=ab_ok).lookup_ip("8.8.8.8")
    assert ab_res["status"] == "COMPLETED"
    assert ab_res["abuse_confidence_score"] == 85
    assert ab_res["total_reports"] == 12

    vt_timeout = SequenceHTTPClient([httpx.ReadTimeout("timeout")])
    assert VirusTotalService(api_key="dummy-vt", max_retries=1, backoff_base=0.01, http_client=vt_timeout).lookup_ip("8.8.8.8")["status"] == "FAILED"

    ab_timeout = SequenceHTTPClient([httpx.ReadTimeout("timeout")])
    assert AbuseIPDBService(api_key="dummy-ab", max_retries=1, backoff_base=0.01, http_client=ab_timeout).lookup_ip("8.8.8.8")["status"] == "FAILED"

    vt_401 = SequenceHTTPClient([MockResp(401)])
    vt_401_res = VirusTotalService(api_key="bad-key", max_retries=2, backoff_base=0.01, http_client=vt_401).lookup_ip("8.8.8.8")
    assert vt_401_res["status"] == "FAILED"
    assert len(vt_401.calls) == 1  # Never retry invalid API key

    ab_429 = SequenceHTTPClient([MockResp(429, headers={"Retry-After": "15"})])
    ab_429_res = AbuseIPDBService(api_key="dummy-ab", max_retries=2, backoff_base=0.01, http_client=ab_429).lookup_ip("8.8.8.8")
    assert ab_429_res["status"] == "RATE_LIMITED"


def test_combined_assessment_all_provider_combinations():
    s1, c1 = build_combined_assessment(
        {"status": "COMPLETED", "malicious": 5, "suspicious": 0},
        {"status": "COMPLETED", "abuse_confidence_score": 80, "total_reports": 10},
    )
    assert s1 == "COMPLETED" and c1["verdict"] == "HIGHLY SUSPICIOUS"

    s2, c2 = build_combined_assessment(
        {"status": "COMPLETED", "malicious": 0, "suspicious": 0},
        {"status": "FAILED", "error": "timeout"},
    )
    assert s2 == "PARTIAL" and c2["verdict"] == "PARTIAL INTELLIGENCE"

    s3, c3 = build_combined_assessment(
        {"status": "FAILED", "error": "timeout"},
        {"status": "COMPLETED", "abuse_confidence_score": 30, "total_reports": 6},
    )
    assert s3 == "PARTIAL" and c3["verdict"] == "SUSPICIOUS"

    s4, c4 = build_combined_assessment(
        {"status": "FAILED", "error": "timeout"},
        {"status": "FAILED", "error": "timeout"},
    )
    assert s4 == "FAILED" and c4["verdict"] == "INSUFFICIENT DATA"


def test_cache_expiry_dedup_relationship_and_auto_enrichment():
    repo = InMemoryRepo()
    user_id = "user-1"
    repo.insert_one("profiles", {"id": user_id, "email": "a@example.com", "role": "analyst"})
    alert = repo.insert_one(
        "detection_alerts",
        {
            "external_alert_id": "ALT-1",
            "user_id": user_id,
            "analysis_job_id": "job-1",
            "record_id": "rec-1",
            "source_computer": "1.1.1.1",
            "destination_computer": "10.0.0.5",
        },
    )
    repo.insert_one(
        "incidents",
        {"user_id": user_id, "alert_id": alert["id"], "incident_title": "Test Inc", "severity": "HIGH"},
    )

    vt_client = SequenceHTTPClient([MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 50, "undetected": 1}}}})])
    ab_client = SequenceHTTPClient([MockResp(200, {"data": {"abuseConfidenceScore": 40, "totalReports": 5, "numDistinctUsers": 3}})])

    svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=vt_client),
        abuseipdb=AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=ab_client),
        cache_ttl_hours=24,
        auto_enrich_limit=1,
    )

    first = svc.lookup_ip(user_id, "1.1.1.1", investigation_type="manual")
    assert first["cached"] is False
    assert first["combined_assessment"]["verdict"] == "HIGHLY SUSPICIOUS"
    assert alert["id"] in first["related_alert_ids"]
    assert len(first["related_incident_ids"]) == 1

    second = svc.lookup_ip(user_id, "1.1.1.1", investigation_type="manual")
    assert second["cached"] is True
    assert len(vt_client.calls) == 1  # Cache hit avoided duplicate API call

    # Force expiry and verify refresh
    repo.tables["threat_intelligence_lookups"][0]["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(hours=1)
    ).isoformat()
    refreshed = svc.refresh_lookup(first["id"], user_id)
    assert refreshed is not None and refreshed["cached"] is False
    assert len(vt_client.calls) == 2

    # Automatic enrichment with quota limit=1 + private IP skip
    auto_res = svc.enrich_suspicious_ips_for_job(
        user_id,
        "job-1",
        [
            {"source_ip": "192.168.1.5", "destination_ip": "8.8.4.4"},
            {"source_ip": "9.9.9.9"},
        ],
    )
    statuses = {r["ip_address"]: r["lookup_status"] for r in auto_res["results"]}
    assert statuses["192.168.1.5"] == "SKIPPED_PRIVATE_IP"
    assert statuses["9.9.9.9"] == "SKIPPED_QUOTA"


def test_ti_routes_auth_isolation_and_bulk_limits(monkeypatch):
    repo = InMemoryRepo()
    vt_client = SequenceHTTPClient([MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 0}}}})])
    ab_client = SequenceHTTPClient([MockResp(200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0}})])
    ti_svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=VirusTotalService(api_key="vt-secret", backoff_base=0.01, http_client=vt_client),
        abuseipdb=AbuseIPDBService(api_key="ab-secret", backoff_base=0.01, http_client=ab_client),
    )

    monkeypatch.setattr("routes.threat_intelligence_routes._get_ti_service", lambda: ti_svc)

    def fake_verify(token: str):
        if token == "token-a":
            return {"user_id": "u-a", "email": "a@example.com", "role": "analyst"}
        if token == "token-b":
            return {"user_id": "u-b", "email": "b@example.com", "role": "analyst"}
        return None

    monkeypatch.setattr("middleware.auth_middleware.verify_supabase_token", fake_verify)

    app = create_app("testing")
    client = app.test_client()

    assert client.get("/api/v1/threat-intelligence/summary").status_code == 401

    resp = client.post(
        "/api/v1/threat-intelligence/lookup",
        json={"ip_address": "8.8.8.8", "investigation_type": "manual"},
        headers={"Authorization": "Bearer token-a"},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert "vt-secret" not in str(body) and "ab-secret" not in str(body)
    lookup_id = body["lookup"]["id"]

    # Cross-user isolation: user B cannot access user A's lookup
    assert client.get(
        f"/api/v1/threat-intelligence/{lookup_id}",
        headers={"Authorization": "Bearer token-b"},
    ).status_code == 404

    # Bulk lookup > 10 returns 400
    assert client.post(
        "/api/v1/threat-intelligence/bulk-lookup",
        json={"ip_addresses": [f"1.1.1.{i}" for i in range(1, 13)]},
        headers={"Authorization": "Bearer token-a"},
    ).status_code == 400


def test_end_to_end_upload_auto_enrichment_and_detection_linking(tmp_path):
    from services.log_analysis_service import LogAnalysisService
    from services.threat_detection_service import ThreatDetectionService

    repo = InMemoryRepo()
    user_id = "user-e2e"
    repo.insert_one("profiles", {"id": user_id, "email": "e2e@example.com", "role": "analyst"})

    vt_client = SequenceHTTPClient([MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 55, "undetected": 2}}}})])
    ab_client = SequenceHTTPClient([MockResp(200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}})])
    ti_svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=vt_client),
        abuseipdb=AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=ab_client),
    )
    log_svc = LogAnalysisService(repo=repo, upload_root=tmp_path, threat_intel_service=ti_svc)
    td_svc = ThreatDetectionService(repo=repo)

    csv_bytes = (
        b"timestamp,source_ip,destination_ip,username,event_type,protocol,status,message\n"
        b"2026-12-01T10:00:00Z,8.8.8.8,10.0.0.5,admin,NTLM,Kerberos,FAILURE,Failed logon from external IP\n"
        b"2026-12-01T10:01:00Z,192.168.1.50,10.0.0.5,alice,Kerberos,TCP,SUCCESS,Normal internal logon\n"
    )
    res = log_svc.upload_and_process(user_id, "sample_auth.csv", csv_bytes, "text/csv")
    assert res["job"]["analysis_status"] == "COMPLETED"
    assert "threat_intelligence" in res

    # Verify ML scores were never overwritten and any enriched IP is surfaced cleanly
    results = td_svc.list_results(user_id)["results"]
    assert len(results) == 2
    for item in results:
        assert item["suspicion_score"] is not None
        if item.get("threat_intelligence"):
            assert item["threat_intelligence"]["combined_assessment"]["verdict"] in (
                "NO KNOWN MALICIOUS INDICATORS",
                "LOW RISK INDICATORS",
                "SUSPICIOUS",
                "HIGHLY SUSPICIOUS",
                "PARTIAL INTELLIGENCE",
                "INSUFFICIENT DATA",
            )

    # Verify clean verdict includes explicit non-benign-guarantee limitation
    status, clean_comb = build_combined_assessment(
        {"status": "COMPLETED", "malicious": 0, "suspicious": 0},
        {"status": "COMPLETED", "abuse_confidence_score": 0, "total_reports": 0},
    )
    assert status == "COMPLETED"
    assert clean_comb["verdict"] == "NO KNOWN MALICIOUS INDICATORS"
    assert any("does not guarantee" in lim for lim in clean_comb["limitations"])


def test_ti_incomplete_payload_controlled_retry_internal_classification_and_inplace_refresh():
    # 1. Incomplete 200 OK payloads must be UNAVAILABLE, never falsely clean
    vt_bad = VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=SequenceHTTPClient([MockResp(200, {"data": {}})]))
    ab_bad = AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=SequenceHTTPClient([MockResp(200, {"data": {}})]))
    assert vt_bad.lookup_ip("8.8.8.8")["status"] == "UNAVAILABLE"
    assert ab_bad.lookup_ip("8.8.8.8")["status"] == "UNAVAILABLE"
    status_bad, comb_bad = build_combined_assessment(vt_bad.lookup_ip("8.8.8.8"), ab_bad.lookup_ip("8.8.8.8"))
    assert status_bad == "FAILED"
    assert comb_bad["verdict"] == "INSUFFICIENT DATA"

    # 2. Controlled retry on small Retry-After (<= 2s) succeeds on retry
    vt_retry = SequenceHTTPClient([
        MockResp(429, headers={"Retry-After": "0.05"}),
        MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "suspicious": 0, "harmless": 50, "undetected": 0}}}}),
    ])
    vt_retry_res = VirusTotalService(api_key="vt-k", max_retries=1, backoff_base=0.01, http_client=vt_retry).lookup_ip("1.1.1.1")
    assert vt_retry_res["status"] == "COMPLETED"
    assert len(vt_retry.calls) == 2

    # 3. Private IP classified as internal network indicator + deduplicated per log_set_id
    repo = InMemoryRepo()
    user_id = "user-ti-2"
    svc = ThreatIntelligenceService(
        repo=repo,
        virustotal=VirusTotalService(api_key="vt-k", backoff_base=0.01, http_client=SequenceHTTPClient([
            MockResp(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 0, "harmless": 40, "undetected": 0}}}}),
        ])),
        abuseipdb=AbuseIPDBService(api_key="ab-k", backoff_base=0.01, http_client=SequenceHTTPClient([
            MockResp(200, {"data": {"abuseConfidenceScore": 80, "totalReports": 10, "numDistinctUsers": 4}}),
        ])),
        auto_enrich_limit=1,
    )
    priv_1 = svc.lookup_ip(user_id, "10.20.5.14", investigation_type="automatic", log_set_id="ls-1")
    priv_2 = svc.lookup_ip(user_id, "10.20.5.14", investigation_type="automatic", log_set_id="ls-1")
    assert priv_1["lookup_status"] == "SKIPPED_PRIVATE_IP"
    assert priv_1["indicator_scope"] == "INTERNAL"
    assert priv_1["classification"] == "INTERNAL_NETWORK_INDICATOR"
    assert priv_1["display_verdict"] == "Internal Network"
    assert priv_2["cached"] is True

    # 4. In-place refresh resolves SKIPPED_QUOTA without leaving stale row
    quota_row = repo.insert_one(
        "threat_intelligence_lookups",
        {
            "user_id": user_id,
            "ip_address": "94.180.139.162",
            "lookup_type": "automatic",
            "lookup_status": "SKIPPED_QUOTA",
            "verdict": "INSUFFICIENT DATA",
            "log_set_id": "ls-1",
            "queried_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": None,
        },
    )
    resolved = svc.refresh_lookup(quota_row["id"], user_id)
    assert resolved is not None
    assert resolved["id"] == quota_row["id"]
    assert resolved["lookup_status"] == "COMPLETED"
    assert resolved["display_verdict"] == "HIGHLY SUSPICIOUS"
    assert len([r for r in repo.tables["threat_intelligence_lookups"] if r["ip_address"] == "94.180.139.162"]) == 1

    # 5. Auto-enrichment checks cache BEFORE quota limit
    auto = svc.enrich_suspicious_ips_for_job(
        user_id,
        "job-cache-first",
        [{"source_ip": "94.180.139.162"}, {"source_ip": "10.20.5.14"}],
        log_set_id="ls-1",
    )
    by_ip = {r["ip_address"]: r for r in auto["results"]}
    assert by_ip["94.180.139.162"]["lookup_status"] == "COMPLETED"
    assert by_ip["94.180.139.162"]["cached"] is True

    # 6. Exact screenshot cases: 198.51.100.77, 203.0.113.45, and legacy 94.180.139.162 SKIPPED_QUOTA
    res_198 = svc.lookup_ip(user_id, "198.51.100.77", investigation_type="automatic", log_set_id="ls-shot")
    res_203 = svc.lookup_ip(user_id, "203.0.113.45", investigation_type="automatic", log_set_id="ls-shot")
    assert res_198["lookup_status"] == "SKIPPED_RESERVED_IP"
    assert res_198["indicator_scope"] == "RESERVED"
    assert res_198["display_verdict"] == "Reserved/Test IP"
    assert res_198["display_status"] == "Reserved/Test IP"
    assert res_203["lookup_status"] == "SKIPPED_RESERVED_IP"
    assert res_203["display_verdict"] == "Reserved/Test IP"
    assert res_203["display_status"] == "Reserved/Test IP"

    # Legacy DB row (without display_verdict/display_status stored in JSONB) for 94.180.139.162 SKIPPED_QUOTA
    legacy_quota = repo.insert_one(
        "threat_intelligence_lookups",
        {
            "user_id": user_id,
            "ip_address": "94.180.139.162",
            "lookup_type": "automatic",
            "lookup_status": "SKIPPED_QUOTA",
            "verdict": "INSUFFICIENT DATA",
            "combined_assessment": {"verdict": "INSUFFICIENT DATA"},
            "log_set_id": "ls-shot",
            "queried_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": None,
        },
    )
    hist_shot = svc.list_history(user_id, log_set_id="ls-shot")
    shot_by_ip = {item["ip_address"]: item for item in hist_shot["lookups"]}
    assert shot_by_ip["94.180.139.162"]["display_verdict"] == "Unknown"
    assert shot_by_ip["94.180.139.162"]["display_status"] == "Deferred (Quota)"
    assert shot_by_ip["198.51.100.77"]["display_verdict"] == "Reserved/Test IP"
    assert shot_by_ip["203.0.113.45"]["display_verdict"] == "Reserved/Test IP"
    assert legacy_quota["id"] == shot_by_ip["94.180.139.162"]["id"]

