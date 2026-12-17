"""Automated unit tests for Phase 03 preprocessing, correlation, features, and leakage."""

import gzip
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.common.label_provenance import build_label_provenance  # noqa: E402
from ml.preprocessing.features.lanl_features import (  # noqa: E402
    CausalAuthHistoryTracker,
    extract_dns_features,
    extract_flow_features,
)
from ml.preprocessing.features.leakage_checker import validate_no_leakage  # noqa: E402
from ml.preprocessing.features.socbed_features import (  # noqa: E402
    extract_socbed_syslog_features,
    extract_socbed_windows_features,
)
from ml.preprocessing.lanl.auth_preprocessor import preprocess_lanl_auth  # noqa: E402
from ml.preprocessing.lanl.dns_preprocessor import preprocess_lanl_dns  # noqa: E402
from ml.preprocessing.lanl.flows_preprocessor import preprocess_lanl_flows  # noqa: E402
from ml.preprocessing.lanl.redteam_dedup import build_redteam_reference  # noqa: E402
from ml.preprocessing.socbed.context_preprocessor import preprocess_socbed_context  # noqa: E402
from ml.preprocessing.socbed.sigma_evidence_processor import preprocess_socbed_sigma  # noqa: E402
from ml.preprocessing.socbed.syslog_preprocessor import preprocess_socbed_syslog  # noqa: E402
from ml.preprocessing.socbed.winlog_preprocessor import (  # noqa: E402
    parse_iso_to_utc_str,
    preprocess_socbed_windows,
)


def test_lanl_redteam_dedup_and_auth_correlation(tmp_path: Path):
    raw_lanl = tmp_path / "raw" / "LANL"
    proc_lanl = tmp_path / "processed" / "LANL"
    raw_lanl.mkdir(parents=True)

    with gzip.open(raw_lanl / "redteam.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,U1@DOM1,C1,C2\n100,U1@DOM1,C1,C2\n")

    with gzip.open(raw_lanl / "auth.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,U1@DOM1,U1@DOM1,C1,C2,?,Network,LogOn,Success\n")
        fh.write("100,U9@DOM1,U9@DOM1,C1,C2,Kerberos,Network,LogOn,Fail\n")
        fh.write("bad_ts,U2@DOM1,U2@DOM1,C3,C4,Kerberos,Network,LogOn,Success\n")
        fh.write("101,MALFORMED\n")
        fh.write("102,U2@DOM1,U2@DOM1,C3,C4,Kerberos,Network,LogOn,Success\n")

    rt_ref = build_redteam_reference(raw_lanl, proc_lanl / "correlation")
    assert rt_ref["stats"]["raw_records"] == 2
    assert rt_ref["stats"]["unique_records"] == 1
    assert rt_ref["stats"]["duplicate_records_removed_in_derived_index"] == 1

    auth_stats = preprocess_lanl_auth(raw_lanl, proc_lanl, rt_ref, chunk_size=2)
    assert auth_stats["completed_full_scan"] is True
    assert auth_stats["records_processed"] == 5
    assert auth_stats["malformed_records"] == 1
    assert auth_stats["invalid_timestamps"] == 1
    assert auth_stats["unknown_auth_type_count"] == 1
    assert auth_stats["correlation"]["exact_4tuple_src_user_matches"] == 1
    assert auth_stats["correlation"]["host_only_candidate_matches"] == 1
    assert auth_stats["correlation"]["unlabeled_records"] == 1


def test_lanl_flows_and_dns_features(tmp_path: Path):
    raw_lanl = tmp_path / "raw" / "LANL"
    proc_lanl = tmp_path / "processed" / "LANL"
    raw_lanl.mkdir(parents=True)

    with gzip.open(raw_lanl / "flows.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("10,0,C1,443,C2,50000,6,0,0\n")
        fh.write("11,2,C1,80,C2,N1,17,4,400\n")

    with gzip.open(raw_lanl / "dns.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("10,C1,C99\n15,C1,C99\n")

    f_stats = preprocess_lanl_flows(raw_lanl, proc_lanl, max_records=10)
    assert f_stats["zero_duration_count"] == 1
    assert f_stats["zero_packet_count"] == 1

    d_stats = preprocess_lanl_dns(raw_lanl, proc_lanl, max_records=10)
    assert d_stats["repeated_resolutions_in_sample"] == 1

    with gzip.open(proc_lanl / "flows" / "flows_cleaned_sample.jsonl.gz", "rt", encoding="utf-8") as fh:
        flow_rows = [json.loads(line) for line in fh]
    assert flow_rows[0]["bytes_per_packet"] is None
    assert flow_rows[1]["bytes_per_packet"] == 100.0
    assert flow_rows[1]["protocol_category"] == "UDP"
    ok_f, _ = validate_no_leakage(extract_flow_features(flow_rows[1]))
    assert ok_f is True

    with gzip.open(proc_lanl / "dns" / "dns_cleaned_sample.jsonl.gz", "rt", encoding="utf-8") as fh:
        dns_rows = [json.loads(line) for line in fh]
    assert dns_rows[1]["repeated_resolution_indicator"] is True
    ok_d, _ = validate_no_leakage(extract_dns_features(dns_rows[1]))
    assert ok_d is True


def test_causal_auth_features_and_leakage_checker():
    tracker = CausalAuthHistoryTracker(window_seconds=300)
    r1 = {
        "event_time": 100,
        "source_computer": "C1",
        "dest_computer": "C2",
        "auth_type": "UNKNOWN",
        "auth_type_is_unknown": True,
        "logon_type": "Network",
        "logon_type_is_unknown": False,
        "auth_orientation": "LogOn",
        "success_or_failure": "Fail",
    }
    feats = tracker.extract_features(r1)
    assert feats["is_auth_failure"] == 1
    assert feats["src_auth_count_window"] == 1
    assert feats["src_failed_auth_count_window"] == 1
    ok, violations = validate_no_leakage(feats)
    assert ok is True and violations == []

    bad_feats = {**feats, "sigma_rules": ["Bad"], "source_computer": "C1"}
    ok_bad, v_bad = validate_no_leakage(bad_feats)
    assert ok_bad is False
    assert "sigma_rules" in v_bad
    assert "source_computer" in v_bad


def test_socbed_preprocessing_utc_and_sigma_separation(tmp_path: Path):
    s_raw = tmp_path / "raw" / "SOCBED" / "host1_bestpractice"
    s_proc = tmp_path / "processed" / "SOCBED"
    s_raw.mkdir(parents=True)

    (s_raw / "winlogbeat_01.jsonl").write_text(
        json.dumps({"@timestamp": "2021-06-18T12:00:00Z", "winlog": {"event_id": 4624, "record_id": 10}, "host": {"name": "CLIENT1"}})
        + "\n{invalid json\n",
        encoding="utf-8",
    )
    (s_raw / "syslog_01.jsonl").write_text(
        json.dumps({"@timestamp": "2021-06-18T12:01:00Z", "host": "172.16.0.1", "severity": 6, "message": "ok"}) + "\n",
        encoding="utf-8",
    )
    (s_raw / "sigma_01.jsonl").write_text(
        json.dumps({"event": {"@timestamp": "2021-06-18T12:00:00Z", "winlog": {"record_id": 10}}, "rules": ["Rule A", "Rule B"]}) + "\n",
        encoding="utf-8",
    )
    (s_raw / "attackconsole_01.log").write_text(
        '2021-06-18T14:00:00+02:00 tbfconsole INFO [event="run_attack" attack="misc_sqlmap"] Run\n',
        encoding="utf-8",
    )
    (s_raw / "vmconsole_01.log").write_text("[INFO] Starting TBF Session\n", encoding="utf-8")

    w = preprocess_socbed_windows(s_raw.parent, s_proc)
    assert w["records_processed"] == 2 and w["invalid_json"] == 1
    s = preprocess_socbed_syslog(s_raw.parent, s_proc)
    assert s["missing_program_count"] == 1
    sig = preprocess_socbed_sigma(s_raw.parent, s_proc)
    assert sig["unique_rules"] == 2
    ctx = preprocess_socbed_context(s_raw.parent, s_proc)
    assert ctx["attackconsole"]["invalid_timestamps"] == 0

    ok_ts, utc_str = parse_iso_to_utc_str("2021-06-18T14:00:00+02:00")
    assert ok_ts is True and utc_str == "2021-06-18T12:00:00+00:00"
    assert parse_iso_to_utc_str("not-a-ts") == (False, None)

    with gzip.open(s_proc / "windows" / "winlog_cleaned.jsonl.gz", "rt", encoding="utf-8") as fh:
        w_rec = json.loads(fh.readline())
    ok_w, _ = validate_no_leakage(extract_socbed_windows_features(w_rec))
    assert ok_w is True

    with gzip.open(s_proc / "syslog" / "syslog_cleaned.jsonl.gz", "rt", encoding="utf-8") as fh:
        s_rec = json.loads(fh.readline())
    ok_s, _ = validate_no_leakage(extract_socbed_syslog_features(s_rec))
    assert ok_s is True


def test_label_provenance_schema():
    prov = build_label_provenance(
        label="CONFIRMED_REDTEAM_EVENT",
        label_source="redteam.txt.gz",
        label_confidence="High",
        evidence_type="ground_truth",
        correlation_method="exact_4tuple_src_user",
        correlation_reference="100,U1,C1,C2",
        correlation_timestamp=100,
    )
    assert prov["label"] == "CONFIRMED_REDTEAM_EVENT"
    assert prov["validation_status"] == "validated"
