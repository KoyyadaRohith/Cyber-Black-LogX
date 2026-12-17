"""Unit tests for Phase 02.5 dataset label validation using synthetic fixtures."""

import gzip
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.dataset_inspection.label_policy import get_label_policy_summary  # noqa: E402
from services.dataset_inspection.label_validation_reports import generate_label_validation_reports  # noqa: E402
from services.dataset_inspection.lanl_label_validator import validate_lanl_labels  # noqa: E402
from services.dataset_inspection.leakage_analyzer import analyze_data_leakage_risks  # noqa: E402
from services.dataset_inspection.ml_suitability_analyzer import assess_ml_suitability  # noqa: E402
from services.dataset_inspection.socbed_label_validator import validate_socbed_labels  # noqa: E402
from services.dataset_inspection.timestamp_validator import (  # noqa: E402
    assess_lanl_timestamp_compatibility,
    parse_socbed_to_utc,
)


def test_socbed_utc_normalization_preserves_timezone_awareness():
    ok_z, dt_z, tz_z = parse_socbed_to_utc("2021-06-18T12:34:03.619Z")
    assert ok_z is True
    assert tz_z == "UTC (Z)"
    assert dt_z.hour == 12

    ok_off, dt_off, tz_off = parse_socbed_to_utc("2021-06-18T14:34:03.619+02:00")
    assert ok_off is True
    assert dt_off == dt_z
    assert "02:00" in tz_off

    ok_naive, _, _ = parse_socbed_to_utc("2021-06-18T12:34:03")
    assert ok_naive is False


def test_lanl_redteam_matching_and_timestamp_overlap(tmp_path: Path):
    lanl_dir = tmp_path / "dataset" / "raw" / "LANL"
    lanl_dir.mkdir(parents=True)

    with gzip.open(lanl_dir / "redteam.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,U1@DOM1,C1,C2\n100,U1@DOM1,C1,C2\n")

    with gzip.open(lanl_dir / "auth.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n")
        fh.write("101,U2@DOM1,U2@DOM1,C3,C4,Kerberos,Network,LogOn,Success\n")

    with gzip.open(lanl_dir / "flows.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,0,C1,1234,C2,445,6,1,64\n")

    with gzip.open(lanl_dir / "dns.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("100,C1,C2\n")

    res = validate_lanl_labels(project_root=tmp_path, max_records=100)
    assert res["redteam"]["total_records"] == 2
    assert res["redteam"]["duplicate_records"] == 1
    assert res["relationships"]["auth"]["exact_4tuple_matches"] == 1
    assert res["relationships"]["flows"]["time_host_pair_matches"] == 1
    assert res["relationships"]["dns"]["time_host_pair_matches"] == 1
    assert res["timestamp_compatibility"]["comparisons"]["auth.txt.gz"]["overlaps_redteam_window"] is True


def test_lanl_timestamp_non_overlap():
    comp = assess_lanl_timestamp_compatibility(150885, 2557047, {"auth.txt.gz": (1, 964, False)})
    assert comp["comparisons"]["auth.txt.gz"]["overlaps_redteam_window"] is False
    assert comp["comparisons"]["auth.txt.gz"]["status"] == "sample_before_redteam_start"


def test_socbed_sigma_list_of_strings_and_linkage(tmp_path: Path):
    sdir = tmp_path / "dataset" / "raw" / "SOCBED" / "host1_bestpractice"
    sdir.mkdir(parents=True)

    event_payload = {
        "@timestamp": "2021-06-18T12:35:32.824Z",
        "agent": {"hostname": "CLIENT2"},
        "winlog": {"record_id": 999},
    }
    (sdir / "sigma_01.jsonl").write_text(
        json.dumps({"event": event_payload, "rules": ["Non Interactive PowerShell", "Rule Two"]}) + "\n",
        encoding="utf-8",
    )
    (sdir / "winlogbeat_01.jsonl").write_text(
        json.dumps(event_payload) + "\n",
        encoding="utf-8",
    )
    (sdir / "attackconsole_01.log").write_text(
        '2021-06-18T14:35:32.000000+02:00 tbfconsole INFO [event="run_attack" attack="misc_sqlmap"] Run\n',
        encoding="utf-8",
    )
    (sdir / "vmconsole_01.log").write_text("[INFO] Starting TBF Session\n", encoding="utf-8")

    res = validate_socbed_labels(project_root=tmp_path, max_winlog_records_per_file=100)
    assert res["sigma"]["multi_rule_events"] == 1
    assert res["sigma"]["rule_element_types"]["str"] == 2
    assert res["winlog_linkage"]["matched_sigma_events"] == 1
    assert res["attackconsole"]["attacks"]["misc_sqlmap"] == 1


def test_policy_leakage_suitability_and_reports(tmp_path: Path):
    policy = get_label_policy_summary()
    assert "CONFIRMED_REDTEAM_EVENT" in policy["categories"]
    assert len(policy["proposed_schema_fields"]) == 13
    assert len(analyze_data_leakage_risks()) >= 6
    assert len(assess_ml_suitability()) == 8

    written = generate_label_validation_reports(
        {"redteam": {"total_records": 1}, "relationships": {}, "timestamp_compatibility": {}},
        {"available": True, "sigma": {}, "winlog_linkage": {}, "attackconsole": {}, "vmconsole": {}},
        runtime_seconds=0.5,
        project_root=tmp_path,
    )
    assert len(written) == 6
    for p in written:
        assert Path(p).exists()
