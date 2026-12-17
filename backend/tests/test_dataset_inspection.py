"""Unit tests for Phase 02 dataset inspection utilities using synthetic fixtures."""

import gzip
import json
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.dataset_inspection.data_validator import (  # noqa: E402
    validate_file_metadata,
    validate_iso_timestamp,
    validate_unix_timestamp,
)
from services.dataset_inspection.dataset_inventory import collect_dataset_inventory  # noqa: E402
from services.dataset_inspection.label_analyzer import analyze_label_availability  # noqa: E402
from services.dataset_inspection.lanl_inspector import inspect_lanl_file  # noqa: E402
from services.dataset_inspection.report_generator import generate_all_reports  # noqa: E402
from services.dataset_inspection.socbed_inspector import inspect_socbed_dataset  # noqa: E402


def test_missing_and_empty_file_detection(tmp_path: Path):
    missing = tmp_path / "missing.txt.gz"
    meta_missing = validate_file_metadata(missing)
    assert meta_missing["exists"] is False
    assert meta_missing["readable"] is False

    empty = tmp_path / "empty.txt.gz"
    with gzip.open(empty, "wt", encoding="utf-8") as fh:
        fh.write("")
    meta_empty = validate_file_metadata(empty)
    assert meta_empty["exists"] is True
    assert meta_empty["readable"] is True
    assert meta_empty["is_empty"] is True
    assert meta_empty["compression_valid"] is True


def test_gzip_chunk_reading_and_malformed_lanl_records(tmp_path: Path):
    auth_gz = tmp_path / "auth.txt.gz"
    rows = [
        "1,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "bad_ts,U2@DOM1,U2@DOM1,C1,C3,?,Network,LogOn,Fail",
        "2,MALFORMED_SHORT_ROW",
        "3,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
    ]
    with gzip.open(auth_gz, "wt", encoding="utf-8") as fh:
        fh.write("\n".join(rows) + "\n")

    progress_msgs = []
    res = inspect_lanl_file(
        auth_gz,
        filename="auth.txt.gz",
        chunk_size=2,
        max_records=None,
        progress_callback=progress_msgs.append,
    )
    assert res["completed_full_scan"] is True
    assert res["records_processed"] == 4
    assert res["malformed_records"] == 1
    assert res["invalid_timestamps"] == 1
    assert res["missing_or_unknown_counts"]["auth_type"] == 1
    assert res["timestamp_min"] == 1
    assert res["timestamp_max"] == 3
    assert len(progress_msgs) >= 1


def test_lanl_sample_limit_respects_memory_bounds(tmp_path: Path):
    dns_gz = tmp_path / "dns.txt.gz"
    with gzip.open(dns_gz, "wt", encoding="utf-8") as fh:
        for i in range(1, 21):
            fh.write(f"{i},C1,C{i}\n")

    res = inspect_lanl_file(dns_gz, filename="dns.txt.gz", chunk_size=5, max_records=7)
    assert res["records_processed"] == 7
    assert res["completed_full_scan"] is False
    assert res["scan_mode"] == "sample"


def test_socbed_jsonl_reading_and_malformed_json(tmp_path: Path):
    socbed_dir = tmp_path / "dataset" / "raw" / "SOCBED" / "run1"
    socbed_dir.mkdir(parents=True)

    winlog_file = socbed_dir / "winlogbeat_01.jsonl"
    winlog_file.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "@timestamp": "2021-06-18T12:34:03.619Z",
                        "winlog": {"event_id": 4624, "provider_name": "Microsoft-Windows-Security-Auditing"},
                        "host": {"name": "CLIENT1"},
                        "log": {"level": "information"},
                    }
                ),
                "{broken json line",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    sigma_file = socbed_dir / "sigma_01.jsonl"
    sigma_file.write_text(
        json.dumps(
            {
                "event": {"@timestamp": "2021-06-18T12:35:00.000Z"},
                "rules": [{"id": "r1", "title": "Test Rule", "level": "high"}],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    res = inspect_socbed_dataset(project_root=tmp_path, chunk_size=10)
    assert res["available"] is True
    win = res["categories"]["windows_logs"]
    assert win["records_processed"] == 2
    assert win["invalid_json"] == 1
    assert win["event_ids"]["top_10"][0] == ("4624", 1)

    sig = res["categories"]["sigma_alerts"]
    assert sig["records_processed"] == 1
    assert sig["rule_titles"]["top_10"][0] == ("Test Rule", 1)


def test_timestamp_validators():
    assert validate_unix_timestamp("150885") == (True, 150885)
    assert validate_unix_timestamp("-5") == (False, None)
    assert validate_unix_timestamp("abc") == (False, None)
    assert validate_iso_timestamp("2021-06-18T12:34:03.619Z")[0] is True
    assert validate_iso_timestamp("not-a-timestamp")[0] is False


def test_label_availability_and_report_generation(tmp_path: Path):
    (tmp_path / "dataset" / "raw" / "LANL").mkdir(parents=True)
    (tmp_path / "dataset" / "raw" / "SOCBED").mkdir(parents=True)
    inv = collect_dataset_inventory(tmp_path)
    la = analyze_label_availability()
    assert len(la["summary_table"]) == 8

    written = generate_all_reports(inv, None, None, project_root=tmp_path)
    assert len(written) == 7
    for path_str in written:
        assert Path(path_str).exists()
