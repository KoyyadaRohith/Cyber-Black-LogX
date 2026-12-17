"""Line-by-line SOCBED Syslog JSONL preprocessor."""

import json
from pathlib import Path
import time
from typing import Any

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    track_memory_peak,
    write_atomic_json,
)
from ml.preprocessing.socbed.winlog_preprocessor import parse_iso_to_utc_str


def preprocess_socbed_syslog(
    socbed_dataset_dir: Path,
    processed_socbed_dir: Path,
    max_records_per_file: int | None = None,
) -> dict[str, Any]:
    """Process syslog_*.jsonl files independently without forcing Windows schema."""
    t0 = time.perf_counter()
    out_dir = processed_socbed_dir / "syslog"
    out_jsonl = out_dir / "syslog_cleaned.jsonl.gz"
    out_stats = out_dir / "syslog_preprocessing_stats.json"

    files_processed = 0
    records_processed = 0
    invalid_json = 0
    invalid_ts = 0
    missing_program = 0
    completed_full = True

    with track_memory_peak() as mem_stats:
        with AtomicGzipJsonlWriter(out_jsonl) as writer:
            for fpath in sorted(socbed_dataset_dir.rglob("syslog_*.jsonl")):
                files_processed += 1
                scenario = fpath.parent.name
                file_count = 0
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if max_records_per_file is not None and file_count >= max_records_per_file:
                            completed_full = False
                            break
                        raw = line.strip()
                        if not raw:
                            continue
                        file_count += 1
                        records_processed += 1
                        try:
                            obj = json.loads(raw)
                        except json.JSONDecodeError:
                            invalid_json += 1
                            continue

                        ts_raw = obj.get("@timestamp")
                        ts_ok, ts_utc = parse_iso_to_utc_str(ts_raw)
                        if not ts_ok:
                            invalid_ts += 1

                        program = obj.get("program")
                        if not program:
                            missing_program += 1
                            program = "UNKNOWN"

                        rec = {
                            "source_file": fpath.name,
                            "scenario": scenario,
                            "timestamp_raw": ts_raw,
                            "timestamp_utc": ts_utc,
                            "host": obj.get("host"),
                            "program": program,
                            "pid": obj.get("pid"),
                            "facility": obj.get("facility"),
                            "facility_label": obj.get("facility_label"),
                            "severity": obj.get("severity"),
                            "severity_label": obj.get("severity_label"),
                            "logsource": obj.get("logsource"),
                            "message": obj.get("message"),
                            **build_label_provenance(
                                label="UNLABELED",
                                label_source=None,
                                label_confidence="None",
                                evidence_type="none",
                                correlation_method="unlinked",
                                validation_status="validated",
                            ),
                        }
                        writer.write(rec)

    stats = {
        "files_processed": files_processed,
        "completed_full_scan": completed_full,
        "records_processed": records_processed,
        "records_written": writer.records_written,
        "invalid_json": invalid_json,
        "invalid_timestamps": invalid_ts,
        "missing_program_count": missing_program,
        "output_file": str(out_jsonl),
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(out_stats, stats)
    return stats
