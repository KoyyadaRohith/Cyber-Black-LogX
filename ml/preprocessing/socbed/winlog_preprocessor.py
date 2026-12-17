"""Line-by-line SOCBED Winlogbeat JSONL preprocessor."""

from datetime import datetime, timezone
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


def parse_iso_to_utc_str(raw_ts: str) -> tuple[bool, str | None]:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False, None
    val = raw_ts.strip()
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return False, None
        return True, dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return False, None


def preprocess_socbed_windows(
    socbed_dataset_dir: Path,
    processed_socbed_dir: Path,
    max_records_per_file: int | None = None,
) -> dict[str, Any]:
    """Process winlogbeat_*.jsonl files line-by-line into cleaned compressed JSONL."""
    t0 = time.perf_counter()
    out_dir = processed_socbed_dir / "windows"
    out_jsonl = out_dir / "winlog_cleaned.jsonl.gz"
    out_stats = out_dir / "winlog_preprocessing_stats.json"

    files_processed = 0
    records_processed = 0
    invalid_json = 0
    invalid_ts = 0
    completed_full = True

    with track_memory_peak() as mem_stats:
        with AtomicGzipJsonlWriter(out_jsonl) as writer:
            for fpath in sorted(socbed_dataset_dir.rglob("winlogbeat_*.jsonl")):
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

                        winlog = obj.get("winlog") or {}
                        host_obj = obj.get("host") or {}
                        agent_obj = obj.get("agent") or {}
                        proc_obj = obj.get("process") or {}
                        user_obj = obj.get("user") or {}
                        src_obj = obj.get("source") or {}
                        dst_obj = obj.get("destination") or {}
                        net_obj = obj.get("network") or {}
                        ev_obj = obj.get("event") or {}
                        log_obj = obj.get("log") or {}

                        rec = {
                            "source_file": fpath.name,
                            "scenario": scenario,
                            "timestamp_raw": ts_raw,
                            "timestamp_utc": ts_utc,
                            "event_id": winlog.get("event_id") or ev_obj.get("code"),
                            "record_id": winlog.get("record_id"),
                            "provider_name": winlog.get("provider_name"),
                            "log_level": log_obj.get("level"),
                            "hostname": host_obj.get("name") or agent_obj.get("hostname"),
                            "user_name": user_obj.get("name"),
                            "process_name": proc_obj.get("name"),
                            "process_pid": proc_obj.get("pid"),
                            "source_ip": src_obj.get("ip"),
                            "dest_ip": dst_obj.get("ip"),
                            "network_protocol": net_obj.get("protocol"),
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
        "output_file": str(out_jsonl),
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(out_stats, stats)
    return stats
