"""Memory-efficient streaming inspector for the LANL Cybersecurity Dataset.

Reads gzipped LANL files line-by-line in configurable chunks without
decompressing to disk or loading entire files into Pandas DataFrames.
"""

from collections import Counter
import csv
import gzip
import hashlib
from pathlib import Path
import time
from typing import Any, Callable

from services.dataset_inspection.data_validator import (
    validate_file_metadata,
    validate_unix_timestamp,
)
from services.dataset_inspection.dataset_inventory import get_dataset_root

LANL_SCHEMAS: dict[str, list[str]] = {
    "auth.txt.gz": [
        "time",
        "source_user_domain",
        "dest_user_domain",
        "source_computer",
        "dest_computer",
        "auth_type",
        "logon_type",
        "auth_orientation",
        "success_or_failure",
    ],
    "flows.txt.gz": [
        "time",
        "duration",
        "source_computer",
        "source_port",
        "dest_computer",
        "dest_port",
        "protocol",
        "packet_count",
        "byte_count",
    ],
    "dns.txt.gz": [
        "time",
        "source_computer",
        "computer_resolved",
    ],
    "redteam.txt.gz": [
        "time",
        "user_domain",
        "source_computer",
        "dest_computer",
    ],
}

# Bound in-memory hash tracking for duplicate detection to protect 16 GB RAM.
MAX_DUPLICATE_HASH_TRACKING = 200_000


def _update_numeric_range(stats: dict[str, dict[str, float | int | None]], field: str, raw: str) -> None:
    try:
        val = int(raw)
    except ValueError:
        try:
            val = float(raw)
        except ValueError:
            return
    entry = stats.setdefault(field, {"min": val, "max": val, "count": 0})
    entry["count"] += 1
    if val < entry["min"]:
        entry["min"] = val
    if val > entry["max"]:
        entry["max"] = val


def inspect_lanl_file(
    file_path: Path,
    filename: str,
    chunk_size: int = 50_000,
    max_records: int | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Stream-inspect a single LANL .txt.gz file."""
    start_time = time.perf_counter()
    meta = validate_file_metadata(file_path)
    columns = LANL_SCHEMAS.get(filename, [])

    result: dict[str, Any] = {
        "file_name": filename,
        "metadata": meta,
        "expected_columns": columns,
        "column_count": len(columns),
        "scan_mode": "sample" if max_records is not None else "full",
        "max_records_limit": max_records,
        "chunk_size": chunk_size,
        "records_processed": 0,
        "completed_full_scan": False,
        "interrupted": False,
        "duration_seconds": 0.0,
        "malformed_records": 0,
        "malformed_samples": [],
        "empty_lines": 0,
        "invalid_timestamps": 0,
        "duplicate_records_observed": 0,
        "duplicate_tracking_capped": False,
        "missing_or_unknown_counts": {col: 0 for col in columns},
        "timestamp_min": None,
        "timestamp_max": None,
        "numeric_ranges": {},
        "distributions": {},
        "error": meta.get("error"),
    }

    if not meta["exists"] or not meta["readable"] or meta["is_empty"]:
        result["duration_seconds"] = round(time.perf_counter() - start_time, 4)
        return result

    seen_hashes: set[str] = set()
    counters: dict[str, Counter] = {}
    if filename == "auth.txt.gz":
        counters = {
            "auth_type": Counter(),
            "logon_type": Counter(),
            "auth_orientation": Counter(),
            "success_or_failure": Counter(),
            "source_computer": Counter(),
            "dest_computer": Counter(),
            "source_user_domain": Counter(),
        }
    elif filename == "flows.txt.gz":
        counters = {
            "protocol": Counter(),
            "source_computer": Counter(),
            "dest_computer": Counter(),
            "dest_port": Counter(),
        }
    elif filename == "dns.txt.gz":
        counters = {
            "source_computer": Counter(),
            "computer_resolved": Counter(),
        }
    elif filename == "redteam.txt.gz":
        counters = {
            "user_domain": Counter(),
            "source_computer": Counter(),
            "dest_computer": Counter(),
        }

    reached_eof = False
    try:
        with gzip.open(file_path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if max_records is not None and result["records_processed"] >= max_records:
                    break

                if not row:
                    result["empty_lines"] += 1
                    continue

                result["records_processed"] += 1

                if len(row) != len(columns):
                    result["malformed_records"] += 1
                    if len(result["malformed_samples"]) < 5:
                        result["malformed_samples"].append(
                            f"Expected {len(columns)} cols, got {len(row)}: {','.join(row)[:120]}"
                        )
                    continue

                # Duplicate check (bounded memory)
                line_sig = hashlib.blake2b(
                    ",".join(row).encode("utf-8", errors="replace"), digest_size=12
                ).hexdigest()
                if line_sig in seen_hashes:
                    result["duplicate_records_observed"] += 1
                elif len(seen_hashes) < MAX_DUPLICATE_HASH_TRACKING:
                    seen_hashes.add(line_sig)
                else:
                    result["duplicate_tracking_capped"] = True

                # Missing / '?' placeholder counts
                for idx, col in enumerate(columns):
                    val = row[idx].strip()
                    if val == "" or val == "?":
                        result["missing_or_unknown_counts"][col] += 1

                # Timestamp validation
                ts_ok, ts_val = validate_unix_timestamp(row[0])
                if not ts_ok or ts_val is None:
                    result["invalid_timestamps"] += 1
                else:
                    if result["timestamp_min"] is None or ts_val < result["timestamp_min"]:
                        result["timestamp_min"] = ts_val
                    if result["timestamp_max"] is None or ts_val > result["timestamp_max"]:
                        result["timestamp_max"] = ts_val

                # File-specific bounded distributions
                row_dict = dict(zip(columns, (c.strip() for c in row)))
                for key, counter in counters.items():
                    val = row_dict.get(key, "")
                    # Cap unique keys in huge cardinality counters to keep RAM bounded
                    if len(counter) < 50_000 or val in counter:
                        counter[val] += 1

                if filename == "flows.txt.gz":
                    _update_numeric_range(result["numeric_ranges"], "duration", row_dict["duration"])
                    _update_numeric_range(result["numeric_ranges"], "packet_count", row_dict["packet_count"])
                    _update_numeric_range(result["numeric_ranges"], "byte_count", row_dict["byte_count"])

                if (
                    progress_callback is not None
                    and chunk_size > 0
                    and result["records_processed"] % chunk_size == 0
                ):
                    progress_callback(
                        f"[LANL:{filename}] Processed {result['records_processed']:,} records..."
                    )
            else:
                reached_eof = True
    except KeyboardInterrupt:
        result["interrupted"] = True
        result["error"] = "Inspection interrupted by user"
    except Exception as exc:
        result["error"] = str(exc)

    result["completed_full_scan"] = reached_eof and not result["interrupted"] and result["error"] is None
    result["distributions"] = {
        key: {
            "unique_observed": len(counter),
            "top_10": counter.most_common(10),
        }
        for key, counter in counters.items()
    }
    result["duration_seconds"] = round(time.perf_counter() - start_time, 4)
    return result


def inspect_lanl_dataset(
    project_root: Path | None = None,
    chunk_size: int = 50_000,
    max_records: int | None = 100_000,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Inspect all four LANL files independently.

    Note: `redteam.txt.gz` is small (~4.8 KB) and is always scanned in full
    even when `max_records` is set for large telemetry files.
    """
    overall_start = time.perf_counter()
    lanl_dir = get_dataset_root(project_root) / "raw" / "LANL"
    files_report: dict[str, Any] = {}

    for filename in LANL_SCHEMAS:
        fpath = lanl_dir / filename
        file_limit = None if filename == "redteam.txt.gz" else max_records
        if progress_callback:
            mode_label = "full" if file_limit is None else f"sample (limit={file_limit:,})"
            progress_callback(f"[LANL] Starting {mode_label} inspection of {filename}...")
        files_report[filename] = inspect_lanl_file(
            fpath,
            filename=filename,
            chunk_size=chunk_size,
            max_records=file_limit,
            progress_callback=progress_callback,
        )

    return {
        "dataset": "LANL",
        "directory": str(lanl_dir),
        "chunk_size": chunk_size,
        "default_max_records": max_records,
        "total_duration_seconds": round(time.perf_counter() - overall_start, 4),
        "files": files_report,
    }
