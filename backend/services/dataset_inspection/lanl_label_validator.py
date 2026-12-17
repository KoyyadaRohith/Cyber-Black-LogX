"""LANL ground-truth and cross-file relationship validator for Phase 02.5.

Streams gzipped LANL files without loading full telemetry into memory.
"""

from collections import Counter
import csv
import gzip
from pathlib import Path
import time
from typing import Any, Callable

from services.dataset_inspection.data_validator import validate_unix_timestamp
from services.dataset_inspection.dataset_inventory import get_dataset_root
from services.dataset_inspection.timestamp_validator import assess_lanl_timestamp_compatibility


def validate_redteam_ground_truth(lanl_dir: Path) -> dict[str, Any]:
    """Inspect all records in redteam.txt.gz (small ~4.8 KB file)."""
    start = time.perf_counter()
    rt_path = lanl_dir / "redteam.txt.gz"
    if not rt_path.exists():
        return {"exists": False, "error": "redteam.txt.gz not found"}

    exact_tuples: set[tuple[int, str, str, str]] = set()
    time_host_tuples: set[tuple[int, str, str]] = set()
    time_src_tuples: set[tuple[int, str]] = set()
    users: Counter = Counter()
    src_computers: Counter = Counter()
    dst_computers: Counter = Counter()
    timestamps: Counter = Counter()

    total_rows = 0
    malformed = 0
    invalid_ts = 0
    min_ts = None
    max_ts = None

    with gzip.open(rt_path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.reader(fh):
            if not row:
                continue
            total_rows += 1
            if len(row) != 4:
                malformed += 1
                continue
            ts_ok, ts_val = validate_unix_timestamp(row[0])
            if not ts_ok or ts_val is None:
                invalid_ts += 1
                continue

            user_dom = row[1].strip()
            src_comp = row[2].strip()
            dst_comp = row[3].strip()

            exact_tuples.add((ts_val, user_dom, src_comp, dst_comp))
            time_host_tuples.add((ts_val, src_comp, dst_comp))
            time_src_tuples.add((ts_val, src_comp))

            users[user_dom] += 1
            src_computers[src_comp] += 1
            dst_computers[dst_comp] += 1
            timestamps[ts_val] += 1

            if min_ts is None or ts_val < min_ts:
                min_ts = ts_val
            if max_ts is None or ts_val > max_ts:
                max_ts = ts_val

    return {
        "exists": True,
        "completed_full_scan": True,
        "total_records": total_rows,
        "unique_records": len(exact_tuples),
        "duplicate_records": total_rows - len(exact_tuples),
        "malformed_records": malformed,
        "invalid_timestamps": invalid_ts,
        "timestamp_min": min_ts,
        "timestamp_max": max_ts,
        "unique_users": len(users),
        "unique_source_computers": len(src_computers),
        "unique_dest_computers": len(dst_computers),
        "timestamps_with_multiple_events": sum(1 for c in timestamps.values() if c > 1),
        "top_users": users.most_common(5),
        "top_source_computers": src_computers.most_common(5),
        "top_dest_computers": dst_computers.most_common(5),
        "duration_seconds": round(time.perf_counter() - start, 4),
        "_exact_tuples": exact_tuples,
        "_time_host_tuples": time_host_tuples,
        "_time_src_tuples": time_src_tuples,
    }


def _scan_relationship(
    file_path: Path,
    file_type: str,
    rt_data: dict[str, Any],
    max_records: int | None,
    chunk_size: int,
    progress_callback: Callable[[str], None] | None,
) -> dict[str, Any]:
    start = time.perf_counter()
    if not file_path.exists():
        return {"exists": False, "error": f"{file_path.name} not found"}

    exact_set = rt_data["_exact_tuples"]
    th_set = rt_data["_time_host_tuples"]
    ts_set = rt_data["_time_src_tuples"]

    records = 0
    min_ts = None
    max_ts = None
    exact_matches = 0
    time_host_matches = 0
    time_src_matches = 0
    reached_eof = False

    with gzip.open(file_path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.reader(fh):
            if max_records is not None and records >= max_records:
                break
            if not row:
                continue
            records += 1
            ts_ok, ts_val = validate_unix_timestamp(row[0])
            if not ts_ok or ts_val is None:
                continue
            if min_ts is None or ts_val < min_ts:
                min_ts = ts_val
            if max_ts is None or ts_val > max_ts:
                max_ts = ts_val

            if file_type == "auth" and len(row) == 9:
                src_u = row[1].strip()
                src_c = row[3].strip()
                dst_c = row[4].strip()
                if (ts_val, src_u, src_c, dst_c) in exact_set:
                    exact_matches += 1
                if (ts_val, src_c, dst_c) in th_set:
                    time_host_matches += 1
            elif file_type == "flows" and len(row) == 9:
                src_c = row[2].strip()
                dst_c = row[4].strip()
                if (ts_val, src_c, dst_c) in th_set:
                    time_host_matches += 1
            elif file_type == "dns" and len(row) == 3:
                src_c = row[1].strip()
                res_c = row[2].strip()
                if (ts_val, src_c, res_c) in th_set:
                    time_host_matches += 1
                if (ts_val, src_c) in ts_set:
                    time_src_matches += 1

            if progress_callback and chunk_size > 0 and records % chunk_size == 0:
                progress_callback(f"[LANL-LabelVal:{file_path.name}] Scanned {records:,} records...")
        else:
            reached_eof = True

    return {
        "exists": True,
        "file_name": file_path.name,
        "scan_mode": "full" if reached_eof else "sample",
        "completed_full_scan": reached_eof,
        "records_scanned": records,
        "timestamp_min": min_ts,
        "timestamp_max": max_ts,
        "exact_4tuple_matches": exact_matches if file_type == "auth" else None,
        "time_host_pair_matches": time_host_matches,
        "time_src_matches": time_src_matches if file_type == "dns" else None,
        "duration_seconds": round(time.perf_counter() - start, 4),
    }


def validate_lanl_labels(
    project_root: Path | None = None,
    max_records: int | None = 200_000,
    chunk_size: int = 50_000,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Validate LANL red-team ground truth and relationship compatibility."""
    lanl_dir = get_dataset_root(project_root) / "raw" / "LANL"
    rt = validate_redteam_ground_truth(lanl_dir)
    if not rt.get("exists"):
        return {"dataset": "LANL", "error": rt.get("error")}

    auth_rel = _scan_relationship(lanl_dir / "auth.txt.gz", "auth", rt, max_records, chunk_size, progress_callback)
    flows_rel = _scan_relationship(lanl_dir / "flows.txt.gz", "flows", rt, max_records, chunk_size, progress_callback)
    dns_rel = _scan_relationship(lanl_dir / "dns.txt.gz", "dns", rt, max_records, chunk_size, progress_callback)

    ts_compat = assess_lanl_timestamp_compatibility(
        rt["timestamp_min"],
        rt["timestamp_max"],
        {
            "auth.txt.gz": (auth_rel.get("timestamp_min"), auth_rel.get("timestamp_max"), auth_rel.get("completed_full_scan", False)),
            "flows.txt.gz": (flows_rel.get("timestamp_min"), flows_rel.get("timestamp_max"), flows_rel.get("completed_full_scan", False)),
            "dns.txt.gz": (dns_rel.get("timestamp_min"), dns_rel.get("timestamp_max"), dns_rel.get("completed_full_scan", False)),
        },
    )

    # Strip private sets before returning serializable report
    rt_public = {k: v for k, v in rt.items() if not k.startswith("_")}

    return {
        "dataset": "LANL",
        "redteam": rt_public,
        "relationships": {
            "auth": auth_rel,
            "flows": flows_rel,
            "dns": dns_rel,
        },
        "timestamp_compatibility": ts_compat,
    }
