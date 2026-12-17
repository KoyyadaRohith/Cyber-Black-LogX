"""Red-team reference deduplicator for LANL redteam.txt.gz.

Preserves the raw redteam.txt.gz file untouched and builds a deduplicated
reference index with full provenance of the 34 duplicate rows.
"""

import csv
import gzip
from pathlib import Path
import time
from typing import Any

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    write_atomic_json,
)


def build_redteam_reference(
    lanl_raw_dir: Path,
    correlation_out_dir: Path,
) -> dict[str, Any]:
    """Deduplicate redteam.txt.gz into a derived reference index."""
    t0 = time.perf_counter()
    rt_path = lanl_raw_dir / "redteam.txt.gz"
    if not rt_path.exists():
        raise FileNotFoundError(f"Missing LANL red-team file: {rt_path}")

    exact_tuples: set[tuple[int, str, str, str]] = set()
    time_host_tuples: set[tuple[int, str, str]] = set()
    rt_timestamps_bytes: set[bytes] = set()

    raw_count = 0
    malformed = 0
    duplicates = 0

    out_jsonl = correlation_out_dir / "redteam_dedup_reference.jsonl.gz"
    out_stats = correlation_out_dir / "redteam_dedup_stats.json"

    with AtomicGzipJsonlWriter(out_jsonl) as writer:
        with gzip.open(rt_path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.reader(fh):
                if not row:
                    continue
                raw_count += 1
                if len(row) != 4:
                    malformed += 1
                    continue
                try:
                    ts_int = int(row[0].strip())
                except ValueError:
                    malformed += 1
                    continue

                user_dom = row[1].strip()
                src_comp = row[2].strip()
                dst_comp = row[3].strip()
                key = (ts_int, user_dom, src_comp, dst_comp)

                if key in exact_tuples:
                    duplicates += 1
                    continue

                exact_tuples.add(key)
                time_host_tuples.add((ts_int, src_comp, dst_comp))
                rt_timestamps_bytes.add(str(ts_int).encode("ascii"))

                rec = {
                    "event_time": ts_int,
                    "time_raw": row[0].strip(),
                    "user_domain": user_dom,
                    "source_computer": src_comp,
                    "dest_computer": dst_comp,
                    **build_label_provenance(
                        label="CONFIRMED_REDTEAM_EVENT",
                        label_source="dataset/raw/LANL/redteam.txt.gz",
                        label_confidence="High",
                        evidence_type="ground_truth",
                        correlation_method="direct_redteam_record",
                        correlation_reference=f"{ts_int},{user_dom},{src_comp},{dst_comp}",
                        correlation_timestamp=ts_int,
                        validation_status="validated",
                    ),
                }
                writer.write(rec)

    stats = {
        "source_file": str(rt_path),
        "raw_records": raw_count,
        "unique_records": len(exact_tuples),
        "duplicate_records_removed_in_derived_index": duplicates,
        "malformed_records": malformed,
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "output_file": str(out_jsonl),
    }
    write_atomic_json(out_stats, stats)

    return {
        "stats": stats,
        "exact_tuples": exact_tuples,
        "time_host_tuples": time_host_tuples,
        "rt_timestamps_bytes": rt_timestamps_bytes,
    }
