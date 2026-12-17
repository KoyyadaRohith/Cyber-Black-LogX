"""Streaming LANL dns.txt.gz preprocessor with causal historical features."""

from collections import defaultdict, deque
import gzip
from pathlib import Path
import time
from typing import Any, Callable

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    track_memory_peak,
    write_atomic_json,
)


def preprocess_lanl_dns(
    lanl_raw_dir: Path,
    processed_lanl_dir: Path,
    chunk_size: int = 50_000,
    max_records: int | None = 500_000,
    sample_write_limit: int | None = 100_000,
    window_seconds: int = 300,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Stream-process dns.txt.gz and compute strictly causal window features."""
    t0 = time.perf_counter()
    dns_path = lanl_raw_dir / "dns.txt.gz"
    if not dns_path.exists():
        raise FileNotFoundError(f"Missing LANL dns file: {dns_path}")

    dns_out_dir = processed_lanl_dir / "dns"
    is_full_write = sample_write_limit is None
    out_jsonl = dns_out_dir / ("dns_cleaned_full.jsonl.gz" if is_full_write else "dns_cleaned_sample.jsonl.gz")
    out_stats = dns_out_dir / ("dns_full_preprocessing_stats.json" if is_full_write else "dns_preprocessing_stats.json")

    records_processed = 0
    malformed = 0
    invalid_ts = 0
    repeated_resolutions = 0
    min_ts: int | None = None
    max_ts: int | None = None
    reached_eof = False

    # Bounded causal history per source_computer: deque of (ts, resolved_computer)
    history: dict[str, deque[tuple[int, str]]] = defaultdict(deque)

    use_tracemalloc = max_records is not None and max_records <= 200_000
    with track_memory_peak(enabled=use_tracemalloc) as mem_stats:
        with AtomicGzipJsonlWriter(out_jsonl, compresslevel=1 if is_full_write else 6) as writer, gzip.open(dns_path, "rb") as fh:
            for raw_line in fh:
                if max_records is not None and records_processed >= max_records:
                    break
                line = raw_line.rstrip(b"\r\n")
                if not line:
                    continue
                records_processed += 1
                parts_b = line.split(b",")
                if len(parts_b) != 3:
                    malformed += 1
                    continue

                ts_raw = parts_b[0].decode("utf-8", errors="replace").strip()
                try:
                    ts_int = int(ts_raw)
                    if ts_int < 0:
                        raise ValueError("negative timestamp")
                except ValueError:
                    invalid_ts += 1
                    continue

                if min_ts is None or ts_int < min_ts:
                    min_ts = ts_int
                if max_ts is None or ts_int > max_ts:
                    max_ts = ts_int

                src_comp = parts_b[1].decode("utf-8", errors="replace").strip()
                res_comp = parts_b[2].decode("utf-8", errors="replace").strip()

                if sample_write_limit is None or writer.records_written < sample_write_limit:
                    q = history[src_comp]
                    cutoff = ts_int - window_seconds
                    while q and q[0][0] < cutoff:
                        q.popleft()

                    prior_targets = [target for _, target in q]
                    is_repeated = res_comp in prior_targets
                    if is_repeated:
                        repeated_resolutions += 1

                    # Record current event into causal history at time ts_int
                    q.append((ts_int, res_comp))
                    unique_hosts = len(set(prior_targets) | {res_comp})
                    query_count = len(q)

                    rec = {
                        "time_raw": ts_raw,
                        "event_time": ts_int,
                        "source_computer": src_comp,
                        "computer_resolved": res_comp,
                        "dns_query_count_window": query_count,
                        "unique_resolved_hosts_window": unique_hosts,
                        "repeated_resolution_indicator": is_repeated,
                        **build_label_provenance(
                            label="UNLABELED",
                            label_source=None,
                            label_confidence="None",
                            evidence_type="none",
                            correlation_method="unlinked_no_user_id",
                            validation_status="validated",
                        ),
                    }
                    writer.write(rec)

                if progress_callback and chunk_size > 0 and records_processed % (chunk_size * 4) == 0:
                    progress_callback(f"[LANL:dns] {records_processed:,} rows...")
            else:
                reached_eof = True

    stats = {
        "source_file": str(dns_path),
        "scan_mode": "full" if reached_eof else "sample",
        "completed_full_scan": reached_eof,
        "records_processed": records_processed,
        "malformed_records": malformed,
        "invalid_timestamps": invalid_ts,
        "repeated_resolutions_in_sample": repeated_resolutions,
        "window_seconds": window_seconds,
        "timestamp_min": min_ts,
        "timestamp_max": max_ts,
        "output_file": str(out_jsonl),
        "output_records_written": writer.records_written,
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(out_stats, stats)
    return stats
