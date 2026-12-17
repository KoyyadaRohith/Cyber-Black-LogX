"""Streaming LANL auth.txt.gz preprocessor and full red-team correlator.

Uses fast binary gzip streaming so a full scan of 7.27 GB auth.txt.gz
completes safely within 16 GB RAM without decompressing to disk.
"""

from collections import Counter
import gzip
from pathlib import Path
import time
from typing import Any, Callable

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    save_checkpoint,
    track_memory_peak,
    write_atomic_json,
)


def _norm_unknown(val: str) -> tuple[str, bool]:
    """Preserve '?' or empty placeholders as 'UNKNOWN' with an explicit flag."""
    cleaned = val.strip()
    if cleaned == "" or cleaned == "?":
        return "UNKNOWN", True
    return cleaned, False


def _build_auth_record(parts: list[str], provenance: dict[str, Any]) -> dict[str, Any]:
    ts_raw = parts[0].strip()
    ts_int = int(ts_raw)
    auth_type, auth_unk = _norm_unknown(parts[5])
    logon_type, logon_unk = _norm_unknown(parts[6])
    auth_orient, orient_unk = _norm_unknown(parts[7])
    outcome, outcome_unk = _norm_unknown(parts[8])

    return {
        "time_raw": ts_raw,
        "event_time": ts_int,
        "source_user_domain": parts[1].strip(),
        "dest_user_domain": parts[2].strip(),
        "source_computer": parts[3].strip(),
        "dest_computer": parts[4].strip(),
        "auth_type": auth_type,
        "auth_type_is_unknown": auth_unk,
        "logon_type": logon_type,
        "logon_type_is_unknown": logon_unk,
        "auth_orientation": auth_orient,
        "auth_orientation_is_unknown": orient_unk,
        "success_or_failure": outcome,
        "outcome_is_unknown": outcome_unk,
        **provenance,
    }


def preprocess_lanl_auth(
    lanl_raw_dir: Path,
    processed_lanl_dir: Path,
    redteam_ref: dict[str, Any],
    chunk_size: int = 50_000,
    max_records: int | None = None,
    sample_write_limit: int = 100_000,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Stream-process auth.txt.gz and correlate against deduplicated redteam reference."""
    t0 = time.perf_counter()
    auth_path = lanl_raw_dir / "auth.txt.gz"
    if not auth_path.exists():
        raise FileNotFoundError(f"Missing LANL auth file: {auth_path}")

    exact_set: set[tuple[int, str, str, str]] = redteam_ref["exact_tuples"]
    th_set: set[tuple[int, str, str]] = redteam_ref["time_host_tuples"]
    rt_ts_bytes: set[bytes] = redteam_ref["rt_timestamps_bytes"]

    auth_out_dir = processed_lanl_dir / "auth"
    corr_out_dir = processed_lanl_dir / "correlation"
    sample_out_path = auth_out_dir / "auth_cleaned_sample.jsonl.gz"
    matches_out_path = corr_out_dir / "auth_redteam_matches.jsonl.gz"
    stats_out_path = auth_out_dir / "auth_preprocessing_stats.json"
    ckpt_path = auth_out_dir / "auth_checkpoint.json"

    records_processed = 0
    malformed_records = 0
    invalid_timestamps = 0
    unknown_auth_type = 0
    unknown_logon_type = 0
    exact_src_matches = 0
    dest_user_candidate_matches = 0
    host_only_candidate_matches = 0
    unlabeled_records = 0
    matched_redteam_keys: set[tuple[int, str, str, str]] = set()
    outcome_counts: Counter = Counter()
    min_ts: int | None = None
    max_ts: int | None = None
    reached_eof = False

    # Note: tracemalloc adds ~10x allocation overhead on multi-million-row loops;
    # only enable it for bounded sample runs so large streaming scans stay fast.
    mem_stats = {"peak_mb": 0.0}
    import tracemalloc
    use_tracemalloc = max_records is not None and max_records <= 200_000
    if use_tracemalloc:
        tracemalloc.start()

    try:
        with (
            AtomicGzipJsonlWriter(sample_out_path) as sample_writer,
            AtomicGzipJsonlWriter(matches_out_path) as match_writer,
            gzip.open(auth_path, "rb") as fh,
        ):
            for raw_line in fh:
                if max_records is not None and records_processed >= max_records:
                    break
                line = raw_line.rstrip(b"\r\n")
                if not line:
                    continue

                records_processed += 1
                comma_idx = line.find(b",")
                if comma_idx <= 0:
                    malformed_records += 1
                    continue

                ts_b = line[:comma_idx]
                is_rt_ts = ts_b in rt_ts_bytes
                need_sample = sample_writer.records_written < sample_write_limit

                if not is_rt_ts and not need_sample:
                    unlabeled_records += 1
                    if chunk_size > 0 and records_processed % (chunk_size * 40) == 0:
                        try:
                            ts_int = int(ts_b)
                            if min_ts is None or ts_int < min_ts:
                                min_ts = ts_int
                            if max_ts is None or ts_int > max_ts:
                                max_ts = ts_int
                        except ValueError:
                            invalid_timestamps += 1
                        save_checkpoint(
                            ckpt_path,
                            {
                                "records_processed": records_processed,
                                "exact_src_matches": exact_src_matches,
                                "elapsed_seconds": round(time.perf_counter() - t0, 2),
                            },
                        )
                        if progress_callback:
                            progress_callback(
                                f"[LANL:auth] {records_processed:,} rows (ts={max_ts}) | exact_matches={exact_src_matches} | elapsed={time.perf_counter() - t0:.1f}s"
                            )
                    continue

                parts_b = line.split(b",")
                if len(parts_b) != 9:
                    malformed_records += 1
                    continue

                try:
                    ts_int = int(ts_b)
                    if ts_int < 0:
                        raise ValueError("negative timestamp")
                except ValueError:
                    invalid_timestamps += 1
                    continue

                if min_ts is None or ts_int < min_ts:
                    min_ts = ts_int
                if max_ts is None or ts_int > max_ts:
                    max_ts = ts_int

                if parts_b[5].strip() in (b"", b"?"):
                    unknown_auth_type += 1
                if parts_b[6].strip() in (b"", b"?"):
                    unknown_logon_type += 1
                outcome_b = parts_b[8].strip()
                outcome_counts[outcome_b.decode("ascii", errors="replace")] += 1

                parts = [p.decode("utf-8", errors="replace") for p in parts_b]
                src_u = parts[1].strip()
                dst_u = parts[2].strip()
                src_c = parts[3].strip()
                dst_c = parts[4].strip()

                if is_rt_ts and (ts_int, src_u, src_c, dst_c) in exact_set:
                    exact_src_matches += 1
                    matched_redteam_keys.add((ts_int, src_u, src_c, dst_c))
                    prov = build_label_provenance(
                        label="CONFIRMED_REDTEAM_EVENT",
                        label_source="dataset/raw/LANL/redteam.txt.gz",
                        label_confidence="High",
                        evidence_type="ground_truth",
                        correlation_method="exact_4tuple_src_user",
                        correlation_reference=f"{ts_int},{src_u},{src_c},{dst_c}",
                        correlation_timestamp=ts_int,
                        validation_status="validated",
                    )
                    rec = _build_auth_record(parts, prov)
                    match_writer.write(rec)
                    if need_sample:
                        sample_writer.write(rec)
                elif is_rt_ts and (ts_int, dst_u, src_c, dst_c) in exact_set:
                    dest_user_candidate_matches += 1
                    prov = build_label_provenance(
                        label="CORRELATED_ATTACK_CANDIDATE",
                        label_source="dataset/raw/LANL/redteam.txt.gz",
                        label_confidence="Medium",
                        evidence_type="contextual_indicator",
                        correlation_method="exact_4tuple_dest_user",
                        correlation_reference=f"{ts_int},{dst_u},{src_c},{dst_c}",
                        correlation_timestamp=ts_int,
                        validation_status="validated",
                    )
                    rec = _build_auth_record(parts, prov)
                    match_writer.write(rec)
                    if need_sample:
                        sample_writer.write(rec)
                elif is_rt_ts and (ts_int, src_c, dst_c) in th_set:
                    host_only_candidate_matches += 1
                    prov = build_label_provenance(
                        label="CORRELATED_ATTACK_CANDIDATE",
                        label_source="dataset/raw/LANL/redteam.txt.gz",
                        label_confidence="Medium",
                        evidence_type="contextual_indicator",
                        correlation_method="time_src_dst_host_match",
                        correlation_reference=f"{ts_int},{src_c},{dst_c}",
                        correlation_timestamp=ts_int,
                        validation_status="validated",
                    )
                    rec = _build_auth_record(parts, prov)
                    match_writer.write(rec)
                    if need_sample:
                        sample_writer.write(rec)
                else:
                    unlabeled_records += 1
                    if need_sample:
                        prov = build_label_provenance(
                            label="UNLABELED",
                            label_source=None,
                            label_confidence="None",
                            evidence_type="none",
                            correlation_method="unlinked",
                            correlation_reference=None,
                            correlation_timestamp=None,
                            validation_status="validated",
                        )
                        sample_writer.write(_build_auth_record(parts, prov))
            else:
                reached_eof = True
    finally:
        if use_tracemalloc:
            _, peak = tracemalloc.get_traced_memory()
            mem_stats["peak_mb"] = round(peak / (1024 * 1024), 3)
            tracemalloc.stop()

    stats = {
        "source_file": str(auth_path),
        "scan_mode": "full" if reached_eof else "sample",
        "completed_full_scan": reached_eof,
        "records_processed": records_processed,
        "malformed_records": malformed_records,
        "invalid_timestamps": invalid_timestamps,
        "timestamp_min": min_ts,
        "timestamp_max": max_ts,
        "unknown_auth_type_count": unknown_auth_type,
        "unknown_logon_type_count": unknown_logon_type,
        "outcome_distribution": dict(outcome_counts),
        "correlation": {
            "redteam_unique_reference_count": len(exact_set),
            "unique_redteam_events_matched_exact": len(matched_redteam_keys),
            "exact_4tuple_src_user_matches": exact_src_matches,
            "dest_user_candidate_matches": dest_user_candidate_matches,
            "host_only_candidate_matches": host_only_candidate_matches,
            "unlabeled_records": unlabeled_records,
        },
        "outputs": {
            "matches_file": str(matches_out_path),
            "matches_written": match_writer.records_written,
            "sample_file": str(sample_out_path),
            "sample_written": sample_writer.records_written,
        },
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(stats_out_path, stats)
    return stats
