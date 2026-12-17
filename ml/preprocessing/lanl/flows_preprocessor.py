"""Streaming LANL flows.txt.gz preprocessor with safe derived network features."""

from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import gzip
import json
import os
from pathlib import Path
import time
from typing import Any, Callable

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    track_memory_peak,
    write_atomic_json,
)

_FLOWS_PROVENANCE = build_label_provenance(
    label="UNLABELED",
    label_source=None,
    label_confidence="None",
    evidence_type="none",
    correlation_method="unlinked_no_user_id",
    validation_status="validated",
)
_FLOWS_PROV_SUFFIX = "," + json.dumps(_FLOWS_PROVENANCE, separators=(",", ":"))[1:] + "\n"


def _categorize_port(port_raw: str) -> str:
    val = port_raw.strip()
    if val.startswith("N"):
        return "anonymized_ephemeral"
    try:
        p = int(val)
    except ValueError:
        return "unknown"
    if p < 1024:
        return "well_known"
    if p < 49152:
        return "registered"
    return "dynamic_private"


def _categorize_protocol(proto_raw: str) -> str:
    mapping = {"6": "TCP", "17": "UDP", "1": "ICMP"}
    return mapping.get(proto_raw.strip(), f"other_{proto_raw.strip()}")


def _process_flows_batch(raw_lines: list[bytes]) -> tuple[bytes, int, int, int, int, Counter, int | None, int | None, int]:
    """Worker function: validate, compute features, and gzip-compress a batch of flow lines."""
    out_lines: list[bytes] = []
    malformed = 0
    invalid_numeric = 0
    zero_dur = 0
    zero_pkt = 0
    proto_counts: Counter = Counter()
    min_ts: int | None = None
    max_ts: int | None = None

    for raw_line in raw_lines:
        line = raw_line.rstrip(b"\r\n")
        if not line:
            continue
        parts_b = line.split(b",")
        if len(parts_b) != 9:
            malformed += 1
            continue

        parts = [p.decode("utf-8", errors="replace").strip() for p in parts_b]
        try:
            ts_int = int(parts[0])
            duration = float(parts[1])
            packets = int(parts[7])
            byte_count = int(parts[8])
            if ts_int < 0 or duration < 0 or packets < 0 or byte_count < 0:
                raise ValueError("negative value")
        except ValueError:
            invalid_numeric += 1
            continue

        if min_ts is None or ts_int < min_ts:
            min_ts = ts_int
        if max_ts is None or ts_int > max_ts:
            max_ts = ts_int

        if duration == 0:
            zero_dur += 1
        if packets == 0:
            zero_pkt += 1

        proto_cat = _categorize_protocol(parts[6])
        proto_counts[proto_cat] += 1

        bpp = "null" if packets == 0 else repr(round(byte_count / packets, 4))
        pps = "null" if duration == 0 else repr(round(packets / duration, 4))
        bps = "null" if duration == 0 else repr(round(byte_count / duration, 4))

        json_line = (
            f'{{"time_raw":{json.dumps(parts[0])},"event_time":{ts_int},"duration_seconds":{duration},'
            f'"source_computer":{json.dumps(parts[2])},"source_port":{json.dumps(parts[3])},'
            f'"source_port_category":"{_categorize_port(parts[3])}",'
            f'"dest_computer":{json.dumps(parts[4])},"dest_port":{json.dumps(parts[5])},'
            f'"destination_port_category":"{_categorize_port(parts[5])}",'
            f'"protocol":{json.dumps(parts[6])},"protocol_category":"{proto_cat}",'
            f'"packet_count":{packets},"byte_count":{byte_count},'
            f'"bytes_per_packet":{bpp},"packets_per_second":{pps},"bytes_per_second":{bps}'
            f'{_FLOWS_PROV_SUFFIX}'
        )
        out_lines.append(json_line.encode("utf-8"))

    compressed = gzip.compress(b"".join(out_lines), compresslevel=1) if out_lines else b""
    return compressed, len(out_lines), malformed, invalid_numeric, zero_dur, proto_counts, min_ts, max_ts, zero_pkt


def preprocess_lanl_flows(
    lanl_raw_dir: Path,
    processed_lanl_dir: Path,
    chunk_size: int = 50_000,
    max_records: int | None = 500_000,
    sample_write_limit: int | None = 100_000,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Stream-process flows.txt.gz and compute safe derived network features."""
    t0 = time.perf_counter()
    flows_path = lanl_raw_dir / "flows.txt.gz"
    if not flows_path.exists():
        raise FileNotFoundError(f"Missing LANL flows file: {flows_path}")

    flows_out_dir = processed_lanl_dir / "flows"
    flows_out_dir.mkdir(parents=True, exist_ok=True)
    is_full_write = sample_write_limit is None
    out_jsonl = flows_out_dir / ("flows_cleaned_full.jsonl.gz" if is_full_write else "flows_cleaned_sample.jsonl.gz")
    out_stats = flows_out_dir / ("flows_full_preprocessing_stats.json" if is_full_write else "flows_preprocessing_stats.json")

    records_processed = 0
    records_written = 0
    malformed = 0
    invalid_numeric = 0
    zero_duration_count = 0
    zero_packet_count = 0
    protocol_counts: Counter = Counter()
    min_ts: int | None = None
    max_ts: int | None = None
    reached_eof = False

    if is_full_write and max_records is None:
        # Parallel chunked compression into a single atomic .tmp -> .jsonl.gz file
        tmp_path = out_jsonl.with_suffix(out_jsonl.suffix + ".tmp")
        workers = min(6, max(2, (os.cpu_count() or 4) - 2))
        batch_size = max(10_000, chunk_size)
        max_in_flight = workers * 2
        futures = []

        try:
            with open(tmp_path, "wb") as out_fh, gzip.open(flows_path, "rb") as fh:
                with ProcessPoolExecutor(max_workers=workers) as pool:
                    batch: list[bytes] = []
                    for raw_line in fh:
                        if not raw_line.strip():
                            continue
                        batch.append(raw_line)
                        if len(batch) >= batch_size:
                            futures.append(pool.submit(_process_flows_batch, batch))
                            batch = []
                            while len(futures) >= max_in_flight:
                                comp, cnt, m_c, inv_c, zd, pc, b_min, b_max, zp = futures.pop(0).result()
                                if comp:
                                    out_fh.write(comp)
                                records_processed += cnt + m_c + inv_c
                                records_written += cnt
                                malformed += m_c
                                invalid_numeric += inv_c
                                zero_duration_count += zd
                                zero_packet_count += zp
                                protocol_counts.update(pc)
                                if b_min is not None and (min_ts is None or b_min < min_ts):
                                    min_ts = b_min
                                if b_max is not None and (max_ts is None or b_max > max_ts):
                                    max_ts = b_max
                                if progress_callback and records_processed % (batch_size * 20) == 0:
                                    progress_callback(f"[LANL:flows-full] {records_processed:,} rows | elapsed={time.perf_counter()-t0:.1f}s")
                    if batch:
                        futures.append(pool.submit(_process_flows_batch, batch))
                    for fut in futures:
                        comp, cnt, m_c, inv_c, zd, pc, b_min, b_max, zp = fut.result()
                        if comp:
                            out_fh.write(comp)
                        records_processed += cnt + m_c + inv_c
                        records_written += cnt
                        malformed += m_c
                        invalid_numeric += inv_c
                        zero_duration_count += zd
                        zero_packet_count += zp
                        protocol_counts.update(pc)
                        if b_min is not None and (min_ts is None or b_min < min_ts):
                            min_ts = b_min
                        if b_max is not None and (max_ts is None or b_max > max_ts):
                            max_ts = b_max
                reached_eof = True
            os.replace(tmp_path, out_jsonl)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        mem_stats = {"peak_mb": 0.0}
    else:
        use_tracemalloc = max_records is not None and max_records <= 200_000
        with track_memory_peak(enabled=use_tracemalloc) as mem_stats:
            with AtomicGzipJsonlWriter(out_jsonl) as writer, gzip.open(flows_path, "rb") as fh:
                for raw_line in fh:
                    if max_records is not None and records_processed >= max_records:
                        break
                    line = raw_line.rstrip(b"\r\n")
                    if not line:
                        continue
                    records_processed += 1
                    parts_b = line.split(b",")
                    if len(parts_b) != 9:
                        malformed += 1
                        continue

                    parts = [p.decode("utf-8", errors="replace").strip() for p in parts_b]
                    try:
                        ts_int = int(parts[0])
                        duration = float(parts[1])
                        packets = int(parts[7])
                        byte_count = int(parts[8])
                        if ts_int < 0 or duration < 0 or packets < 0 or byte_count < 0:
                            raise ValueError("negative value")
                    except ValueError:
                        invalid_numeric += 1
                        continue

                    if min_ts is None or ts_int < min_ts:
                        min_ts = ts_int
                    if max_ts is None or ts_int > max_ts:
                        max_ts = ts_int

                    if duration == 0:
                        zero_duration_count += 1
                    if packets == 0:
                        zero_packet_count += 1

                    proto_cat = _categorize_protocol(parts[6])
                    protocol_counts[proto_cat] += 1

                    if sample_write_limit is None or writer.records_written < sample_write_limit:
                        bytes_per_packet = round(byte_count / packets, 4) if packets > 0 else None
                        packets_per_second = round(packets / duration, 4) if duration > 0 else None
                        bytes_per_second = round(byte_count / duration, 4) if duration > 0 else None

                        rec = {
                            "time_raw": parts[0],
                            "event_time": ts_int,
                            "duration_seconds": duration,
                            "source_computer": parts[2],
                            "source_port": parts[3],
                            "source_port_category": _categorize_port(parts[3]),
                            "dest_computer": parts[4],
                            "dest_port": parts[5],
                            "destination_port_category": _categorize_port(parts[5]),
                            "protocol": parts[6],
                            "protocol_category": proto_cat,
                            "packet_count": packets,
                            "byte_count": byte_count,
                            "bytes_per_packet": bytes_per_packet,
                            "packets_per_second": packets_per_second,
                            "bytes_per_second": bytes_per_second,
                            **_FLOWS_PROVENANCE,
                        }
                        writer.write(rec)

                    if progress_callback and chunk_size > 0 and records_processed % (chunk_size * 4) == 0:
                        progress_callback(f"[LANL:flows] {records_processed:,} rows...")
                else:
                    reached_eof = True
            records_written = writer.records_written

    stats = {
        "source_file": str(flows_path),
        "scan_mode": "full" if reached_eof else "sample",
        "completed_full_scan": reached_eof,
        "records_processed": records_processed,
        "malformed_records": malformed,
        "invalid_numeric_records": invalid_numeric,
        "zero_duration_count": zero_duration_count,
        "zero_packet_count": zero_packet_count,
        "timestamp_min": min_ts,
        "timestamp_max": max_ts,
        "protocol_distribution": dict(protocol_counts),
        "output_file": str(out_jsonl),
        "output_records_written": records_written,
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(out_stats, stats)
    return stats
