"""Reproducible time-stratified streaming sampler for LANL auth.txt.gz (Phase 03.4).

Uses deterministic per-interval reservoir sampling (Algorithm L for O(k log(N/k))
skipping) over streaming binary gzip input, preserving all 702 confirmed
red-team positives and keeping the 4 correlated candidates strictly separate.
"""

import ctypes
import ctypes.wintypes
import gzip
import json
import math
from pathlib import Path
import random
import time
from typing import Any, Callable

from ml.preprocessing.common.label_provenance import build_label_provenance
from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    write_atomic_json,
)
from ml.preprocessing.lanl.auth_preprocessor import _build_auth_record


def get_process_rss_mb() -> dict[str, float]:
    """Measure actual Windows process WorkingSet and PeakWorkingSetSize (RSS) in MB."""
    try:
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            ctypes.wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL

        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(pmc)
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return {
                "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 2),
                "peak_rss_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 2),
            }
    except Exception:
        pass
    return {"working_set_mb": 0.0, "peak_rss_mb": 0.0}


class _IntervalReservoir:
    """Deterministic Algorithm L reservoir with exact-line deduplication."""

    def __init__(self, quota: int, seed: int) -> None:
        self.quota = quota
        self.rng = random.Random(seed)
        self.items: list[bytes] = []
        self.seen_set: set[bytes] = set()
        self.total_seen = 0
        self.duplicates_skipped = 0
        self._w = math.exp(math.log(max(1e-12, self.rng.random())) / max(1, quota))
        self._next_pick = quota + self._skip_count()

    def _skip_count(self) -> int:
        if self.quota <= 0:
            return 10**12
        u = max(1e-12, self.rng.random())
        return int(math.floor(math.log(u) / math.log(max(1e-12, 1.0 - self._w)))) + 1

    def consider(self, line: bytes) -> None:
        self.total_seen += 1
        if self.quota <= 0:
            return
        if len(self.items) < self.quota:
            if line in self.seen_set:
                self.duplicates_skipped += 1
                return
            self.items.append(line)
            self.seen_set.add(line)
            return

        if self.total_seen == self._next_pick:
            if line in self.seen_set:
                self.duplicates_skipped += 1
            else:
                idx = self.rng.randrange(self.quota)
                old = self.items[idx]
                self.seen_set.discard(old)
                self.items[idx] = line
                self.seen_set.add(line)
            self._w *= math.exp(math.log(max(1e-12, self.rng.random())) / self.quota)
            self._next_pick += self._skip_count()


def run_auth_sampling(
    auth_raw_path: Path,
    matches_jsonl_path: Path,
    auth_out_dir: Path,
    seed: int = 42,
    num_intervals: int = 50,
    per_interval_quota: int = 4_000,
    timeline_min: int = 1,
    timeline_max: int = 5_011_200,
    max_records: int | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Build reproducible time-stratified ML sample + confirmed positives + candidates."""
    t0 = time.perf_counter()
    if not auth_raw_path.exists():
        raise FileNotFoundError(f"Missing raw auth file: {auth_raw_path}")
    if not matches_jsonl_path.exists():
        raise FileNotFoundError(f"Missing correlation matches file: {matches_jsonl_path}")

    auth_out_dir.mkdir(parents=True, exist_ok=True)
    positives_out = auth_out_dir / "auth_confirmed_positives.jsonl.gz"
    candidates_out = auth_out_dir / "auth_correlated_candidates.jsonl.gz"
    sample_out = auth_out_dir / "auth_ml_sample.jsonl.gz"
    manifest_out = auth_out_dir / "auth_sampling_manifest.json"

    # 1. Load confirmed positives (702) and correlated candidates (4)
    confirmed_positives: list[dict[str, Any]] = []
    correlated_candidates: list[dict[str, Any]] = []
    protected_raw_lines: set[bytes] = set()
    protected_ts_bytes: set[bytes] = set()

    with gzip.open(matches_jsonl_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            protected_ts_bytes.add(str(rec["time_raw"]).encode("ascii"))
            raw_key = (
                f"{rec['time_raw']},{rec['source_user_domain']},{rec['dest_user_domain']},"
                f"{rec['source_computer']},{rec['dest_computer']},"
                f"{'?' if rec['auth_type_is_unknown'] else rec['auth_type']},"
                f"{'?' if rec['logon_type_is_unknown'] else rec['logon_type']},"
                f"{rec['auth_orientation']},{rec['success_or_failure']}"
            ).encode("utf-8")
            protected_raw_lines.add(raw_key)
            if rec["label"] == "CONFIRMED_REDTEAM_EVENT":
                confirmed_positives.append(rec)
            elif rec["label"] == "CORRELATED_ATTACK_CANDIDATE":
                correlated_candidates.append(rec)

    interval_width = max(1, math.ceil((timeline_max - timeline_min + 1) / num_intervals))
    reservoirs = [_IntervalReservoir(per_interval_quota, seed + i) for i in range(num_intervals)]

    records_scanned = 0
    malformed = 0
    invalid_ts = 0
    protected_skipped = 0
    observed_min_ts: int | None = None
    observed_max_ts: int | None = None
    reached_eof = False

    last_ts_b = b""
    last_ts_int = 0
    last_bucket = 0
    last_is_prot_ts = False
    n_iv_minus_1 = num_intervals - 1

    with gzip.open(auth_raw_path, "rb") as fh:
        for raw_line in fh:
            if max_records is not None and records_scanned >= max_records:
                break
            line = raw_line.rstrip(b"\r\n")
            if not line:
                continue
            records_scanned += 1
            comma_idx = line.find(b",")
            if comma_idx <= 0:
                malformed += 1
                continue
            ts_b = line[:comma_idx]
            if ts_b == last_ts_b:
                ts_int = last_ts_int
                bucket = last_bucket
                is_prot_ts = last_is_prot_ts
            else:
                try:
                    ts_int = int(ts_b)
                    if ts_int < 0:
                        raise ValueError("negative ts")
                except ValueError:
                    invalid_ts += 1
                    continue
                last_ts_b = ts_b
                last_ts_int = ts_int
                bucket = (ts_int - timeline_min) // interval_width
                if bucket < 0:
                    bucket = 0
                elif bucket > n_iv_minus_1:
                    bucket = n_iv_minus_1
                last_bucket = bucket
                is_prot_ts = ts_b in protected_ts_bytes
                last_is_prot_ts = is_prot_ts

                if observed_min_ts is None or ts_int < observed_min_ts:
                    observed_min_ts = ts_int
                if observed_max_ts is None or ts_int > observed_max_ts:
                    observed_max_ts = ts_int

            if is_prot_ts and line in protected_raw_lines:
                protected_skipped += 1
                continue

            res = reservoirs[bucket]
            res.total_seen += 1
            if res.total_seen <= res.quota or res.total_seen == res._next_pick:
                res.total_seen -= 1
                res.consider(line)

            if progress_callback and records_scanned % 20_000_000 == 0:
                progress_callback(
                    f"[AuthSampler] {records_scanned:,} rows (ts={ts_int}) | elapsed={time.perf_counter()-t0:.1f}s"
                )
        else:
            reached_eof = True

    # 2. Write confirmed positives & correlated candidates atomically
    with AtomicGzipJsonlWriter(positives_out) as pos_writer:
        for rec in sorted(confirmed_positives, key=lambda r: r["event_time"]):
            pos_writer.write(rec)

    with AtomicGzipJsonlWriter(candidates_out) as cand_writer:
        for rec in sorted(correlated_candidates, key=lambda r: r["event_time"]):
            cand_writer.write(rec)

    # 3. Parse sampled unlabeled rows + combine with confirmed positives into auth_ml_sample.jsonl.gz
    unlabeled_prov = build_label_provenance(
        label="UNLABELED",
        label_source=None,
        label_confidence="None",
        evidence_type="none",
        correlation_method="unlinked",
        correlation_reference=None,
        correlation_timestamp=None,
        validation_status="validated",
    )

    sampled_unlabeled: list[dict[str, Any]] = []
    interval_stats = []
    total_dupes_skipped = 0

    for idx, res in enumerate(reservoirs):
        start_t = timeline_min + idx * interval_width
        end_t = min(timeline_max, start_t + interval_width - 1)
        total_dupes_skipped += res.duplicates_skipped
        interval_stats.append(
            {
                "interval_index": idx,
                "start_time": start_t,
                "end_time": end_t,
                "unlabeled_seen": res.total_seen,
                "unlabeled_selected": len(res.items),
                "duplicates_skipped": res.duplicates_skipped,
            }
        )
        for raw_b in res.items:
            parts = raw_b.decode("utf-8", errors="replace").split(",")
            if len(parts) == 9:
                sampled_unlabeled.append(_build_auth_record(parts, unlabeled_prov))

    combined = confirmed_positives + sampled_unlabeled
    combined.sort(key=lambda r: r["event_time"])

    with AtomicGzipJsonlWriter(sample_out) as sample_writer:
        for rec in combined:
            sample_writer.write(rec)

    rss = get_process_rss_mb()
    manifest = {
        "seed": seed,
        "sampling_method": "time_stratified_algorithm_L_reservoir",
        "source_auth_file": str(auth_raw_path),
        "source_matches_file": str(matches_jsonl_path),
        "completed_full_scan": reached_eof,
        "records_scanned": records_scanned,
        "malformed_records": malformed,
        "invalid_timestamps": invalid_ts,
        "protected_match_rows_excluded_from_unlabeled": protected_skipped,
        "observed_timestamp_min": observed_min_ts,
        "observed_timestamp_max": observed_max_ts,
        "num_intervals": num_intervals,
        "interval_width_seconds": interval_width,
        "per_interval_quota": per_interval_quota,
        "duplicates_skipped_in_reservoirs": total_dupes_skipped,
        "counts": {
            "confirmed_positives": len(confirmed_positives),
            "correlated_candidates_separate": len(correlated_candidates),
            "unlabeled_sampled": len(sampled_unlabeled),
            "auth_ml_sample_total": len(combined),
        },
        "outputs": {
            "auth_ml_sample": str(sample_out),
            "auth_confirmed_positives": str(positives_out),
            "auth_correlated_candidates": str(candidates_out),
            "auth_sampling_manifest": str(manifest_out),
        },
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "process_memory": rss,
        "intervals": interval_stats,
    }
    write_atomic_json(manifest_out, manifest)
    return manifest
