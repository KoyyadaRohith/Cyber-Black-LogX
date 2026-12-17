"""Attackconsole and VMconsole context preprocessors for SOCBED.

Properly parses timezone-aware attackconsole timestamps (+02:00 -> UTC)
while preserving the original timestamp string.
"""

from collections import Counter
from pathlib import Path
import re
import time
from typing import Any

from ml.preprocessing.common.streaming_utils import (
    AtomicGzipJsonlWriter,
    track_memory_peak,
    write_atomic_json,
)
from ml.preprocessing.socbed.winlog_preprocessor import parse_iso_to_utc_str

EVENT_RE = re.compile(r'event="([^"]+)"')
ATTACK_RE = re.compile(r'attack="([^"]+)"')


def preprocess_socbed_context(
    socbed_dataset_dir: Path,
    processed_socbed_dir: Path,
) -> dict[str, Any]:
    """Process attackconsole_*.log and vmconsole_*.log independently."""
    t0 = time.perf_counter()
    atk_out_dir = processed_socbed_dir / "attackconsole"
    vm_out_dir = processed_socbed_dir / "vmconsole"
    atk_jsonl = atk_out_dir / "attackconsole_context.jsonl.gz"
    vm_jsonl = vm_out_dir / "vmconsole_context.jsonl.gz"

    atk_files = 0
    atk_lines = 0
    atk_invalid_ts = 0
    atk_events: Counter = Counter()
    atk_attacks: Counter = Counter()

    vm_files = 0
    vm_lines = 0

    with track_memory_peak() as mem_stats:
        with AtomicGzipJsonlWriter(atk_jsonl) as atk_writer:
            for fpath in sorted(socbed_dataset_dir.rglob("attackconsole_*.log")):
                atk_files += 1
                scenario = fpath.parent.name
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        raw = line.strip()
                        if not raw:
                            continue
                        atk_lines += 1
                        ts_raw = raw.split(" ", 1)[0]
                        ts_ok, ts_utc = parse_iso_to_utc_str(ts_raw)
                        if not ts_ok:
                            atk_invalid_ts += 1

                        ev_m = EVENT_RE.search(raw)
                        atk_m = ATTACK_RE.search(raw)
                        ev_name = ev_m.group(1) if ev_m else None
                        atk_name = atk_m.group(1) if atk_m else None
                        if ev_name:
                            atk_events[ev_name] += 1
                        if atk_name:
                            atk_attacks[atk_name] += 1

                        atk_writer.write(
                            {
                                "source_file": fpath.name,
                                "scenario": scenario,
                                "timestamp_raw": ts_raw,
                                "timestamp_utc": ts_utc,
                                "event": ev_name,
                                "attack": atk_name,
                                "raw_line": raw,
                            }
                        )

        with AtomicGzipJsonlWriter(vm_jsonl) as vm_writer:
            for fpath in sorted(socbed_dataset_dir.rglob("vmconsole_*.log")):
                vm_files += 1
                scenario = fpath.parent.name
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        raw = line.strip()
                        if not raw:
                            continue
                        vm_lines += 1
                        level = raw[1:raw.index("]")] if raw.startswith("[") and "]" in raw else "UNKNOWN"
                        vm_writer.write(
                            {
                                "source_file": fpath.name,
                                "scenario": scenario,
                                "log_level": level,
                                "message": raw,
                            }
                        )

    stats = {
        "attackconsole": {
            "files_processed": atk_files,
            "lines_processed": atk_lines,
            "invalid_timestamps": atk_invalid_ts,
            "events": dict(atk_events),
            "attacks": dict(atk_attacks),
            "output_file": str(atk_jsonl),
        },
        "vmconsole": {
            "files_processed": vm_files,
            "lines_processed": vm_lines,
            "output_file": str(vm_jsonl),
        },
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(atk_out_dir / "attackconsole_stats.json", stats["attackconsole"])
    write_atomic_json(vm_out_dir / "vmconsole_stats.json", stats["vmconsole"])
    return stats
