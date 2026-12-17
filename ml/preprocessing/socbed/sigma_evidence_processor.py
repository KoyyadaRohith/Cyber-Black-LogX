"""Separate Sigma detection evidence processor for SOCBED.

Sigma alerts are stored strictly as detection evidence, separate from raw
Windows Event features to prevent circular data leakage.
"""

from collections import Counter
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


def preprocess_socbed_sigma(
    socbed_dataset_dir: Path,
    processed_socbed_dir: Path,
) -> dict[str, Any]:
    """Process sigma_*.jsonl into separate detection-evidence storage."""
    t0 = time.perf_counter()
    out_dir = processed_socbed_dir / "sigma_evidence"
    out_jsonl = out_dir / "sigma_evidence.jsonl.gz"
    out_stats = out_dir / "sigma_preprocessing_stats.json"

    files_processed = 0
    records_processed = 0
    invalid_json = 0
    rule_counts: Counter = Counter()

    with track_memory_peak() as mem_stats:
        with AtomicGzipJsonlWriter(out_jsonl) as writer:
            for fpath in sorted(socbed_dataset_dir.rglob("sigma_*.jsonl")):
                files_processed += 1
                scenario = fpath.parent.name
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        raw = line.strip()
                        if not raw:
                            continue
                        records_processed += 1
                        try:
                            obj = json.loads(raw)
                        except json.JSONDecodeError:
                            invalid_json += 1
                            continue

                        ev = obj.get("event") or {}
                        ts_raw = ev.get("@timestamp")
                        _, ts_utc = parse_iso_to_utc_str(ts_raw)
                        rules = obj.get("rules") or []
                        rule_names = [str(r) for r in rules] if isinstance(rules, list) else [str(rules)]
                        for rn in rule_names:
                            rule_counts[rn] += 1

                        winlog = ev.get("winlog") or {}
                        agent = ev.get("agent") or {}
                        host = ev.get("host") or {}
                        hostname = agent.get("hostname") or host.get("name")
                        rec_id = winlog.get("record_id")

                        rec = {
                            "source_file": fpath.name,
                            "scenario": scenario,
                            "timestamp_raw": ts_raw,
                            "timestamp_utc": ts_utc,
                            "hostname": hostname,
                            "winlog_record_id": rec_id,
                            "sigma_rules": rule_names,
                            "rule_count": len(rule_names),
                            **build_label_provenance(
                                label="CORRELATED_ATTACK_CANDIDATE",
                                label_source=f"{scenario}/{fpath.name}",
                                label_confidence="Medium",
                                evidence_type="detection_output",
                                correlation_method="sigma_rule_match",
                                correlation_reference="; ".join(rule_names),
                                correlation_timestamp=ts_utc,
                                validation_status="validated",
                            ),
                        }
                        writer.write(rec)

    stats = {
        "files_processed": files_processed,
        "completed_full_scan": True,
        "records_processed": records_processed,
        "records_written": writer.records_written,
        "invalid_json": invalid_json,
        "unique_rules": len(rule_counts),
        "rule_distribution": dict(rule_counts),
        "output_file": str(out_jsonl),
        "duration_seconds": round(time.perf_counter() - t0, 4),
        "peak_memory_mb": mem_stats["peak_mb"],
    }
    write_atomic_json(out_stats, stats)
    return stats
