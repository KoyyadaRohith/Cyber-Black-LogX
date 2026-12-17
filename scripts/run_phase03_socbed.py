"""CLI runner for Phase 03 SOCBED line-by-line preprocessing."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.socbed.winlog_preprocessor import preprocess_socbed_windows
from ml.preprocessing.socbed.syslog_preprocessor import preprocess_socbed_syslog
from ml.preprocessing.socbed.sigma_evidence_processor import preprocess_socbed_sigma
from ml.preprocessing.socbed.context_preprocessor import preprocess_socbed_context


def main() -> int:
    parser = argparse.ArgumentParser(description="Cyber Black LogX — Phase 03 SOCBED Preprocessing")
    parser.add_argument("--max-per-file", type=int, default=0, help="Max records per winlog/syslog file (0 = full scan)")
    args = parser.parse_args()

    limit = None if args.max_per_file == 0 else args.max_per_file
    socbed_raw = PROJECT_ROOT / "dataset" / "raw" / "SOCBED" / "socbed-eval-acsac-2021-main" / "dataset"
    socbed_proc = PROJECT_ROOT / "dataset" / "processed" / "SOCBED"

    print("1/4 Processing SOCBED Winlogbeat JSONL...", flush=True)
    w_stats = preprocess_socbed_windows(socbed_raw, socbed_proc, max_records_per_file=limit)
    print(f"Winlogbeat done: {w_stats['records_processed']:,} rows | duration={w_stats['duration_seconds']}s", flush=True)

    print("2/4 Processing SOCBED Syslog JSONL...", flush=True)
    s_stats = preprocess_socbed_syslog(socbed_raw, socbed_proc, max_records_per_file=limit)
    print(f"Syslog done: {s_stats['records_processed']:,} rows | duration={s_stats['duration_seconds']}s", flush=True)

    print("3/4 Processing SOCBED Sigma detection evidence...", flush=True)
    sig_stats = preprocess_socbed_sigma(socbed_raw, socbed_proc)
    print(f"Sigma done: {sig_stats['records_processed']:,} alerts | duration={sig_stats['duration_seconds']}s", flush=True)

    print("4/4 Processing SOCBED Attackconsole & VMconsole context...", flush=True)
    ctx_stats = preprocess_socbed_context(socbed_raw, socbed_proc)
    print(f"Context done: {ctx_stats['attackconsole']['lines_processed']:,} attack lines | duration={ctx_stats['duration_seconds']}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
