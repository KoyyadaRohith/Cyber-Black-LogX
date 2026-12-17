"""CLI runner for Phase 03.4 deterministic LANL authentication sampling."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.lanl.auth_sampler import run_auth_sampling


def main() -> int:
    parser = argparse.ArgumentParser(description="Cyber Black LogX — Phase 03.4 Auth Sampling")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--intervals", type=int, default=50)
    parser.add_argument("--per-interval-quota", type=int, default=4_000)
    parser.add_argument("--max-records", type=int, default=None)
    args = parser.parse_args()

    manifest = run_auth_sampling(
        auth_raw_path=PROJECT_ROOT / "dataset" / "raw" / "LANL" / "auth.txt.gz",
        matches_jsonl_path=PROJECT_ROOT / "dataset" / "processed" / "LANL" / "correlation" / "auth_redteam_matches.jsonl.gz",
        auth_out_dir=PROJECT_ROOT / "dataset" / "processed" / "LANL" / "auth",
        seed=args.seed,
        num_intervals=args.intervals,
        per_interval_quota=args.per_interval_quota,
        max_records=args.max_records,
        progress_callback=lambda m: print(m, flush=True),
    )
    print(
        f"Sampling done: scanned={manifest['records_scanned']:,}, "
        f"sample_total={manifest['counts']['auth_ml_sample_total']:,}, "
        f"positives={manifest['counts']['confirmed_positives']}, "
        f"candidates={manifest['counts']['correlated_candidates_separate']}, "
        f"duration={manifest['duration_seconds']}s, "
        f"peak_rss={manifest['process_memory']['peak_rss_mb']} MB",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
