"""CLI runner for Phase 03 LANL streaming preprocessing and red-team correlation."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.lanl.redteam_dedup import build_redteam_reference
from ml.preprocessing.lanl.auth_preprocessor import preprocess_lanl_auth
from ml.preprocessing.lanl.flows_preprocessor import preprocess_lanl_flows
from ml.preprocessing.lanl.dns_preprocessor import preprocess_lanl_dns


def main() -> int:
    parser = argparse.ArgumentParser(description="Cyber Black LogX — Phase 03 LANL Preprocessing")
    parser.add_argument("--auth-max-records", type=int, default=None, help="Max auth records (None = full 7.27 GB scan)")
    parser.add_argument("--flows-max-records", type=int, default=500_000, help="Max flow records (0 = full scan)")
    parser.add_argument("--dns-max-records", type=int, default=500_000, help="Max DNS records (0 = full scan)")
    parser.add_argument("--chunk-size", type=int, default=50_000)
    args = parser.parse_args()

    lanl_raw = PROJECT_ROOT / "dataset" / "raw" / "LANL"
    lanl_proc = PROJECT_ROOT / "dataset" / "processed" / "LANL"

    def log_cb(msg: str) -> None:
        print(msg, flush=True)

    log_cb("1/4 Building deduplicated redteam reference...")
    rt_ref = build_redteam_reference(lanl_raw, lanl_proc / "correlation")
    log_cb(f"Redteam reference: {rt_ref['stats']['raw_records']} raw -> {rt_ref['stats']['unique_records']} unique.")

    log_cb("2/4 Running streaming auth.txt.gz preprocessing & red-team correlation...")
    auth_stats = preprocess_lanl_auth(
        lanl_raw,
        lanl_proc,
        rt_ref,
        chunk_size=args.chunk_size,
        max_records=args.auth_max_records,
        progress_callback=log_cb,
    )
    log_cb(
        f"Auth done: {auth_stats['records_processed']:,} rows | full={auth_stats['completed_full_scan']} | "
        f"exact_matches={auth_stats['correlation']['exact_4tuple_src_user_matches']} | "
        f"duration={auth_stats['duration_seconds']}s"
    )

    flows_limit = None if args.flows_max_records == 0 else args.flows_max_records
    log_cb("3/4 Running streaming flows.txt.gz preprocessing...")
    flows_stats = preprocess_lanl_flows(
        lanl_raw,
        lanl_proc,
        chunk_size=args.chunk_size,
        max_records=flows_limit,
        progress_callback=log_cb,
    )
    log_cb(f"Flows done: {flows_stats['records_processed']:,} rows | full={flows_stats['completed_full_scan']} | duration={flows_stats['duration_seconds']}s")

    dns_limit = None if args.dns_max_records == 0 else args.dns_max_records
    log_cb("4/4 Running streaming dns.txt.gz preprocessing...")
    dns_stats = preprocess_lanl_dns(
        lanl_raw,
        lanl_proc,
        chunk_size=args.chunk_size,
        max_records=dns_limit,
        progress_callback=log_cb,
    )
    log_cb(f"DNS done: {dns_stats['records_processed']:,} rows | full={dns_stats['completed_full_scan']} | duration={dns_stats['duration_seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
