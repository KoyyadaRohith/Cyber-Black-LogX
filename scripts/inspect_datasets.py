"""Unified CLI for Phase 02 dataset inventory, streaming inspection, and report generation."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.dataset_inspection.dataset_inventory import collect_dataset_inventory
from services.dataset_inspection.lanl_inspector import inspect_lanl_dataset
from services.dataset_inspection.socbed_inspector import inspect_socbed_dataset
from services.dataset_inspection.report_generator import generate_all_reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Cyber Black LogX — Phase 02 Dataset Inspection CLI")
    parser.add_argument(
        "--dataset",
        choices=["lanl", "socbed", "both"],
        default="both",
        help="Which dataset to inspect (default: both).",
    )
    parser.add_argument(
        "--mode",
        choices=["inventory", "sample", "full"],
        default="sample",
        help="Inspection mode: inventory-only, sample, or full scan (default: sample).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=50_000,
        help="Progress reporting chunk size (default: 50000).",
    )
    parser.add_argument(
        "--sample-limit",
        type=int,
        default=100_000,
        help="Max records per large file in sample mode (default: 100000).",
    )
    parser.add_argument(
        "--generate-reports",
        action="store_true",
        help="Generate markdown reports in dataset/reports/.",
    )
    args = parser.parse_args()

    def log_progress(msg: str) -> None:
        print(msg, flush=True)

    log_progress("Collecting dataset inventory...")
    inventory = collect_dataset_inventory(PROJECT_ROOT)
    log_progress(
        f"Inventory: LANL {inventory['lanl']['available_count']}/{inventory['lanl']['expected_count']} files "
        f"({inventory['lanl']['total_size_mb']} MB), "
        f"SOCBED {inventory['socbed']['available_count']} files ({inventory['socbed']['total_size_mb']} MB)."
    )

    if args.mode == "inventory":
        if args.generate_reports:
            written = generate_all_reports(inventory, None, None, PROJECT_ROOT)
            log_progress(f"Generated {len(written)} reports in dataset/reports/.")
        return 0

    lanl_limit = None if args.mode == "full" else args.sample_limit
    socbed_limit = None if args.mode == "full" else args.sample_limit

    lanl_report = None
    socbed_report = None

    if args.dataset in ("lanl", "both"):
        lanl_report = inspect_lanl_dataset(
            project_root=PROJECT_ROOT,
            chunk_size=args.chunk_size,
            max_records=lanl_limit,
            progress_callback=log_progress,
        )
        log_progress(f"LANL inspection finished in {lanl_report['total_duration_seconds']} s.")

    if args.dataset in ("socbed", "both"):
        socbed_report = inspect_socbed_dataset(
            project_root=PROJECT_ROOT,
            chunk_size=args.chunk_size,
            max_records_per_file=socbed_limit,
            progress_callback=log_progress,
        )
        log_progress(f"SOCBED inspection finished in {socbed_report['total_duration_seconds']} s.")

    if args.generate_reports:
        written = generate_all_reports(inventory, lanl_report, socbed_report, PROJECT_ROOT)
        log_progress(f"Generated {len(written)} reports in dataset/reports/.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
