"""CLI for Phase 02.5 Dataset Label Validation."""

import argparse
from pathlib import Path
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.dataset_inspection.lanl_label_validator import validate_lanl_labels
from services.dataset_inspection.socbed_label_validator import validate_socbed_labels
from services.dataset_inspection.label_validation_reports import generate_label_validation_reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Cyber Black LogX — Phase 02.5 Label Validation CLI")
    parser.add_argument("--dataset", choices=["lanl", "socbed", "both"], default="both")
    parser.add_argument("--lanl-max-records", type=int, default=200_000)
    parser.add_argument("--winlog-max-per-file", type=int, default=5_000)
    parser.add_argument("--generate-reports", action="store_true")
    args = parser.parse_args()

    t0 = time.perf_counter()
    lanl_val = {}
    socbed_val = {}

    if args.dataset in ("lanl", "both"):
        print("Validating LANL labels and relationships...", flush=True)
        lanl_val = validate_lanl_labels(PROJECT_ROOT, max_records=args.lanl_max_records)

    if args.dataset in ("socbed", "both"):
        print("Validating SOCBED labels, Sigma structure, and timestamps...", flush=True)
        socbed_val = validate_socbed_labels(PROJECT_ROOT, max_winlog_records_per_file=args.winlog_max_per_file)

    runtime = round(time.perf_counter() - t0, 4)
    print(f"Label validation completed in {runtime} s.", flush=True)

    if args.generate_reports:
        written = generate_label_validation_reports(lanl_val, socbed_val, runtime, PROJECT_ROOT)
        print(f"Generated {len(written)} label validation reports in dataset/reports/.", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
