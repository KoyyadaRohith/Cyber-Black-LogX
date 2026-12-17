"""CLI wrapper to run Phase 02.5 label validation and generate all 6 reports."""

import sys

if "--generate-reports" not in sys.argv:
    sys.argv.append("--generate-reports")
from validate_dataset_labels import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
