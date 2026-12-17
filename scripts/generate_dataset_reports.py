"""CLI wrapper to run dataset inspection and generate all Phase 02 reports."""

import sys

if "--generate-reports" not in sys.argv:
    sys.argv.append("--generate-reports")
from inspect_datasets import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
