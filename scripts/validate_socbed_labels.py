"""CLI wrapper for SOCBED label validation."""

import sys

sys.argv = [sys.argv[0], "--dataset", "socbed", *sys.argv[1:]]
from validate_dataset_labels import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
