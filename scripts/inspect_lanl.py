"""CLI wrapper for inspecting the LANL dataset independently."""

import sys
from pathlib import Path

sys.argv = [sys.argv[0], "--dataset", "lanl", *sys.argv[1:]]
from inspect_datasets import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
