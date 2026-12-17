"""CLI wrapper for inspecting the SOCBED dataset independently."""

import sys

sys.argv = [sys.argv[0], "--dataset", "socbed", *sys.argv[1:]]
from inspect_datasets import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
