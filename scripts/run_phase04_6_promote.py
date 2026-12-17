"""CLI runner to promote Phase 04.5-evaluated models into ml/saved_models/production/."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.promote_production_models import promote_production_models


def main() -> int:
    reg = promote_production_models(PROJECT_ROOT, version="1.0.0")
    print(f"Promoted {len(reg['models'])} models to ml/saved_models/production/ (v{reg['registry_version']})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
