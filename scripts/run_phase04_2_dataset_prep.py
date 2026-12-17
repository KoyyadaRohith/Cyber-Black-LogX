"""CLI runner for Phase 04.2 feature engineering and chronological dataset preparation."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.auth_dataset_builder import (
    DEFAULT_TRAIN_CUTOFF,
    DEFAULT_VAL_CUTOFF,
    build_auth_ml_datasets,
)


def main() -> int:
    auth_dir = PROJECT_ROOT / "dataset" / "processed" / "LANL" / "auth"
    out_dir = PROJECT_ROOT / "dataset" / "training" / "lanl_auth"

    meta = build_auth_ml_datasets(
        auth_sample_path=auth_dir / "auth_ml_sample.jsonl.gz",
        candidates_path=auth_dir / "auth_correlated_candidates.jsonl.gz",
        output_dir=out_dir,
        train_cutoff=DEFAULT_TRAIN_CUTOFF,
        val_cutoff=DEFAULT_VAL_CUTOFF,
        window_seconds=300,
    )
    print(
        f"Phase 04.2 Dataset Prep Done in {meta['duration_seconds']}s | "
        f"features={meta['transformed_feature_count']} | "
        f"train={meta['splits']['train']['total']} (pos={meta['splits']['train']['confirmed_positives']}) | "
        f"val={meta['splits']['validation']['total']} (pos={meta['splits']['validation']['confirmed_positives']}) | "
        f"test={meta['splits']['test']['total']} (pos={meta['splits']['test']['confirmed_positives']})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
