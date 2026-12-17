"""CLI runner for Phase 04.3 baseline and Isolation Forest anomaly detection."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.anomaly_baselines import run_phase04_3_baselines


def main() -> int:
    prep_dir = PROJECT_ROOT / "dataset" / "training" / "lanl_auth"
    out_dir = PROJECT_ROOT / "ml" / "saved_models" / "phase_04_3"

    report = run_phase04_3_baselines(
        splits_npz_path=prep_dir / "auth_prepared_splits.npz",
        metadata_path=prep_dir / "auth_dataset_metadata.json",
        models_out_dir=out_dir,
        random_seed=42,
    )
    for mname, mdata in report["models"].items():
        val_r5 = mdata["validation"]["recall_at_k"]["top_5pct"]["recall"]
        test_r5 = mdata["test"]["recall_at_k"]["top_5pct"]["recall"]
        val_r10 = mdata["validation"]["recall_at_k"]["top_10pct"]["recall"]
        test_r10 = mdata["test"]["recall_at_k"]["top_10pct"]["recall"]
        print(
            f"{mname}: val Recall@5%={val_r5:.4f}, Recall@10%={val_r10:.4f} | "
            f"test Recall@5%={test_r5:.4f}, Recall@10%={test_r10:.4f} | "
            f"time={mdata['fit_and_eval_seconds']}s",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
