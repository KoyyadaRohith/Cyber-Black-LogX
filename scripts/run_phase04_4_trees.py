"""CLI runner for Phase 04.4 PU-Bagging Decision Tree & Random Forest experiments."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.pu_tree_models import run_phase04_4_experiments


def main() -> int:
    prep_dir = PROJECT_ROOT / "dataset" / "training" / "lanl_auth"
    p043_dir = PROJECT_ROOT / "ml" / "saved_models" / "phase_04_3"
    out_dir = PROJECT_ROOT / "ml" / "saved_models" / "phase_04_4"

    report = run_phase04_4_experiments(
        splits_npz_path=prep_dir / "auth_prepared_splits.npz",
        metadata_path=prep_dir / "auth_dataset_metadata.json",
        phase04_3_dir=p043_dir,
        models_out_dir=out_dir,
        random_seed=42,
        n_bags=20,
        unlabeled_bag_size=2000,
    )
    for mname, mdata in report["models"].items():
        v = mdata["validation"]
        t = mdata["test"]
        print(
            f"{mname}: val R@5%={v['recall_at_k']['top_5pct']['recall']:.4f}, R@10%={v['recall_at_k']['top_10pct']['recall']:.4f}, lift={v['ap_lift_over_random']}x | "
            f"test R@5%={t['recall_at_k']['top_5pct']['recall']:.4f}, R@10%={t['recall_at_k']['top_10pct']['recall']:.4f}, lift={t['ap_lift_over_random']}x | "
            f"time={mdata['fit_and_eval_seconds']}s",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
