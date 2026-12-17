"""CLI runner for Phase 04.5 comprehensive model evaluation."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.phase04_5_evaluator import run_phase04_5_evaluation


def main() -> int:
    res = run_phase04_5_evaluation(PROJECT_ROOT)
    for mkey, mdata in res["comparison"]["models"].items():
        v = mdata["validation"]
        t = mdata["test"]
        print(
            f"{mkey:25s} | size={mdata['artifact_size_mb']:.3f}MB | "
            f"val R@5%={v['recall_at_k']['top_5pct']['recall']:.4f}, AP={v['pu_average_precision_retrieval_only']:.4f} | "
            f"test R@5%={t['recall_at_k']['top_5pct']['recall']:.4f}, AP={t['pu_average_precision_retrieval_only']:.4f} ({t['ap_lift_over_random']}x)",
            flush=True,
        )
    print("\nNTLM Ablation (without auth_type_NTLM):")
    for mkey, mdata in res["ntlm_ablation"]["diagnostic_models_without_ntlm"].items():
        v = mdata["validation"]
        t = mdata["test"]
        print(
            f"  {mkey:25s} | val R@5%={v['recall_at_k']['top_5pct']['recall']:.4f}, AP={v['pu_average_precision_retrieval_only']:.4f} | "
            f"test R@5%={t['recall_at_k']['top_5pct']['recall']:.4f}, AP={t['pu_average_precision_retrieval_only']:.4f}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
