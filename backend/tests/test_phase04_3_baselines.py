"""Unit tests for Phase 04.3 baseline and Isolation Forest anomaly detection."""

import json
import sys
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.anomaly_baselines import (  # noqa: E402
    FrequencyAnomalyScorer,
    evaluate_anomaly_ranking,
    run_phase04_3_baselines,
)


def test_frequency_scorer_and_ranking_metrics():
    rng = np.random.default_rng(42)
    X_unlabeled = np.hstack([np.tile([1, 0, 0], (100, 1)), rng.normal(0, 0.2, size=(100, 2))])
    scorer = FrequencyAnomalyScorer(categorical_col_count=3).fit(X_unlabeled)

    X_eval = np.vstack([
        X_unlabeled[:10],
        np.array([[0, 0, 1, 5.0, 5.0]]),  # rare category + high z-score
    ])
    y_pu = np.array([0] * 10 + [1])
    scores = scorer.score_samples(X_eval)
    assert scores[-1] > scores[0]

    eval_res = evaluate_anomaly_ranking(scores, y_pu, top_k_fractions=(0.10, 0.20))
    assert eval_res["recall_at_k"]["top_10pct"]["confirmed_positives_retrieved"] == 1
    assert eval_res["recall_at_k"]["top_10pct"]["recall"] == 1.0


def test_phase04_3_pipeline_saves_artifacts_and_reproduces(tmp_path: Path):
    rng = np.random.default_rng(7)
    X_tr = np.hstack([np.tile([1, 0], (80, 1)), rng.normal(0, 0.5, size=(80, 3))])
    y_tr = np.array([0] * 75 + [1] * 5)
    X_va = np.hstack([np.tile([1, 0], (20, 1)), rng.normal(0, 0.5, size=(20, 3))])
    y_va = np.array([0] * 18 + [1] * 2)
    X_te = np.hstack([np.tile([1, 0], (30, 1)), rng.normal(0, 0.5, size=(30, 3))])
    y_te = np.array([0] * 28 + [1] * 2)

    npz_p = tmp_path / "splits.npz"
    np.savez_compressed(npz_p, X_train=X_tr, y_train_pu=y_tr, X_val=X_va, y_val_pu=y_va, X_test=X_te, y_test_pu=y_te)

    meta_p = tmp_path / "meta.json"
    meta_p.write_text(
        json.dumps({"transformed_feature_names": ["auth_type_A", "auth_type_B", "f1", "f2", "f3"]}),
        encoding="utf-8",
    )

    out_dir = tmp_path / "models"
    r1 = run_phase04_3_baselines(npz_p, meta_p, out_dir, random_seed=42)
    r2 = run_phase04_3_baselines(npz_p, meta_p, out_dir, random_seed=42)

    assert r1["training_partition_unlabeled_only_rows"] == 75
    assert r1["confirmed_positives_excluded_from_fit"] == 5
    assert r1["models"]["isolation_forest"]["test"]["recall_at_k"] == r2["models"]["isolation_forest"]["test"]["recall_at_k"]
    assert (out_dir / "frequency_baseline.joblib").exists()
    assert (out_dir / "isolation_forest.joblib").exists()
    assert (out_dir / "phase_04_3_evaluation.json").exists()
