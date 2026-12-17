"""Unit tests for Phase 04.4 PU-Bagging Decision Tree & Random Forest experiments."""

import json
import sys
from pathlib import Path

import numpy as np
from sklearn.tree import DecisionTreeClassifier

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.training.pu_tree_models import (  # noqa: E402
    PUBaggingClassifier,
    run_phase04_4_experiments,
)


def test_pu_bagging_classifier_ranks_positives_and_is_deterministic():
    rng = np.random.default_rng(42)
    X_unl = rng.normal(0.0, 0.5, size=(100, 4))
    X_pos = rng.normal(2.5, 0.5, size=(20, 4))
    X = np.vstack([X_unl, X_pos])
    y_pu = np.array([0] * 100 + [1] * 20)

    m1 = PUBaggingClassifier(DecisionTreeClassifier(max_depth=4, random_state=42), n_bags=5, unlabeled_bag_size=30, random_state=42).fit(X, y_pu)
    m2 = PUBaggingClassifier(DecisionTreeClassifier(max_depth=4, random_state=42), n_bags=5, unlabeled_bag_size=30, random_state=42).fit(X, y_pu)

    s1 = m1.predict_pu_score(X)
    s2 = m2.predict_pu_score(X)
    assert np.allclose(s1, s2)
    assert float(np.mean(s1[y_pu == 1])) > float(np.mean(s1[y_pu == 0]))


def test_phase04_4_pipeline_saves_artifacts_and_evaluates(tmp_path: Path):
    rng = np.random.default_rng(7)
    X_tr = np.vstack([rng.normal(0, 0.5, size=(80, 4)), rng.normal(2.0, 0.5, size=(10, 4))])
    y_tr = np.array([0] * 80 + [1] * 10)
    X_va = np.vstack([rng.normal(0, 0.5, size=(30, 4)), rng.normal(2.0, 0.5, size=(5, 4))])
    y_va = np.array([0] * 30 + [1] * 5)
    X_te = np.vstack([rng.normal(0, 0.5, size=(40, 4)), rng.normal(2.0, 0.5, size=(5, 4))])
    y_te = np.array([0] * 40 + [1] * 5)

    npz_p = tmp_path / "splits.npz"
    np.savez_compressed(npz_p, X_train=X_tr, y_train_pu=y_tr, X_val=X_va, y_val_pu=y_va, X_test=X_te, y_test_pu=y_te)

    meta_p = tmp_path / "meta.json"
    meta_p.write_text(json.dumps({"transformed_feature_names": ["f0", "f1", "f2", "f3"]}), encoding="utf-8")

    out_dir = tmp_path / "models_044"
    report = run_phase04_4_experiments(
        splits_npz_path=npz_p,
        metadata_path=meta_p,
        phase04_3_dir=tmp_path / "no_iso",
        models_out_dir=out_dir,
        random_seed=42,
        n_bags=5,
        unlabeled_bag_size=30,
    )
    assert (out_dir / "pu_bagging_decision_tree.joblib").exists()
    assert (out_dir / "pu_bagging_random_forest.joblib").exists()
    assert (out_dir / "phase_04_4_evaluation.json").exists()
    assert "pu_bagging_decision_tree" in report["models"]
    assert "pu_bagging_random_forest" in report["models"]
