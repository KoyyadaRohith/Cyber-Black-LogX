"""Phase 04.4 PU-Bagging Decision Tree and Random Forest experiments.

Implements Positive-Unlabeled Bagging (Mordelet & Vert, 2014) using bounded
Scikit-learn DecisionTreeClassifier and RandomForestClassifier estimators.
UNLABELED records are NEVER treated as confirmed benign; outputs are PU
suspicion/ranking scores evaluated via Recall@Top-K% and retrieval lift.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Callable

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from ml.preprocessing.common.streaming_utils import write_atomic_json
from ml.training.anomaly_baselines import evaluate_anomaly_ranking


class PUBaggingClassifier:
    """Positive-Unlabeled Bagging ensemble (Mordelet & Vert, 2014).

    Trains B base estimators, each pairing all confirmed positives (y_pu == 1)
    with a deterministic subsample of UNLABELED records (y_pu == 0).
    """

    def __init__(
        self,
        base_estimator: Any,
        n_bags: int = 20,
        unlabeled_bag_size: int = 2000,
        random_state: int = 42,
    ) -> None:
        self.base_estimator = base_estimator
        self.n_bags = n_bags
        self.unlabeled_bag_size = unlabeled_bag_size
        self.random_state = random_state
        self.estimators_: list[Any] = []
        self.feature_importances_: np.ndarray | None = None

    def fit(self, X: np.ndarray, y_pu: np.ndarray) -> "PUBaggingClassifier":
        pos_idx = np.where(y_pu == 1)[0]
        unl_idx = np.where(y_pu == 0)[0]
        if len(pos_idx) == 0 or len(unl_idx) == 0:
            raise ValueError("Both confirmed positives (y_pu==1) and unlabeled (y_pu==0) records are required.")

        rng = np.random.default_rng(self.random_state)
        bag_k = min(self.unlabeled_bag_size, len(unl_idx))

        self.estimators_ = []
        importances = np.zeros(X.shape[1], dtype=np.float64)

        for b in range(self.n_bags):
            sampled_unl = rng.choice(unl_idx, size=bag_k, replace=False)
            bag_idx = np.concatenate([pos_idx, sampled_unl])
            X_bag = X[bag_idx]
            y_bag = np.concatenate([
                np.ones(len(pos_idx), dtype=np.int8),
                np.zeros(bag_k, dtype=np.int8),
            ])

            est = clone(self.base_estimator)
            if hasattr(est, "random_state"):
                est.set_params(random_state=self.random_state + b)
            est.fit(X_bag, y_bag)
            self.estimators_.append(est)
            if hasattr(est, "feature_importances_"):
                importances += est.feature_importances_

        self.feature_importances_ = importances / max(1, len(self.estimators_))
        return self

    def predict_pu_score(self, X: np.ndarray) -> np.ndarray:
        """Return mean P(s=1 | x) PU ranking score in [0, 1]."""
        if not self.estimators_:
            raise RuntimeError("PUBaggingClassifier must be fitted before scoring.")
        scores = np.zeros(X.shape[0], dtype=np.float64)
        for est in self.estimators_:
            proba = est.predict_proba(X)
            # Class 1 column
            col_idx = list(est.classes_).index(1) if 1 in est.classes_ else -1
            scores += proba[:, col_idx] if col_idx >= 0 else 0.0
        return scores / len(self.estimators_)


def _evaluate_with_lift(scores: np.ndarray, y_pu: np.ndarray) -> dict[str, Any]:
    res = evaluate_anomaly_ranking(scores, y_pu)
    base_rate = res["confirmed_positives"] / max(1, res["total_records"])
    res["positive_base_rate"] = round(base_rate, 6)
    res["ap_lift_over_random"] = (
        round(res["pu_average_precision_retrieval_only"] / base_rate, 2)
        if base_rate > 0
        else 0.0
    )
    return res


def run_phase04_4_experiments(
    splits_npz_path: Path,
    metadata_path: Path,
    phase04_3_dir: Path,
    models_out_dir: Path,
    random_seed: int = 42,
    n_bags: int = 20,
    unlabeled_bag_size: int = 2000,
) -> dict[str, Any]:
    """Run PU-Bagging Decision Tree & Random Forest experiments and benchmark vs Isolation Forest."""
    t0 = time.perf_counter()
    data = np.load(splits_npz_path)
    X_train, y_train = data["X_train"], data["y_train_pu"]
    X_val, y_val = data["X_val"], data["y_val_pu"]
    X_test, y_test = data["X_test"], data["y_test_pu"]

    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    feature_names: list[str] = meta["transformed_feature_names"]

    # 1. PU-Bagging Decision Tree
    t_dt = time.perf_counter()
    dt_base = DecisionTreeClassifier(
        max_depth=6,
        min_samples_leaf=10,
        class_weight="balanced",
        random_state=random_seed,
    )
    pu_dt = PUBaggingClassifier(
        base_estimator=dt_base,
        n_bags=n_bags,
        unlabeled_bag_size=unlabeled_bag_size,
        random_state=random_seed,
    ).fit(X_train, y_train)
    dt_val_eval = _evaluate_with_lift(pu_dt.predict_pu_score(X_val), y_val)
    dt_test_eval = _evaluate_with_lift(pu_dt.predict_pu_score(X_test), y_test)
    dt_dur = round(time.perf_counter() - t_dt, 4)

    # 2. PU-Bagging Random Forest
    t_rf = time.perf_counter()
    rf_base = RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        min_samples_leaf=10,
        class_weight="balanced_subsample",
        random_state=random_seed,
        n_jobs=-1,
    )
    pu_rf = PUBaggingClassifier(
        base_estimator=rf_base,
        n_bags=n_bags,
        unlabeled_bag_size=unlabeled_bag_size,
        random_state=random_seed,
    ).fit(X_train, y_train)
    rf_val_eval = _evaluate_with_lift(pu_rf.predict_pu_score(X_val), y_val)
    rf_test_eval = _evaluate_with_lift(pu_rf.predict_pu_score(X_test), y_test)
    rf_dur = round(time.perf_counter() - t_rf, 4)

    # 3. Benchmark against existing Phase 04.3 Isolation Forest
    iso_path = phase04_3_dir / "isolation_forest.joblib"
    iso_benchmark = None
    if iso_path.exists():
        iso_model = joblib.load(iso_path)
        iso_benchmark = {
            "validation": _evaluate_with_lift(-iso_model.decision_function(X_val), y_val),
            "test": _evaluate_with_lift(-iso_model.decision_function(X_test), y_test),
        }

    def _top_features(importances: np.ndarray | None) -> list[dict[str, Any]]:
        if importances is None:
            return []
        order = np.argsort(-importances)[:10]
        return [
            {"feature": feature_names[i], "importance": round(float(importances[i]), 4)}
            for i in order
        ]

    # Save artifacts atomically
    models_out_dir.mkdir(parents=True, exist_ok=True)
    for fname, obj in [
        ("pu_bagging_decision_tree.joblib", pu_dt),
        ("pu_bagging_random_forest.joblib", pu_rf),
    ]:
        tmp_p = models_out_dir / f"{fname}.tmp"
        final_p = models_out_dir / fname
        joblib.dump(obj, tmp_p)
        tmp_p.replace(final_p)

    report = {
        "phase": "04.4 - Decision Tree and Random Forest (PU-Bagging Experiments)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": random_seed,
        "methodology": {
            "approach": "Positive-Unlabeled Bagging (Mordelet & Vert, 2014)",
            "n_bags": n_bags,
            "unlabeled_bag_size": unlabeled_bag_size,
            "disclaimer": (
                "UNLABELED records are never treated as confirmed benign. Scores represent "
                "PU suspicion ranking P(s=1|x), not calibrated attack probabilities or true precision."
            ),
        },
        "models": {
            "pu_bagging_decision_tree": {
                "config": {"max_depth": 6, "min_samples_leaf": 10, "class_weight": "balanced", "n_bags": n_bags},
                "fit_and_eval_seconds": dt_dur,
                "validation": dt_val_eval,
                "test": dt_test_eval,
                "top_10_features": _top_features(pu_dt.feature_importances_),
            },
            "pu_bagging_random_forest": {
                "config": {"n_estimators": 100, "max_depth": 8, "min_samples_leaf": 10, "class_weight": "balanced_subsample", "n_bags": n_bags},
                "fit_and_eval_seconds": rf_dur,
                "validation": rf_val_eval,
                "test": rf_test_eval,
                "top_10_features": _top_features(pu_rf.feature_importances_),
            },
        },
        "isolation_forest_benchmark": iso_benchmark,
        "total_duration_seconds": round(time.perf_counter() - t0, 4),
    }
    write_atomic_json(models_out_dir / "phase_04_4_evaluation.json", report)
    return report
