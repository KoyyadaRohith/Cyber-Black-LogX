"""Phase 04.4 Positive-Unlabeled (PU) Bagging Decision Tree & Random Forest.

Implements Mordelet & Vert (2014) PU-Bagging: trains an ensemble of base
estimators on all confirmed positives (s=1) paired with random bootstrap
subsamples of unlabeled records (s=0), computing out-of-bag (OOB) scores
on unlabeled training rows and mean ensemble suspicion scores at inference.

Does NOT treat UNLABELED records as confirmed benign.
"""

from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from ml.preprocessing.common.streaming_utils import write_atomic_json
from ml.training.anomaly_baselines import evaluate_anomaly_ranking


class PUBaggingClassifier:
    """Positive-Unlabeled (PU) Bagging wrapper for Scikit-learn classifiers."""

    def __init__(
        self,
        base_estimator: Any,
        n_bags: int = 20,
        unlabeled_sample_size: int = 2_000,
        random_state: int = 42,
    ) -> None:
        self.base_estimator = base_estimator
        self.n_bags = n_bags
        self.unlabeled_sample_size = unlabeled_sample_size
        self.random_state = random_state
        self.estimators_: list[Any] = []
        self.oob_scores_: np.ndarray | None = None
        self.propensity_c_: float | None = None

    def fit(self, X: np.ndarray, y_pu: np.ndarray) -> "PUBaggingClassifier":
        rng = np.random.default_rng(self.random_state)
        pos_idx = np.where(y_pu == 1)[0]
        unl_idx = np.where(y_pu == 0)[0]
        if len(pos_idx) == 0 or len(unl_idx) == 0:
            raise ValueError("PUBaggingClassifier requires both positive and unlabeled records.")

        k_unl = min(self.unlabeled_sample_size, len(unl_idx))
        oob_sum = np.zeros(len(unl_idx), dtype=np.float64)
        oob_cnt = np.zeros(len(unl_idx), dtype=np.int32)
        unl_pos_map = {orig_i: local_i for local_i, orig_i in enumerate(unl_idx)}

        self.estimators_ = []
        for b in range(self.n_bags):
            sampled_unl = rng.choice(unl_idx, size=k_unl, replace=False)
            sampled_mask = np.zeros(len(unl_idx), dtype=bool)
            for orig_i in sampled_unl:
                sampled_mask[unl_pos_map[orig_i]] = True

            bag_idx = np.concatenate([pos_idx, sampled_unl])
            X_bag = X[bag_idx]
            y_bag = np.concatenate([np.ones(len(pos_idx), dtype=np.int8), np.zeros(len(sampled_unl), dtype=np.int8)])

            est = clone(self.base_estimator)
            if hasattr(est, "random_state"):
                est.set_params(random_state=self.random_state + b)
            est.fit(X_bag, y_bag)
            self.estimators_.append(est)

            # Out-of-bag scoring for unlabeled records not in this bag
            oob_local = np.where(~sampled_mask)[0]
            if len(oob_local) > 0:
                oob_orig = unl_idx[oob_local]
                probs = est.predict_proba(X[oob_orig])[:, 1]
                oob_sum[oob_local] += probs
                oob_cnt[oob_local] += 1

        self.oob_scores_ = np.where(oob_cnt > 0, oob_sum / np.maximum(1, oob_cnt), 0.0)
        return self

    def predict_suspicion_score(self, X: np.ndarray) -> np.ndarray:
        """Return mean ensemble P(s=1 | x) suspicion score in [0, 1]."""
        if not self.estimators_:
            raise RuntimeError("PUBaggingClassifier must be fitted before scoring.")
        total = np.zeros(X.shape[0], dtype=np.float64)
        for est in self.estimators_:
            total += est.predict_proba(X)[:, 1]
        return total / len(self.estimators_)

    def estimate_propensity_c(self, X_val: np.ndarray, y_val_pu: np.ndarray) -> float:
        """Estimate Elkan & Noto (2008) c = P(s=1 | y=1) on held-out validation positives."""
        val_pos = X_val[y_val_pu == 1]
        if len(val_pos) == 0:
            self.propensity_c_ = 1.0
            return 1.0
        c_est = float(np.mean(self.predict_suspicion_score(val_pos)))
        self.propensity_c_ = max(1e-4, min(1.0, c_est))
        return self.propensity_c_


def run_phase04_4_experiments(
    splits_npz_path: Path,
    iso_model_path: Path,
    models_out_dir: Path,
    random_seed: int = 42,
) -> dict[str, Any]:
    """Train PU-Bagging Decision Tree & Random Forest and benchmark against Isolation Forest."""
    t0 = time.perf_counter()
    data = np.load(splits_npz_path)
    X_train, y_train = data["X_train"], data["y_train_pu"]
    X_val, y_val = data["X_val"], data["y_val_pu"]
    X_test, y_test = data["X_test"], data["y_test_pu"]

    models_out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Existing Isolation Forest benchmark (Phase 04.3)
    iso_forest = joblib.load(iso_model_path)
    iso_val = evaluate_anomaly_ranking(-iso_forest.decision_function(X_val), y_val)
    iso_test = evaluate_anomaly_ranking(-iso_forest.decision_function(X_test), y_test)

    # 2. PU-Bagging Decision Tree
    t_dt = time.perf_counter()
    pu_dt = PUBaggingClassifier(
        base_estimator=DecisionTreeClassifier(
            max_depth=6,
            min_samples_leaf=10,
            class_weight="balanced",
            random_state=random_seed,
        ),
        n_bags=25,
        unlabeled_sample_size=2_000,
        random_state=random_seed,
    ).fit(X_train, y_train)
    dt_c = pu_dt.estimate_propensity_c(X_val, y_val)
    dt_val = evaluate_anomaly_ranking(pu_dt.predict_suspicion_score(X_val), y_val)
    dt_test = evaluate_anomaly_ranking(pu_dt.predict_suspicion_score(X_test), y_test)
    dt_dur = round(time.perf_counter() - t_dt, 4)

    # 3. PU-Bagging Random Forest
    t_rf = time.perf_counter()
    pu_rf = PUBaggingClassifier(
        base_estimator=RandomForestClassifier(
            n_estimators=50,
            max_depth=8,
            min_samples_leaf=10,
            class_weight="balanced_subsample",
            random_state=random_seed,
            n_jobs=-1,
        ),
        n_bags=15,
        unlabeled_sample_size=2_000,
        random_state=random_seed,
    ).fit(X_train, y_train)
    rf_c = pu_rf.estimate_propensity_c(X_val, y_val)
    rf_val = evaluate_anomaly_ranking(pu_rf.predict_suspicion_score(X_val), y_val)
    rf_test = evaluate_anomaly_ranking(pu_rf.predict_suspicion_score(X_test), y_test)
    rf_dur = round(time.perf_counter() - t_rf, 4)

    # Save models atomically
    dt_tmp = models_out_dir / "pu_decision_tree.joblib.tmp"
    dt_final = models_out_dir / "pu_decision_tree.joblib"
    joblib.dump(pu_dt, dt_tmp)
    dt_tmp.replace(dt_final)

    rf_tmp = models_out_dir / "pu_random_forest.joblib.tmp"
    rf_final = models_out_dir / "pu_random_forest.joblib"
    joblib.dump(pu_rf, rf_tmp)
    rf_tmp.replace(rf_final)

    report = {
        "phase": "04.4 - Decision Tree and Random Forest PU-Bagging Experiments",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": random_seed,
        "methodology": "Mordelet & Vert (2014) PU-Bagging + Elkan & Noto (2008) propensity c inspection",
        "base_rates": {
            "train": round(float(y_train.mean()), 6),
            "validation": round(float(y_val.mean()), 6),
            "test": round(float(y_test.mean()), 6),
        },
        "metric_disclaimer": (
            "UNLABELED records are not confirmed benign. Metrics measure known-positive retrieval "
            "and PU suspicion ranking only, not confirmed real-world precision or benign accuracy."
        ),
        "models": {
            "isolation_forest_benchmark": {
                "validation": iso_val,
                "test": iso_test,
            },
            "pu_bagging_decision_tree": {
                "config": {"max_depth": 6, "min_samples_leaf": 10, "n_bags": 25, "unlabeled_sample_size": 2000},
                "estimated_propensity_c": round(dt_c, 4),
                "fit_and_eval_seconds": dt_dur,
                "validation": dt_val,
                "test": dt_test,
            },
            "pu_bagging_random_forest": {
                "config": {"n_estimators_per_bag": 50, "max_depth": 8, "min_samples_leaf": 10, "n_bags": 15, "unlabeled_sample_size": 2000},
                "estimated_propensity_c": round(rf_c, 4),
                "fit_and_eval_seconds": rf_dur,
                "validation": rf_val,
                "test": rf_test,
            },
        },
        "total_duration_seconds": round(time.perf_counter() - t0, 4),
    }
    write_atomic_json(models_out_dir / "phase_04_4_evaluation.json", report)
    return report
