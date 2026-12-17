"""Phase 04.3 Baseline and Unsupervised Anomaly Detection models.

Trains ONLY on UNLABELED training records (y_train_pu == 0) and evaluates
known-positive retrieval (Recall@Top-K%) against held-out CONFIRMED_REDTEAM_EVENT
records without treating UNLABELED records as confirmed benign.
"""

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score

from ml.preprocessing.common.streaming_utils import write_atomic_json


class FrequencyAnomalyScorer:
    """Simple baseline anomaly scorer based on marginal feature rarity.

    Fits on UNLABELED training rows only. Binary/one-hot columns use inverse
    empirical probability (-log(p)); continuous columns use absolute z-score.
    """

    def __init__(self, categorical_col_count: int = 29, eps: float = 1e-6) -> None:
        self.categorical_col_count = categorical_col_count
        self.eps = eps
        self.col_probs_: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "FrequencyAnomalyScorer":
        n_rows = max(1, X.shape[0])
        cat_slice = X[:, : self.categorical_col_count]
        # Empirical probability of each active one-hot indicator
        probs = (np.sum(cat_slice > 0.5, axis=0) + 1.0) / (n_rows + 2.0)
        self.col_probs_ = probs
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        if self.col_probs_ is None:
            raise RuntimeError("FrequencyAnomalyScorer must be fitted before scoring.")
        cat_slice = X[:, : self.categorical_col_count]
        num_slice = X[:, self.categorical_col_count :]

        neg_log_p = -np.log(np.clip(self.col_probs_, self.eps, 1.0))
        cat_rarity = (cat_slice > 0.5) @ neg_log_p
        num_z = np.mean(np.abs(num_slice), axis=1) if num_slice.shape[1] > 0 else 0.0
        return (cat_rarity + num_z).astype(np.float64)


def evaluate_anomaly_ranking(
    scores: np.ndarray,
    y_pu: np.ndarray,
    top_k_fractions: tuple[float, ...] = (0.01, 0.05, 0.10, 0.20),
) -> dict[str, Any]:
    """Evaluate known-positive retrieval in top-K% highest anomaly scores.

    Note: Because y_pu == 0 is UNLABELED (not CONFIRMED_BENIGN), these metrics
    measure known-positive retrieval only and do NOT establish true precision
    or overall detection accuracy.
    """
    n = len(scores)
    n_pos = int((y_pu == 1).sum())
    order = np.argsort(-scores, kind="mergesort")
    sorted_y = y_pu[order]

    recall_at_k: dict[str, dict[str, float | int]] = {}
    for frac in top_k_fractions:
        k = max(1, int(round(n * frac)))
        hits = int(sorted_y[:k].sum())
        recall = round(hits / n_pos, 4) if n_pos > 0 else 0.0
        recall_at_k[f"top_{int(frac * 100)}pct"] = {
            "k_records": k,
            "confirmed_positives_retrieved": hits,
            "recall": recall,
        }

    pos_scores = scores[y_pu == 1]
    unl_scores = scores[y_pu == 0]

    pr_auc_pu = round(float(average_precision_score(y_pu, scores)), 6) if n_pos > 0 else 0.0

    return {
        "total_records": n,
        "confirmed_positives": n_pos,
        "unlabeled_records": int((y_pu == 0).sum()),
        "recall_at_k": recall_at_k,
        "pu_average_precision_retrieval_only": pr_auc_pu,
        "score_summary": {
            "confirmed_positives_median": round(float(np.median(pos_scores)), 4) if len(pos_scores) else None,
            "confirmed_positives_p90": round(float(np.percentile(pos_scores, 90)), 4) if len(pos_scores) else None,
            "unlabeled_median": round(float(np.median(unl_scores)), 4) if len(unl_scores) else None,
            "unlabeled_p90": round(float(np.percentile(unl_scores, 90)), 4) if len(unl_scores) else None,
        },
    }


def run_phase04_3_baselines(
    splits_npz_path: Path,
    metadata_path: Path,
    models_out_dir: Path,
    random_seed: int = 42,
) -> dict[str, Any]:
    """Train Frequency Baseline and Isolation Forest on UNLABELED train rows only."""
    t0 = time.perf_counter()
    data = np.load(splits_npz_path)
    X_train, y_train = data["X_train"], data["y_train_pu"]
    X_val, y_val = data["X_val"], data["y_val_pu"]
    X_test, y_test = data["X_test"], data["y_test_pu"]

    # Strictly use ONLY UNLABELED training rows for unsupervised fitting
    X_train_unlabeled = X_train[y_train == 0]
    if X_train_unlabeled.shape[0] == 0:
        raise ValueError("No unlabeled training records available for baseline fitting.")

    import json
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    cat_count = sum(
        1
        for name in meta["transformed_feature_names"]
        if any(name.startswith(prefix) for prefix in ("auth_type_", "logon_type_", "auth_orientation_", "success_or_failure_"))
        and not name.endswith("_is_unknown")
    )

    # 1. Frequency-Based Anomaly Baseline
    t_freq = time.perf_counter()
    freq_model = FrequencyAnomalyScorer(categorical_col_count=cat_count).fit(X_train_unlabeled)
    freq_val_eval = evaluate_anomaly_ranking(freq_model.score_samples(X_val), y_val)
    freq_test_eval = evaluate_anomaly_ranking(freq_model.score_samples(X_test), y_test)
    freq_dur = round(time.perf_counter() - t_freq, 4)

    # 2. Isolation Forest
    t_if = time.perf_counter()
    iso_forest = IsolationForest(
        n_estimators=200,
        max_samples="auto",
        contamination="auto",
        random_state=random_seed,
        n_jobs=-1,
    )
    iso_forest.fit(X_train_unlabeled)
    # Negate decision_function so higher score = more anomalous
    iso_val_scores = -iso_forest.decision_function(X_val)
    iso_test_scores = -iso_forest.decision_function(X_test)
    iso_val_eval = evaluate_anomaly_ranking(iso_val_scores, y_val)
    iso_test_eval = evaluate_anomaly_ranking(iso_test_scores, y_test)
    iso_dur = round(time.perf_counter() - t_if, 4)

    # Persist artifacts atomically
    models_out_dir.mkdir(parents=True, exist_ok=True)
    freq_tmp = models_out_dir / "frequency_baseline.joblib.tmp"
    freq_final = models_out_dir / "frequency_baseline.joblib"
    joblib.dump(freq_model, freq_tmp)
    freq_tmp.replace(freq_final)

    iso_tmp = models_out_dir / "isolation_forest.joblib.tmp"
    iso_final = models_out_dir / "isolation_forest.joblib"
    joblib.dump(iso_forest, iso_tmp)
    iso_tmp.replace(iso_final)

    report = {
        "phase": "04.3 - Baseline and Anomaly Detection",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": random_seed,
        "training_partition_unlabeled_only_rows": int(X_train_unlabeled.shape[0]),
        "confirmed_positives_excluded_from_fit": int((y_train == 1).sum()),
        "categorical_onehot_columns": cat_count,
        "total_features": int(X_train.shape[1]),
        "metric_disclaimer": (
            "UNLABELED records are not confirmed benign. Recall@Top-K and PU Average Precision "
            "measure known-positive retrieval only and do NOT establish true precision or overall accuracy."
        ),
        "models": {
            "frequency_baseline": {
                "fit_and_eval_seconds": freq_dur,
                "validation": freq_val_eval,
                "test": freq_test_eval,
            },
            "isolation_forest": {
                "config": {
                    "n_estimators": 200,
                    "max_samples": "auto",
                    "contamination": "auto",
                    "random_state": random_seed,
                },
                "fit_and_eval_seconds": iso_dur,
                "validation": iso_val_eval,
                "test": iso_test_eval,
            },
        },
        "total_duration_seconds": round(time.perf_counter() - t0, 4),
    }
    write_atomic_json(models_out_dir / "phase_04_3_evaluation.json", report)
    return report
