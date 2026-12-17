"""Phase 04.5 Comprehensive Model Evaluation, NTLM Ablation & Threshold Analysis.

Evaluates the 4 saved models (Frequency Baseline, Isolation Forest, PU-Bagging
Decision Tree, PU-Bagging Random Forest) on identical chronological splits,
runs a diagnostic NTLM-ablation experiment, and selects operational suspicion
thresholds strictly from Validation data.
"""

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier

from ml.preprocessing.common.streaming_utils import write_atomic_json
from ml.training.anomaly_baselines import evaluate_anomaly_ranking
from ml.training.pu_tree_models import PUBaggingClassifier


def _score_model(model_key: str, model: Any, X: np.ndarray) -> np.ndarray:
    if model_key == "frequency_baseline":
        return model.score_samples(X)
    if model_key == "isolation_forest":
        return -model.decision_function(X)
    return model.predict_pu_score(X)


def _eval_with_timing(model_key: str, model: Any, X: np.ndarray, y_pu: np.ndarray) -> dict[str, Any]:
    t0 = time.perf_counter()
    scores = _score_model(model_key, model, X)
    infer_s = round(time.perf_counter() - t0, 4)
    res = evaluate_anomaly_ranking(scores, y_pu)
    base_rate = res["confirmed_positives"] / max(1, res["total_records"])
    res["positive_base_rate"] = round(base_rate, 6)
    res["ap_lift_over_random"] = (
        round(res["pu_average_precision_retrieval_only"] / base_rate, 2) if base_rate > 0 else 0.0
    )
    res["inference_seconds"] = infer_s
    return {"metrics": res, "scores": scores}


def _threshold_stats(scores: np.ndarray, y_pu: np.ndarray, thresholds: list[float]) -> list[dict[str, Any]]:
    rows = []
    n_tot = len(scores)
    n_pos = int((y_pu == 1).sum())
    n_unl = int((y_pu == 0).sum())
    for th in thresholds:
        flagged = scores >= th
        pos_hits = int((flagged & (y_pu == 1)).sum())
        unl_hits = int((flagged & (y_pu == 0)).sum())
        rows.append(
            {
                "threshold": round(float(th), 6),
                "total_flagged": int(flagged.sum()),
                "flagged_pct": round(float(flagged.mean()) * 100, 4),
                "confirmed_positives_retrieved": pos_hits,
                "confirmed_positive_recall": round(pos_hits / n_pos, 4) if n_pos else 0.0,
                "unlabeled_flagged": unl_hits,
                "unlabeled_flagged_pct": round(unl_hits / n_unl * 100, 4) if n_unl else 0.0,
            }
        )
    return rows


def run_phase04_5_evaluation(project_root: Path) -> dict[str, Any]:
    """Run full Phase 04.5 comparison, NTLM ablation, and threshold analysis."""
    prep_dir = project_root / "dataset" / "training" / "lanl_auth"
    p043_dir = project_root / "ml" / "saved_models" / "phase_04_3"
    p044_dir = project_root / "ml" / "saved_models" / "phase_04_4"
    eval_out_dir = project_root / "reports" / "model_evaluation"
    eval_out_dir.mkdir(parents=True, exist_ok=True)

    data = np.load(prep_dir / "auth_prepared_splits.npz")
    X_train, y_train = data["X_train"], data["y_train_pu"]
    X_val, y_val = data["X_val"], data["y_val_pu"]
    X_test, y_test = data["X_test"], data["y_test_pu"]

    meta = json.loads((prep_dir / "auth_dataset_metadata.json").read_text(encoding="utf-8"))
    fnames: list[str] = meta["transformed_feature_names"]
    ntlm_idx = fnames.index("auth_type_NTLM")

    model_paths = {
        "frequency_baseline": p043_dir / "frequency_baseline.joblib",
        "isolation_forest": p043_dir / "isolation_forest.joblib",
        "pu_bagging_decision_tree": p044_dir / "pu_bagging_decision_tree.joblib",
        "pu_bagging_random_forest": p044_dir / "pu_bagging_random_forest.joblib",
    }

    comparison: dict[str, Any] = {}
    val_scores_map: dict[str, np.ndarray] = {}
    test_scores_map: dict[str, np.ndarray] = {}

    for mkey, mpath in model_paths.items():
        model = joblib.load(mpath)
        size_mb = round(mpath.stat().st_size / (1024 * 1024), 4)
        val_res = _eval_with_timing(mkey, model, X_val, y_val)
        test_res = _eval_with_timing(mkey, model, X_test, y_test)
        val_scores_map[mkey] = val_res["scores"]
        test_scores_map[mkey] = test_res["scores"]

        comparison[mkey] = {
            "artifact_path": str(mpath),
            "artifact_size_mb": size_mb,
            "validation": val_res["metrics"],
            "test": test_res["metrics"],
        }

    # Threshold analysis (selected strictly on validation data)
    threshold_report: dict[str, Any] = {}
    for mkey in model_paths:
        v_sc = val_scores_map[mkey]
        t_sc = test_scores_map[mkey]
        if mkey in ("pu_bagging_decision_tree", "pu_bagging_random_forest"):
            cand_thresholds = [0.50, 0.70, 0.90]
            recommended = {"medium": 0.50, "high": 0.90}
        else:
            # Quantile thresholds derived strictly from Validation scores (90th & 95th pct)
            p90 = float(np.percentile(v_sc, 90))
            p95 = float(np.percentile(v_sc, 95))
            p99 = float(np.percentile(v_sc, 99))
            cand_thresholds = [p90, p95, p99]
            recommended = {"medium": round(p90, 6), "high": round(p95, 6)}

        threshold_report[mkey] = {
            "selection_basis": "Validation partition only (never tuned on Test)",
            "recommended_suspicion_thresholds": recommended,
            "validation_thresholds": _threshold_stats(v_sc, y_val, cand_thresholds),
            "test_thresholds_at_val_cutoffs": _threshold_stats(t_sc, y_test, cand_thresholds),
        }

    # Diagnostic NTLM-ablation experiment (exclude auth_type_NTLM column; never overwrites saved models)
    keep_cols = [i for i in range(X_train.shape[1]) if i != ntlm_idx]
    X_tr_nontlm = X_train[:, keep_cols]
    X_va_nontlm = X_val[:, keep_cols]
    X_te_nontlm = X_test[:, keep_cols]

    dt_nontlm = PUBaggingClassifier(
        DecisionTreeClassifier(max_depth=6, min_samples_leaf=10, class_weight="balanced", random_state=42),
        n_bags=20,
        unlabeled_bag_size=2000,
        random_state=42,
    ).fit(X_tr_nontlm, y_train)
    rf_nontlm = PUBaggingClassifier(
        RandomForestClassifier(n_estimators=100, max_depth=8, min_samples_leaf=10, class_weight="balanced_subsample", random_state=42, n_jobs=-1),
        n_bags=20,
        unlabeled_bag_size=2000,
        random_state=42,
    ).fit(X_tr_nontlm, y_train)

    ntlm_ablation = {
        "ntlm_prevalence": {
            "val_positives_ntlm": int((X_val[y_val == 1, ntlm_idx] > 0.5).sum()),
            "val_positives_total": int((y_val == 1).sum()),
            "val_unlabeled_ntlm": int((X_val[y_val == 0, ntlm_idx] > 0.5).sum()),
            "val_unlabeled_total": int((y_val == 0).sum()),
            "test_positives_ntlm": int((X_test[y_test == 1, ntlm_idx] > 0.5).sum()),
            "test_positives_total": int((y_test == 1).sum()),
            "test_unlabeled_ntlm": int((X_test[y_test == 0, ntlm_idx] > 0.5).sum()),
            "test_unlabeled_total": int((y_test == 0).sum()),
        },
        "diagnostic_models_without_ntlm": {
            "pu_decision_tree_no_ntlm": {
                "validation": _eval_with_timing("pu_dt", dt_nontlm, X_va_nontlm, y_val)["metrics"],
                "test": _eval_with_timing("pu_dt", dt_nontlm, X_te_nontlm, y_test)["metrics"],
            },
            "pu_random_forest_no_ntlm": {
                "validation": _eval_with_timing("pu_rf", rf_nontlm, X_va_nontlm, y_val)["metrics"],
                "test": _eval_with_timing("pu_rf", rf_nontlm, X_te_nontlm, y_test)["metrics"],
            },
        },
    }

    # Save structured JSON & CSV outputs
    full_comp = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "metric_disclaimer": (
            "Recall@Top-K and PU Average Precision measure known-positive retrieval among UNLABELED "
            "records and do NOT establish confirmed benign precision or overall accuracy."
        ),
        "models": comparison,
    }
    write_atomic_json(eval_out_dir / "phase_04_5_model_comparison.json", full_comp)
    write_atomic_json(eval_out_dir / "phase_04_5_threshold_analysis.json", threshold_report)
    write_atomic_json(eval_out_dir / "phase_04_5_ntlm_ablation.json", ntlm_ablation)

    csv_path = eval_out_dir / "phase_04_5_model_comparison.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["model", "split", "recall_1pct", "recall_5pct", "recall_10pct", "recall_20pct", "pu_ap_retrieval", "lift_over_random", "infer_sec", "size_mb"])
        for mkey, mdata in comparison.items():
            for split in ("validation", "test"):
                s = mdata[split]
                r = s["recall_at_k"]
                w.writerow([
                    mkey,
                    split,
                    r["top_1pct"]["recall"],
                    r["top_5pct"]["recall"],
                    r["top_10pct"]["recall"],
                    r["top_20pct"]["recall"],
                    s["pu_average_precision_retrieval_only"],
                    s["ap_lift_over_random"],
                    s["inference_seconds"],
                    mdata["artifact_size_mb"],
                ])

    return {
        "comparison": full_comp,
        "thresholds": threshold_report,
        "ntlm_ablation": ntlm_ablation,
    }
