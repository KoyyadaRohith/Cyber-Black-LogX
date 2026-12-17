"""Promote Phase 04.3/04.4 models into versioned production registry (Phase 04.6).

Copies existing saved models into ml/saved_models/production/ with versioned
filenames and complete metadata without modifying original Phase 04.3/04.4 files.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from typing import Any

from ml.preprocessing.common.streaming_utils import write_atomic_json


def promote_production_models(project_root: Path, version: str = "1.0.0") -> dict[str, Any]:
    """Create versioned production model artifacts, schemas, and metadata."""
    prep_dir = project_root / "dataset" / "training" / "lanl_auth"
    p043_dir = project_root / "ml" / "saved_models" / "phase_04_3"
    p044_dir = project_root / "ml" / "saved_models" / "phase_04_4"
    eval_dir = project_root / "reports" / "model_evaluation"
    prod_dir = project_root / "ml" / "saved_models" / "production"
    prod_dir.mkdir(parents=True, exist_ok=True)

    dataset_meta = json.loads((prep_dir / "auth_dataset_metadata.json").read_text(encoding="utf-8"))
    thresholds = json.loads((eval_dir / "phase_04_5_threshold_analysis.json").read_text(encoding="utf-8"))
    comparison = json.loads((eval_dir / "phase_04_5_model_comparison.json").read_text(encoding="utf-8"))

    # Copy preprocessor & write versioned feature schema
    prep_dst = f"auth_preprocessor_v{version}.joblib"
    shutil.copy2(prep_dir / "auth_preprocessor.joblib", prod_dir / prep_dst)

    schema_dst = f"feature_schema_v{version}.json"
    schema_payload = {
        "schema_version": version,
        "raw_feature_columns": dataset_meta["raw_feature_columns"],
        "transformed_feature_count": dataset_meta["transformed_feature_count"],
        "transformed_feature_names": dataset_meta["transformed_feature_names"],
        "required_input_fields": [
            "event_time",
            "auth_type",
            "logon_type",
            "auth_orientation",
            "success_or_failure",
        ],
    }
    write_atomic_json(prod_dir / schema_dst, schema_payload)

    common_limitations = [
        "Output represents PU suspicion ranking or anomaly score, not a calibrated attack probability.",
        "No confirmed benign ground truth exists in the LANL dataset (UNLABELED != CONFIRMED_BENIGN).",
        "Known-positive training/evaluation records are 100% NTLM (auth_type_NTLM).",
        "SCAR (Selected Completely At Random) assumption is violated in LANL redteam.txt.gz.",
        "Limited empirical evidence for detecting non-NTLM attacks with supervised PU splits.",
    ]

    model_specs = [
        {
            "key": "pu_bagging_random_forest",
            "name": "PU-Bagging Random Forest",
            "algorithm": "Mordelet & Vert (2014) PU-Bagging + RandomForestClassifier",
            "src": p044_dir / "pu_bagging_random_forest.joblib",
            "intended_use": "Primary suspicion ranking model for LANL-format authentication logs.",
            "config": {"n_estimators": 100, "max_depth": 8, "min_samples_leaf": 10, "n_bags": 20, "unlabeled_bag_size": 2000},
        },
        {
            "key": "pu_bagging_decision_tree",
            "name": "PU-Bagging Decision Tree",
            "algorithm": "Mordelet & Vert (2014) PU-Bagging + DecisionTreeClassifier",
            "src": p044_dir / "pu_bagging_decision_tree.joblib",
            "intended_use": "Fast interpretable PU suspicion ranking baseline.",
            "config": {"max_depth": 6, "min_samples_leaf": 10, "n_bags": 20, "unlabeled_bag_size": 2000},
        },
        {
            "key": "isolation_forest",
            "name": "Isolation Forest",
            "algorithm": "Scikit-learn IsolationForest (unsupervised on UNLABELED)",
            "src": p043_dir / "isolation_forest.joblib",
            "intended_use": "Complementary unsupervised anomaly detector for non-NTLM or novel deviations.",
            "config": {"n_estimators": 200, "max_samples": "auto", "contamination": "auto"},
        },
        {
            "key": "frequency_baseline",
            "name": "Frequency Anomaly Baseline",
            "algorithm": "Marginal -log(p) + mean |z-score| rarity scorer",
            "src": p043_dir / "frequency_baseline.joblib",
            "intended_use": "Lightweight statistical rarity baseline.",
            "config": {"categorical_onehot_columns": 29},
        },
    ]

    registry_models: dict[str, Any] = {}
    trained_date = datetime.now(timezone.utc).isoformat()

    for spec in model_specs:
        mkey = spec["key"]
        model_dst = f"{mkey}_v{version}.joblib"
        meta_dst = f"{mkey}_v{version}_metadata.json"
        shutil.copy2(spec["src"], prod_dir / model_dst)

        eval_summary = comparison["models"][mkey]
        th_info = thresholds[mkey]["recommended_suspicion_thresholds"]

        meta_payload = {
            "model_name": spec["name"],
            "model_key": mkey,
            "model_version": version,
            "algorithm": spec["algorithm"],
            "training_dataset": "dataset/processed/LANL/auth/auth_ml_sample.jsonl.gz (chronological train split)",
            "training_date": trained_date,
            "feature_count": dataset_meta["transformed_feature_count"],
            "feature_names": dataset_meta["transformed_feature_names"],
            "preprocessing_version": version,
            "training_configuration": spec["config"],
            "random_seed": 42,
            "evaluation_reference": "reports/model_evaluation/phase_04_5_model_comparison.json",
            "evaluation_summary": {
                "val_recall_5pct": eval_summary["validation"]["recall_at_k"]["top_5pct"]["recall"],
                "test_recall_5pct": eval_summary["test"]["recall_at_k"]["top_5pct"]["recall"],
                "test_pu_ap_retrieval": eval_summary["test"]["pu_average_precision_retrieval_only"],
            },
            "suspicion_thresholds": th_info,
            "supported_input_schema": schema_payload["required_input_fields"],
            "known_limitations": common_limitations,
            "intended_use": spec["intended_use"],
        }
        write_atomic_json(prod_dir / meta_dst, meta_payload)

        registry_models[mkey] = {
            "version": version,
            "model_file": model_dst,
            "metadata_file": meta_dst,
            "preprocessor_file": prep_dst,
            "feature_schema_file": schema_dst,
        }

    registry = {
        "registry_version": version,
        "updated_at": trained_date,
        "default_model": "pu_bagging_random_forest",
        "models": registry_models,
    }
    write_atomic_json(prod_dir / "registry.json", registry)
    return registry
