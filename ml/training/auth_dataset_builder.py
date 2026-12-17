"""Chronological dataset builder for LANL authentication ML preparation (Phase 04.2).

Loads auth_ml_sample.jsonl.gz, verifies zero overlap with correlated candidates,
computes strictly causal features, applies chronological splitting, fits
preprocessing ONLY on the training partition, and saves prepared artifacts.
"""

import gzip
import json
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np

from ml.preprocessing.auth_feature_engineering import (
    ALL_RAW_FEATURE_COLUMNS,
    build_auth_preprocessor,
    compute_causal_auth_features,
    get_transformed_feature_names,
)
from ml.preprocessing.common.streaming_utils import write_atomic_json

DEFAULT_TRAIN_CUTOFF = 1_095_235
DEFAULT_VAL_CUTOFF = 1_184_507


def _record_signature(rec: dict[str, Any]) -> tuple:
    return (
        rec.get("event_time"),
        rec.get("source_user_domain"),
        rec.get("dest_user_domain"),
        rec.get("source_computer"),
        rec.get("dest_computer"),
        rec.get("auth_type"),
        rec.get("logon_type"),
        rec.get("auth_orientation"),
        rec.get("success_or_failure"),
    )


def build_auth_ml_datasets(
    auth_sample_path: Path,
    candidates_path: Path | None,
    output_dir: Path,
    train_cutoff: int = DEFAULT_TRAIN_CUTOFF,
    val_cutoff: int = DEFAULT_VAL_CUTOFF,
    window_seconds: int = 300,
) -> dict[str, Any]:
    """Build leakage-free chronological Train/Val/Test feature matrices."""
    t0 = time.perf_counter()
    if not auth_sample_path.exists():
        raise FileNotFoundError(f"Missing auth_ml_sample file: {auth_sample_path}")

    records: list[dict[str, Any]] = []
    with gzip.open(auth_sample_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            rec = json.loads(raw)
            if rec.get("label") == "CONFIRMED_BENIGN":
                raise ValueError("Invalid label CONFIRMED_BENIGN found in auth_ml_sample.")
            if rec.get("label") == "CORRELATED_ATTACK_CANDIDATE":
                raise ValueError("Correlated candidates must remain separate from auth_ml_sample.")
            records.append(rec)

    # Sort chronologically before causal feature computation
    records.sort(key=lambda r: int(r["event_time"]))

    # Verify correlated candidates are not present in records
    candidate_sigs: set[tuple] = set()
    if candidates_path is not None and candidates_path.exists():
        with gzip.open(candidates_path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    candidate_sigs.add(_record_signature(json.loads(line)))

    candidate_overlap = sum(1 for r in records if _record_signature(r) in candidate_sigs)
    if candidate_overlap > 0:
        raise ValueError(f"Found {candidate_overlap} correlated candidate records inside auth_ml_sample.")

    # Compute strictly causal features
    features_df = compute_causal_auth_features(records, window_seconds=window_seconds)

    # Build chronological masks and validate duplicate/event-group isolation
    times = np.array([int(r["event_time"]) for r in records], dtype=np.int64)
    labels_str = [str(r["label"]) for r in records]
    # PU target: 1 = CONFIRMED_REDTEAM_EVENT, 0 = UNLABELED (NEVER interpreted as confirmed benign)
    y_pu = np.array([1 if lbl == "CONFIRMED_REDTEAM_EVENT" else 0 for lbl in labels_str], dtype=np.int8)

    train_mask = times <= train_cutoff
    val_mask = (times > train_cutoff) & (times <= val_cutoff)
    test_mask = times > val_cutoff

    # Check duplicate signature boundary crossing
    train_sigs = {_record_signature(r) for r, m in zip(records, train_mask) if m}
    val_sigs = {_record_signature(r) for r, m in zip(records, val_mask) if m}
    test_sigs = {_record_signature(r) for r, m in zip(records, test_mask) if m}

    cross_dupes = (
        len(train_sigs & val_sigs)
        + len(train_sigs & test_sigs)
        + len(val_sigs & test_sigs)
    )

    # Check red-team correlation_reference group boundary crossing
    def _rt_refs(mask):
        return {
            r.get("correlation_reference")
            for r, m in zip(records, mask)
            if m and r.get("label") == "CONFIRMED_REDTEAM_EVENT" and r.get("correlation_reference")
        }

    rt_train = _rt_refs(train_mask)
    rt_val = _rt_refs(val_mask)
    rt_test = _rt_refs(test_mask)
    cross_rt_groups = len(rt_train & rt_val) + len(rt_train & rt_test) + len(rt_val & rt_test)

    # Fit preprocessor ONLY on training partition
    preprocessor = build_auth_preprocessor(scale_numeric=True)
    X_train_raw = features_df.loc[train_mask, ALL_RAW_FEATURE_COLUMNS]
    X_val_raw = features_df.loc[val_mask, ALL_RAW_FEATURE_COLUMNS]
    X_test_raw = features_df.loc[test_mask, ALL_RAW_FEATURE_COLUMNS]

    X_train = preprocessor.fit_transform(X_train_raw).astype(np.float32)
    X_val = preprocessor.transform(X_val_raw).astype(np.float32)
    X_test = preprocessor.transform(X_test_raw).astype(np.float32)

    y_train = y_pu[train_mask]
    y_val = y_pu[val_mask]
    y_test = y_pu[test_mask]

    feature_names = get_transformed_feature_names(preprocessor)

    # Persist outputs atomically
    output_dir.mkdir(parents=True, exist_ok=True)
    npz_tmp = output_dir / "auth_prepared_splits.npz.tmp.npz"
    npz_final = output_dir / "auth_prepared_splits.npz"
    np.savez_compressed(
        npz_tmp,
        X_train=X_train,
        y_train_pu=y_train,
        t_train=times[train_mask],
        X_val=X_val,
        y_val_pu=y_val,
        t_val=times[val_mask],
        X_test=X_test,
        y_test_pu=y_test,
        t_test=times[test_mask],
    )
    npz_tmp.replace(npz_final)

    prep_tmp = output_dir / "auth_preprocessor.joblib.tmp"
    prep_final = output_dir / "auth_preprocessor.joblib"
    joblib.dump(preprocessor, prep_tmp)
    prep_tmp.replace(prep_final)

    metadata = {
        "source_sample_file": str(auth_sample_path),
        "train_cutoff": train_cutoff,
        "val_cutoff": val_cutoff,
        "window_seconds": window_seconds,
        "total_records": len(records),
        "raw_feature_columns": ALL_RAW_FEATURE_COLUMNS,
        "transformed_feature_count": len(feature_names),
        "transformed_feature_names": feature_names,
        "label_policy": {
            "1": "CONFIRMED_REDTEAM_EVENT",
            "0": "UNLABELED (never interpreted as confirmed benign)",
            "correlated_candidates_excluded": len(candidate_sigs),
        },
        "splits": {
            "train": {
                "total": int(train_mask.sum()),
                "confirmed_positives": int((y_train == 1).sum()),
                "unlabeled": int((y_train == 0).sum()),
                "time_min": int(times[train_mask].min()) if train_mask.any() else None,
                "time_max": int(times[train_mask].max()) if train_mask.any() else None,
            },
            "validation": {
                "total": int(val_mask.sum()),
                "confirmed_positives": int((y_val == 1).sum()),
                "unlabeled": int((y_val == 0).sum()),
                "time_min": int(times[val_mask].min()) if val_mask.any() else None,
                "time_max": int(times[val_mask].max()) if val_mask.any() else None,
            },
            "test": {
                "total": int(test_mask.sum()),
                "confirmed_positives": int((y_test == 1).sum()),
                "unlabeled": int((y_test == 0).sum()),
                "time_min": int(times[test_mask].min()) if test_mask.any() else None,
                "time_max": int(times[test_mask].max()) if test_mask.any() else None,
            },
        },
        "leakage_checks": {
            "candidate_overlap_in_splits": candidate_overlap,
            "cross_partition_duplicate_signatures": cross_dupes,
            "cross_partition_redteam_groups": cross_rt_groups,
            "preprocessor_fitted_on_train_only": True,
        },
        "outputs": {
            "splits_npz": str(npz_final),
            "preprocessor_joblib": str(prep_final),
        },
        "duration_seconds": round(time.perf_counter() - t0, 4),
    }
    write_atomic_json(output_dir / "auth_dataset_metadata.json", metadata)
    return metadata
