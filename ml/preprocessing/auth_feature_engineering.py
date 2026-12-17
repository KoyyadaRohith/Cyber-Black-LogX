"""Causal authentication feature engineering and leakage-free preprocessing (Phase 04.2).

Extracts strictly causal (<= event_time) behavioral and categorical features
approved in docs/dataset/auth_feature_eligibility.md, and fits Scikit-learn
encoders/imputers exclusively on the training partition.
"""

from collections import defaultdict, deque
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from ml.preprocessing.features.leakage_checker import validate_no_leakage

CATEGORICAL_FEATURES = [
    "auth_type",
    "logon_type",
    "auth_orientation",
    "success_or_failure",
]

NUMERIC_FEATURES = [
    "is_auth_failure",
    "auth_type_is_unknown",
    "logon_type_is_unknown",
    "is_same_src_dst_computer",
    "is_machine_account_src",
    "is_anonymous_logon",
    "src_auth_count_300s",
    "src_failed_auth_count_300s",
    "src_unique_dest_300s",
    "src_unique_users_300s",
    "time_since_last_src_auth",
]

ALL_RAW_FEATURE_COLUMNS = CATEGORICAL_FEATURES + NUMERIC_FEATURES


def compute_causal_auth_features(
    records: list[dict[str, Any]],
    window_seconds: int = 300,
) -> pd.DataFrame:
    """Compute strictly historical features (event_time < current ts) in chronological order.

    Events at the exact same timestamp are buffered and only committed to history
    after the timestamp advances, eliminating same-timestamp and self-inclusion leakage.
    """
    ordered = sorted(records, key=lambda r: int(r["event_time"]))
    # Per-source-computer strictly historical (< ts) events: deque of (ts, is_fail, dest_comp, src_user)
    history: dict[str, deque[tuple[int, bool, str, str]]] = defaultdict(deque)
    last_ts: dict[str, int] = {}
    pending_same_ts: list[tuple[int, str, bool, str, str]] = []
    current_ts: int | None = None

    def _flush_pending() -> None:
        for p_ts, p_src, p_fail, p_dst, p_user in pending_same_ts:
            history[p_src].append((p_ts, p_fail, p_dst, p_user))
            last_ts[p_src] = p_ts
        pending_same_ts.clear()

    rows: list[dict[str, Any]] = []
    for idx, rec in enumerate(ordered):
        ts = int(rec["event_time"])
        if current_ts is not None and ts > current_ts:
            _flush_pending()
        current_ts = ts

        src_comp = str(rec.get("source_computer") or "")
        dst_comp = str(rec.get("dest_computer") or "")
        src_user = str(rec.get("source_user_domain") or "")
        outcome = str(rec.get("success_or_failure") or "UNKNOWN")
        is_fail = outcome == "Fail"

        q = history[src_comp]
        cutoff = ts - window_seconds
        while q and q[0][0] < cutoff:
            q.popleft()

        delta_t = ts - last_ts[src_comp] if src_comp in last_ts else -1

        feat_row = {
            "auth_type": str(rec.get("auth_type") or "UNKNOWN"),
            "logon_type": str(rec.get("logon_type") or "UNKNOWN"),
            "auth_orientation": str(rec.get("auth_orientation") or "UNKNOWN"),
            "success_or_failure": outcome,
            "is_auth_failure": 1 if is_fail else 0,
            "auth_type_is_unknown": 1 if rec.get("auth_type_is_unknown") else 0,
            "logon_type_is_unknown": 1 if rec.get("logon_type_is_unknown") else 0,
            "is_same_src_dst_computer": 1 if (src_comp != "" and src_comp == dst_comp) else 0,
            "is_machine_account_src": 1 if ("$@" in src_user and src_user.startswith("C")) else 0,
            "is_anonymous_logon": 1 if "ANONYMOUS LOGON" in src_user.upper() else 0,
            "src_auth_count_300s": len(q),
            "src_failed_auth_count_300s": sum(1 for _, f, _, _ in q if f),
            "src_unique_dest_300s": len({d for _, _, d, _ in q}),
            "src_unique_users_300s": len({u for _, _, _, u in q}),
            "time_since_last_src_auth": delta_t,
        }

        if idx == 0:
            ok, violations = validate_no_leakage(feat_row)
            if not ok:
                raise ValueError(f"Leakage detected in engineered features: {violations}")

        rows.append(feat_row)
        pending_same_ts.append((ts, src_comp, is_fail, dst_comp, src_user))

    return pd.DataFrame(rows, columns=ALL_RAW_FEATURE_COLUMNS)


def build_auth_preprocessor(scale_numeric: bool = True) -> ColumnTransformer:
    """Create a Scikit-learn ColumnTransformer for auth features.

    Must be fitted ONLY on the training partition.
    """
    cat_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="UNKNOWN")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    num_steps: list[tuple[str, Any]] = [
        ("imputer", SimpleImputer(strategy="constant", fill_value=-1)),
    ]
    if scale_numeric:
        num_steps.append(("scaler", StandardScaler()))
    num_pipe = Pipeline(steps=num_steps)

    return ColumnTransformer(
        transformers=[
            ("cat", cat_pipe, CATEGORICAL_FEATURES),
            ("num", num_pipe, NUMERIC_FEATURES),
        ],
        remainder="drop",
    )


def get_transformed_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    """Return human-readable output feature names from a fitted ColumnTransformer."""
    names: list[str] = []
    for name, trans, cols in preprocessor.transformers_:
        if name == "cat":
            ohe: OneHotEncoder = trans.named_steps["onehot"]
            names.extend(ohe.get_feature_names_out(cols).tolist())
        elif name == "num":
            names.extend(list(cols))
    return names
