"""Unit tests for Phase 04.2 feature engineering and chronological dataset preparation."""

import gzip
import json
import sys
from pathlib import Path

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.auth_feature_engineering import (  # noqa: E402
    compute_causal_auth_features,
)
from ml.training.auth_dataset_builder import build_auth_ml_datasets  # noqa: E402


def test_causal_features_no_future_leakage_and_unknown_handling():
    records = [
        # Deliberately out of order to verify chronological sorting
        {
            "event_time": 200,
            "source_user_domain": "U1@DOM1",
            "source_computer": "C1",
            "dest_computer": "C2",
            "auth_type": "UNKNOWN",
            "auth_type_is_unknown": True,
            "logon_type": "Network",
            "logon_type_is_unknown": False,
            "auth_orientation": "LogOn",
            "success_or_failure": "Fail",
        },
        {
            "event_time": 100,
            "source_user_domain": "C1$@DOM1",
            "source_computer": "C1",
            "dest_computer": "C1",
            "auth_type": "Kerberos",
            "auth_type_is_unknown": False,
            "logon_type": "UNKNOWN",
            "logon_type_is_unknown": True,
            "auth_orientation": "LogOn",
            "success_or_failure": "Success",
        },
    ]
    df = compute_causal_auth_features(records, window_seconds=300)
    # Row 0 (t=100) must not see Row 1 (t=200) or itself (strictly < ts)
    assert df.loc[0, "src_auth_count_300s"] == 0
    assert df.loc[0, "src_failed_auth_count_300s"] == 0
    assert df.loc[0, "time_since_last_src_auth"] == -1
    assert df.loc[0, "is_same_src_dst_computer"] == 1
    assert df.loc[0, "is_machine_account_src"] == 1

    # Row 1 (t=200) sees strictly prior event at t=100
    assert df.loc[1, "src_auth_count_300s"] == 1
    assert df.loc[1, "src_failed_auth_count_300s"] == 0
    assert df.loc[1, "time_since_last_src_auth"] == 100
    assert df.loc[1, "auth_type_is_unknown"] == 1

    # Same-timestamp isolation check: two events at t=300 must not see each other
    same_ts_records = [
        {"event_time": 300, "source_user_domain": "U1@DOM1", "source_computer": "C9", "dest_computer": "C2", "auth_type": "Kerberos", "logon_type": "Network", "auth_orientation": "LogOn", "success_or_failure": "Fail"},
        {"event_time": 300, "source_user_domain": "U2@DOM1", "source_computer": "C9", "dest_computer": "C3", "auth_type": "Kerberos", "logon_type": "Network", "auth_orientation": "LogOn", "success_or_failure": "Success"},
    ]
    df_same = compute_causal_auth_features(same_ts_records, window_seconds=300)
    assert df_same.loc[0, "src_auth_count_300s"] == 0
    assert df_same.loc[1, "src_auth_count_300s"] == 0


def test_dataset_builder_chronological_splits_and_train_only_fit(tmp_path: Path):
    sample_path = tmp_path / "auth_ml_sample.jsonl.gz"
    cand_path = tmp_path / "auth_correlated_candidates.jsonl.gz"
    out_dir = tmp_path / "training"

    rows = [
        {"event_time": 10, "source_user_domain": "U1@DOM1", "dest_user_domain": "U1@DOM1", "source_computer": "C1", "dest_computer": "C2", "auth_type": "Kerberos", "auth_type_is_unknown": False, "logon_type": "Network", "logon_type_is_unknown": False, "auth_orientation": "LogOn", "success_or_failure": "Success", "label": "UNLABELED"},
        {"event_time": 20, "source_user_domain": "U2@DOM1", "dest_user_domain": "U2@DOM1", "source_computer": "C2", "dest_computer": "C3", "auth_type": "NTLM", "auth_type_is_unknown": False, "logon_type": "Network", "logon_type_is_unknown": False, "auth_orientation": "LogOn", "success_or_failure": "Fail", "label": "CONFIRMED_REDTEAM_EVENT", "correlation_reference": "20,U2,C2,C3"},
        {"event_time": 30, "source_user_domain": "U3@DOM1", "dest_user_domain": "U3@DOM1", "source_computer": "C3", "dest_computer": "C4", "auth_type": "Kerberos", "auth_type_is_unknown": False, "logon_type": "Service", "logon_type_is_unknown": False, "auth_orientation": "LogOn", "success_or_failure": "Success", "label": "UNLABELED"},
        # Unseen auth_type 'Negotiate' only in test -> must be handled cleanly by OneHotEncoder(handle_unknown='ignore')
        {"event_time": 40, "source_user_domain": "U4@DOM1", "dest_user_domain": "U4@DOM1", "source_computer": "C4", "dest_computer": "C5", "auth_type": "Negotiate", "auth_type_is_unknown": False, "logon_type": "Batch", "logon_type_is_unknown": False, "auth_orientation": "TGS", "success_or_failure": "Success", "label": "CONFIRMED_REDTEAM_EVENT", "correlation_reference": "40,U4,C4,C5"},
    ]
    with gzip.open(sample_path, "wt", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")

    with gzip.open(cand_path, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"event_time": 25, "source_user_domain": "ANON", "dest_user_domain": "ANON", "source_computer": "C9", "dest_computer": "C9", "auth_type": "NTLM", "logon_type": "Network", "auth_orientation": "LogOn", "success_or_failure": "Fail", "label": "CORRELATED_ATTACK_CANDIDATE"}) + "\n")

    meta = build_auth_ml_datasets(sample_path, cand_path, out_dir, train_cutoff=20, val_cutoff=30)
    assert meta["splits"]["train"]["total"] == 2
    assert meta["splits"]["train"]["confirmed_positives"] == 1
    assert meta["splits"]["validation"]["total"] == 1
    assert meta["splits"]["test"]["total"] == 1
    assert meta["splits"]["test"]["confirmed_positives"] == 1
    assert meta["leakage_checks"]["candidate_overlap_in_splits"] == 0
    assert meta["leakage_checks"]["cross_partition_duplicate_signatures"] == 0
    assert meta["leakage_checks"]["cross_partition_redteam_groups"] == 0
    assert meta["leakage_checks"]["preprocessor_fitted_on_train_only"] is True

    npz = np.load(out_dir / "auth_prepared_splits.npz")
    assert npz["X_train"].shape[0] == 2
    assert npz["X_test"].shape[0] == 1
    assert npz["X_train"].shape[1] == npz["X_test"].shape[1]
