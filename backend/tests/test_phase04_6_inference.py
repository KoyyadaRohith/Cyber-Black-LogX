"""Unit and integration tests for Phase 04.6 production models & AuthSuspicionPredictor."""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.inference.auth_predictor import AuthSuspicionPredictor  # noqa: E402

PROD_DIR = PROJECT_ROOT / "ml" / "saved_models" / "production"


@pytest.mark.parametrize(
    "model_key",
    [
        "pu_bagging_random_forest",
        "pu_bagging_decision_tree",
        "isolation_forest",
        "frequency_baseline",
    ],
)
def test_production_model_and_metadata_loading(model_key: str):
    predictor = AuthSuspicionPredictor(model_key=model_key, version="1.0.0", production_dir=PROD_DIR)
    assert predictor.metadata["model_version"] == "1.0.0"
    assert predictor.metadata["feature_count"] == 40
    assert len(predictor.feature_schema["transformed_feature_names"]) == 40


def test_inference_batch_ranking_unknown_categories_and_reproducibility():
    predictor = AuthSuspicionPredictor(model_key="pu_bagging_random_forest", version="1.0.0", production_dir=PROD_DIR)

    batch = [
        {
            "record_id": "rec_kerb",
            "event_time": 100,
            "source_user_domain": "C10$@DOM1",
            "source_computer": "C10",
            "dest_computer": "C10",
            "auth_type": "Kerberos",
            "logon_type": "Network",
            "auth_orientation": "LogOn",
            "success_or_failure": "Success",
        },
        {
            "record_id": "rec_ntlm_fail",
            "event_time": 200,
            "source_user_domain": "U99@DOM1",
            "source_computer": "C20",
            "dest_computer": "C30",
            "auth_type": "NTLM",
            "logon_type": "?",
            "auth_orientation": "BRAND_NEW_UNSEEN_ORIENTATION",
            "success_or_failure": "Fail",
        },
    ]

    res1 = predictor.predict(batch)
    res2 = predictor.predict(batch)
    assert res1 == res2
    assert len(res1) == 2
    assert [r["ranking"] for r in res1] == [1, 2]
    assert res1[0]["record_id"] == "rec_ntlm_fail"
    assert res1[0]["risk_category"] in ("LOW", "MEDIUM", "HIGH")
    assert res1[0]["model_version"] == "1.0.0"
    assert len(res1[0]["explanation"]) >= 1
    assert any("not a calibrated attack probability" in lim for lim in res1[0]["limitations"])


def test_inference_validation_errors_and_version_mismatch():
    predictor = AuthSuspicionPredictor(model_key="pu_bagging_decision_tree", version="1.0.0", production_dir=PROD_DIR)

    with pytest.raises(ValueError, match="non-empty list"):
        predictor.predict([])

    with pytest.raises(ValueError, match="missing required field"):
        predictor.predict([{"event_time": 10, "auth_type": "NTLM"}])

    with pytest.raises(ValueError, match="invalid 'event_time'"):
        predictor.predict([
            {
                "event_time": "not_an_int",
                "auth_type": "NTLM",
                "logon_type": "Network",
                "auth_orientation": "LogOn",
                "success_or_failure": "Success",
            }
        ])

    with pytest.raises(ValueError, match="Version mismatch"):
        AuthSuspicionPredictor(model_key="pu_bagging_decision_tree", version="9.9.9", production_dir=PROD_DIR)
