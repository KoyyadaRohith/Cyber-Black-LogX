"""Phase 04.6 Reusable Authentication Suspicion Inference Service.

Loads versioned production models, metadata, feature schema, and the fitted
preprocessing pipeline from ml/saved_models/production/. Never retrains or
fits preprocessing on inference inputs.
"""

import json
import logging
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from ml.preprocessing.auth_feature_engineering import (
    ALL_RAW_FEATURE_COLUMNS,
    compute_causal_auth_features,
)

logger = logging.getLogger("cyber_black_logx.inference")

REQUIRED_INPUT_FIELDS = (
    "event_time",
    "auth_type",
    "logon_type",
    "auth_orientation",
    "success_or_failure",
)


class AuthSuspicionPredictor:
    """Reusable inference service for LANL-format authentication records."""

    def __init__(
        self,
        model_key: str = "pu_bagging_random_forest",
        version: str = "1.0.0",
        production_dir: Path | None = None,
        preprocessor: Any = None,
    ) -> None:
        if production_dir is None:
            production_dir = Path(__file__).resolve().parents[1] / "saved_models" / "production"
        self.production_dir = Path(production_dir)
        self.model_key = model_key
        self.version = version

        registry_path = self.production_dir / "registry.json"
        if not registry_path.exists():
            raise FileNotFoundError(f"Model registry not found: {registry_path}")
        registry = json.loads(registry_path.read_text(encoding="utf-8"))

        if model_key not in registry.get("models", {}):
            raise ValueError(f"Unknown model_key '{model_key}'. Available: {list(registry.get('models', {}).keys())}")
        entry = registry["models"][model_key]
        if entry.get("version") != version:
            raise ValueError(f"Version mismatch for '{model_key}': requested {version}, available {entry.get('version')}")

        self.metadata = json.loads((self.production_dir / entry["metadata_file"]).read_text(encoding="utf-8"))
        self.feature_schema = json.loads((self.production_dir / entry["feature_schema_file"]).read_text(encoding="utf-8"))
        self.preprocessor = (
            preprocessor
            if preprocessor is not None
            else joblib.load(self.production_dir / entry["preprocessor_file"])
        )
        self.model = joblib.load(self.production_dir / entry["model_file"])
        self.thresholds = self.metadata["suspicion_thresholds"]

    def validate_records(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Validate non-empty batch, required fields, and basic types."""
        if not isinstance(records, list) or len(records) == 0:
            raise ValueError("Input records must be a non-empty list of dictionaries.")

        validated: list[dict[str, Any]] = []
        for idx, rec in enumerate(records):
            if not isinstance(rec, dict):
                raise ValueError(f"Record at index {idx} must be a dict, got {type(rec).__name__}.")
            for req in REQUIRED_INPUT_FIELDS:
                if req not in rec or rec[req] is None:
                    raise ValueError(f"Record at index {idx} is missing required field '{req}'.")

            try:
                ev_time = int(rec["event_time"])
                if ev_time < 0:
                    raise ValueError("negative event_time")
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Record at index {idx} has invalid 'event_time': {rec.get('event_time')}") from exc

            for str_field in ("auth_type", "logon_type", "auth_orientation", "success_or_failure"):
                if not isinstance(rec[str_field], str) or not rec[str_field].strip():
                    raise ValueError(f"Record at index {idx} field '{str_field}' must be a non-empty string.")

            norm = dict(rec)
            norm["event_time"] = ev_time
            if norm["auth_type"].strip() == "?":
                norm["auth_type"] = "UNKNOWN"
                norm["auth_type_is_unknown"] = True
            else:
                norm.setdefault("auth_type_is_unknown", norm["auth_type"].strip() == "UNKNOWN")

            if norm["logon_type"].strip() == "?":
                norm["logon_type"] = "UNKNOWN"
                norm["logon_type_is_unknown"] = True
            else:
                norm.setdefault("logon_type_is_unknown", norm["logon_type"].strip() == "UNKNOWN")

            norm.setdefault("record_id", f"record_{idx:04d}")
            validated.append(norm)
        return validated

    def _classify_suspicion(self, score: float) -> str:
        if score is None:
            return "INVALID"
        try:
            val = float(score)
        except (TypeError, ValueError):
            return "INVALID"
        if not math.isfinite(val):
            return "INVALID"
        if val >= float(self.thresholds["high"]):
            return "HIGH"
        if val >= float(self.thresholds["medium"]):
            return "MEDIUM"
        return "LOW"

    def _build_explanation(self, raw_row: dict[str, Any]) -> list[str]:
        """Build evidence-based explanation strictly from observed feature values."""
        reasons: list[str] = []
        if raw_row["auth_type"] == "NTLM":
            reasons.append("Authentication uses NTLM protocol")
        if raw_row["is_auth_failure"] == 1:
            reasons.append("Authentication failure observed")
        if raw_row["is_anonymous_logon"] == 1:
            reasons.append("ANONYMOUS LOGON source account")
        if raw_row["is_machine_account_src"] == 0:
            reasons.append("Non-machine user account source")
        if raw_row["src_unique_dest_300s"] >= 3:
            reasons.append(f"High 300s destination diversity ({int(raw_row['src_unique_dest_300s'])} hosts)")
        if raw_row["src_failed_auth_count_300s"] >= 3:
            reasons.append(f"Elevated 300s failure count ({int(raw_row['src_failed_auth_count_300s'])})")
        if not reasons:
            reasons.append("Baseline authentication feature profile")
        return reasons

    def predict(self, records: list[dict[str, Any]], window_seconds: int = 300) -> list[dict[str, Any]]:
        """Score, rank, and explain a batch of authentication records."""
        validated = self.validate_records(records)
        # Keep original index to map rankings back cleanly after chronological sorting
        indexed = list(enumerate(validated))
        indexed.sort(key=lambda pair: pair[1]["event_time"])
        sorted_records = [pair[1] for pair in indexed]

        raw_df = compute_causal_auth_features(sorted_records, window_seconds=window_seconds)
        X = self.preprocessor.transform(raw_df[ALL_RAW_FEATURE_COLUMNS]).astype(np.float32)

        if self.model_key == "frequency_baseline":
            raw_scores = self.model.score_samples(X)
        elif self.model_key == "isolation_forest":
            raw_scores = -self.model.decision_function(X)
        else:
            raw_scores = self.model.predict_pu_score(X)

        # Compute descending rank (1 = highest suspicion score)
        order = np.argsort(-raw_scores, kind="mergesort")
        ranks = np.empty(len(raw_scores), dtype=int)
        ranks[order] = np.arange(1, len(raw_scores) + 1)

        results: list[dict[str, Any]] = []
        for i, rec in enumerate(sorted_records):
            score_val = round(float(raw_scores[i]), 6)
            raw_row = raw_df.iloc[i].to_dict()
            results.append(
                {
                    "record_id": str(rec["record_id"]),
                    "model_name": self.metadata["model_name"],
                    "model_version": self.version,
                    "suspicion_score": score_val,
                    "ranking": int(ranks[i]),
                    "risk_category": self._classify_suspicion(score_val),
                    "explanation": self._build_explanation(raw_row),
                    "limitations": self.metadata["known_limitations"],
                }
            )

        logger.info(
            "Inference completed: model=%s version=%s batch_size=%d",
            self.model_key,
            self.version,
            len(results),
        )
        # Return sorted by ranking ascending (most suspicious first)
        results.sort(key=lambda r: r["ranking"])
        return results
