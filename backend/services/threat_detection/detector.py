"""Phase 05 Threat Detection Engine.

Reuses the production model registry (PU-Bagging Random Forest, Isolation Forest,
and Frequency Baseline) and strict < event_time causal feature engineering.
Keeps individual model scores and model disagreement explicit.
"""

import math
import os
from pathlib import Path
from typing import Any

import numpy as np

from ml.inference.auth_predictor import AuthSuspicionPredictor
from ml.preprocessing.auth_feature_engineering import (
    ALL_RAW_FEATURE_COLUMNS,
    compute_causal_auth_features,
)


class ThreatDetectionEngine:
    """Multi-model threat detection engine for LANL-format authentication logs."""

    def __init__(self, production_dir: Path | None = None, version: str = "1.0.0") -> None:
        if production_dir is None:
            env_dir = os.getenv("ML_PRODUCTION_DIR", "").strip()
            production_dir = (
                Path(env_dir)
                if env_dir
                else Path(__file__).resolve().parents[3] / "ml" / "saved_models" / "production"
            )
        self.production_dir = Path(production_dir)
        self.version = version

        self.rf_predictor = AuthSuspicionPredictor("pu_bagging_random_forest", version, self.production_dir)
        shared_preprocessor = self.rf_predictor.preprocessor
        self.iso_predictor = AuthSuspicionPredictor(
            "isolation_forest", version, self.production_dir, preprocessor=shared_preprocessor
        )
        self.freq_predictor = AuthSuspicionPredictor(
            "frequency_baseline", version, self.production_dir, preprocessor=shared_preprocessor
        )

    @staticmethod
    def _tier(score: float, thresholds: dict[str, float]) -> str:
        if score is None:
            return "INVALID"
        try:
            val = float(score)
        except (TypeError, ValueError):
            return "INVALID"
        if not math.isfinite(val):
            return "INVALID"
        if val >= float(thresholds["high"]):
            return "HIGH"
        if val >= float(thresholds["medium"]):
            return "MEDIUM"
        return "LOW"

    def _extract_patterns_and_evidence(
        self,
        raw_row: dict[str, Any],
        rf_tier: str,
        iso_tier: str,
        freq_tier: str,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Derive supported detection categories and feature evidence strictly from observed values."""
        patterns: list[str] = []
        evidence: list[dict[str, Any]] = []

        if raw_row["auth_type"] == "NTLM" and rf_tier in ("MEDIUM", "HIGH"):
            patterns.append("NTLM-related suspicious authentication")
            evidence.append({
                "feature": "auth_type",
                "observed_value": "NTLM",
                "description": "NTLM authentication flagged with elevated PU suspicion score",
            })

        if raw_row["src_unique_dest_300s"] >= 3:
            patterns.append("Unusual destination diversity")
            evidence.append({
                "feature": "src_unique_dest_300s",
                "observed_value": int(raw_row["src_unique_dest_300s"]),
                "description": "High destination host diversity in prior 300s causal window",
            })

        if raw_row["src_auth_count_300s"] >= 10 or raw_row["src_failed_auth_count_300s"] >= 3:
            patterns.append("Unusual authentication frequency")
            if raw_row["src_failed_auth_count_300s"] >= 3:
                evidence.append({
                    "feature": "src_failed_auth_count_300s",
                    "observed_value": int(raw_row["src_failed_auth_count_300s"]),
                    "description": "Elevated failed authentication count in prior 300s window",
                })
            else:
                evidence.append({
                    "feature": "src_auth_count_300s",
                    "observed_value": int(raw_row["src_auth_count_300s"]),
                    "description": "Elevated total authentication frequency in prior 300s window",
                })

        if raw_row["is_anonymous_logon"] == 1 or (
            raw_row["is_auth_failure"] == 1 and raw_row["logon_type"] == "Network"
        ):
            patterns.append("Unusual source-to-destination activity")
            if raw_row["is_anonymous_logon"] == 1:
                evidence.append({
                    "feature": "is_anonymous_logon",
                    "observed_value": 1,
                    "description": "ANONYMOUS LOGON source account observed",
                })
            else:
                evidence.append({
                    "feature": "is_auth_failure",
                    "observed_value": 1,
                    "description": "Failed Network authentication observed",
                })

        if iso_tier in ("MEDIUM", "HIGH"):
            patterns.append("Anomalous authentication behavior")
            evidence.append({
                "feature": "isolation_forest_tier",
                "observed_value": iso_tier,
                "description": "Unsupervised Isolation Forest detected deviation from unlabeled baseline",
            })

        if freq_tier in ("MEDIUM", "HIGH"):
            patterns.append("Unusual authentication patterns")
            evidence.append({
                "feature": "frequency_baseline_tier",
                "observed_value": freq_tier,
                "description": "Statistical rarity baseline detected uncommon feature combination",
            })

        return patterns, evidence

    def detect(self, records: list[dict[str, Any]], window_seconds: int = 300) -> list[dict[str, Any]]:
        """Run multi-model threat detection on validated authentication records."""
        validated = self.rf_predictor.validate_records(records)
        sorted_records = sorted(validated, key=lambda r: r["event_time"])

        raw_df = compute_causal_auth_features(sorted_records, window_seconds=window_seconds)
        X = self.rf_predictor.preprocessor.transform(raw_df[ALL_RAW_FEATURE_COLUMNS]).astype(np.float32)

        rf_scores = self.rf_predictor.model.predict_pu_score(X)
        iso_scores = -self.iso_predictor.model.decision_function(X)
        freq_scores = self.freq_predictor.model.score_samples(X)

        detections: list[dict[str, Any]] = []
        for i, rec in enumerate(sorted_records):
            rf_sc = round(float(rf_scores[i]), 6)
            iso_sc = round(float(iso_scores[i]), 6)
            freq_sc = round(float(freq_scores[i]), 6)

            rf_tier = self._tier(rf_sc, self.rf_predictor.thresholds)
            iso_tier = self._tier(iso_sc, self.iso_predictor.thresholds)
            freq_tier = self._tier(freq_sc, self.freq_predictor.thresholds)

            raw_row = raw_df.iloc[i].to_dict()
            patterns, evidence = self._extract_patterns_and_evidence(raw_row, rf_tier, iso_tier, freq_tier)

            disagreement = rf_tier != iso_tier
            has_invalid_score = "INVALID" in (rf_tier, iso_tier, freq_tier)
            is_suspicious = (rf_tier in ("MEDIUM", "HIGH")) or (iso_tier in ("MEDIUM", "HIGH"))
            if has_invalid_score and not is_suspicious:
                detection_status = "INDETERMINATE"
            else:
                detection_status = "SUSPICIOUS" if is_suspicious else "BASELINE"

            detections.append(
                {
                    "record_id": str(rec["record_id"]),
                    "event_time": int(rec["event_time"]),
                    "source_computer": rec.get("source_computer"),
                    "dest_computer": rec.get("dest_computer"),
                    "source_user_domain": rec.get("source_user_domain"),
                    "detection_status": detection_status,
                    "model_results": {
                        "random_forest_suspicion_score": rf_sc,
                        "random_forest_tier": rf_tier,
                        "isolation_forest_anomaly_score": iso_sc,
                        "isolation_forest_tier": iso_tier,
                        "frequency_baseline_score": freq_sc,
                        "frequency_baseline_tier": freq_tier,
                        "model_disagreement": disagreement,
                    },
                    "detected_patterns": patterns,
                    "evidence": evidence,
                    "model_metadata": {
                        "primary_model": self.rf_predictor.metadata["model_name"],
                        "model_version": self.version,
                    },
                    "limitations": self.rf_predictor.metadata["known_limitations"],
                }
            )

        return detections
