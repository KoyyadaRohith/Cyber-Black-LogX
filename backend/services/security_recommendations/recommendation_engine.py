"""Phase 06 Security Recommendation Engine.

Generates explainable, evidence-backed investigation and remediation
recommendations from Phase 05 alerts or detection/assessment records without
modifying the original Phase 05 data.
"""

from typing import Any

from services.security_recommendations.recommendation_formatter import format_recommendation
from services.security_recommendations.recommendation_rules import RECOMMENDATION_RULES

VALID_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class SecurityRecommendationEngine:
    """Modular, evidence-based security recommendation service."""

    def _validate_input(self, item: dict[str, Any]) -> None:
        if not isinstance(item, dict):
            raise ValueError(f"Alert/detection must be a dict, got {type(item).__name__}.")
        if "risk_level" not in item or item["risk_level"] not in VALID_RISK_LEVELS:
            raise ValueError(
                f"Invalid or missing 'risk_level': {item.get('risk_level')}. "
                f"Must be one of {VALID_RISK_LEVELS}."
            )
        if not item.get("alert_id") and not item.get("record_id"):
            raise ValueError("Input must contain 'alert_id' or 'record_id'.")

    def recommend(self, alert_or_assessment: dict[str, Any]) -> dict[str, Any]:
        """Generate a structured recommendation for a single Phase 05 alert or assessment."""
        self._validate_input(alert_or_assessment)

        alert_id = str(alert_or_assessment.get("alert_id") or alert_or_assessment.get("record_id"))
        timestamp = alert_or_assessment.get("event_timestamp")
        if timestamp is None:
            timestamp = alert_or_assessment.get("event_time")

        risk_level = str(alert_or_assessment["risk_level"])
        analyst_status = str(alert_or_assessment.get("analyst_status") or "PENDING_REVIEW")

        # Collect detected patterns from either alert or assessment schema without fabricating
        patterns: list[str] = []
        for key in ("all_detected_patterns", "detected_patterns"):
            val = alert_or_assessment.get(key)
            if isinstance(val, list):
                patterns = [str(p) for p in val]
                break
        if not patterns and alert_or_assessment.get("detection_category"):
            patterns = [str(alert_or_assessment["detection_category"])]

        supporting_evidence = alert_or_assessment.get("supporting_evidence")
        if supporting_evidence is None:
            supporting_evidence = alert_or_assessment.get("evidence")
        if not isinstance(supporting_evidence, list):
            supporting_evidence = []

        matched_rules: list[dict[str, Any]] = []
        for pat in patterns:
            if pat in RECOMMENDATION_RULES:
                matched_rules.append(RECOMMENDATION_RULES[pat])

        # Check model disagreement flag if present
        disagreement = bool(
            alert_or_assessment.get("model_disagreement")
            or (alert_or_assessment.get("model_results") or {}).get("model_disagreement")
        )
        if disagreement:
            matched_rules.append(RECOMMENDATION_RULES["MODEL_DISAGREEMENT"])

        if not matched_rules:
            matched_rules.append(RECOMMENDATION_RULES["BASELINE_ROUTINE"])

        return format_recommendation(
            alert_id=alert_id,
            timestamp=timestamp,
            risk_level=risk_level,
            matched_rules=matched_rules,
            supporting_evidence=supporting_evidence,
            analyst_status=analyst_status,
        )

    def recommend_batch(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Generate recommendations for a non-empty batch of Phase 05 alerts or assessments."""
        if not isinstance(items, list) or len(items) == 0:
            raise ValueError("Input batch must be a non-empty list of alerts or assessments.")
        return [self.recommend(item) for item in items]
