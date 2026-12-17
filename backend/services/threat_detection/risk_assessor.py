"""Phase 05 Risk Assessment Engine.

Translates multi-model detection results and supporting behavioral evidence
into operational investigation priorities (LOW, MEDIUM, HIGH, CRITICAL).
Never auto-confirms security incidents.
"""

from typing import Any


class RiskAssessmentEngine:
    """Assess investigation priority from multi-model detection findings."""

    RECOMMENDED_ACTIONS = {
        "CRITICAL": "Escalate for immediate SOC Tier-2 investigation; isolate/audit source and destination hosts and verify user session legitimacy.",
        "HIGH": "Review the authentication activity promptly, inspect prior 300s host activity, and validate the source host and user account.",
        "MEDIUM": "Queue for SOC analyst triage and correlate with adjacent network flow or DNS records.",
        "LOW": "Retain in baseline telemetry; no immediate escalation required unless corroborated by external alerts.",
    }

    def assess(self, detection: dict[str, Any]) -> dict[str, Any]:
        """Compute operational risk level, evidence strength, and recommended action."""
        mr = detection["model_results"]
        rf_tier = mr["random_forest_tier"]
        iso_tier = mr["isolation_forest_tier"]
        freq_tier = mr["frequency_baseline_tier"]
        evidence = detection.get("evidence", [])

        behavioral_evidence_count = sum(
            1
            for e in evidence
            if e["feature"] not in ("isolation_forest_tier", "frequency_baseline_tier")
        )

        # Determine evidence strength
        if "INVALID" in (rf_tier, iso_tier, freq_tier):
            evidence_strength = "INDETERMINATE"
        elif rf_tier in ("MEDIUM", "HIGH") and iso_tier in ("MEDIUM", "HIGH"):
            evidence_strength = "STRONG_MULTI_MODEL"
        elif rf_tier in ("MEDIUM", "HIGH") or iso_tier in ("MEDIUM", "HIGH"):
            evidence_strength = "MODERATE_SINGLE_MODEL"
        elif freq_tier in ("MEDIUM", "HIGH") or behavioral_evidence_count > 0:
            evidence_strength = "CONTEXTUAL_ONLY"
        else:
            evidence_strength = "BASELINE"

        # Determine operational investigation priority (NOT attack probability)
        if rf_tier == "HIGH" and iso_tier == "HIGH" and behavioral_evidence_count >= 2:
            risk_level = "CRITICAL"
        elif (
            rf_tier == "HIGH"
            or (rf_tier == "MEDIUM" and iso_tier == "HIGH")
            or (iso_tier == "HIGH" and behavioral_evidence_count >= 2)
        ):
            risk_level = "HIGH"
        elif (
            rf_tier == "MEDIUM"
            or iso_tier in ("MEDIUM", "HIGH")
            or freq_tier == "HIGH"
            or "INVALID" in (rf_tier, iso_tier, freq_tier)
        ):
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "record_id": detection["record_id"],
            "detection_status": detection["detection_status"],
            "risk_level": risk_level,
            "evidence_strength": evidence_strength,
            "model_results": {
                "random_forest_suspicion_score": mr["random_forest_suspicion_score"],
                "isolation_forest_anomaly_score": mr["isolation_forest_anomaly_score"],
                "frequency_baseline_score": mr["frequency_baseline_score"],
                "model_disagreement": mr["model_disagreement"],
            },
            "detected_patterns": detection["detected_patterns"],
            "evidence": evidence,
            "recommended_action": self.RECOMMENDED_ACTIONS[risk_level],
            "limitations": detection["limitations"],
            "analyst_status": "PENDING_REVIEW",
        }

    def assess_batch(self, detections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Assess a batch of detection outputs."""
        return [self.assess(d) for d in detections]
