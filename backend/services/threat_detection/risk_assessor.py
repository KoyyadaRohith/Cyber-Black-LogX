"""Phase 05 Risk Assessment Engine.

Translates multi-model detection results and supporting behavioral evidence
into operational investigation priorities (LOW, MEDIUM, HIGH, CRITICAL).
Never auto-confirms security incidents.
"""

from typing import Any


RISK_METHODOLOGY_VERSION = "v2.0.0"

_OUT_OF_DOMAIN_LABELS = {"firewall", "web", "dns", "http", "https", "network"}


def infer_domain_applicability(source_label: str | None = None) -> str:
    """Determine whether LANL authentication ML models apply directly to the log domain."""
    norm = str(source_label or "").strip().lower()
    if any(tok in norm for tok in _OUT_OF_DOMAIN_LABELS):
        return "OUT_OF_DOMAIN"
    return "APPLICABLE"


class RiskAssessmentEngine:
    """Assess operational investigation priority from multi-model detection findings using one composite formula."""

    METHODOLOGY_VERSION = RISK_METHODOLOGY_VERSION

    RECOMMENDED_ACTIONS = {
        "CRITICAL": "Escalate for immediate SOC Tier-2 investigation; isolate/audit source and destination hosts and verify user session legitimacy.",
        "HIGH": "Review the authentication activity promptly, inspect prior 300s host activity, and validate the source host and user account.",
        "MEDIUM": "Queue for SOC analyst triage and correlate with adjacent network flow or DNS records.",
        "LOW": "Retain in baseline telemetry; no immediate escalation required unless corroborated by external alerts.",
    }

    @staticmethod
    def map_score_to_level(composite_score: float) -> str:
        """Authoritative centralized 0-100 composite score to risk-level mapping."""
        score = float(composite_score)
        if score >= 75.0:
            return "CRITICAL"
        if score >= 50.0:
            return "HIGH"
        if score >= 25.0:
            return "MEDIUM"
        return "LOW"

    @classmethod
    def compute_composite_score(
        cls,
        *,
        rf_score: float | None,
        rf_tier: str,
        iso_tier: str,
        freq_tier: str,
        behavioral_evidence_count: int,
        domain_applicability: str = "APPLICABLE",
    ) -> tuple[float, dict[str, float]]:
        """Compute deterministic 0-100 composite risk score and factor breakdown."""
        rf_val = 0.0
        if rf_tier != "INVALID" and rf_score is not None:
            try:
                rf_val = max(0.0, min(1.0, float(rf_score)))
            except (TypeError, ValueError):
                rf_val = 0.0
        rf_component = round(rf_val * 50.0, 2)

        if domain_applicability == "OUT_OF_DOMAIN":
            iso_component = 0.0
            freq_component = 0.0
        else:
            iso_component = 25.0 if iso_tier == "HIGH" else (14.0 if iso_tier == "MEDIUM" else 0.0)
            freq_component = 10.0 if freq_tier == "HIGH" else (5.0 if freq_tier == "MEDIUM" else 0.0)

        evidence_component = round(min(15.0, max(0, int(behavioral_evidence_count)) * 5.0), 2)
        raw_total = rf_component + iso_component + freq_component + evidence_component
        # Indeterminate/INVALID model scores must never silently classify as LOW (<25.0)
        if "INVALID" in (rf_tier, iso_tier, freq_tier) and raw_total < 25.0:
            raw_total = 25.0
        composite = round(min(100.0, raw_total), 1)
        breakdown = {
            "rf_component": rf_component,
            "iso_component": iso_component,
            "freq_component": freq_component,
            "evidence_component": evidence_component,
        }
        return composite, breakdown

    def assess(self, detection: dict[str, Any], domain_applicability: str = "APPLICABLE") -> dict[str, Any]:
        """Compute composite risk score, centralized risk level, evidence strength, and recommended action."""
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
        elif domain_applicability == "OUT_OF_DOMAIN":
            evidence_strength = "CONTEXTUAL_ONLY" if behavioral_evidence_count > 0 else "BASELINE"
        elif rf_tier in ("MEDIUM", "HIGH") and iso_tier in ("MEDIUM", "HIGH"):
            evidence_strength = "STRONG_MULTI_MODEL"
        elif rf_tier in ("MEDIUM", "HIGH") or iso_tier in ("MEDIUM", "HIGH"):
            evidence_strength = "MODERATE_SINGLE_MODEL"
        elif freq_tier in ("MEDIUM", "HIGH") or behavioral_evidence_count > 0:
            evidence_strength = "CONTEXTUAL_ONLY"
        else:
            evidence_strength = "BASELINE"

        composite_score, score_breakdown = self.compute_composite_score(
            rf_score=mr.get("random_forest_suspicion_score"),
            rf_tier=rf_tier,
            iso_tier=iso_tier,
            freq_tier=freq_tier,
            behavioral_evidence_count=behavioral_evidence_count,
            domain_applicability=domain_applicability,
        )
        risk_level = self.map_score_to_level(composite_score)

        raw_status = str(detection.get("detection_status") or "BASELINE").upper()
        if raw_status == "INDETERMINATE" or "INVALID" in (rf_tier, iso_tier, freq_tier):
            reconciled_status = "INDETERMINATE"
        elif risk_level in ("MEDIUM", "HIGH", "CRITICAL"):
            reconciled_status = "SUSPICIOUS"
        else:
            reconciled_status = "BASELINE"

        return {
            "record_id": detection["record_id"],
            "detection_status": reconciled_status,
            "composite_risk_score": composite_score,
            "risk_methodology_version": self.METHODOLOGY_VERSION,
            "domain_applicability": domain_applicability,
            "score_breakdown": score_breakdown,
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

    def assess_batch(
        self,
        detections: list[dict[str, Any]],
        domain_applicability: str = "APPLICABLE",
    ) -> list[dict[str, Any]]:
        """Assess a batch of detection outputs."""
        return [self.assess(d, domain_applicability=domain_applicability) for d in detections]
