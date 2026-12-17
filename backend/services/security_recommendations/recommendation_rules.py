"""Explainable, evidence-based security recommendation rules (Phase 06).

Every rule maps strictly to supported Phase 05 detection categories or
model disagreement signals. Remediation actions always require analyst
validation and proper authorization.
"""

from typing import Any

PRIORITY_DESCRIPTIONS = {
    "LOW": "LOW — Routine monitoring and verification.",
    "MEDIUM": "MEDIUM — Investigate the suspicious activity.",
    "HIGH": "HIGH — Prioritize investigation and validate related activity.",
    "CRITICAL": "CRITICAL — Urgent analyst investigation and escalation.",
}

DEFAULT_LIMITATIONS = [
    "Suspicious detection status does not represent a confirmed compromise.",
    "PU suspicion scores and anomaly scores are not calibrated attack probabilities.",
    "Known-positive LANL training records are concentrated in NTLM authentication; unlabeled records are not confirmed benign.",
]

RECOMMENDATION_RULES: dict[str, dict[str, Any]] = {
    "NTLM-related suspicious authentication": {
        "rule_id": "REC-001",
        "rule_name": "NTLM Suspicious Authentication Investigation",
        "detection_condition": "auth_type == 'NTLM' and PU Random Forest tier in ('MEDIUM', 'HIGH')",
        "recommendation_title": "Investigate NTLM-Related Suspicious Authentication",
        "reason": "NTLM authentication matched elevated PU suspicion ranking patterns.",
        "investigation_steps": [
            "Verify whether the NTLM authentication attempt was expected for the user or service.",
            "Review the source and destination computer context around the event timestamp.",
            "Check adjacent authentication events for repeated failures or unusual logon orientations.",
        ],
        "recommended_actions": [
            "Validate the account owner and business justification for NTLM usage.",
            "Consider credential reset or temporary account restriction only after analyst validation and proper authorization.",
        ],
        "prevention_guidance": [
            "Audit legacy NTLM dependencies and prefer Kerberos authentication where operationally feasible.",
            "Enforce least-privilege logon restrictions on sensitive hosts.",
        ],
    },
    "Unusual destination diversity": {
        "rule_id": "REC-002",
        "rule_name": "Elevated Destination Host Diversity Investigation",
        "detection_condition": "src_unique_dest_300s >= 3 in prior 300s causal window",
        "recommendation_title": "Investigate Unusual Source-to-Destination Fan-Out",
        "reason": "The source host authenticated to multiple distinct destination hosts within a 300-second window.",
        "investigation_steps": [
            "Review the source computer's recent destination history within the 300-second window.",
            "Determine whether multi-host access is expected administrative or automated service behavior.",
            "Correlate adjacent authentication events for lateral movement or scanning patterns.",
        ],
        "recommended_actions": [
            "Confirm whether the source host is an authorized management or jump server.",
            "Escalate host containment or access restriction only after analyst validation and authorization.",
        ],
        "prevention_guidance": [
            "Restrict workstation-to-workstation authentication and segment administrative jump hosts.",
        ],
    },
    "Unusual authentication frequency": {
        "rule_id": "REC-003",
        "rule_name": "Elevated Authentication Frequency Investigation",
        "detection_condition": "src_auth_count_300s >= 10 or src_failed_auth_count_300s >= 3",
        "recommendation_title": "Investigate Elevated Authentication or Failure Frequency",
        "reason": "The source computer exhibited elevated authentication volume or repeated failures in the prior 300-second window.",
        "investigation_steps": [
            "Inspect the sequence of authentication successes and failures for the source host.",
            "Check whether an automated script, misconfigured service, or credential-guessing attempt caused the burst.",
        ],
        "recommended_actions": [
            "Verify service health or misconfigured credentials with the system owner.",
            "Apply account lockout or rate-limiting controls only after analyst validation and authorization.",
        ],
        "prevention_guidance": [
            "Configure threshold-based alerting on repeated authentication failures and monitor service account health.",
        ],
    },
    "Unusual source-to-destination activity": {
        "rule_id": "REC-004",
        "rule_name": "Unusual Source-to-Destination Context Investigation",
        "detection_condition": "is_anonymous_logon == 1 or (is_auth_failure == 1 and logon_type == 'Network')",
        "recommendation_title": "Investigate Unusual Source-to-Destination Authentication Context",
        "reason": "ANONYMOUS LOGON activity or failed Network logon context was observed.",
        "investigation_steps": [
            "Verify whether anonymous or network logon attempts are permitted on the destination host.",
            "Review source and destination host logs around the event timestamp.",
        ],
        "recommended_actions": [
            "Validate with host administrators whether anonymous access is required by legacy services.",
            "Disable unnecessary anonymous logon permissions only after change-control authorization.",
        ],
        "prevention_guidance": [
            "Restrict anonymous network logons via group policy where not required.",
        ],
    },
    "Anomalous authentication behavior": {
        "rule_id": "REC-005",
        "rule_name": "Unsupervised Anomaly Deviation Investigation",
        "detection_condition": "Isolation Forest tier in ('MEDIUM', 'HIGH')",
        "recommendation_title": "Investigate Anomalous Authentication Behavior (Isolation Forest)",
        "reason": "The unsupervised Isolation Forest model flagged this event as deviating from the unlabeled training baseline.",
        "investigation_steps": [
            "Inspect the supporting feature values that differ from typical baseline authentication patterns.",
            "Correlate the event with adjacent network flow or DNS telemetry if available.",
        ],
        "recommended_actions": [
            "Perform manual analyst triage before taking any containment action, as unsupervised anomalies may reflect rare benign administration.",
        ],
        "prevention_guidance": [
            "Document recurring benign administrative anomalies to refine future SOC triage baselines.",
        ],
    },
    "Unusual authentication patterns": {
        "rule_id": "REC-006",
        "rule_name": "Statistical Rarity Pattern Investigation",
        "detection_condition": "Frequency Baseline tier in ('MEDIUM', 'HIGH')",
        "recommendation_title": "Review Statistically Rare Authentication Pattern",
        "reason": "The statistical frequency baseline identified an uncommon combination of authentication attributes.",
        "investigation_steps": [
            "Check whether the authentication type, logon type, or orientation is rare for this environment.",
            "Verify if recent system or policy changes explain the uncommon attribute combination.",
        ],
        "recommended_actions": [
            "Log for routine analyst verification; avoid punitive remediation based solely on statistical rarity.",
        ],
        "prevention_guidance": [
            "Maintain an inventory of approved authentication mechanisms across host groups.",
        ],
    },
    "MODEL_DISAGREEMENT": {
        "rule_id": "REC-007",
        "rule_name": "Model Disagreement Review",
        "detection_condition": "PU Random Forest tier != Isolation Forest tier",
        "recommendation_title": "Review Model Disagreement Between Random Forest and Isolation Forest",
        "reason": "PU-Bagging Random Forest and Isolation Forest assigned different suspicion/anomaly tiers.",
        "investigation_steps": [
            "Identify which model scored the event higher (PU Random Forest vs unsupervised Isolation Forest).",
            "Review the underlying behavioral evidence rather than automatically increasing severity due to disagreement alone.",
            "For non-NTLM events flagged only by Isolation Forest, verify whether novel non-NTLM behavior is occurring.",
        ],
        "recommended_actions": [
            "Record analyst disposition after review to support future evaluation.",
        ],
        "prevention_guidance": [
            "Maintain both PU and unsupervised detectors in parallel to mitigate NTLM-only label bias.",
        ],
    },
    "BASELINE_ROUTINE": {
        "rule_id": "REC-000",
        "rule_name": "Routine Baseline Monitoring",
        "detection_condition": "risk_level == 'LOW' and no elevated detection categories matched",
        "recommendation_title": "Routine Monitoring and Telemetry Retention",
        "reason": "No elevated suspicion or behavioral anomaly rules were triggered above baseline thresholds.",
        "investigation_steps": [
            "Retain event in standard audit logs; no immediate manual investigation required unless correlated with external alerts.",
        ],
        "recommended_actions": [
            "Continue routine monitoring without disruptive remediation.",
        ],
        "prevention_guidance": [
            "Maintain baseline logging coverage and periodic threshold reviews.",
        ],
    },
}
