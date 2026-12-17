"""Centralized Phase 03 label policy and provenance builder."""

from typing import Any

VALID_LABELS = (
    "CONFIRMED_REDTEAM_EVENT",
    "CORRELATED_ATTACK_CANDIDATE",
    "UNLABELED",
    "UNKNOWN_INSUFFICIENT_EVIDENCE",
    "CONFIRMED_BENIGN",
)


def build_label_provenance(
    label: str,
    label_source: str | None = None,
    label_confidence: str = "None",
    evidence_type: str = "none",
    correlation_method: str = "unlinked",
    correlation_reference: str | None = None,
    correlation_timestamp: str | int | None = None,
    validation_status: str = "validated",
) -> dict[str, Any]:
    """Create a standardized label provenance record."""
    if label not in VALID_LABELS:
        raise ValueError(f"Unsupported label category: {label}")
    return {
        "label": label,
        "label_source": label_source,
        "label_confidence": label_confidence,
        "evidence_type": evidence_type,
        "correlation_method": correlation_method,
        "correlation_reference": correlation_reference,
        "correlation_timestamp": correlation_timestamp,
        "validation_status": validation_status,
    }
