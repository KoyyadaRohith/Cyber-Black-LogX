"""Phase 05 Alert Record Preparation (without Supabase persistence)."""

from datetime import datetime, timezone
import hashlib
from typing import Any


def _deterministic_alert_id(
    event_time: int,
    source_computer: str | None,
    dest_computer: str | None,
    category: str,
    model_version: str,
) -> str:
    raw = f"{event_time}|{source_computer or ''}|{dest_computer or ''}|{category}|{model_version}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"cbl-alert-{digest}"


def build_alert_records(
    detections: list[dict[str, Any]],
    assessments: list[dict[str, Any]],
    include_low: bool = False,
) -> list[dict[str, Any]]:
    """Build structured SOC alert records from paired detections and risk assessments."""
    created_at = datetime.now(timezone.utc).isoformat()
    alerts: list[dict[str, Any]] = []

    for det, risk in zip(detections, assessments):
        if not include_low and risk["risk_level"] == "LOW":
            continue

        patterns = det.get("detected_patterns") or []
        primary_category = patterns[0] if patterns else "Baseline telemetry observation"
        meta = det.get("model_metadata") or {}
        model_name = meta.get("primary_model", "PU-Bagging Random Forest")
        model_version = meta.get("model_version", "1.0.0")

        alert_id = _deterministic_alert_id(
            event_time=det["event_time"],
            source_computer=det.get("source_computer"),
            dest_computer=det.get("dest_computer"),
            category=primary_category,
            model_version=model_version,
        )

        alerts.append(
            {
                "alert_id": alert_id,
                "record_id": det["record_id"],
                "event_timestamp": det["event_time"],
                "source_computer": det.get("source_computer"),
                "dest_computer": det.get("dest_computer"),
                "source_user_domain": det.get("source_user_domain"),
                "detection_category": primary_category,
                "all_detected_patterns": patterns,
                "suspicion_score": risk["model_results"]["random_forest_suspicion_score"],
                "anomaly_score": risk["model_results"]["isolation_forest_anomaly_score"],
                "detection_status": risk.get("detection_status", det.get("detection_status", "BASELINE")),
                "risk_level": risk["risk_level"],
                "evidence_strength": risk["evidence_strength"],
                "supporting_evidence": risk["evidence"],
                "recommended_action": risk["recommended_action"],
                "model_name": model_name,
                "model_version": model_version,
                "analyst_status": "PENDING_REVIEW",
                "created_at": created_at,
            }
        )

    return alerts
