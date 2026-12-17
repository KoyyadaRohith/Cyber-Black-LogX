"""Output formatter for Phase 06 security recommendations."""

import copy
import hashlib
from typing import Any

from services.security_recommendations.recommendation_rules import (
    DEFAULT_LIMITATIONS,
    PRIORITY_DESCRIPTIONS,
)


def _deterministic_rec_id(alert_id: str, risk_level: str, rule_ids: list[str]) -> str:
    raw = f"{alert_id}|{risk_level}|{','.join(sorted(rule_ids))}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"cbl-rec-{digest}"


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def format_recommendation(
    alert_id: str,
    timestamp: int | str | None,
    risk_level: str,
    matched_rules: list[dict[str, Any]],
    supporting_evidence: list[dict[str, Any]],
    analyst_status: str = "PENDING_REVIEW",
) -> dict[str, Any]:
    """Assemble the standardized Phase 06 recommendation output object."""
    rule_ids = [r["rule_id"] for r in matched_rules]
    titles = [r["recommendation_title"] for r in matched_rules]
    reasons = [r["reason"] for r in matched_rules]

    investigation_steps = _dedupe_preserve_order(
        [step for r in matched_rules for step in r.get("investigation_steps", [])]
    )
    recommended_actions = _dedupe_preserve_order(
        [act for r in matched_rules for act in r.get("recommended_actions", [])]
    )
    prevention_guidance = _dedupe_preserve_order(
        [prev for r in matched_rules for prev in r.get("prevention_guidance", [])]
    )

    rec_title = titles[0] if len(titles) == 1 else f"Multi-Signal Investigation ({len(titles)} rules matched)"
    combined_reason = " ".join(reasons)

    return {
        "recommendation_id": _deterministic_rec_id(alert_id, risk_level, rule_ids),
        "alert_id": alert_id,
        "timestamp": timestamp,
        "risk_level": risk_level,
        "recommendation_priority": PRIORITY_DESCRIPTIONS[risk_level],
        "recommendation_title": rec_title,
        "reason": combined_reason,
        "matched_rule_ids": rule_ids,
        "supporting_evidence": copy.deepcopy(supporting_evidence),
        "investigation_steps": investigation_steps,
        "recommended_actions": recommended_actions,
        "prevention_guidance": prevention_guidance,
        "limitations": list(DEFAULT_LIMITATIONS),
        "analyst_status": analyst_status,
    }
