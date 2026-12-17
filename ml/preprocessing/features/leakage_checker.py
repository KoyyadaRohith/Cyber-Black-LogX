"""Automated data leakage checker for engineered feature dictionaries."""

from typing import Any

FORBIDDEN_LEAKAGE_KEYS = {
    "sigma_rules",
    "rules",
    "rule_count",
    "scenario",
    "attack",
    "attackconsole_event",
    "vmconsole_message",
    "label",
    "label_source",
    "label_confidence",
    "evidence_type",
    "correlation_method",
    "correlation_reference",
    "source_computer",
    "dest_computer",
    "hostname",
    "source_user_domain",
    "dest_user_domain",
}


def validate_no_leakage(feature_dict: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify that an engineered feature dictionary contains no forbidden leakage keys."""
    violations = sorted(k for k in feature_dict.keys() if k in FORBIDDEN_LEAKAGE_KEYS)
    return len(violations) == 0, violations
