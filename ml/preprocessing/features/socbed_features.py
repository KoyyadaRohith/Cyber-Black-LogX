"""Leakage-free feature extraction for SOCBED Windows and Syslog records.

Strictly excludes Sigma rule names, attackconsole metadata, and scenario names.
"""

from typing import Any


def extract_socbed_windows_features(record: dict[str, Any]) -> dict[str, Any]:
    """Extract ML-safe features from a cleaned SOCBED Winlogbeat record."""
    return {
        "event_id": record.get("event_id"),
        "provider_name": record.get("provider_name") or "UNKNOWN",
        "log_level": record.get("log_level") or "UNKNOWN",
        "has_user": 1 if record.get("user_name") else 0,
        "has_process": 1 if record.get("process_name") else 0,
        "process_name": record.get("process_name") or "NONE",
        "has_network_src": 1 if record.get("source_ip") else 0,
        "has_network_dst": 1 if record.get("dest_ip") else 0,
        "network_protocol": record.get("network_protocol") or "NONE",
    }


def extract_socbed_syslog_features(record: dict[str, Any]) -> dict[str, Any]:
    """Extract ML-safe features from a cleaned SOCBED Syslog record."""
    msg = record.get("message") or ""
    return {
        "program": record.get("program") or "UNKNOWN",
        "has_pid": 1 if record.get("pid") is not None else 0,
        "facility": record.get("facility"),
        "severity": record.get("severity"),
        "severity_label": record.get("severity_label") or "UNKNOWN",
        "message_length": len(msg),
    }
