"""Correlation opportunity analyzer for LANL and SOCBED datasets."""

from typing import Any


def analyze_correlations() -> dict[str, Any]:
    """Document verified correlation opportunities and limitations without merging datasets."""
    return {
        "lanl_correlations": [
            {
                "sources": "auth.txt.gz <-> redteam.txt.gz",
                "matching_fields": "time, source_user_domain (user@domain), source_computer, dest_computer",
                "timestamp_compatibility": "Both use integer relative seconds starting at epoch 1.",
                "investigation_value": "High — directly links recorded red-team compromises to corresponding authentication events.",
                "limitations": "Multiple auth events may share the same second and host pair; requires exact tuple matching and careful handling of background traffic.",
            },
            {
                "sources": "auth.txt.gz <-> flows.txt.gz",
                "matching_fields": "time, source_computer, dest_computer",
                "timestamp_compatibility": "Both use integer relative seconds.",
                "investigation_value": "Medium — provides network volume/port context around authentication activity.",
                "limitations": "flows.txt.gz has no user identifier, and flow duration may span multiple seconds.",
            },
            {
                "sources": "auth.txt.gz / flows.txt.gz <-> dns.txt.gz",
                "matching_fields": "time, source_computer (and dest_computer <-> computer_resolved)",
                "timestamp_compatibility": "Both use integer relative seconds.",
                "investigation_value": "Medium — links host name resolution to subsequent connections.",
                "limitations": "DNS records lack user identifiers and domain strings are anonymized as C-identifiers.",
            },
        ],
        "socbed_correlations": [
            {
                "sources": "winlogbeat_*.jsonl <-> sigma_*.jsonl",
                "matching_fields": "event.@timestamp, event.agent.hostname / host.name, event.winlog.record_id",
                "timestamp_compatibility": "Both use UTC ISO-8601 timestamps (@timestamp).",
                "investigation_value": "High — Sigma alerts embed the triggering Winlogbeat event payload.",
                "limitations": "Sigma alerts represent rule matches, not exhaustive ground truth.",
            },
            {
                "sources": "winlogbeat_*.jsonl / syslog_*.jsonl <-> attackconsole_*.log",
                "matching_fields": "ISO-8601 timestamp window (note timezone offset +02:00 in attackconsole vs Z/UTC in JSONL)",
                "timestamp_compatibility": "Compatible after timezone normalization to UTC.",
                "investigation_value": "Medium-High — narrows down which simulation run and attack module was active during observed host logs.",
                "limitations": "Benign background activity also occurs during attack windows; timestamp overlap alone does not prove causality.",
            },
            {
                "sources": "vmconsole_*.log <-> attackconsole_*.log",
                "matching_fields": "Scenario run index (01..10) and VM role names",
                "timestamp_compatibility": "vmconsole logs lack per-line timestamps; linked by simulation run number.",
                "investigation_value": "Low-Medium — provides testbed topology and snapshot context.",
                "limitations": "No event-level timestamps in vmconsole logs.",
            },
        ],
        "cross_dataset_correlation": {
            "merge_recommended": False,
            "summary": (
                "No valid basis for merging LANL and SOCBED. LANL uses anonymized integer relative "
                "timestamps and anonymized C/U identifiers from an enterprise network, whereas SOCBED "
                "uses real 2021 UTC ISO-8601 timestamps, Windows Event/Syslog schemas, and a simulated "
                "testbed environment. Keep both datasets strictly separate."
            ),
        },
    }
