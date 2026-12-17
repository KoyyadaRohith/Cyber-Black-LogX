"""Label availability and limitations analyzer for LANL and SOCBED."""

from typing import Any


def analyze_label_availability(
    lanl_report: dict[str, Any] | None = None,
    socbed_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize explicit labels, contextual indicators, detection outputs, and unlabeled records."""
    lanl_files = (lanl_report or {}).get("files", {})
    redteam_count = (lanl_files.get("redteam.txt.gz") or {}).get("records_processed", 0)
    auth_count = (lanl_files.get("auth.txt.gz") or {}).get("records_processed", 0)
    flows_count = (lanl_files.get("flows.txt.gz") or {}).get("records_processed", 0)
    dns_count = (lanl_files.get("dns.txt.gz") or {}).get("records_processed", 0)

    socbed_cats = (socbed_report or {}).get("categories", {})
    sigma_count = (socbed_cats.get("sigma_alerts") or {}).get("records_processed", 0)
    winlog_count = (socbed_cats.get("windows_logs") or {}).get("records_processed", 0)
    syslog_count = (socbed_cats.get("syslog") or {}).get("records_processed", 0)
    attack_count = (socbed_cats.get("attack_simulation") or {}).get("lines_processed", 0)

    rows = [
        {
            "dataset": "LANL",
            "record_type": "redteam.txt.gz",
            "label_availability": "Explicit red-team event log (positive compromise indicators)",
            "evidence": f"{redteam_count:,} recorded red-team events with (time, user@domain, source_computer, dest_computer)",
            "limitations": "Records known red-team authentication compromises only; does not label every concurrent flow, DNS, or unrelated auth event.",
        },
        {
            "dataset": "LANL",
            "record_type": "auth.txt.gz",
            "label_availability": "Unlabeled (contains outcome field Success/Fail, not malicious/benign)",
            "evidence": f"{auth_count:,} inspected records; includes auth_orientation and success_or_failure",
            "limitations": "Failed logins are not necessarily attacks, and successful logins may include red-team compromises; requires careful matching with redteam.txt.gz.",
        },
        {
            "dataset": "LANL",
            "record_type": "flows.txt.gz",
            "label_availability": "Unlabeled",
            "evidence": f"{flows_count:,} inspected network flow records without class labels",
            "limitations": "No direct malicious/benign label column; cannot be naively labeled by timestamp proximity alone.",
        },
        {
            "dataset": "LANL",
            "record_type": "dns.txt.gz",
            "label_availability": "Unlabeled",
            "evidence": f"{dns_count:,} inspected DNS resolution records without class labels",
            "limitations": "Domain/computer IDs are anonymized (e.g., C5030); no malicious/benign label.",
        },
        {
            "dataset": "SOCBED",
            "record_type": "sigma_*.jsonl",
            "label_availability": "Detection outputs (Sigma rule matches, not ground-truth labels)",
            "evidence": f"{sigma_count:,} Sigma alert records with rule title, id, and severity level",
            "limitations": "Alerts are rule-based detections (may include false positives and miss false negatives); not ground-truth labels for all raw logs.",
        },
        {
            "dataset": "SOCBED",
            "record_type": "winlogbeat_*.jsonl",
            "label_availability": "Unlabeled raw Windows events",
            "evidence": f"{winlog_count:,} inspected Windows Event records",
            "limitations": "Raw telemetry without per-record malicious/benign labels.",
        },
        {
            "dataset": "SOCBED",
            "record_type": "syslog_*.jsonl",
            "label_availability": "Unlabeled raw Linux/syslog events",
            "evidence": f"{syslog_count:,} inspected syslog records",
            "limitations": "Raw telemetry without per-record malicious/benign labels.",
        },
        {
            "dataset": "SOCBED",
            "record_type": "attackconsole_*.log & vmconsole_*.log",
            "label_availability": "Contextual simulation indicators",
            "evidence": f"{attack_count:,} attack console log lines recording simulated attack start/stop/parameters",
            "limitations": "Provides scenario-level timestamps and attack names, not 1:1 row-level labels for every Windows/Linux log.",
        },
    ]

    return {
        "summary_table": rows,
        "explicit_labels": [
            "LANL redteam.txt.gz provides recorded red-team compromise events (time, user@domain, source_computer, dest_computer).",
            "SOCBED repository also includes True Positives.fods (reference evaluation spreadsheet) separate from raw JSONL logs.",
        ],
        "contextual_indicators": [
            "LANL auth.txt.gz success_or_failure (Success/Fail) and logon_type.",
            "SOCBED attackconsole_*.log attack execution timestamps and attack module names.",
            "SOCBED vmconsole_*.log simulation session setup and VM inventory context.",
        ],
        "detection_outputs": [
            "SOCBED sigma_*.jsonl rule matches (detection outputs, not ground truth).",
        ],
        "unlabeled_records": [
            "LANL auth.txt.gz, flows.txt.gz, dns.txt.gz",
            "SOCBED winlogbeat_*.jsonl, syslog_*.jsonl",
        ],
        "recommendations_for_future_ml": [
            "Keep LANL and SOCBED completely separate in modeling pipelines.",
            "For LANL supervised learning (Decision Tree / Random Forest), establish a defensible matching methodology between auth.txt.gz and redteam.txt.gz on (time, user, source_computer, dest_computer) rather than labeling by timestamp proximity alone.",
            "Address extreme class imbalance (red-team events vs millions of normal auth events) in Phase 03/04.",
            "For SOCBED, use Sigma alerts and attackconsole windows only as auxiliary/investigative context unless validated against documented true-positive mappings.",
        ],
    }
