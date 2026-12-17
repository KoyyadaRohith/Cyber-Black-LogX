"""Machine-learning suitability analyzer for LANL and SOCBED (Phase 02.5)."""

from typing import Any


def assess_ml_suitability(
    lanl_val: dict[str, Any] | None = None,
    socbed_val: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    """Evaluate each record category independently using the 5 suitability classes."""
    rt = (lanl_val or {}).get("redteam") or {}
    rel = (lanl_val or {}).get("relationships") or {}
    soc_sigma = (socbed_val or {}).get("sigma") or {}
    soc_atk = (socbed_val or {}).get("attackconsole") or {}

    return [
        {
            "dataset": "LANL",
            "category": "redteam.txt.gz",
            "ground_truth": "Explicit red-team compromise events (749 rows, 715 unique)",
            "reliability": "High (positive events only; no benign class)",
            "suitability": "Suitable for contextual or correlation analysis",
            "notes": f"Full scan completed ({rt.get('total_records', 749)} records). Cannot train a binary classifier alone without matched auth records.",
        },
        {
            "dataset": "LANL",
            "category": "auth.txt.gz",
            "ground_truth": "Unlabeled directly; candidate matching with redteam.txt.gz possible on (time, user, src, dst)",
            "reliability": "Medium when matched to redteam.txt.gz; Unverified for non-matched rows (no confirmed benign)",
            "suitability": "Suitable for unlabeled anomaly-detection experiments",
            "notes": f"Sample scanned ({(rel.get('auth') or {}).get('records_scanned', 0):,} rows). Full 7.27 GB streaming match required before supervised training.",
        },
        {
            "dataset": "LANL",
            "category": "flows.txt.gz",
            "ground_truth": "Unlabeled (no user ID; time+host match only)",
            "reliability": "Low for supervised labels",
            "suitability": "Suitable for unlabeled anomaly-detection experiments",
            "notes": "Useful for unsupervised network anomaly detection or contextual enrichment.",
        },
        {
            "dataset": "LANL",
            "category": "dns.txt.gz",
            "ground_truth": "Unlabeled (anonymized C-identifiers)",
            "reliability": "Low for supervised labels",
            "suitability": "Suitable for contextual or correlation analysis",
            "notes": "Supports host-resolution context; not directly suitable for supervised classification.",
        },
        {
            "dataset": "SOCBED",
            "category": "winlogbeat_*.jsonl",
            "ground_truth": "Unlabeled raw Windows events",
            "reliability": "None directly (Sigma alerts are detection outputs, not ground truth)",
            "suitability": "Suitable for testing detection pipelines",
            "notes": "Rich ECS schema for detection pipeline testing and unsupervised anomaly analysis.",
        },
        {
            "dataset": "SOCBED",
            "category": "syslog_*.jsonl",
            "ground_truth": "Unlabeled raw Linux/syslog events",
            "reliability": "None directly",
            "suitability": "Suitable for unlabeled anomaly-detection experiments",
            "notes": "Useful for system log parsing and anomaly exploration.",
        },
        {
            "dataset": "SOCBED",
            "category": "sigma_*.jsonl",
            "ground_truth": f"Detection outputs ({soc_sigma.get('records_processed', 0):,} alerts)",
            "reliability": "Detection evidence only (rule-based, not ground truth)",
            "suitability": "Suitable for testing detection pipelines",
            "notes": "Can benchmark or enrich detection workflows; must not be used as circular supervised ground truth.",
        },
        {
            "dataset": "SOCBED",
            "category": "attackconsole_*.log & vmconsole_*.log",
            "ground_truth": f"Simulation context ({soc_atk.get('lines_processed', 0):,} attackconsole lines)",
            "reliability": "Contextual evidence only",
            "suitability": "Suitable for contextual or correlation analysis",
            "notes": "Provides attack-window timestamps (+02:00) and VM topology; not row-level training labels.",
        },
    ]
