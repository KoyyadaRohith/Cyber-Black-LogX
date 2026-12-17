# ML Dataset Suitability Report
_Generated: 2026-11-25T14:57:48.021917+00:00_

| Dataset | Category | Ground Truth | Reliability | Suitability Classification | Notes |
|---|---|---|---|---|---|
| LANL | `redteam.txt.gz` | Explicit red-team compromise events (749 rows, 715 unique) | High (positive events only; no benign class) | **Suitable for contextual or correlation analysis** | Full scan completed (749 records). Cannot train a binary classifier alone without matched auth records. |
| LANL | `auth.txt.gz` | Unlabeled directly; candidate matching with redteam.txt.gz possible on (time, user, src, dst) | Medium when matched to redteam.txt.gz; Unverified for non-matched rows (no confirmed benign) | **Suitable for unlabeled anomaly-detection experiments** | Sample scanned (200,000 rows). Full 7.27 GB streaming match required before supervised training. |
| LANL | `flows.txt.gz` | Unlabeled (no user ID; time+host match only) | Low for supervised labels | **Suitable for unlabeled anomaly-detection experiments** | Useful for unsupervised network anomaly detection or contextual enrichment. |
| LANL | `dns.txt.gz` | Unlabeled (anonymized C-identifiers) | Low for supervised labels | **Suitable for contextual or correlation analysis** | Supports host-resolution context; not directly suitable for supervised classification. |
| SOCBED | `winlogbeat_*.jsonl` | Unlabeled raw Windows events | None directly (Sigma alerts are detection outputs, not ground truth) | **Suitable for testing detection pipelines** | Rich ECS schema for detection pipeline testing and unsupervised anomaly analysis. |
| SOCBED | `syslog_*.jsonl` | Unlabeled raw Linux/syslog events | None directly | **Suitable for unlabeled anomaly-detection experiments** | Useful for system log parsing and anomaly exploration. |
| SOCBED | `sigma_*.jsonl` | Detection outputs (966 alerts) | Detection evidence only (rule-based, not ground truth) | **Suitable for testing detection pipelines** | Can benchmark or enrich detection workflows; must not be used as circular supervised ground truth. |
| SOCBED | `attackconsole_*.log & vmconsole_*.log` | Simulation context (1,280 attackconsole lines) | Contextual evidence only | **Suitable for contextual or correlation analysis** | Provides attack-window timestamps (+02:00) and VM topology; not row-level training labels. |
