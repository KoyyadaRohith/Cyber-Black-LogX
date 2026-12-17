# Label Availability and Limitations Report
_Generated: 2026-11-25T14:41:43.946597+00:00_

## Summary Table
| Dataset | Record Type | Label Availability | Evidence | Limitations |
|---|---|---|---|---|
| LANL | `redteam.txt.gz` | Explicit red-team event log (positive compromise indicators) | 749 recorded red-team events with (time, user@domain, source_computer, dest_computer) | Records known red-team authentication compromises only; does not label every concurrent flow, DNS, or unrelated auth event. |
| LANL | `auth.txt.gz` | Unlabeled (contains outcome field Success/Fail, not malicious/benign) | 100,000 inspected records; includes auth_orientation and success_or_failure | Failed logins are not necessarily attacks, and successful logins may include red-team compromises; requires careful matching with redteam.txt.gz. |
| LANL | `flows.txt.gz` | Unlabeled | 100,000 inspected network flow records without class labels | No direct malicious/benign label column; cannot be naively labeled by timestamp proximity alone. |
| LANL | `dns.txt.gz` | Unlabeled | 100,000 inspected DNS resolution records without class labels | Domain/computer IDs are anonymized (e.g., C5030); no malicious/benign label. |
| SOCBED | `sigma_*.jsonl` | Detection outputs (Sigma rule matches, not ground-truth labels) | 966 Sigma alert records with rule title, id, and severity level | Alerts are rule-based detections (may include false positives and miss false negatives); not ground-truth labels for all raw logs. |
| SOCBED | `winlogbeat_*.jsonl` | Unlabeled raw Windows events | 422,649 inspected Windows Event records | Raw telemetry without per-record malicious/benign labels. |
| SOCBED | `syslog_*.jsonl` | Unlabeled raw Linux/syslog events | 812,336 inspected syslog records | Raw telemetry without per-record malicious/benign labels. |
| SOCBED | `attackconsole_*.log & vmconsole_*.log` | Contextual simulation indicators | 1,280 attack console log lines recording simulated attack start/stop/parameters | Provides scenario-level timestamps and attack names, not 1:1 row-level labels for every Windows/Linux log. |

## Explicit Labels
- LANL redteam.txt.gz provides recorded red-team compromise events (time, user@domain, source_computer, dest_computer).
- SOCBED repository also includes True Positives.fods (reference evaluation spreadsheet) separate from raw JSONL logs.

## Contextual Indicators
- LANL auth.txt.gz success_or_failure (Success/Fail) and logon_type.
- SOCBED attackconsole_*.log attack execution timestamps and attack module names.
- SOCBED vmconsole_*.log simulation session setup and VM inventory context.

## Detection Outputs
- SOCBED sigma_*.jsonl rule matches (detection outputs, not ground truth).

## Unlabeled Records
- LANL auth.txt.gz, flows.txt.gz, dns.txt.gz
- SOCBED winlogbeat_*.jsonl, syslog_*.jsonl

## Recommendations for Future Supervised Learning
- Keep LANL and SOCBED completely separate in modeling pipelines.
- For LANL supervised learning (Decision Tree / Random Forest), establish a defensible matching methodology between auth.txt.gz and redteam.txt.gz on (time, user, source_computer, dest_computer) rather than labeling by timestamp proximity alone.
- Address extreme class imbalance (red-team events vs millions of normal auth events) in Phase 03/04.
- For SOCBED, use Sigma alerts and attackconsole windows only as auxiliary/investigative context unless validated against documented true-positive mappings.
