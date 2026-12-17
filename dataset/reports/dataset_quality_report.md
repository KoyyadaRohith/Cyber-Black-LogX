# Dataset Quality Report
_Generated: 2026-11-25T14:41:43.946597+00:00_

## 1. LANL Data Quality Findings
| File | Scan Mode | Records | Malformed | Invalid TS | Duplicates Observed | Placeholder/Missing (`?` or empty) |
|---|---|---:|---:|---:|---:|---|
| `auth.txt.gz` | Sample (100,000) | 100,000 | 0 | 0 | 0 | auth_type:57489, logon_type:15108 |
| `flows.txt.gz` | Sample (100,000) | 100,000 | 0 | 0 | 0 | None |
| `dns.txt.gz` | Sample (100,000) | 100,000 | 0 | 0 | 0 | None |
| `redteam.txt.gz` | Full | 749 | 0 | 0 | 34 | None |

## 2. SOCBED Data Quality Findings
| Category | Files | Full Scan | Records/Lines | Invalid JSON | Invalid TS | Missing Fields |
|---|---:|---|---:|---:|---:|---|
| `windows_logs` | 40 | True | 422,649 | 0 | 0 | None |
| `syslog` | 40 | True | 812,336 | 0 | 0 | program:1 |
| `sigma_alerts` | 40 | True | 966 | 0 | 0 | None |
| `attack_simulation` | 40 | True | 1,280 | 0 | 0 | None |
| `vm_console` | 40 | True | 440 | 0 | 0 | None |
