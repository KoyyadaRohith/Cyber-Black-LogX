# ML Eligibility Report — Cyber Black LogX (Phase 03.1)

| Dataset & Stream | Scan Completeness | Label Status | Eligibility Classification | Phase 04 Notes |
|---|---|---|---|---|
| LANL `auth.txt.gz` + `redteam.txt.gz` | **Full scan** (`1,051,430,459` rows) | 702 `CONFIRMED_REDTEAM_EVENT`, 4 `CORRELATED_ATTACK_CANDIDATE`, 1,051,429,753 `UNLABELED` | **Eligible for temporal positive-vs-unlabeled / anomaly detection** | Use chronological temporal splits; never label `UNLABELED` as `CONFIRMED_BENIGN`. |
| LANL `flows.txt.gz` | **Full scan** (`129,977,412` rows) | 100% `UNLABELED` | **Eligible for unsupervised anomaly detection** | Zero-denominator safe rate features; 100k cleaned sample saved. |
| LANL `dns.txt.gz` | **Full scan** (`40,821,591` rows) | 100% `UNLABELED` | **Eligible for unsupervised anomaly detection & context** | Causal 300s window features; 100k cleaned sample saved. |
| SOCBED `winlogbeat_*.jsonl` | **Full scan** (`422,649` rows) | 100% `UNLABELED` | **Eligible for unsupervised anomaly detection & pipeline testing** | Group by simulation run (`01..10`) to prevent run leakage. |
| SOCBED `syslog_*.jsonl` | **Full scan** (`812,336` rows) | 100% `UNLABELED` | **Eligible for unsupervised anomaly detection** | Separate schema from Windows events. |
| SOCBED `sigma_evidence` | **Full scan** (`966` alerts) | `CORRELATED_ATTACK_CANDIDATE` (detection output) | **Detection evidence only (not supervised target)** | Stored separately to prevent circular leakage. |
