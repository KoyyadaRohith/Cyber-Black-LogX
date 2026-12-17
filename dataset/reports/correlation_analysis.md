# Dataset Correlation Analysis
_Generated: 2026-11-25T14:41:43.946597+00:00_

## 1. LANL Correlation Opportunities
### auth.txt.gz <-> redteam.txt.gz
- **Matching Fields:** time, source_user_domain (user@domain), source_computer, dest_computer
- **Timestamp Compatibility:** Both use integer relative seconds starting at epoch 1.
- **Investigation Value:** High — directly links recorded red-team compromises to corresponding authentication events.
- **Limitations:** Multiple auth events may share the same second and host pair; requires exact tuple matching and careful handling of background traffic.

### auth.txt.gz <-> flows.txt.gz
- **Matching Fields:** time, source_computer, dest_computer
- **Timestamp Compatibility:** Both use integer relative seconds.
- **Investigation Value:** Medium — provides network volume/port context around authentication activity.
- **Limitations:** flows.txt.gz has no user identifier, and flow duration may span multiple seconds.

### auth.txt.gz / flows.txt.gz <-> dns.txt.gz
- **Matching Fields:** time, source_computer (and dest_computer <-> computer_resolved)
- **Timestamp Compatibility:** Both use integer relative seconds.
- **Investigation Value:** Medium — links host name resolution to subsequent connections.
- **Limitations:** DNS records lack user identifiers and domain strings are anonymized as C-identifiers.

## 2. SOCBED Correlation Opportunities
### winlogbeat_*.jsonl <-> sigma_*.jsonl
- **Matching Fields:** event.@timestamp, event.agent.hostname / host.name, event.winlog.record_id
- **Timestamp Compatibility:** Both use UTC ISO-8601 timestamps (@timestamp).
- **Investigation Value:** High — Sigma alerts embed the triggering Winlogbeat event payload.
- **Limitations:** Sigma alerts represent rule matches, not exhaustive ground truth.

### winlogbeat_*.jsonl / syslog_*.jsonl <-> attackconsole_*.log
- **Matching Fields:** ISO-8601 timestamp window (note timezone offset +02:00 in attackconsole vs Z/UTC in JSONL)
- **Timestamp Compatibility:** Compatible after timezone normalization to UTC.
- **Investigation Value:** Medium-High — narrows down which simulation run and attack module was active during observed host logs.
- **Limitations:** Benign background activity also occurs during attack windows; timestamp overlap alone does not prove causality.

### vmconsole_*.log <-> attackconsole_*.log
- **Matching Fields:** Scenario run index (01..10) and VM role names
- **Timestamp Compatibility:** vmconsole logs lack per-line timestamps; linked by simulation run number.
- **Investigation Value:** Low-Medium — provides testbed topology and snapshot context.
- **Limitations:** No event-level timestamps in vmconsole logs.

## 3. Cross-Dataset Correlation (LANL vs SOCBED)
- **Merge Recommended:** False
- **Assessment:** No valid basis for merging LANL and SOCBED. LANL uses anonymized integer relative timestamps and anonymized C/U identifiers from an enterprise network, whereas SOCBED uses real 2021 UTC ISO-8601 timestamps, Windows Event/Syslog schemas, and a simulated testbed environment. Keep both datasets strictly separate.
