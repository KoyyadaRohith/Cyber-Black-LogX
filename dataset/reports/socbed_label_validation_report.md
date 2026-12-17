# SOCBED Label Validation Report
_Generated: 2026-11-25T14:57:48.021917+00:00_

- **Scenarios Discovered:** `host1_bestpractice`, `host1_default`, `host2_bestpractice`, `host2_default`

## 1. Sigma Detection Structure (`sigma_*.jsonl` — Full Scan)
- **Files Scanned:** 40 | **Records:** 966 | **Invalid JSON:** 0
- **`rules` Field Types:** {'list': 966} | **Element Types:** {'str': 1066}
- **Resolution of Phase 02 Limitation:** `rules` is a `list[str]` (rule title strings), not `list[dict]`. That is why Phase 02 dict-based title/level extraction returned 0.
- **Multi-Rule Events:** 100 | **Unique Rule Names:** 8
- **Top Rules:** `Autorun Keys Modification` (395), `Non Interactive PowerShell` (343), `Cleartext Protocol Usage` (226), `Windows PowerShell Web Request` (60), `Meterpreter or Cobalt Strike Getsystem Service Start` (20)
- **Classification:** Detection evidence only (not ground-truth labels).

## 2. Sigma <-> Winlogbeat Event Linkage (Bounded Sample)
- **Winlogbeat Files Checked:** 40 | **Records Checked:** 199,959 (Full Scan: False)
- **Matched Sigma Events (via UTC `@timestamp` + `hostname` + `winlog.record_id`):** 425

## 3. Timestamp & Timezone Compatibility
- **Sigma `@timestamp` formats:** {'UTC (Z)': 966}
- **Winlogbeat `@timestamp` formats:** {'UTC (Z)': 199959}
- **Attackconsole timestamps:** {'UTC+02:00': 1280} (requires UTC normalization before cross-log window comparison)

## 4. Attackconsole & VM Console Context (Full Scan)
- **Attackconsole:** 40 files, 1,280 lines; Events: {'start_tbf_console': 320, 'run_attack': 320, 'attack_succeeded': 320, 'exit_tbf_console': 320}
- **VM Console:** 40 files, 440 lines (testbed setup context only).

## 5. Limitations
- `winlogbeat_*.jsonl` and `syslog_*.jsonl` contain no per-record ground-truth labels.
- Scenario names (`bestpractice` vs `default`) represent logging configuration differences, not malicious/benign labels.
