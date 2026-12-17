# SOCBED Dataset Inspection Report
_Generated: 2026-11-25T14:41:43.946597+00:00_

- **Scan Mode:** sample
- **Total Duration:** 49.561 s

## Category: windows_logs
- **Files Scanned:** 40
- **Completed Full Scan:** True
- **Records Processed:** 422,649
- **Invalid JSON Records:** 0
- **Invalid Timestamps:** 0
- **Timestamp Range:** 2021-06-16T22:19:02.334Z .. 2021-06-19T14:06:59.602Z
- **Top-Level Keys:** `@timestamp`, `agent`, `destination`, `dns`, `ecs`, `error`, `event`, `file`, `hash`, `host`, `log`, `message`, `network`, `powershell`, `process`, `registry`, `related`, `rule`, `source`, `sysmon`, `user`, `winlog`
- **event_ids** (unique: 156): `5379` (88,975), `11` (67,691), `3` (35,583), `5061` (30,192), `13` (25,753)
- **providers** (unique: 51): `Microsoft-Windows-Sysmon` (162,741), `Microsoft-Windows-Security-Auditing` (158,877), `Microsoft-Windows-WindowsUpdateClient` (28,637), `PowerShell` (14,114), `Microsoft-Windows-Kernel-General` (11,715)
- **hosts** (unique: 9): `CLIENT1.breach.local` (106,968), `CLIENT3.breach.local` (98,552), `CLIENT2.breach.local` (96,536), `CLIENT` (71,514), `CLIENT3` (16,319)
- **log_levels** (unique: 4): `information` (409,600), `error` (8,467), `warning` (3,984), `verbose` (598)

## Category: syslog
- **Files Scanned:** 40
- **Completed Full Scan:** True
- **Records Processed:** 812,336
- **Invalid JSON Records:** 0
- **Invalid Timestamps:** 0
- **Timestamp Range:** 2021-06-16T22:19:04.947Z .. 2021-06-19T14:07:45.367Z
- **Top-Level Keys:** `@timestamp`, `@version`, `facility`, `facility_label`, `host`, `logsource`, `message`, `pid`, `priority`, `program`, `severity`, `severity_label`, `timestamp`, `timestamp8601`, `type`
- **hosts** (unique: 3): `172.17.0.2` (743,949), `172.16.0.2` (34,744), `172.16.0.1` (33,643)
- **programs** (unique: 51): `postfix/smtpd` (217,803), `postfix/qmgr` (179,169), `postfix/error` (108,346), `dovecot` (85,093), `postfix/cleanup` (72,604)
- **severities** (unique: 5): `Informational` (766,248), `Warning` (26,605), `Error` (11,186), `Debug` (4,739), `Notice` (3,558)

## Category: sigma_alerts
- **Files Scanned:** 40
- **Completed Full Scan:** True
- **Records Processed:** 966
- **Invalid JSON Records:** 0
- **Invalid Timestamps:** 0
- **Timestamp Range:** 2021-06-16T22:20:29.934Z .. 2021-06-19T04:19:19.868Z
- **Top-Level Keys:** `event`, `rules`
- **rule_titles** (unique: 0): 
- **rule_levels** (unique: 0): 

## Category: attack_simulation
- **Files Scanned:** 40
- **Completed Full Scan:** True
- **Lines Processed:** 1,280
- **Timestamp Range:** 2021-06-17T00:33:55.198147+02:00 .. 2021-06-19T15:43:50.109337+02:00
- **attacks** (unique: 8): `misc_sqlmap` (80), `infect_email_exe` (80), `c2_take_screenshot` (80), `c2_exfiltration` (80), `c2_mimikatz` (80)
- **events** (unique: 4): `start_tbf_console` (320), `run_attack` (320), `attack_succeeded` (320), `exit_tbf_console` (320)

## Category: vm_console
- **Files Scanned:** 40
- **Completed Full Scan:** True
- **Lines Processed:** 440
- **log_levels** (unique: 1): `INFO` (440)

## Limitations
- Sigma alerts (`sigma_*.jsonl`) are rule-based detection outputs and must not be treated as ground-truth labels for all raw Windows or Linux events.
- `attackconsole_*.log` provides simulation-level context rather than 1:1 row-level labels.
