# SOCBED Timestamp Normalization Report
_Generated: 2026-11-25T16:13:06.931562+00:00_

- `winlogbeat_*.jsonl` and `syslog_*.jsonl` `@timestamp` values (`Z`) normalized to UTC ISO-8601 (`timestamp_utc`), preserving `timestamp_raw`.
- `attackconsole_*.log` timestamps (`+02:00` offset) converted via timezone-aware `astimezone(timezone.utc)` without stripping the original offset (`invalid_timestamps=0`).
