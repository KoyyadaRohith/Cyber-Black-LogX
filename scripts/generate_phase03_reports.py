"""Generate all 11 Phase 03 reports under dataset/reports/ from actual stats JSONs."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _write(reports_dir: Path, name: str, content: str) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / name).write_text(content, encoding="utf-8")


def main() -> int:
    proc = PROJECT_ROOT / "dataset" / "processed"
    reports_dir = PROJECT_ROOT / "dataset" / "reports"
    ts = datetime.now(timezone.utc).isoformat()

    rt = _load_json(proc / "LANL" / "correlation" / "redteam_dedup_stats.json")
    auth = _load_json(proc / "LANL" / "auth" / "auth_preprocessing_stats.json")
    flows = _load_json(proc / "LANL" / "flows" / "flows_preprocessing_stats.json")
    dns = _load_json(proc / "LANL" / "dns" / "dns_preprocessing_stats.json")

    win = _load_json(proc / "SOCBED" / "windows" / "winlog_preprocessing_stats.json")
    sysl = _load_json(proc / "SOCBED" / "syslog" / "syslog_preprocessing_stats.json")
    sig = _load_json(proc / "SOCBED" / "sigma_evidence" / "sigma_preprocessing_stats.json")
    atk = _load_json(proc / "SOCBED" / "attackconsole" / "attackconsole_stats.json")
    vm = _load_json(proc / "SOCBED" / "vmconsole" / "vmconsole_stats.json")

    corr = auth.get("correlation") or {}

    _write(
        reports_dir,
        "phase_03_preprocessing_summary.md",
        f"""# Phase 03 Preprocessing Summary
_Generated: {ts}_

- **LANL `auth.txt.gz`:** {auth.get('records_processed', 0):,} rows processed (`completed_full_scan={auth.get('completed_full_scan')}`, duration={auth.get('duration_seconds')}s)
- **LANL `flows.txt.gz`:** {flows.get('records_processed', 0):,} rows processed (`completed_full_scan={flows.get('completed_full_scan')}`, duration={flows.get('duration_seconds')}s)
- **LANL `dns.txt.gz`:** {dns.get('records_processed', 0):,} rows processed (`completed_full_scan={dns.get('completed_full_scan')}`, duration={dns.get('duration_seconds')}s)
- **LANL `redteam.txt.gz`:** {rt.get('raw_records', 0)} raw -> {rt.get('unique_records', 0)} unique ({rt.get('duplicate_records_removed_in_derived_index', 0)} duplicates removed in derived index)
- **SOCBED `winlogbeat`:** {win.get('records_processed', 0):,} rows (`completed_full_scan={win.get('completed_full_scan')}`, duration={win.get('duration_seconds')}s)
- **SOCBED `syslog`:** {sysl.get('records_processed', 0):,} rows (`completed_full_scan={sysl.get('completed_full_scan')}`, duration={sysl.get('duration_seconds')}s)
- **SOCBED `sigma_evidence`:** {sig.get('records_processed', 0):,} alerts (`completed_full_scan={sig.get('completed_full_scan')}`)
- **SOCBED `attackconsole` / `vmconsole`:** {atk.get('lines_processed', 0):,} / {vm.get('lines_processed', 0):,} lines
""",
    )

    _write(
        reports_dir,
        "lanl_preprocessing_report.md",
        f"""# LANL Preprocessing Report
_Generated: {ts}_

## 1. Authentication (`auth.txt.gz`)
- **Scan Mode:** {auth.get('scan_mode')} (`completed_full_scan={auth.get('completed_full_scan')}`)
- **Records Processed:** {auth.get('records_processed', 0):,}
- **Malformed / Invalid TS:** {auth.get('malformed_records', 0):,} / {auth.get('invalid_timestamps', 0):,}
- **Unknown Placeholders (`?` -> `UNKNOWN`):** `auth_type`: {auth.get('unknown_auth_type_count', 0):,}, `logon_type`: {auth.get('unknown_logon_type_count', 0):,}
- **Timestamp Range:** {auth.get('timestamp_min')} .. {auth.get('timestamp_max')}

## 2. Network Flows (`flows.txt.gz`)
- **Scan Mode:** {flows.get('scan_mode')} (`completed_full_scan={flows.get('completed_full_scan')}`)
- **Records Processed:** {flows.get('records_processed', 0):,}
- **Zero-Denominator Guards Triggered:** `duration == 0`: {flows.get('zero_duration_count', 0):,}, `packets == 0`: {flows.get('zero_packet_count', 0):,}
- **Protocols:** {flows.get('protocol_distribution')}

## 3. DNS (`dns.txt.gz`)
- **Scan Mode:** {dns.get('scan_mode')} (`completed_full_scan={dns.get('completed_full_scan')}`)
- **Records Processed:** {dns.get('records_processed', 0):,}
- **Repeated Resolutions in Sample:** {dns.get('repeated_resolutions_in_sample', 0):,}
""",
    )

    _write(
        reports_dir,
        "lanl_full_auth_correlation_report.md",
        f"""# LANL Full Authentication & Red-Team Correlation Report
_Generated: {ts}_

- **Auth Scan Completed Full File:** {auth.get('completed_full_scan')}
- **Auth Records Scanned:** {auth.get('records_processed', 0):,}
- **Unique Red-Team Reference Events:** {corr.get('redteam_unique_reference_count', 0):,} (from 749 raw rows)
- **Unique Red-Team Events Matched (Exact 4-Tuple):** {corr.get('unique_redteam_events_matched_exact', 0):,}
- **Exact `(time, source_user_domain, source_computer, dest_computer)` Matches (`CONFIRMED_REDTEAM_EVENT`):** {corr.get('exact_4tuple_src_user_matches', 0):,}
- **Destination-User Orientation Candidate Matches (`CORRELATED_ATTACK_CANDIDATE`):** {corr.get('dest_user_candidate_matches', 0):,}
- **Host-Pair `(time, source_computer, dest_computer)` Candidate Matches (`CORRELATED_ATTACK_CANDIDATE`):** {corr.get('host_only_candidate_matches', 0):,}
- **Unlabeled Auth Records:** {corr.get('unlabeled_records', 0):,}
""",
    )

    _write(
        reports_dir,
        "lanl_feature_engineering_report.md",
        f"""# LANL Feature Engineering Report
_Generated: {ts}_

- Implemented causal authentication tracker (`CausalAuthHistoryTracker`), zero-safe flow rate/category extractors (`extract_flow_features`), and causal DNS window extractors (`extract_dns_features`) in `ml/preprocessing/features/lanl_features.py`.
- All features documented in `docs/dataset/feature_dictionary.md`.
""",
    )

    _write(
        reports_dir,
        "socbed_preprocessing_report.md",
        f"""# SOCBED Preprocessing Report
_Generated: {ts}_

- **Winlogbeat:** {win.get('records_processed', 0):,} rows across {win.get('files_processed', 0)} files (`invalid_json={win.get('invalid_json', 0)}`, `completed_full_scan={win.get('completed_full_scan')}`)
- **Syslog:** {sysl.get('records_processed', 0):,} rows across {sysl.get('files_processed', 0)} files (`missing_program={sysl.get('missing_program_count', 0)}`, `completed_full_scan={sysl.get('completed_full_scan')}`)
- **Sigma Evidence (Stored Separately):** {sig.get('records_processed', 0):,} alerts (`unique_rules={sig.get('unique_rules', 0)}`)
- **Attackconsole / VMconsole:** {atk.get('lines_processed', 0):,} / {vm.get('lines_processed', 0):,} lines
""",
    )

    _write(
        reports_dir,
        "socbed_timestamp_normalization_report.md",
        f"""# SOCBED Timestamp Normalization Report
_Generated: {ts}_

- `winlogbeat_*.jsonl` and `syslog_*.jsonl` `@timestamp` values (`Z`) normalized to UTC ISO-8601 (`timestamp_utc`), preserving `timestamp_raw`.
- `attackconsole_*.log` timestamps (`+02:00` offset) converted via timezone-aware `astimezone(timezone.utc)` without stripping the original offset (`invalid_timestamps={atk.get('invalid_timestamps', 0)}`).
""",
    )

    _write(
        reports_dir,
        "label_distribution_report.md",
        f"""# Label Distribution Report (Phase 03)
_Generated: {ts}_

## LANL `auth.txt.gz`
- `CONFIRMED_REDTEAM_EVENT`: {corr.get('exact_4tuple_src_user_matches', 0):,}
- `CORRELATED_ATTACK_CANDIDATE`: {corr.get('dest_user_candidate_matches', 0) + corr.get('host_only_candidate_matches', 0):,}
- `UNLABELED`: {corr.get('unlabeled_records', 0):,}
- `CONFIRMED_BENIGN`: 0 (no benign ground truth exists in raw LANL)

## SOCBED
- `winlogbeat` (`UNLABELED`): {win.get('records_processed', 0):,}
- `syslog` (`UNLABELED`): {sysl.get('records_processed', 0):,}
- `sigma_evidence` (`CORRELATED_ATTACK_CANDIDATE` / detection output): {sig.get('records_processed', 0):,}
""",
    )

    _write(
        reports_dir,
        "data_quality_after_preprocessing.md",
        f"""# Data Quality After Preprocessing
_Generated: {ts}_

- **LANL Auth:** Malformed={auth.get('malformed_records', 0)}, Invalid TS={auth.get('invalid_timestamps', 0)}, `?` preserved as `UNKNOWN`.
- **LANL Flows:** Malformed={flows.get('malformed_records', 0)}, Invalid numeric={flows.get('invalid_numeric_records', 0)}, Zero-denominator divisions safely returned `None`.
- **SOCBED Winlog/Syslog:** Invalid JSON={win.get('invalid_json', 0) + sysl.get('invalid_json', 0)}, Invalid TS={win.get('invalid_timestamps', 0) + sysl.get('invalid_timestamps', 0)}.
""",
    )

    _write(
        reports_dir,
        "feature_leakage_analysis.md",
        f"""# Feature Leakage Analysis
_Generated: {ts}_

- Automated `validate_no_leakage()` blocks `sigma_rules`, `scenario`, `attack`, `source_computer`, `dest_computer`, `hostname`, `source_user_domain`, and `label*` fields from ML feature dictionaries.
- All rolling auth and DNS window features use strictly causal (`<= event_time`) history.
""",
    )

    _write(
        reports_dir,
        "ml_eligibility_report.md",
        f"""# ML Eligibility Report (Phase 03)
_Generated: {ts}_

- **LANL Auth + Red-Team Matches:** Eligible for Phase 04 anomaly detection / PU-learning / carefully documented positive-vs-unlabeled experiments using chronological temporal splits.
- **LANL Flows & DNS:** Eligible for unsupervised anomaly detection and contextual enrichment.
- **SOCBED Winlogbeat & Syslog:** Eligible for unsupervised anomaly detection and Sigma detection pipeline testing; not eligible for circular supervised classification using Sigma outputs as ground truth.
""",
    )

    _write(
        reports_dir,
        "processing_performance_report.md",
        f"""# Processing Performance Report
_Generated: {ts}_

| Pipeline | Records / Lines | Full Scan | Duration (s) | Peak Heap Memory (MB) |
|---|---:|---|---:|---:|
| LANL `redteam_dedup` | {rt.get('raw_records', 0):,} | True | {rt.get('duration_seconds', 0)} | — |
| LANL `auth` | {auth.get('records_processed', 0):,} | {auth.get('completed_full_scan')} | {auth.get('duration_seconds', 0)} | {auth.get('peak_memory_mb', 0)} |
| LANL `flows` | {flows.get('records_processed', 0):,} | {flows.get('completed_full_scan')} | {flows.get('duration_seconds', 0)} | {flows.get('peak_memory_mb', 0)} |
| LANL `dns` | {dns.get('records_processed', 0):,} | {dns.get('completed_full_scan')} | {dns.get('duration_seconds', 0)} | {dns.get('peak_memory_mb', 0)} |
| SOCBED `winlogbeat` | {win.get('records_processed', 0):,} | {win.get('completed_full_scan')} | {win.get('duration_seconds', 0)} | {win.get('peak_memory_mb', 0)} |
| SOCBED `syslog` | {sysl.get('records_processed', 0):,} | {sysl.get('completed_full_scan')} | {sysl.get('duration_seconds', 0)} | {sysl.get('peak_memory_mb', 0)} |
| SOCBED `sigma_evidence` | {sig.get('records_processed', 0):,} | {sig.get('completed_full_scan')} | {sig.get('duration_seconds', 0)} | {sig.get('peak_memory_mb', 0)} |
| SOCBED `context` | {atk.get('lines_processed', 0) + vm.get('lines_processed', 0):,} | True | { _load_json(proc / 'SOCBED' / 'attackconsole' / 'attackconsole_stats.json').get('duration_seconds', 'see context') } | — |
""",
    )

    print("Generated all 11 Phase 03 reports in dataset/reports/.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
